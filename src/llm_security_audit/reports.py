"""Render local reports using only the sanitized snapshot."""

import base64
import csv
import hashlib
import json
from html import escape

STYLE = """
:root { color-scheme: light dark; }
body { font: 1rem/1.55 system-ui, sans-serif; max-inline-size: 75rem; margin: auto; padding: 1.5rem; }
h1, h2 { line-height: 1.2; }
section { margin-block: 2rem; }
.table-scroll { overflow-x: auto; }
table { border-collapse: collapse; inline-size: 100%; }
caption { text-align: start; font-weight: 650; padding-block-end: .6rem; }
th, td { padding: .55rem; border-block-end: 1px solid GrayText; text-align: start; vertical-align: top; }
td, code, dd { overflow-wrap: anywhere; }
code { font-size: .85rem; }
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()


def write_report(payload, kind, output):
    if kind == "json":
        json.dump(payload, output, ensure_ascii=True, indent=2)
        output.write("\n")
    elif kind == "csv":
        _csv(payload, output)
    else:
        _html(payload, output)


def _safe_cell(value):
    text = str(value if value is not None else "")
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")) else text


def _csv(payload, out):
    writer = csv.writer(out)
    writer.writerow(("run_id", "model_id", "model", "application", "file_id", "path", "format", "bytes",
                     "sha256", "status", "finding_count"))
    for model in payload["models"]:
        for item in model["files"]:
            writer.writerow(map(_safe_cell, (
                payload["run"]["id"], model["id"], model["name"], model["application"], item["id"],
                item["path"], item["kind"], item["size"], item["sha256"], item["status"], len(item["finding_ids"]),
            )))


def _cell(value):
    return escape(str(value if value is not None else "unknown"), quote=True)


def _table(out, title, columns, rows):
    out.write(f'<div class="table-scroll" role="region" aria-label="{_cell(title)}" tabindex="0">'
              f"<table><caption>{_cell(title)}</caption><thead><tr>")
    for column in columns:
        out.write(f'<th scope="col">{_cell(column)}</th>')
    out.write("</tr></thead><tbody>")
    for row in rows:
        out.write("<tr>" + "".join(f"<td>{_cell(value)}</td>" for value in row) + "</tr>\n")
    out.write("</tbody></table></div>\n")


def _checks_summary(checks):
    summaries = []
    for name, check in checks.items():
        summary = f"{name} {check['version']} {check['status']} ({check['reason']})"
        if name == "gguf_radar":
            summary += f" 範囲 {check['coverage']} · 判定 {check['verdict'] or '—'}"
            if details := check.get("details"):
                scope = details["zero_scale_scope"]
                types = ", ".join(sorted(scope["eligible_types"])) or "対象なし"
                trailing = details["trailing_bytes"]
                summary += (
                    f" · テンプレート検出 {details['template_findings']}件"
                    f" · 末尾 {'不明' if trailing is None else str(trailing) + ' B'}"
                    f" · パディング非ゼロ {details['slack_nonzero_bytes']} B"
                    f" · ゼロスケール指標 {details['dead_block_payloads']}ブロック"
                    f" · シグネチャ {', '.join(details['file_signatures']) or '検出なし'}"
                    f" · 対象候補 {scope['eligible_tensor_count']}/{scope['declared_tensor_count']}本 ({types})"
                    " · 実スキャン本数は不明"
                )
        summaries.append(summary)
    return " / ".join(summaries)


def _html(payload, out):
    run = payload["run"]
    csp = f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; base-uri 'none'; form-action 'none'"
    out.write(f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LLM Security Audit 静的監査レポート</title>
<style>{STYLE}</style></head><body><main>
<h1>LLM Security Audit</h1>
<p>静的監査 #{_cell(run['id'])} · {_cell(run['started'])} · {_cell(run['state'])}</p>
<p>モデル {len(payload['models'])}件 · 検出事項 {len(payload['findings'])}件 · 検出範囲の記録 {len(run['issues'])}件</p>
<section><h2>モデル</h2>
""")
    _table(out, "モデルと検査状況", ("モデル", "アプリ", "形式", "構成", "量子化", "状態", "検出"), (
        (m["name"], m["application"], ", ".join(sorted({f["kind"] for f in m["files"]})),
         m["architecture"], m["quantization"], m["status"], m["finding_count"]) for m in payload["models"]
    ))
    out.write("</section><section><h2>検出事項</h2>\n")
    _table(out, "検出事項と確認状況", ("重大度", "確実性", "ルール", "ファイル", "箇所", "根拠", "推奨対応", "確認"), (
        (f["severity"], f["certainty"], f["rule_id"], f["path"], f["location"], f["evidence"],
         f["recommendation"], f["review_status"]) for f in payload["findings"]
    ))
    out.write("</section><section><h2>ファイル別結果</h2>\n")
    _table(out, "実ファイルとエンジン別結果", ("モデル", "ファイル", "SHA-256", "検査エンジン"), (
        (m["name"], f["path"], f["sha256"], _checks_summary(f["checks"]))
        for m in payload["models"] for f in m["files"]
    ))
    if run["issues"]:
        out.write("</section><section><h2>検出範囲の記録</h2>\n")
        _table(out, "未調査または検出上限の箇所", ("アプリ", "パス", "理由"), (
            (issue["application"], issue["path"], issue["reason"]) for issue in run["issues"]
        ))
    out.write("</section></main></body></html>\n")
