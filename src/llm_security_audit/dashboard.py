"""Authenticated, loopback-only dashboard for stored local audit records."""

import base64
import hashlib
import hmac
import io
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

from . import harness
from .dashboard_text import ENGLISH
from .policy import UserError, display
from .reports import STYLE_HASH as REPORT_STYLE_HASH, _cell as e, _table, write_report
from .snapshot import diff, view
from .storage import open_store

STYLE = """
:root{color-scheme:light;--ink:#17262c;--muted:#496167;--line:#c9d7d8;--paper:#f3f7f6;
--card:#fff;--accent:#085c53;--tint:#e0f1eb}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:1rem/1.62 system-ui,sans-serif}
header{background:var(--card);border-bottom:1px solid var(--line)}
.main-width{max-inline-size:84rem;margin:auto;padding-inline:clamp(1rem,4vw,3rem)}
header .main-width{display:flex;gap:.7rem 2rem;flex-wrap:wrap;align-items:center;padding-block:.65rem}
strong.brand{letter-spacing:.015em}
nav{display:flex;gap:.25rem;flex-wrap:wrap}
nav a{color:var(--muted);font-size:.92rem;padding:.42rem .65rem;text-decoration:none;border-radius:.4rem}
.language-nav{margin-inline-start:auto}
nav a[aria-current],nav a:hover{color:var(--accent);background:var(--tint)}
main{padding-block:2rem 3rem}
h1{font-size:clamp(1.65rem,3.5vw,2.5rem);line-height:1.2;margin:0 0 1.35rem}
h2{font-size:1.23rem;margin:1.8rem 0 .6rem}
p{margin:.65rem 0 1rem}.muted{color:var(--muted)}
a{color:var(--accent);text-underline-offset:.15em}
:focus-visible{outline:3px solid #13796b;outline-offset:3px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,11rem),1fr));gap:.8rem;margin:1rem 0}
.metrics>div{background:var(--card);border:1px solid var(--line);border-radius:.55rem;padding:.8rem 1rem}
.metrics dt{font-size:.86rem;color:var(--muted)}.metrics dd{font-size:1.7rem;font-weight:660;margin:0}
.table-scroll{overflow:auto;max-inline-size:100%;max-block-size:37rem;background:var(--card);
border:1px solid var(--line);border-radius:.55rem;margin-block:.65rem 1rem}
table{border-collapse:separate;border-spacing:0;inline-size:100%;font-size:.91rem}
caption{text-align:start;padding:.75rem .85rem;font-weight:660}
thead{position:sticky;inset-block-start:0;z-index:1;background:#e8f2ef}
th,td{text-align:start;vertical-align:top;padding:.58rem .8rem;border-block-end:1px solid var(--line)}
th{white-space:nowrap}
td{min-inline-size:7rem;max-inline-size:32rem;overflow-wrap:anywhere}
tr:last-child td{border-block-end:0}
form{display:flex;flex-wrap:wrap;align-items:end;gap:.65rem;margin:.9rem 0}
form label{display:grid;gap:.22rem;color:var(--muted);font-size:.86rem}
input,select,button{font:inherit;color:var(--ink);background:var(--card);border:1px solid #869d9e;
border-radius:.35rem;padding:.4rem .6rem;max-inline-size:100%}
button{background:var(--accent);color:white;border-color:var(--accent);cursor:pointer}
details{background:var(--card);padding:.7rem .9rem;border:1px solid var(--line);border-radius:.45rem;margin-block:.65rem}
summary{cursor:pointer;color:var(--accent);font-weight:650;overflow-wrap:anywhere}
code,pre,dd{overflow-wrap:anywhere}pre{white-space:pre-wrap;font-size:.84rem}
@media(max-width:36rem){header .main-width{display:block}nav{margin-top:.5rem}th,td{padding-inline:.62rem}}
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
CSP = (f"default-src 'none'; style-src 'sha256-{STYLE_HASH}' 'sha256-{REPORT_STYLE_HASH}'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'; object-src 'none'")
NAV = {"": "概要", "models": "モデル", "findings": "検出事項", "harness": "ハーネス", "history": "監査履歴", "settings": "設定"}
STATES = {
    "NO_FINDINGS": "検出なし", "FINDINGS": "検出あり", "NOT_SCANNED": "未検査",
    "ERROR": "エラー", "INCOMPLETE": "一部未検査", "UNSUPPORTED": "対象外",
}
SEVERITIES = {"CRITICAL": "重大", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "INFO": "情報"}
REVIEWS = {
    "OPEN": "未確認", "REVIEWED": "確認済み", "FALSE_POSITIVE": "誤検出",
    "ACCEPTED_RISK": "リスク受容", "RESOLVED": "解決済み",
}
HARNESS_LABELS = {
    "files": "ファイル操作", "execution": "コマンド・コード", "network": "通信", "other": "その他",
    "conditional": "接続・認証等に依存",
    "model_provider": "モデルプロバイダー", "model_destination": "モデル接続先の種別",
    "terminal_backend": "端末バックエンド", "code_execution_mode": "Python実行モード",
    "approvals_mode": "承認モード", "cron_approval_mode": "定期実行時の承認",
    "single_query_approval_mode": "単発実行時の承認", "unattended_approval_mode": "無人実行時の承認",
    "web_backend": "Webバックエンド", "browser_backend": "ブラウザーバックエンド",
    "private_urls_allowed": "Webのプライベート接続を許可",
    "hooks_configured": "設定内フック数", "command_allowlist_count": "恒久コマンド許可数",
}


def _language(query):
    return "en" if query.get("lang") == "en" else "ja"


class DashboardPage:
    def __init__(self, root, route, query):
        self.root = root
        self.route = route
        self.lang = _language(query)
        self.query = {key: query[key] for key in ("run", "id", "q", "status", "kind", "severity") if key in query}

    def text(self, label):
        return ENGLISH.get(label, label) if self.lang == "en" else label

    def path(self, page, query):
        return self.root + page + ("?" + urlencode(query) if query else "")

    def href(self, page, **query):
        if self.lang == "en":
            query["lang"] = self.lang
        return e(self.path(page, query))

    def filter_form(self, page):
        return f'<form action="{e(self.path(page, {}))}"><input type="hidden" name="lang" value="{self.lang}">'

    def options(self, rows, selected=""):
        return "".join(f'<option value="{e(k)}"{" selected" if k == selected else ""}>{e(self.text(label))}</option>'
                       for k, label in rows)

    def table(self, out, caption, columns, rows):
        _table(out, self.text(caption), tuple(self.text(label) for label in columns), rows)

    def render(self, body):
        title = self.text(NAV[self.route])
        links = "".join(f'<a href="{self.href(page)}"{" aria-current=page" if page == self.route else ""}>'
                        f'{e(self.text(label))}</a>' for page, label in NAV.items())
        languages = "".join(
            f'<a href="{e(self.path(self.route, {**self.query, "lang": code}))}" lang="{code}" hreflang="{code}"'
            f'{" aria-current=true" if self.lang == code else ""}>{label}</a>'
            for code, label in (("en", "English"), ("ja", "日本語"))
        )
        return (f"<!doctype html><html lang='{self.lang}'><head><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                f"<title>{e(title)} · LLM Security Audit</title><style>{STYLE}</style></head>"
                "<body><header><div class='main-width'><strong class='brand'>LLM Security Audit</strong>"
                f"<nav aria-label='{e(self.text('監査画面'))}'>{links}</nav>"
                f"<nav class='language-nav' aria-label='{e(self.text('表示言語'))}'>{languages}</nav></div></header>"
                f"<main class='main-width'><h1>{e(title)}</h1>{body}</main></body></html>").encode("utf-8")


def _latest(store, kind, run=None):
    if kind == "harness":
        if run is None and not store.conn.execute("SELECT 1 FROM harness_runs LIMIT 1").fetchone():
            return None
        return harness.load_run(store, run)
    if run is None and not store.conn.execute("SELECT 1 FROM audit_runs WHERE mode<>'discover' LIMIT 1").fetchone():
        run = store.conn.execute("SELECT MAX(id) FROM audit_runs").fetchone()[0]
        if run is None:
            return None
    return view(store, store.run(run))


def _identifier(query, name):
    value = query.get(name, "")
    if not value:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,17}", value):
        raise UserError("監査番号が不正です")
    return int(value)


def _overview(store, out, ui):
    t = ui.text
    models = _latest(store, "model")
    harness_data = _latest(store, "harness")
    rows = models["models"] if models else []
    alerts = list(models["findings"]) if models else []
    if harness_data:
        alerts += [f for p in harness_data["profiles"] for f in p["findings"]]
    summary = {
        "記録済みモデル": len(rows),
        "検査済み": sum(m["status"] in ("NO_FINDINGS", "FINDINGS") for m in rows),
        "未検査・一部未検査": sum(m["status"] not in ("NO_FINDINGS", "FINDINGS") for m in rows),
        "重大・高の検出": sum(f["severity"] in ("CRITICAL", "HIGH") for f in alerts),
        "未確認の検出": sum(f["review_status"] == "OPEN" for f in alerts),
    }
    out.write('<dl class="metrics">' + "".join(f"<div><dt>{e(t(k))}</dt><dd>{v}</dd></div>" for k, v in summary.items()) + "</dl>")
    if models or harness_data:
        ui.table(out, "直近の監査", ("対象", "日時（UTC）", "状態"), [
            (t("モデル"), models["run"]["started"], models["run"]["state"]) if models else (t("モデル"), "—", t("記録なし")),
            (t("ハーネス"), harness_data["started"], t(STATES[harness_data["status"]])) if harness_data else
            (t("ハーネス"), "—", t("記録なし")),
        ])
    else:
        out.write(f'<p>{t("監査記録がありません。CLIでモデルまたはハーネスを監査すると、ここに結果が表示されます。")}</p>')
    if harness_data and (change := harness_data.get("changes")):
        message = t("前回のハーネス監査から変化したプロファイル {count} 件。").format(count=len(change["updated"]))
        out.write(f'<p>{e(message)} <a href="{ui.href("harness")}">{t("差分を確認")}</a></p>')


COVERAGE = {"PARTIAL": "部分検査", "NOT_RUN": "未実施", "FAILED": "失敗", "NOT_APPLICABLE": "対象外"}
COVERAGE_LIMITS = {
    "uninspected_tensor_payloads": "テンソルの全データを検査していません。",
    "bounded_padding_and_overlay_checks": "パディングと末尾の検査には読み取り上限があります。",
    "zero_scale_unsupported_tensor_types": "一部のテンソル形式はゼロスケール検査の対象外です。",
    "tensor_layout_unknown_eof": "テンソルの配置から論理末尾を特定できませんでした。",
    "tensor_data_truncated": "テンソルデータが途中で切れています。",
}
ENGINES = {"internal": "内蔵検査", "modelaudit": "ModelAudit", "gguf_radar": "GGUF Radar"}
SCAN_REASONS = {
    "scanner_not_configured": "未設定",
    "isolation_unavailable": "隔離を確認できませんでした",
    "scanner_timeout": "制限時間を超過しました",
    "scanner_resource_limit": "リソース制限に達しました",
    "staging_size_limit": "一時コピーの容量制限に達しました",
    "gguf_preflight_inconclusive": "GGUFの事前検査が不完全です",
    "gguf_only": "GGUF専用です",
    "scanner_coverage_limit": "エンジンの検査範囲に制約があります",
}


def _scanner_results(out, ui, checks):
    t = ui.text
    rows = []
    for engine, check in checks.items():
        status = t(STATES.get(check["status"], check["status"]))
        reason = check["reason"]
        if reason != "completed":
            status += f' · {t(SCAN_REASONS.get(reason, reason))}'
        rows.append((t(ENGINES.get(engine, engine)), check["version"], status))
    ui.table(out, "エンジン別の検査結果", ("エンジン", "バージョン", "結果"), rows)
    if radar := checks.get("gguf_radar"):
        _radar_coverage(out, ui, radar)


def _radar_coverage(out, ui, radar):
    t = ui.text
    coverage = radar.get("coverage")
    rows = [(t("範囲"), t(COVERAGE.get(coverage, coverage or "不明"))),
            (t("判定"), radar.get("verdict") or "—")]
    if details := radar.get("details"):
        trailing = details.get("trailing_bytes")
        rows += [
            (t("末尾追加データ（B）"), t("不明") if trailing is None else trailing),
            (t("パディング内の非ゼロデータ（B）"), details.get("slack_nonzero_bytes")),
            (t("チャットテンプレートの検出数"), details.get("template_findings")),
            (t("ゼロスケールの検出ブロック数"), details.get("dead_block_payloads")),
            (t("既知のファイルシグネチャ"), ", ".join(details.get("file_signatures", ())) or t("検出なし")),
        ]
        if scope := details.get("zero_scale_scope"):
            types = ", ".join(sorted(scope["eligible_types"])) or t("なし")
            eligible = f'{scope["eligible_tensor_count"]}/{scope["declared_tensor_count"]} ({types})'
            scanned = scope.get("scanned_tensor_count")
            rows += [(t("ゼロスケール検査の対象候補"), eligible),
                     (t("実際に検査したテンソル数"), t("不明") if scanned is None else scanned)]
    ui.table(out, "GGUF Radarの検査範囲", ("項目", "値"), rows)
    limits = (details or {}).get("coverage_limits", ())
    if limits:
        out.write(f'<p>{t("検査範囲の制約")}</p><ul>')
        for limit in limits:
            out.write(f'<li>{e(t(COVERAGE_LIMITS.get(limit, limit)))}</li>')
        out.write("</ul>")


def _models(store, out, ui):
    t, query = ui.text, ui.query
    payload = _latest(store, "model", _identifier(query, "run"))
    if not payload:
        out.write(f'<p>{t("モデルの記録がありません。")}</p>')
        return
    run_id = payload["run"]["id"]
    model_id = query.get("id")
    if model_id:
        model = next((m for m in payload["models"] if m["id"] == model_id), None)
        if not model:
            raise UserError("モデルが見つかりません")
        out.write(f'<p><a href="{ui.href("models", run=run_id)}">{t("モデル一覧に戻る")}</a></p><h2>{e(model["name"])}</h2>')
        ui.table(out, "モデル情報", ("アプリ", "配布元", "リポジトリ", "量子化", "状態"), [
            (model["application"], model["source"], model["repository"], model["quantization"], t(STATES[model["status"]]))])
        disclosure = " open" if len(model["files"]) == 1 else ""
        for item in model["files"]:
            out.write(f'<details{disclosure}><summary>{e(item["logical_path"])}</summary>')
            ui.table(out, "関連ファイル", ("形式", "容量（B）", "SHA-256", "検出数"), [
                (item["kind"], item["size"], item["sha256"], len(item["finding_ids"]))])
            _scanner_results(out, ui, item["checks"])
            ui.table(out, "メタデータ・変更履歴", ("項目", "値"),
                   [*item["metadata"].items(), (t("前回のSHA-256"), item["previous_sha256"]),
                    (t("最初に記録したSHA-256"), item["first_sha256"]), (t("検査日時（UTC）"), item["last_audited_at"])])
            ui.table(out, "チャットテンプレート・外部参照", ("種別", "箇所", "指紋"), [
                *((t("テンプレート"), loc, ident) for loc, ident in item["templates"].items()),
                *((ref["kind"], ref["location"], ref["id"]) for ref in item["references"]),
            ])
            out.write("</details>")
        return
    status, term = query.get("status", ""), query.get("q", "")
    out.write(ui.filter_form("models") + f'<input type="hidden" name="run" value="{run_id}">'
              f'<label>{t("名前・アプリで検索")}<input type="search" name="q" maxlength="160" value="{e(term)}"></label>'
              f'<label>{t("検査状態")}<select name="status">{ui.options([("", "すべて"), *STATES.items()], status)}</select></label>'
              f'<button>{t("絞り込む")}</button></form>')
    models = [m for m in payload["models"] if (not status or status == m["status"])
              and term.casefold() in (m["name"] + " " + m["application"]).casefold()]
    if not models:
        out.write(f'<p>{t("条件に一致するモデルがありません。")}</p>')
    ui.table(out, "モデル一覧", ("モデル", "アプリ", "配布元", "形式", "量子化", "容量（B）", "SHA-256", "状態", "検出"), (
        (m["name"], m["application"], m["source"], ", ".join(sorted({f["kind"] for f in m["files"]})),
         m["quantization"], sum(f["size"] for f in m["files"] if f["size"] is not None),
         m["files"][0]["sha256"] if len(m["files"]) == 1 else t("詳細で確認"), t(STATES[m["status"]]), m["finding_count"])
        for m in models))
    if models:
        out.write(f'<details open><summary>{t("モデル詳細を開く")}</summary><ul>' + "".join(
            f'<li><a href="{ui.href("models", run=run_id, id=m["id"])}">{e(m["name"])}</a></li>'
            for m in models) + "</ul></details>")
    out.write(f'<p><a href="{ui.href("export", kind="model", run=run_id)}">JSON</a> · '
              f'<a href="{ui.href("export", kind="model", run=run_id, format="html")}">{t("HTML（日本語）") if ui.lang == "en" else "HTML"}</a></p>')


def _finding_items(store, kind, run):
    payload = _latest(store, kind, run)
    if not payload:
        return None, []
    if kind == "harness":
        return payload["run_id"], [f for p in payload["profiles"] for f in p["findings"]]
    return payload["run"]["id"], payload["findings"]


def _findings(store, out, ui, csrf):
    t, query = ui.text, ui.query
    kind = "harness" if query.get("kind") == "harness" else "model"
    run_id, items = _finding_items(store, kind, _identifier(query, "run"))
    severity = query.get("severity", "")
    out.write(ui.filter_form("findings") + f'<label>{t("対象")}<select name="kind">'
              f'{ui.options([("model", "モデル"), ("harness", "ハーネス")], kind)}</select></label>'
              f'<label>{t("重大度")}<select name="severity">{ui.options([("", "すべて"), *SEVERITIES.items()], severity)}</select></label>'
              f'<button>{t("絞り込む")}</button></form>')
    items = [f for f in items if not severity or f["severity"] == severity]
    if not items:
        out.write(f'<p>{t("表示条件に該当する検出事項がありません。")}</p>')
    for f in items:
        out.write(f'<details><summary>{e(t(SEVERITIES.get(f["severity"], f["severity"])))} · {e(f["rule_id"])}'
                  f' · {e(t(REVIEWS[f["review_status"]]))}</summary><p>{e(t(f["evidence"]))}<br>{e(t(f["recommendation"]))}</p>'
                  f'<p class="muted">{e(f["engine"])} {e(f["rule_version"])} · {e(f["certainty"])} · {e(f["location"])}</p>'
                  f'<form method="post" action="{ui.href("review")}">'
                  f'<input type="hidden" name="csrf" value="{e(csrf)}"><input type="hidden" name="kind" value="{e(kind)}">'
                  f'<input type="hidden" name="run" value="{e(run_id)}"><input type="hidden" name="id" value="{e(f["id"])}">'
                  f'<label>{t("確認状況")}<select name="status">{ui.options(REVIEWS.items(), f["review_status"])}</select></label>'
                  f'<label>{t("確認理由")}<input name="reason" maxlength="280"></label>'
                  f'<button>{t("確認状況を保存")}</button></form></details>')


def _harness(store, out, ui):
    t, query = ui.text, ui.query
    data = _latest(store, "harness", _identifier(query, "run"))
    if not data:
        out.write(f'<p>{t("ハーネス監査の記録がありません。")} {t("CLIで監査するコマンド")} <code>harness scan</code></p>')
        return
    heading = t("監査 #{run}").format(run=data["run_id"])
    out.write(f'<p>{e(heading)} · {e(t(STATES[data["status"]]))} · '
              f'<a href="{ui.href("findings", kind="harness", run=data["run_id"])}">{t("検出事項")}</a> · '
              f'<a href="{ui.href("export", kind="harness", run=data["run_id"])}">JSON</a></p>')
    for profile in data["profiles"]:
        cfg = profile["settings"]
        out.write(f'<h2>{e(profile["name"])} <small class="muted">Hermes {e(profile["version"])}</small></h2>')
        ui.table(out, "ツール権限", ("分類", "設定上のツール"), (
            (t(HARNESS_LABELS[key]), ", ".join(tools) or "—") for key, tools in cfg.get("tools", {}).items()))
        if cfg.get("other_platforms"):
            with_channels = (
                (name, t(HARNESS_LABELS[key]), ", ".join(tools) or "—")
                for name, channel in cfg["other_platforms"].items()
                for key, tools in channel["tools"].items()
            )
            ui.table(out, "メッセージ連携の設定（接続未確認）", ("連携先", "分類", "設定上のツール"), with_channels)
        ui.table(out, "権限と通信の設定", ("項目", "値"), (
            (t(HARNESS_LABELS[k]), val) for k, val in cfg.items() if k in HARNESS_LABELS))
        components = profile["components"]
        for kinds, title in [
            ({"instructions", "memory", "system_prompt"}, "指示とメモリ"),
            ({"skill", "plugin", "plugin_source", "hook"}, "Skills・プラグイン・Hooks"),
        ]:
            ui.table(out, title, ("対象", "種別", "検査状態"), (
                (ident[:12], row["kind"], t(STATES[row["status"]])) for ident, row in components.items() if row["kind"] in kinds))
        ui.table(out, "MCPサーバー", ("識別子", "有効", "接続方式", "接続先の種別"), (
            (m["id"][:12], m["enabled"], m["transport"], m["endpoint"]) for m in cfg.get("mcp", [])))
        if "schedules" in profile:
            counts = profile["schedules"]
            message = t("定期実行 {registered} 件 · 有効 {enabled} 件").format(registered=counts["registered"],
                                                                         enabled=counts["enabled"])
            out.write(f'<p>{e(message)}</p>')
    if change := data.get("changes"):
        out.write(f'<h2>{t("前回の監査との差分")}</h2>')
        if not change["complete"]:
            out.write(f'<p>{t("一部未確認です。今回見つからなかった項目は未観測として表示します。")}</p>')
        ui.table(out, "プロファイルの差分", ("プロファイル", "変更された設定", "追加ツール", "変更された構成要素", "新規検出", "未観測"), (
            (item["name"], ", ".join(item["settings_changed"]), ", ".join(item["tools_added"]),
             len(item["components_changed"]), len(item.get("new_findings", ())), len(item["components_unobserved"]))
            for item in change["updated"]))
    if data["issues"]:
        ui.table(out, "確認できなかった箇所", ("対象", "状態", "理由"), (
            (issue["component"], t(STATES[issue["status"]]), issue["reason"]) for issue in data["issues"]))


def _history(store, out, ui):
    t, query = ui.text, ui.query
    if run_id := _identifier(query, "run"):
        payload = _latest(store, "model", run_id)
        out.write(f'<p><a href="{ui.href("models", run=run_id)}">{t("モデル監査 #{run}").format(run=run_id)}</a></p>')
        ui.table(out, "検査失敗・未観測", ("対象", "理由"), (
            (i["path"], i["reason"]) for i in payload["run"]["issues"]))
        try:
            delta = diff(store, payload, None)
        except UserError:
            out.write(f'<p>{t("比較できる承認済みベースラインがありません。")}</p>')
        else:
            message = t("承認済みベースライン #{baseline} · 追加 {added} 件 · 変更 {updated} 件 · 削除 {removed} 件 · 未観測 {unobserved} 件")
            counts = {key: len(delta[key]) for key in ("added", "updated", "removed", "unobserved")}
            out.write(f'<p>{e(message.format(baseline=delta["baseline_id"], **counts))}</p>')
            ui.table(out, "変更されたモデル", ("モデル", "変更項目", "変更ファイル数"), (
                (m["name"], ", ".join(m["fields"]), len(m["files_changed"])) for m in delta["updated"]))
        return
    runs = store.conn.execute("SELECT id,mode,started,state FROM audit_runs ORDER BY id DESC LIMIT 100").fetchall()
    ui.table(out, "モデル監査", ("番号", "区分", "日時（UTC）", "状態"), (
        (r["id"], r["mode"], r["started"], r["state"]) for r in runs))
    if runs:
        out.write(f'<p>{t("詳細")} ' + " · ".join(f'<a href="{ui.href("history", run=r["id"])}">#{r["id"]}</a>' for r in runs) + "</p>")
    harness_runs = harness.history(store)
    ui.table(out, "ハーネス監査", ("番号", "日時（UTC）", "状態"), (
        (row["id"], row["started"], t(STATES[row["status"]])) for row in harness_runs))
    if harness_runs:
        out.write(f'<p>{t("詳細")} ' + " · ".join(f'<a href="{ui.href("harness", run=r["id"])}">#{r["id"]}</a>' for r in harness_runs) + "</p>")


def _settings(policy, out, ui):
    t = ui.text
    rows = [
        ("モデルディレクトリの自動検出", t("有効" if policy.auto else "無効")),
        ("設定した追加ディレクトリ", ", ".join(display(p) for roots in policy.roots.values() for p in roots) or t("なし")),
        ("許可したドキュメントドメイン", ", ".join(policy.allowed_domains) or t("なし")),
        ("信頼する配布元ハッシュの登録数", len(policy.expected_sha256)),
        ("ModelAudit", t("設定済み" if policy.scanner_python else "未設定")),
        ("GGUF Radar", t("設定済み" if policy.radar_python else "未設定")),
        ("定期監査", t("CLIで実行した監査結果を表示")),
    ]
    ui.table(out, "監査ツールの設定", ("項目", "値"), ((t(label), value) for label, value in rows))


def _form(query):
    pairs = parse_qs(query, strict_parsing=True, max_num_fields=8, keep_blank_values=True)
    if any(len(values) != 1 or len(values[0]) > 1024 for values in pairs.values()):
        raise ValueError("invalid parameters")
    return {key: values[0] for key, values in pairs.items()}


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "LocalAudit"
    sys_version = ""

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *args):
        # Request paths carry a per-launch credential.
        pass

    def _reply(self, status, body=b"", content_type="text/plain; charset=utf-8", **headers):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Vary", "Origin, Sec-Fetch-Site")
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass

    def _route(self, *, post=False):
        host = self.server.host
        origin = "http://" + host
        given_origin = self.headers.get_all("Origin", [])
        fetch_site = self.headers.get_all("Sec-Fetch-Site", [])
        if (self.headers.get_all("Host") != [host]
                or given_origin not in ([], [origin]) or post and given_origin != [origin]
                or fetch_site not in ([], ["none"], ["same-origin"])):
            self._reply(403)
            return None
        if not self.path.startswith("/") or self.path.startswith("//") or len(self.path) > 4096:
            self._reply(404)
            return None
        target = urlsplit(self.path)
        parts = target.path.split("/")
        if len(parts) != 3 or not hmac.compare_digest(parts[1].encode(), self.server.token.encode()):
            self._reply(404)
            return None
        return parts[2], _form(target.query) if target.query else {}

    def do_GET(self):
        ui = DashboardPage(self.server.root, "", {})
        try:
            route = self._route()
            if not route:
                return
            page, query = route
            ui = DashboardPage(self.server.root, page, query)
            if page not in NAV and page != "export":
                self._reply(404)
                return
            with open_store(self.server.state) as store:
                if page == "export":
                    kind = "harness" if query.get("kind") == "harness" else "model"
                    data = _latest(store, kind, _identifier(query, "run"))
                    if not data:
                        self._reply(404)
                        return
                    html = kind == "model" and query.get("format") == "html"
                    output = io.StringIO()
                    write_report(data, "html" if html else "json", output)
                    self._reply(200, output.getvalue().encode(), "text/html; charset=utf-8" if html else
                                "application/json; charset=utf-8")
                    return
                out = io.StringIO()
                if page == "":
                    _overview(store, out, ui)
                elif page == "models":
                    _models(store, out, ui)
                elif page == "findings":
                    _findings(store, out, ui, self.server.csrf)
                elif page == "harness":
                    _harness(store, out, ui)
                elif page == "history":
                    _history(store, out, ui)
                else:
                    _settings(self.server.policy, out, ui)
            self._reply(200, ui.render(out.getvalue()), "text/html; charset=utf-8")
        except (UserError, ValueError):
            self._reply(400, ui.text("指定した監査または絞り込み条件を確認してください。").encode())
        except (OSError, sqlite3.Error):
            self._reply(503, ui.text("監査データベースを一時的に利用できません。").encode())

    do_HEAD = do_GET

    def do_POST(self):
        from .cli import _review

        ui = DashboardPage(self.server.root, "findings", {})
        try:
            route = self._route(post=True)
            if not route:
                return
            page, query = route
            ui = DashboardPage(self.server.root, "findings", query)
            lengths = self.headers.get_all("Content-Length", [])
            if (page != "review" or self.headers.get("Transfer-Encoding") is not None
                    or self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]
                    or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0]) or int(lengths[0]) > 4096):
                self._reply(400)
                return
            form = _form(self.rfile.read(int(lengths[0])).decode())
            if not hmac.compare_digest(form.get("csrf", "").encode(), self.server.csrf.encode()):
                self._reply(403)
                return
            if set(form) != {"csrf", "kind", "run", "id", "status", "reason"} or form["kind"] not in {"harness", "model"}:
                self._reply(400)
                return
            with open_store(self.server.state) as store:
                run_id = _identifier(form, "run")
                if run_id is None:
                    raise UserError("監査番号が必要です")
                _, items = _finding_items(store, form["kind"], run_id)
                _review(store, items, form["id"], form["status"], form["reason"])
            destination = {"kind": form["kind"], "run": run_id}
            if ui.lang == "en":
                destination["lang"] = ui.lang
            self._reply(303, Location=ui.path("findings", destination))
        except (UserError, ValueError):
            self._reply(400, ui.text("検出事項と確認理由を確認してください。").encode())
        except (OSError, sqlite3.Error):
            self._reply(503, ui.text("監査データベースを一時的に利用できません。").encode())


def serve(state, policy, port, out):
    if not 0 <= port <= 65535:
        raise UserError("ポートは0から65535の範囲で指定してください")
    with HTTPServer(("127.0.0.1", port), DashboardHandler) as server:
        server.state, server.policy = state, policy
        server.host = f"127.0.0.1:{server.server_port}"
        server.token = secrets.token_urlsafe(24)
        server.csrf = secrets.token_urlsafe(24)
        server.root = f"/{server.token}/"
        print(f"http://{server.host}{server.root}", file=out, flush=True)
        server.serve_forever()
    return 0
