"""Build sanitized inventory, report and baseline projections from audit records."""

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime

from .discovery import SHARD
from .policy import UserError, canonical, finding
from .storage import now


def inspection_status(checks):
    states = {item["status"] for item in checks.values() if item.get("coverage") != "NOT_APPLICABLE"}
    if "ERROR" in states:
        return "ERROR"
    if "INCOMPLETE" in states:
        return "INCOMPLETE"
    if "NOT_SCANNED" in states:
        return "NOT_SCANNED" if states <= {"NOT_SCANNED", "UNSUPPORTED"} else "INCOMPLETE"
    if checks.get("modelaudit", {}).get("status") == "UNSUPPORTED" or states == {"UNSUPPORTED"}:
        return "UNSUPPORTED"
    return "FINDINGS" if "FINDINGS" in states else "NO_FINDINGS"


def view(store, run):
    reviews = store.reviews()
    models = []
    digests = {}
    counts = Counter()
    unique_findings = {}
    correlations = defaultdict(lambda: defaultdict(set))
    for model in store.models(run["id"]):
        model["files"] = []
        model_findings = set()
        states = set()
        for file_id, analysis, link, data, recorded in store.links(run["id"], model["id"]):
            first, previous = store.hashes(run["id"], file_id)
            payload = {
                "id": file_id, **link, **{k: v for k, v in data.items() if k not in {"stat", "findings", "prior_audit"}},
                "first_sha256": first, "previous_sha256": previous, "last_audited_at": (
                    None if run["mode"] == "discover" and "prior_audit" not in data else recorded
                ),
                "mtime": datetime.fromtimestamp(data["stat"][3] / 1e9, UTC).isoformat() if data["stat"] else None,
                "size": data["stat"][2] if data["stat"] else None,
                "status": inspection_status(data["checks"]), "finding_ids": [],
            }
            if data["sha256"]:
                digests.setdefault(data["sha256"], set()).add(file_id)
            provenance = {}
            indicators = list(data["findings"])
            for source, wanted in (("ollama_manifest", link["declared_sha256"]),
                                   ("operator_reference", data.get("operator_reference"))):
                if wanted is None:
                    outcome = "unknown"
                elif data["sha256"] is None:
                    outcome = "not_checked"
                elif data["sha256"] == wanted:
                    outcome = "match"
                else:
                    outcome = "mismatch"
                    indicators.append({"engine": "integrity", **finding(
                        "SHA256_MISMATCH_" + source.upper(), "HIGH", "CONFIRMED", "sha256",
                        "取得したSHA-256が指定値と一致しない", "独立して取得した配布元情報と照合してください",
                    )})
                provenance[source] = outcome
            payload["provenance"] = provenance
            if indicators and payload["status"] == "NO_FINDINGS":
                payload["status"] = "FINDINGS"
            states.add(payload["status"])
            for item in indicators:
                finding_id = store.id("finding", analysis, data["sha256"] or "", item["engine"],
                                      item["rule_id"], item["location"],
                                      canonical([link["declared_sha256"], data.get("operator_reference")])
                                      if item["engine"] == "integrity" else "")
                status, reviewed_at, reason = reviews.get(finding_id, ("OPEN", None, ""))
                version = data["checks"].get(item["engine"], data["checks"]["internal"])["version"]
                row = unique_findings.setdefault(finding_id, {
                    "id": finding_id, **item, "file_id": file_id, "path": link["path"], "model_ids": [],
                    "detected_at": recorded, "rule_version": version, "review_status": status,
                    "reviewed_at": reviewed_at, "review_reason": reason,
                })
                if model["id"] not in row["model_ids"]:
                    row["model_ids"].append(model["id"])
                if finding_id not in payload["finding_ids"]:
                    payload["finding_ids"].append(finding_id)
                model_findings.add(finding_id)
                if item.get("correlation_category") and data["sha256"]:
                    group = (file_id, data["sha256"], item["correlation_category"])
                    correlations[group][item["engine"]].add(finding_id)
            model["files"].append(payload)
        present_shards = {item["shard_id"] for item in model["files"] if item["role"] == "weight"}
        if any(not set(item["metadata"].get("shard_index", ())) <= present_shards for item in model["files"]):
            model["gaps"].append("unresolved_shard_index")
        if model["gaps"]:
            states.add("INCOMPLETE")
        model["status"] = aggregate(states)
        model["finding_count"] = len(model_findings)
        model["architecture"] = _consensus(model["files"], "architecture")
        model["parameters"] = _parameters(model)
        model["quantization"] = _consensus(model["files"], "quantization")
        model["author"] = _consensus(model["files"], "author")
        counts[model["status"]] += 1
        models.append(model)
    models.sort(key=lambda m: (m["application"], m["name"], m["id"]))
    findings = sorted(unique_findings.values(), key=lambda f: (f["path"], f["rule_id"], f["id"]))
    related = []
    for (file_id, digest, category), engines in sorted(correlations.items()):
        if {"modelaudit", "gguf_radar"} <= engines.keys():
            related.append({"file_id": file_id, "sha256": digest, "category": category,
                            "findings_by_engine": {engine: sorted(ids) for engine, ids in sorted(engines.items())}})
    duplicates = [sorted(ids) for _, ids in sorted(digests.items()) if len(ids) > 1]
    return {
        "schema_version": 1, "run": run, "counts": dict(sorted(counts.items())),
        "models": models, "findings": findings, "duplicate_files": duplicates, "related_findings": related,
    }


def _consensus(files, field):
    known = {f["metadata"].get(field, "unknown") for f in files} - {"unknown"}
    return next(iter(known)) if len(known) == 1 else "unknown"


def _parameters(model):
    if model["gaps"]:
        return "unknown"
    weights = [item for item in model["files"] if item["role"] == "weight"]
    values = [item["metadata"].get("parameters", "unknown") for item in weights]
    if len(values) == 1 and values[0] != "unknown":
        return values[0]
    if len(values) > 1:
        families = [SHARD.fullmatch(item["logical_path"].rsplit("/", 1)[-1]) for item in weights]
        if all(families) and len({(item[1], item[3], item[4]) for item in families}) == 1:
            elements = [item["metadata"].get("tensor_elements", item["metadata"].get("parameters"))
                        for item in weights]
            if all(type(n) is int for n in elements):
                return sum(elements)
    return _consensus([item for item in model["files"] if item["role"] in {"json", "text"}], "parameters")


def aggregate(states) -> str:
    states = set(states)
    if not states or states == {"NOT_SCANNED"}:
        return "NOT_SCANNED"
    for status in ("ERROR", "INCOMPLETE", "UNSUPPORTED", "NOT_SCANNED"):
        if status in states:
            return "INCOMPLETE" if status == "NOT_SCANNED" else status
    return "FINDINGS" if "FINDINGS" in states else "NO_FINDINGS"


def exit_code(payload) -> int:
    run = payload["run"]
    if run["state"] == "INTERRUPTED":
        return 130
    if any(item["status"] == "ERROR" for item in payload["models"]):
        return 2
    if (run["state"] != "FINISHED" or run["issues"] or not payload["models"]
            or any(item["status"] not in {"NO_FINDINGS", "FINDINGS"} for item in payload["models"])):
        return 3
    return int(bool(payload["findings"]))


def stable_items(payload):
    findings = {f["id"]: f for f in payload["findings"]}
    result = {}
    for model in payload["models"]:
        files = {}
        for item in model["files"]:
            # Link identity includes role and logical path for aliases pointing to the same physical file.
            link = canonical([item["id"], item["logical_path"], item["role"], item["link_id"]])
            files[link] = {
                "sha256": item["sha256"], "kind": item["kind"], "status": item["status"],
                "metadata": {"fingerprint": item["metadata_id"], "fields": item["metadata"]},
                "templates": item["templates"],
                "provenance": item["provenance"], "checks": item["checks"],
                "references": sorted({ref["id"] for ref in item["references"]}),
                "findings": sorted({canonical([findings[f]["rule_id"], findings[f]["location"],
                                                findings[f]["engine"], findings[f]["severity"],
                                                findings[f]["certainty"]]) for f in item["finding_ids"]}),
            }
        result[model["id"]] = {
            "name": model["name"], "application": model["application"], "source": model["source"],
            "repository": model["repository"], "revision": model["revision"], "gaps": model["gaps"],
            "status": model["status"], "files": files,
        }
    return result


def create_baseline(store, payload, *, only_first=False):
    run = payload["run"]
    if run["state"] != "FINISHED" or run["mode"] == "discover":
        raise UserError("ベースライン候補には終了済みの監査結果が必要です")
    if only_first and store.conn.execute("SELECT 1 FROM baselines WHERE scope=?", (run["scope"],)).fetchone():
        return None
    existing = store.conn.execute("SELECT id FROM baselines WHERE run_id=?", (run["id"],)).fetchone()
    if existing:
        return existing["id"]
    items = stable_items(payload)
    checksum = store.id("baseline", str(run["id"]), run["scope"], canonical(items))
    baseline_id = store.conn.execute("INSERT INTO baselines VALUES (NULL,?,?,?,?,NULL,NULL)",
                                     (run["id"], run["scope"], checksum, now())).lastrowid
    store.conn.executemany("INSERT INTO baseline_items VALUES (?,?,?)",
                           ((baseline_id, key, canonical(item)) for key, item in items.items()))
    store.conn.commit()
    return baseline_id


def get_baseline(store, baseline_id=None, *, approved=False, scope=None):
    if baseline_id is None:
        if scope is None or not approved:
            raise UserError("ベースラインIDを指定してください")
        row = store.conn.execute(
            "SELECT * FROM baselines WHERE scope=? AND approved IS NOT NULL ORDER BY approved DESC,id DESC LIMIT 1",
            (scope,)
        ).fetchone()
    else:
        row = store.conn.execute("SELECT * FROM baselines WHERE id=?", (baseline_id,)).fetchone()
    if row is None or (approved and row["approved"] is None):
        raise UserError("対象の承認済みベースラインがありません" if approved else "ベースラインがありません")
    info = dict(row)
    items = {item["model_id"]: json.loads(item["data"]) for item in store.conn.execute(
        "SELECT model_id,data FROM baseline_items WHERE baseline_id=?", (row["id"],)
    )}
    expected = store.id("baseline", str(info["run_id"]), info["scope"], canonical(items))
    tag = info.pop("approval_tag")
    expected_tag = store.id("approval", str(info["id"]), expected, info["approved"]) if info["approved"] else None
    if expected != info["checksum"] or tag != expected_tag:
        raise UserError("ベースラインの整合性を確認できません")
    return info, items


def approve_baseline(store, baseline_id, checksum):
    info, _ = get_baseline(store, baseline_id)
    if checksum != info["checksum"]:
        raise UserError("ベースラインの確認用チェックサムが一致しません")
    approved_at = now()
    tag = store.id("approval", str(baseline_id), checksum, approved_at)
    store.conn.execute("UPDATE baselines SET approved=?,approval_tag=? WHERE id=? AND approved IS NULL",
                       (approved_at, tag, baseline_id))
    store.conn.commit()
    return get_baseline(store, baseline_id)[0]


def diff(store, payload, baseline_id):
    run = payload["run"]
    info, old = get_baseline(store, baseline_id, approved=True, scope=run["scope"])
    if run["scope"] != info["scope"] or run["state"] != "FINISHED" or run["mode"] == "discover":
        raise UserError("終了済みで同じ対象範囲の監査を指定してください")
    new = stable_items(payload)
    reliable = not run["issues"]
    output = {
        "baseline_id": info["id"], "run_id": run["id"], "discovery_complete": reliable,
        "added": [{"id": i, "name": new[i]["name"]} for i in sorted(new.keys() - old.keys())],
        "removed": [{"id": i, "name": old[i]["name"]} for i in sorted(old.keys() - new.keys())] if reliable else [],
        "unobserved": sorted(old.keys() - new.keys()) if not reliable else [],
        "updated": [],
    }
    for model_id in sorted(old.keys() & new.keys()):
        a, b = old[model_id], new[model_id]
        if a == b:
            continue
        left, right = a["files"], b["files"]
        changes = []
        for key in sorted(left.keys() & right.keys()):
            before, after = left[key], right[key]
            changes_in_file = sorted(k for k in before if before[k] != after[k])
            if changes_in_file:
                changes.append({
                    "file": json.loads(key), "fields": changes_in_file,
                    "sha256_changed": bool(before["sha256"] and after["sha256"] and before["sha256"] != after["sha256"]),
                    "new_references": sorted(set(after["references"]) - set(before["references"])),
                    "new_findings": [json.loads(s) for s in sorted(set(after["findings"]) - set(before["findings"]))],
                })
        model_reliable = reliable and not b["gaps"]
        output["updated"].append({
            "id": model_id, "name": b["name"],
            "fields": sorted(k for k in a if k != "files" and a[k] != b[k]),
            "files_added": [json.loads(key) for key in sorted(right.keys() - left.keys())],
            "files_removed": [json.loads(key) for key in sorted(left.keys() - right.keys())] if model_reliable else [],
            "files_unobserved": [json.loads(key) for key in sorted(left.keys() - right.keys())] if not model_reliable else [],
            "files_changed": changes,
        })
    return output
