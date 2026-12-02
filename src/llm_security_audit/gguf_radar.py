"""Translate one isolated GGUF Radar report into safe audit data."""

import json
import re

from .modelaudit import IsolatedScanner
from .policy import GGUF_RADAR_VERSION, finding, result

COMMIT = "4e10c418dd70c9d9b483af513930f3e6f7c20a8a"
DEPENDENCIES = {"numpy": "2.5.5", "Jinja2": "3.1.6", "MarkupSafe": "3.0.4"}
ZERO_SCALE_TYPES = {2: "Q4_0", 6: "Q5_0", 8: "Q8_0", 10: "Q2_K", 11: "Q3_K",
                    12: "Q4_K", 13: "Q5_K", 14: "Q6_K"}
VERDICTS = {"CLEAN": (0, "NO_FINDINGS"), "SUSPICIOUS": (2, "FINDINGS"),
            "MALICIOUS": (2, "FINDINGS"), "ERROR": (1, "ERROR")}
TEMPLATE_CATEGORIES = {
    "self_extracting_file_io", "powershell_dropper_execution", "agentic_tool_hijack",
    "covert_script_poisoning", "remote_payload_download", "pipe_to_interpreter",
    "instruction_override", "shell_command_directive", "sensitive_path_reference", "hardcoded_url",
    "syntax_anomaly", "ssti_rce", "ssti_obfuscated", "conditional_logic_bomb",
}
SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAGIC_NAMES = {
    "Windows PE/MZ Executable": "PE", "Linux ELF Executable": "ELF",
    "ZIP/Wheel/JAR Local File Header": "ZIP", "ZIP End of Central Directory (Polyglot Archive)": "ZIP",
    "Mach-O Fat Binary / Java Class": "MACH_O_OR_JAVA", "Python Pickle Protocol 4 Frame": "PICKLE",
    "Python Pickle Protocol 5 Frame": "PICKLE", "Unix Shell Script Shebang": "SHEBANG",
    "Unix Env Script Shebang": "SHEBANG",
}
MAGIC_OFFSET = re.compile(r"(.{1,96}) @ \+[0-9]{1,20}\Z")


class RadarScanner(IsolatedScanner):
    package = "gguf-radar"
    version = GGUF_RADAR_VERSION
    commit = COMMIT
    dependencies = DEPENDENCIES
    entry = "from gguf_radar.cli import main\nraise SystemExit(main())\n"

    def __init__(self, policy, state, forbidden, *, deadline=float("inf")):
        super().__init__(policy, state, forbidden, policy.radar_python, deadline=deadline)

    def scan(self, stream, size, digest, kind, internal_status, layout):
        if kind != "GGUF":
            return _status("UNSUPPORTED", "gguf_only", "NOT_APPLICABLE"), []
        if internal_status in {"ERROR", "INCOMPLETE", "UNSUPPORTED"} or not layout:
            return _status("NOT_SCANNED", "gguf_preflight_inconclusive", "NOT_RUN"), []
        if layout["byte_order"] != "little":
            return _status("UNSUPPORTED", "gguf_byte_order_unsupported", "NOT_APPLICABLE"), []
        check, findings = self.scan_file(stream, size, digest, "model.gguf")
        check.setdefault("coverage", "NOT_RUN" if check["status"] == "NOT_SCANNED" else
                         "PARTIAL" if check["status"] == "INCOMPLETE" else "FAILED")
        check.setdefault("verdict", None)
        check.setdefault("exit_code", None)
        if "details" in check:
            counts = layout["tensor_type_counts"]
            eligible = {ZERO_SCALE_TYPES[int(code)]: count for code, count in counts.items()
                        if code != "other" and int(code) in ZERO_SCALE_TYPES}
            check["details"]["zero_scale_scope"] = {
                "eligible_types": eligible, "eligible_tensor_count": sum(eligible.values()),
                "declared_tensor_count": layout["declared_tensor_count"],
                "scanned_tensor_count": None,
            }
            if sum(eligible.values()) < layout["declared_tensor_count"]:
                check["details"]["coverage_limits"].append("zero_scale_unsupported_tensor_types")
        return check, findings

    def scan_arguments(self, target, size):
        return "scan", "--json", "-", "--workers", "1", "--no-token", "--", str(target)

    def project_result(self, code, output, target, size):
        return interpret(code, output, str(target), size)


def _status(state, reason, coverage, verdict=None, code=None):
    return {**result(state, reason, GGUF_RADAR_VERSION), "coverage": coverage,
            "verdict": verdict, "exit_code": code}


def interpret(code: int, output: bytes, target: str, size: int):
    try:
        data = json.loads(output)
        if (data["tool"] != "gguf-radar" or data["version"] != GGUF_RADAR_VERSION
                or data["authenticated"] is not False or type(data["targets_scanned"]) is not int
                or data["targets_scanned"] != 1 or len(data["results"]) != 1):
            raise ValueError
        row, = data["results"]
        file, = row["files"]
        verdict = row["verdict"]
        if (not isinstance(verdict, str) or verdict not in VERDICTS or verdict != file["verdict"]
                or row["target"] != target or file["target"] != target or file["source_type"] != "local"
                or row.get("repo_id") is not None or row.get("files_not_scanned")):
            raise ValueError
        expected_exit, state = VERDICTS[verdict]
        if code != expected_exit:
            return _status("ERROR", "scanner_exit_mismatch", "FAILED", verdict, code), []
        if state == "ERROR":
            return _status(state, "scanner_reported_error", "FAILED", verdict, code), []
        if row.get("error") or file.get("error") or type(file["file_size"]) is not int or file["file_size"] != size:
            raise ValueError
        return _project(file, state, verdict, code, size)
    except (KeyError, TypeError, ValueError, RecursionError):
        return _status("ERROR", "scanner_output_invalid", "FAILED", code=code), []


def _project(file, state, verdict, code, size):
    columns = ("overlay_bytes", "slack_nonzero_bytes", "zero_scale_data_blocks",
               "dead_block_payloads", "neg_zero_scales", "template_risk_score")
    numbers = {name: file[name] for name in columns}
    if any(type(value) is not int or not 0 <= value <= 2**63 - 1 for value in numbers.values()):
        raise ValueError
    expected_eof = file["expected_eof"]
    if (type(expected_eof) is not int or expected_eof < 0 or numbers["overlay_bytes"] > size
            or numbers["slack_nonzero_bytes"] > size):
        raise ValueError
    alerts = file["template_findings"]
    signatures = file["overlay_magic"]
    zero_content = file["zero_scale_content"]
    structural = file["anomalies"]
    duplicated = file["duplicate_keys"]
    if any(not isinstance(items, list) for items in (alerts, signatures, zero_content, structural, duplicated)):
        raise ValueError
    reasons = ["uninspected_tensor_payloads", "bounded_padding_and_overlay_checks"]
    if expected_eof == 0:
        reasons.append("tensor_layout_unknown_eof")
    elif expected_eof > size:
        reasons.append("tensor_data_truncated")
    check = _status(state, "completed", "PARTIAL", verdict, code)
    if expected_eof > size:
        check.update(status="ERROR", reason="tensor_data_truncated", coverage="FAILED")
    if len(alerts) > 256 and check["status"] != "ERROR":
        check.update(status="INCOMPLETE", reason="scanner_finding_limit")
    magic = set()
    for raw in signatures[:64]:
        if isinstance(raw, str) and (match := MAGIC_OFFSET.fullmatch(raw)):
            magic.add(MAGIC_NAMES.get(match[1], "OTHER_SIGNATURE"))
    findings = []
    for index, alert in enumerate(alerts[:256], 1):
        category = alert["category"]
        severity = alert["severity"]
        if not isinstance(severity, str) or severity not in SEVERITIES or not isinstance(category, str):
            raise ValueError
        if category.removeprefix("conditional_") not in TEMPLATE_CATEGORIES and category not in TEMPLATE_CATEGORIES:
            category = "other_template"
        group = "gguf_template_ssti" if category in {"ssti_rce", "ssti_obfuscated"} else None
        findings.append(_finding(category, severity, "SUSPECTED", f"template finding {index}", group))
    # Padding-only trailing bytes may be suppressed by Radar. Distinguish the extent from alerts.
    if numbers["overlay_bytes"]:
        findings.append(_finding("trailing_data", "HIGH" if magic else "MEDIUM", "SUSPECTED",
                                 "end of file", "gguf_trailing"))
    if numbers["slack_nonzero_bytes"]:
        findings.append(_finding("padding", "MEDIUM", "SUSPECTED", "padding", "gguf_padding"))
    if zero_content or numbers["dead_block_payloads"] or numbers["neg_zero_scales"]:
        findings.append(_finding("zero_scale", "HIGH" if zero_content else "MEDIUM", "SUSPECTED",
                                 "quantized tensors", "gguf_zero_scale"))
    if duplicated or (structural and not findings):
        findings.append(_finding("structure", "MEDIUM", "SUSPECTED", "GGUF structure", "gguf_structure"))
    if state == "FINDINGS" and not findings:
        findings.append(_finding("other_indicator", "INFO", "UNKNOWN", "GGUF", None))
    check["details"] = {
        **numbers,
        "trailing_bytes": max(0, size - expected_eof) if expected_eof else None,
        "trailing_data_present": expected_eof < size if expected_eof else None,
        "file_signatures": sorted(magic), "zero_scale_content_indicators": len(zero_content),
        "template_present": bool(file.get("template_sha256")),
        "template_findings": len(alerts), "structural_anomalies": len(structural),
        "duplicate_metadata_keys": len(duplicated),
        "coverage_limits": reasons,
    }
    return check, findings


def _finding(category, severity, certainty, location, group):
    return {**finding("GGUF_RADAR_" + category.upper(), severity, certainty, location,
                      "GGUF Radarが静的検査の指標を報告", "対象箇所と上流ルールをローカルで確認してください"),
            "category": category, "correlation_category": group}
