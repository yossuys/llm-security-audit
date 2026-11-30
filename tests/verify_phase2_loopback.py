"""Exercise the Phase 2 CLI and HTTP server using only temporary synthetic data."""

import http.client
import json
import re
import selectors
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode, urlsplit

from test_phase1 import gguf


def invoke(cli, *args, expected=0):
    result = subprocess.run([*cli, *args], capture_output=True, timeout=20)
    if result.returncode != expected:
        raise RuntimeError(f"Unexpected CLI result {result.returncode}: {result.stderr.decode()[:512]}")
    return json.loads(result.stdout)


def request(endpoint, route="", *, method="GET", headers=None, body=None):
    target = route if route.startswith("/") else endpoint.path + route
    with closing(http.client.HTTPConnection("127.0.0.1", endpoint.port, timeout=4)) as conn:
        conn.request(method, target, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()


def verify_http(endpoint, report):
    assert endpoint.hostname == "127.0.0.1" and endpoint.port and endpoint.path
    for section in ("", "models", "findings", "findings?kind=harness", "harness", "history", "settings"):
        status, headers, body = request(endpoint, section)
        assert status == 200 and b"LLM Security Audit" in body
        assert headers["Cache-Control"] == "no-store" and headers["X-Frame-Options"] == "DENY"
        assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert request(endpoint, "harness", headers={"Host": "synthetic.invalid"})[0] == 403
    assert request(endpoint, "harness", headers={"Origin": "https://synthetic.invalid"})[0] == 403
    assert request(endpoint, "harness", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert request(endpoint, "/unknown/harness")[0] == 404
    assert request(endpoint, "harness", method="HEAD")[2] == b""
    status, _, html = request(endpoint, "models?q=sample")
    assert status == 200 and b"sample" in html
    status, _, html = request(endpoint, "models?q=missing-model")
    assert status == 200 and "条件に一致するモデルがありません".encode() in html
    status, _, data = request(endpoint, "export?kind=model")
    assert status == 200
    model, = json.loads(data)["models"]
    status, _, detail = request(endpoint, "models?" + urlencode({"id": model["id"]}))
    assert status == 200 and "メタデータ・変更履歴".encode() in detail
    assert request(endpoint, "export?kind=model&format=html")[0] == 200

    finding = next(item for item in report["profiles"][0]["findings"] if item["rule_id"] == "HERMES_APPROVAL_DISABLED")
    findings_page = request(endpoint, "findings?kind=harness")[2]
    csrf = re.search(rb'name="csrf" value="([^"]+)"', findings_page)[1].decode()
    form = {"csrf": csrf, "kind": "harness", "run": report["run_id"], "id": finding["id"],
            "status": "FALSE_POSITIVE", "reason": "Synthetic review fixture"}
    headers = {"Origin": f"http://127.0.0.1:{endpoint.port}", "Content-Type": "application/x-www-form-urlencoded"}
    assert request(endpoint, "review", method="POST", headers=headers, body=urlencode({**form, "csrf": "invalid"}))[0] == 403
    assert request(endpoint, "review", method="POST", headers=headers, body=urlencode(form))[0] == 303
    status, _, data = request(endpoint, "export?kind=harness")
    assert status == 200
    revised = json.loads(data)
    checked = next(row for row in revised["profiles"][0]["findings"] if row["id"] == finding["id"])
    assert checked["review_status"] == "FALSE_POSITIVE"


def run():
    with TemporaryDirectory(prefix="audit-phase2-http-", dir="/private/tmp") as name:
        root = Path(name)
        home = root / "hermes-synthetic"
        (home / "hermes-agent").mkdir(parents=True)
        (home / "hermes-agent/pyproject.toml").write_text('[project]\nversion = "0.23.5"\n')
        cli = [sys.executable, "-m", "llm_security_audit", "--state-dir", str(root / "state")]
        fixture = root / "sample.gguf"
        fixture.write_bytes(gguf({"general.architecture": "llama"}, tensors=True))
        invoke(cli, "scan", "--path", str(fixture), expected=3)
        cfg = home / "config.yaml"
        cfg.write_text("platform_toolsets: {cli: [file, web]}\nmodel: {provider: llamacpp}\n")
        first = invoke(cli, "harness", "scan", "--home", str(home))
        assert first["status"] == "NO_FINDINGS"
        cfg.write_text("platform_toolsets: {cli: [file, web, terminal]}\napprovals: {mode: 'off'}\nmodel: {provider: nous}\n")
        wanted = cfg.read_bytes()
        updated = invoke(cli, "harness", "scan", "--home", str(home), expected=1)
        assert updated["changes"]["updated"][0]["tools_added"] == ["process_manage", "terminal"]
        assert updated["profiles"][0]["settings"]["model_destination"] == "external"
        # Give the child only the local runtime path and this repo's source directory.
        env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
               "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        with subprocess.Popen([*cli, "dashboard"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(server.stdout, selectors.EVENT_READ)
                    if not ready.select(timeout=5):
                        raise RuntimeError("Dashboard did not start")
                line = server.stdout.readline().strip()
                if not line:
                    raise RuntimeError("Dashboard did not bind to loopback")
                verify_http(urlsplit(line), updated)
                assert cfg.read_bytes() == wanted
            finally:
                if server.poll() is None:
                    server.terminate()
                server.wait(timeout=5)
        print("Verified synthetic harness history, model filters, reports, reviews, and loopback Host/Origin/CSRF controls.")


if __name__ == "__main__":
    run()
