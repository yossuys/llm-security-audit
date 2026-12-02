"""Show the built-in GGUF scanner on two disposable, synthetic files."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

def main() -> None:
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="llm-audit-demo-") as directory:
        work = Path(directory).resolve()
        models = work / "models"
        models.mkdir()
        normal = models / "normal.gguf"
        mismatch = models / "mismatch.safetensors"
        subprocess.run(
            [sys.executable, "-B", "-I", str(root / "examples/make_sample_gguf.py"), str(normal)],
            check=True,
        )
        shutil.copyfile(normal, mismatch)
        config = work / "demo.toml"
        config.write_text("auto = false\n", encoding="utf-8")

        cli = [
            sys.executable, "-B", "-S", "-P", "-m", "llm_security_audit",
            "--config", str(config), "--state-dir", str(work / "state"),
        ]
        env = {"PATH": os.defpath, "PYTHONPATH": str(root / "src")}
        scan = subprocess.run(
            [*cli, "scan", "--path", str(models)], cwd=work, env=env, capture_output=True,
        )
        if scan.returncode != 3:
            raise SystemExit(f"Expected incomplete coverage (3), got {scan.returncode}.")
        report = subprocess.run(
            [*cli, "report", "--format", "json"], cwd=work, env=env, capture_output=True,
        )
        if report.returncode != 0:
            raise SystemExit(f"Could not read the synthetic report ({report.returncode}).")
        payload = json.loads(report.stdout)

    files = {
        Path(item["path"]).name: item
        for model in payload["models"]
        for item in model["files"]
    }
    for name in (normal.name, mismatch.name):
        item = files[name]
        checks = item["checks"]
        print(f"{name}: detected {item['kind']}; built-in {checks['internal']['status']}")
        print(f"  ModelAudit: {checks['modelaudit']['status']}")
    for finding in payload["findings"]:
        print(f"Finding: {finding['rule_id']}")
    print(f"Same SHA-256: {files[normal.name]['sha256'] == files[mismatch.name]['sha256']}")
    print(f"Scan exit code: {scan.returncode} (incomplete coverage)")


if __name__ == "__main__":
    main()
