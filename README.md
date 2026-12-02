# LLM Security Audit

English · [日本語](README.ja.md)

**A GGUF security scanner for local LLMs on macOS.**

Downloaded a GGUF and want to look inside before running it? Inspect its structure and chat template without loading the model. Use the local dashboard to see findings, which checks ran, and what they covered. You can also audit Hermes Agent permissions and track changes to model files and settings.

[First five minutes](#first-five-minutes) · [What gets checked](#what-gets-checked) · [Optional scanners](#optional-scanners) · [Latest release](https://github.com/yossuys/llm-security-audit/releases/latest)

![Local dashboard showing the built-in scan and the skipped ModelAudit check for a synthetic GGUF file](docs/dashboard-demo.en.png)

The demo uses a synthetic GGUF. The dashboard lists the built-in scan and shows that ModelAudit was skipped. A zero-finding result applies only to the checks that ran.

## First five minutes

[One-command detection demo](#one-command-detection-demo) · [Security policy](SECURITY.md) · [Network and data handling](docs/privacy.md)

Try the built-in scanner on two synthetic GGUF files, then compare the results in your browser. You need macOS and Python 3.12 or later. The demo uses Python's standard library.

### 1. Download and open the project

1. On the [v0.2.1 release page](https://github.com/yossuys/llm-security-audit/releases/tag/v0.2.1), choose **Assets → Source code (zip)**. Double-click the ZIP in Finder to extract it.
2. Open **Terminal** and run `python3 --version`. If Python is missing or older than 3.12, use the macOS installer from Python.org and reopen Terminal. [Python for macOS](https://www.python.org/downloads/macos/)
3. In Terminal, type `cd` followed by a space. Drag the extracted folder containing `README.md` and `src` into Terminal and press Return.

### 2. Scan two synthetic GGUF files

Paste this block into Terminal. It creates a normal synthetic GGUF and a copy with 39 bytes of harmless text appended. The scan and its results stay in a fresh temporary directory.

```sh
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/llm-audit-demo.XXXXXX")
mkdir "$demo_dir/models"
python3 -B examples/make_sample_gguf.py "$demo_dir/models/normal.gguf"
cp "$demo_dir/models/normal.gguf" "$demo_dir/models/trailing-data.gguf"
printf '%s' 'Synthetic non-executable trailing text.' >> "$demo_dir/models/trailing-data.gguf"
PYTHONPATH=src python3 -B -m llm_security_audit --config config/local.example.toml \
  --lang en --state-dir "$demo_dir/state" scan --path "$demo_dir/models"
```

When the prompt returns, continue to the dashboard. This demo is expected to return exit code `3` and record `INCOMPLETE` because ModelAudit is unconfigured.

### 3. Open the dashboard and compare the results

In the **same Terminal window**, run:

```sh
PYTHONPATH=src python3 -B -m llm_security_audit --state-dir "$demo_dir/state" dashboard
```

Copy the entire URL printed in Terminal, including the part after the port, and open it in a browser on the same Mac. Keep Terminal running while you view the results. The last part of the URL is a temporary access token.

Select **English** at the top of the dashboard. Open **Models → Open model details**, then choose a model. Expand its `.gguf` filename if needed. **Files** shows the SHA-256 fingerprint and finding count. **Scanner results** shows each engine’s version and result.

| What to look for | `normal.gguf` | `trailing-data.gguf` |
| --- | --- | --- |
| Built-in scan | No findings | No findings |
| SHA-256 | Calculated | Different from the normal copy |
| ModelAudit | `NOT_SCANNED` | `NOT_SCANNED` |
| GGUF Radar | Unconfigured, so no entry appears | Unconfigured, so no entry appears |

The built-in scan checks GGUF headers, metadata, tensor descriptors, and chat templates. This demo leaves trailing-data detection to the optional engines. On macOS, ModelAudit and GGUF Radar both detected the 39-byte addition when enabled on equivalent synthetic samples. [macOS verification results (Japanese)](docs/phase1-native-verification.md#合成サンプルの結果)

Use **Findings** to see why something was flagged and **Audit history** to revisit a run. Press `Ctrl+C` in Terminal to stop the dashboard.

## One-command detection demo

On GitHub, select the `main` branch and choose **Code → Download ZIP**. From the extracted folder, run the command below with Python 3.12 or later.

```sh
python3 -B -I examples/demo_static_scan.py
```

The demo creates two identical synthetic GGUFs with different extensions and scans them in a disposable directory. The built-in check reports `NO_FINDINGS` for `normal.gguf` and `FORMAT_MISMATCH` for `mismatch.safetensors`. Both files have the same SHA-256. ModelAudit is `NOT_SCANNED`, so the scan returns code `3` for incomplete coverage. Read the finding and the coverage separately. The script removes its temporary files after printing the summary.

[Watch the 30-second demo (MP4)](docs/static-scan-demo.mp4)

## CLI language

Put `--lang en` or `--lang ja` before the subcommand. Japanese is the default. This switches terminal help and errors. JSON output and exit codes keep their existing format. Use the language links inside the dashboard to switch that interface.

```sh
PYTHONPATH=src python3 -B -m llm_security_audit --lang en scan --help
PYTHONPATH=src python3 -B -m llm_security_audit --lang ja scan --help
```

## Scan your own GGUF

From the project folder, paste the command below and leave the cursor at the end. Add a space after `--path`, drag your GGUF from Finder into Terminal, then press Return. This scans the one selected file. Computing SHA-256 can take time for large models.

```sh
PYTHONPATH=src python3 -B -m llm_security_audit --lang en --config config/local.example.toml scan --file-only --progress --path
```

Once the scan finishes, start the dashboard with the default state directory and open the printed URL as in the demo.

```sh
PYTHONPATH=src python3 -B -m llm_security_audit dashboard
```

If you use `--state-dir DIR`, pass the same directory to the scan and dashboard commands. The default is `~/.local/state/llm-security-audit`.

## Who it is for

- Mac users who download GGUF models and want to inspect them before running them.
- Hermes Agent users who want to review file, command, and network permissions and catch configuration changes.
- Users who need to see the scope and limits of each check.

![What a local AI audit can show. Inspect a model, review Hermes permissions, or track changes. Results stay on this Mac.](docs/audit-overview.en.png)

## What gets checked

![LLM Security Audit coverage. The built-in scanner and optional ModelAudit and GGUF Radar scanners inspect local models. Other checks cover Hermes permissions, scheduled changes, selected runtime activity, and synthetic responses.](docs/audit-coverage.en.png)

The tool reads model files and existing settings in place. Optional scanners run under verified macOS isolation with networking and writes blocked and with CPU, memory, time, and output limits. Results are saved in local SQLite. The dashboard listens on loopback and requires the token printed at startup.

**A zero-finding result covers the checks that ran.** Coverage excludes live model responses and unknown backdoors. GGUF Radar reports partial coverage because it checks supported regions and tensor types with limits. [Scan limits (Japanese)](docs/limitations.md) · [Architecture (Japanese)](docs/architecture.md) · [Threat model (Japanese)](docs/threat_model.md)

## Optional scanners

ModelAudit checks several model formats. GGUF Radar adds coverage for GGUF trailing data, padding, supported zero-scale blocks, and chat templates. The setup helper requires Apple Silicon, macOS 14 or later, and CPython 3.12. It uses local wheels and verifies their pinned SHA-256 values, runs offline, and tests each scanner on a synthetic GGUF inside macOS isolation.

To set up ModelAudit 0.2.58 from a local wheel directory:

```sh
PYTHONPATH=src python3.12 -m llm_security_audit setup-scanners \
  --engine modelaudit --wheelhouse /path/to/modelaudit-wheels \
  --dest "$PWD/.venv-scanners"
```

To set up GGUF Radar v0.1.3, prepare the pinned wheels and an upstream Git checkout with the verified commit `4e10c418dd70c9d9b483af513930f3e6f7c20a8a` at `HEAD`:

```sh
PYTHONPATH=src python3.12 -m llm_security_audit setup-scanners \
  --engine gguf-radar --wheelhouse /path/to/radar-wheels \
  --radar-source /path/to/verified-gguf-radar \
  --dest "$PWD/.venv-radar-setup"
```

To install both in one setup, add `--engine modelaudit --wheelhouse /path/to/modelaudit-wheels` to the GGUF Radar example. Use an unused path for the destination. After a successful setup, replace the `--config config/local.example.toml` argument in the scan command with `--config /path/to/scanners.toml` using the file generated in your chosen destination. Repeat the scan to record the additional results. In model details, **GGUF Radar coverage** shows the reported verdict, the limits of the partial scan, and how many tensors were eligible for zero-scale checks. The actual number scanned is shown as **Unknown** when Radar does not report it. [Scanner comparison and setup details (Japanese)](docs/gguf-radar.md)

## Optional command installation

The Quickstart runs from the extracted source. To install the `llm-audit` command into a virtual environment, supply a local wheel directory containing `setuptools==83.0.0`:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --no-index --find-links /path/to/local-wheelhouse .
.venv/bin/llm-audit doctor
```

## More workflows

The examples below use the installed `llm-audit` command. From the source directory, you can use `PYTHONPATH=src python3 -B -m llm_security_audit` in its place.

| Task | Command or guide |
| --- | --- |
| Check your environment and find models | `llm-audit doctor`, `llm-audit discover`, and `llm-audit inventory` |
| Scan a model by ID or a dedicated directory | `llm-audit scan --model MODEL_ID` or `llm-audit scan --path /path/to/model-directory` |
| Inspect findings or export a report | `llm-audit findings` or `llm-audit report --format html`. CSV and JSON are also available. |
| Compare against an approved baseline | `llm-audit baseline list`, `llm-audit baseline show BASELINE_ID`, and `llm-audit baseline diff --baseline BASELINE_ID` |
| Audit Hermes permissions and changes | [Hermes audit and dashboard guide (Japanese)](docs/phase2-harness.md). YAML support uses the `harness` extra. |
| Run behavior checks on synthetic responses | [Synthetic response guide (Japanese)](docs/phase3-behavior.md) |
| Observe selected processes or files | [Runtime observation guide (Japanese)](docs/phase4-monitor.md) |
| Track model and configuration changes on a schedule | [Scheduled audit and LaunchAgent guide (Japanese)](docs/phase5-continuous.md). Detailed scans and LaunchAgent registration are opt-in. |

For scan commands, exit code `0` means no findings from the applied checks, `1` means findings, `2` means an error, `3` means incomplete coverage, and `130` means interrupted. Read the per-engine results for the reason and scope.

## Tests

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE). Keep the copyright notice and license text with copies or substantial portions of the project. Optional scanners and their dependencies have their own licenses.
