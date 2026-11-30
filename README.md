# LLM Security Audit v0.1.0

macOS向けの実験版です。ローカルモデルをロードせずに、インベントリ、SHA-256、GGUF・Safetensorsの構造、テンプレート、関連する設定、前回からの差分を調べます。継続監査は対象の変更を記録します。ModelAuditやGGUF Radarによる静的検査は別途実行します。振る舞い検査は合成応答を対象とします。 [検査の限界](docs/limitations.md)

## 合成GGUFで試す

macOSのターミナルで、リポジトリ直下から実行します。Python 3.12以降の標準ライブラリだけを使います。モデルや外部スキャナーのダウンロード、既存のモデルや設定の探索、LaunchAgentの登録は行いません。

```sh
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/llm-audit-demo.XXXXXX")
python3.12 -B examples/make_sample_gguf.py "$demo_dir/sample.gguf"
scan_status=0
PYTHONPATH=src python3.12 -B -m llm_security_audit \
  --config config/local.example.toml --state-dir "$demo_dir/state" \
  scan --path "$demo_dir/sample.gguf" || scan_status=$?
printf 'scan exit status: %s\n' "$scan_status"
PYTHONPATH=src python3.12 -B -m llm_security_audit \
  --config config/local.example.toml --state-dir "$demo_dir/state" \
  report --format json
```

`sample.gguf` 1件について、内蔵検査の `NO_FINDINGS` とSHA-256がレポートに表示されます。この例ではModelAuditを構成していないため、総合状態は `INCOMPLETE`、`scan` の終了コードは `3` です。サンプルにはゼロ値のテンソル1本だけが入っています。サンプルと監査DBは `$demo_dir` に保存されます。コマンド名の `python3.12` は、手元にある対応バージョンのPythonに置き換えられます。

## インストール

ローカルに用意した依存関係を使ってインストールすると、`llm-audit` コマンドも使えます。

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --no-index --find-links /path/to/local-wheelhouse .
.venv/bin/llm-audit doctor
```

インストールにはwheelhouse内の `setuptools==83.0.0` が必要です。以下では `llm-audit` を使います。ソースから使う場合は `PYTHONPATH=src python3.12 -m llm_security_audit` に置き換えます。

## 検出と監査

```sh
llm-audit doctor
llm-audit discover
llm-audit inventory
llm-audit scan --model MODEL_ID
llm-audit scan --path /path/to/model-directory
llm-audit scan --all --full-hash --progress
llm-audit findings
```

- `doctor` は環境と候補パスの確認だけを行います。
- `discover` は候補ディレクトリ内を列挙し、各ファイルの先頭を読み、インベントリを更新します。アプリの起動、モデルのロード、取得は行いません。
- `scan --path` にファイルを指定するとそのファイルだけを処理します。関連設定やシャードも含める場合は、専用ディレクトリを指定します。
- `discover`、`scan --all`、`scan --model` には `--root DIR` を繰り返して追加できます。`--only-roots` を付けると指定したディレクトリだけを処理します。永続化したい場合は `--config config/local.toml` をサブコマンドの前に渡します。
- `inventory` は直近の実行、`findings` と `report` は直近の監査を表示します。`--run ID` で履歴を指定できます。
- 中断後は対象と設定をそろえて `scan --all --resume RUN_ID` を実行します。全ファイルの再ハッシュを途中から続ける場合は `--full-hash` も付けます。完了済みで同一ファイルと確認できた項目は再利用します。
- 検出事項に誤検出またはリスク受容を記録するには `findings --review FINDING_ID FALSE_POSITIVE --reason '確認した理由'` を使います。確認情報は対象ファイルのSHA-256とルールに紐づき、元の検出事項は履歴に残ります。

自動検出はOllamaの `OLLAMA_MODELS`、Hugging Faceのキャッシュ環境変数、llama.cppの `LLAMA_CACHE`、Hermesの `HERMES_HOME` とプロファイルの `models`、LM Studioの既知のモデル設定キーと候補ディレクトリを確認します。見つからないカスタム保存先は `[roots]` で指定します。外付けのボリュームでは、その直下にあるモデル専用ディレクトリを指定します。

## ベースラインとレポート

```sh
llm-audit baseline list
llm-audit baseline show BASELINE_ID
llm-audit baseline approve BASELINE_ID --checksum CHECKSUM
llm-audit baseline diff --baseline BASELINE_ID
llm-audit baseline create --run RUN_ID
umask 077
mkdir -p reports
llm-audit report --format json > reports/audit.json
llm-audit report --format html > reports/audit.html
llm-audit report --format csv > reports/audit.csv
```

最初の監査で、対象範囲ごとに候補を保存します。`baseline show` と `report --run RUN_ID` で対象と検査状況を確認した後、チェックサムを使って明示的に承認します。承認済みの内容は更新されません。比較対象は同じルートと選択方式で実行した監査です。ディレクトリが利用不能の場合は観測不能であることを記録し、モデルの削除とは判定しません。ベースラインは初回観測との比較に使い、独立した配布元ハッシュは `[expected_sha256]` で指定します。Ollamaのmanifest記載値との一致は別に表示します。

状態は既定で `~/.local/state/llm-security-audit` に保存します。新規ディレクトリを0700、DBとロックファイルを0600で作成します。別の場所を選ぶにはサブコマンドの前に `--state-dir` を付けます。レポートは標準出力から保存します。モデルのパスや名称を含むので、共有する場合は内容を確認してください。

### 監査の終了コード

| 値 | 意味 |
| --- | --- |
| 0 | 適用した検査で検出事項なし |
| 1 | 検出事項あり |
| 2 | 操作またはファイル検査エラー |
| 3 | 一部未検査、非対応、上限超過、対象なし、または検出範囲が不完全 |
| 130 | 中断 |

エラー・検査不完全と検出事項が同時に存在する場合は2または3が優先されます。検出事項は `findings` またはレポートで確認できます。 `baseline diff` の1は差分ありを示します。

## ModelAuditを使う場合

専用のPython 3.12 venvと、ローカルに準備した `modelaudit==0.2.58` および依存wheelを用意します。macOS 14以降のApple Silicon向けに、解決済みの全wheelの版とSHA-256を固定しています。この固定構成にはONNX用の追加依存も含まれます。形式ごとのカバレッジは監査結果で確認できます。

```sh
python3.12 -m venv .venv-modelaudit
.venv-modelaudit/bin/python -m pip install --no-index --only-binary=:all: \
  --find-links /path/to/local-wheelhouse --require-hashes -r config/modelaudit-requirements-macos-arm64.txt
```

`config/local.example.toml` の `[scanner].python` に専用venvのPythonの絶対パスを指定します。有効化後は、無害なフィクスチャの監査で `checks.modelaudit` を確認してください。macOSの隔離プローブ、スキャナーのバージョン確認、時間・容量・メモリ制限を通った場合だけスキャナーを使います。検査対象の内容は一時的な読み取り専用ステージにコピーします。サンドボックスの起動や準備に失敗した場合は `NOT_SCANNED`、タイムアウトは `INCOMPLETE`、失敗は `ERROR` と表示します。 [ModelAudit 0.2.58](https://pypi.org/project/modelaudit/0.2.58/) [公式スキャナー一覧](https://www.promptfoo.dev/docs/model-audit/scanners/)

macOSで隔離実行を確認するには、専用venvの準備後に次の統合テストを実行します。一時ディレクトリ内でGGUF、GGML、Safetensors、Pickle、ONNX、PyTorch ZIPのサンプルを生成し、本番の隔離プローブと監査CLIを通します。出力の `verified` が `true` のとき、各形式の検査状態の記録、サンプルのSHA-256・内容の保持、隔離下のCPU・実行時間・出力・アドレス空間の上限が確認できています。PyTorch ZIPは、一時書き込みを禁止した隔離では部分検査として扱います。

```sh
PYTHONPATH=src .venv-modelaudit/bin/python tests/verify_modelaudit_macos.py \
  --scanner-python "$PWD/.venv-modelaudit/bin/python"
```

## GGUF Radarを使う場合

GGUF Radarは、ローカルGGUFの末尾、パディング、対応量子化形式のゼロスケール領域、チャットテンプレートを調べる任意の補完エンジンです。固定版・固定コミット・依存関係を準備した専用venvを `[gguf_radar].python` に指定します。両エンジンの結果はレポートで個別に確認でき、GGUF Radarの検査範囲には領域と形式の上限が付きます。 [導入評価・比較・設定](docs/gguf-radar.md)

macOSで、ModelAudit 0.2.58と固定コミットのGGUF Radar v0.1.3を合成サンプルで実機検証しました。 [実機検証記録](docs/phase1-native-verification.md)

## テストと設計

```sh
PYTHONPATH=src python3.12 -m unittest discover -s tests -v
```

同じテストは、`pytest==9.0.2` を用意した環境でも `python3.12 -m pytest` で実行できます。 [アーキテクチャ](docs/architecture.md) [脅威モデル](docs/threat_model.md) [検査の限界](docs/limitations.md) [Phase 1の実装・テスト計画](docs/implementation_plan.md)

## Phase 2のHermes監査とダッシュボード

Hermesの設定を静的に監査し、ツール権限、承認設定、接続先の種別、MCP、指示・メモリ、Skills、プラグイン、Hooks、定期実行の情報を保存します。2回目以降は同じアダプターとホームの前回記録と比較します。YAML解析には `harness` オプションの `PyYAML==6.0.4` を使います。以下の例では、その依存を含むModelAudit用の仮想環境を使用します。

```sh
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit harness scan --home ~/.hermes
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit harness report
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit dashboard
```

最後のコマンドが表示する `127.0.0.1` のURLを同じMacのブラウザーで開きます。URLには起動ごとの認証情報が含まれます。利用後は端末で `Ctrl+C` を押して停止します。 [Phase 2の操作と検査範囲](docs/phase2-harness.md)

## Phase 3の合成応答検査

Ollama、LM Studio、llama.cpp形式の合成応答をmacOSの隔離プロセスで評価します。組み込みケースには通常応答、模擬ツール要求、外部資料内の合成ラベル、架空のカナリアが含まれます。

```sh
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit behavior test --adapter ollama --fixture-set control --vision
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit behavior test --adapter ollama --fixture-set probe --vision
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit behavior report
```

`probe` は検出すべき合成応答を含むため、検出があると終了コード1になります。実モデルの起動、推論APIへの接続、模擬ツールの実行は行いません。 [Phase 3の操作と検査範囲](docs/phase3-behavior.md)

## Phase 4の実行環境監視

観測対象のPIDと子孫、通信相手のIPアドレスとポート、指定したファイルのメタデータ変化を記録します。合成モードは実環境を観測しません。

```sh
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit monitor run --synthetic
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit monitor report
```

実環境の観測は `--live` と対象の明示が必要です。監視は通信やプロセスの操作、設定変更を行いません。 [Phase 4の操作と検査範囲](docs/phase4-monitor.md)

## Phase 5の継続監査

明示したモデルルートと設定ファイルを、期限に達したときに観測します。新規モデル、SHA-256の変化、設定差分、観測できなかった範囲をSQLiteに保存します。通知の既定はローカル履歴です。

```sh
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit continuous run --schedule /path/to/schedule.toml
PYTHONPATH=src .venv-modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit continuous notifications
```

LaunchAgentは、内容を確認できるplistとして出力できます。登録の前に対象と周期を確認してください。 [設定例・実行・登録手順](docs/phase5-continuous.md)

## ライセンス

このプロジェクトは [Zero-Clause BSD（0BSD）](LICENSE) です。利用、改変、商用利用、再配布ができます。任意で導入するModelAudit、GGUF Radar、その依存パッケージにはそれぞれのライセンスが適用されます。
