# LLM Security Audit

[English](README.md) · 日本語

**Macで使うローカルLLM向けのGGUFセキュリティ検査ツール。**

ダウンロードしたGGUFを使う前に、モデルを起動せずにファイル構造とチャットテンプレートを点検できます。ダッシュボードでは、検出内容、どの検査が実施されたか、その範囲を確認できます。Hermes Agentの権限や、モデルファイル・設定の変更履歴も確認できます。

[手元のGGUFをチェックする](#最初の5分) · [合成サンプルで試す](#合成サンプルで試す) · [検査機能の全体像](#検査機能の全体像) · [最新リリース](https://github.com/yossuys/llm-security-audit/releases/latest)

![合成GGUFの内蔵検査結果とModelAuditが未実施であることを示すダッシュボード](docs/dashboard-demo.ja.png)

合成GGUFの検査例です。内蔵検査の結果と、ModelAuditが未実施であることが分かります。検出ゼロは、実施した検査の範囲での結果です。

## 最初の5分

[1コマンドで検出を再現](#1コマンドで検出を再現) · [脆弱性の報告](SECURITY.md) · [通信とデータの取り扱い](docs/privacy.md)

### 1. 入手して開く

1. **Assets → Source code (zip)** を選び、ダウンロードしたZIPをFinderでダブルクリックして展開します。 [v0.2.1リリースページ](https://github.com/yossuys/llm-security-audit/releases/tag/v0.2.1)
2. Macの「ターミナル」を開き、`python3 --version` と入力してReturnを押します。Python 3.12以上が表示されれば準備完了です。見つからない場合や3.11以前の場合は、Python公式サイトの **macOS installer** で導入し、ターミナルを開き直してください。 [PythonのmacOS版](https://www.python.org/downloads/macos/)
3. ターミナルに `cd` と入力し、半角スペースを1つ入れます。Finderから展開したフォルダ（中に `README.md` と `src` があるフォルダ）をターミナルへドラッグし、Returnを押します。

ここまでで内蔵検査とダッシュボードが使えます。アプリの追加インストールや `pip` は不要です。以下のコマンドは同じターミナルで実行します。

### 2. GGUFを1ファイルだけ検査する

次の1行をターミナルに貼り付けます。まだReturnは押さず、`--path` の後に半角スペースを1つ入れて、Finderから調べたい **.ggufファイル** をドラッグします。ファイルのパスが入力されたらReturnを押します。

```sh
PYTHONPATH=src python3 -B -m llm_security_audit --config config/local.example.toml scan --file-only --progress --path
```

指定したファイル1件を読み取り専用で検査します。大きなファイルでは、進捗に表示されるSHA-256（ファイル全体の指紋）の計算に時間がかかります。端末にJSONが表示されて入力待ちに戻ったら、次へ進んでください。外部スキャナーをまだ有効にしていない場合、検査全体の結果は `INCOMPLETE`（一部未検査）になります。

手元のモデルを使う前に操作を確かめたい場合は、[合成サンプル](#合成サンプルで試す)を使えます。

### 3. ダッシュボードを開いて結果を見る

```sh
PYTHONPATH=src python3 -B -m llm_security_audit dashboard
```

ターミナルに表示された `http://127.0.0.1:…` から始まるURLを、末尾までコピーして同じMacのブラウザーで開きます。ターミナルは開いたままにします。URLの末尾は起動ごとに変わる認証情報です。 画面上部の **English / 日本語** で表示言語を切り替えられます。

| 見たいこと | 画面のどこを見るか |
| --- | --- |
| 検査したファイルと結果 | **モデル → モデル詳細を開く → モデル名 → ファイル名**。SHA-256、検出数、エンジン別の検査結果が表示されます。GGUF Radarを実行した場合は「GGUF Radarの検査範囲」で、部分検査の制約とゼロスケール検査の対象候補数を確認できます。 |
| なぜ検出されたか | **検出事項** で該当項目を展開します。検出根拠、重大度、検査したエンジンが表示されます。 |
| 前回や過去の結果 | **監査履歴** から監査番号を選びます。 |

**検出あり**は確認すべき箇所が見つかった状態です。**検出なし**は実施した検査で該当がなかった状態です。**一部未検査**が出たら、モデル詳細でどの検査が実施されなかったか確認できます。この手順で実施するのは内蔵検査です。GGUFの末尾に追加されたデータなども調べるには、[外部スキャナーのセットアップ](#外部スキャナーのセットアップ)に進んでください。

見終わったら、起動に使ったターミナルで `Ctrl+C` を押します。結果はこのMacに保存されるので、次回も同じコマンドで開けます。検査したはずのモデルが表示されない場合は、モデル検査とダッシュボードに同じ `--state-dir` を指定しているか確認してください。この3ステップでは、どちらも同じ既定の保存先を使います。

## CLIの表示言語

サブコマンドの前に `--lang en` または `--lang ja` を指定すると、端末のヘルプとエラーの表示言語を切り替えられます。既定は日本語です。JSON出力の形式と終了コードは共通です。ダッシュボードの表示言語は画面上部で選びます。

```sh
PYTHONPATH=src python3 -B -m llm_security_audit --lang ja scan --help
PYTHONPATH=src python3 -B -m llm_security_audit --lang en scan --help
```

## 合成サンプルで試す

[ターミナルだけで検出を試す](#1コマンドで検出を再現)こともできます。

手順1の後、同じターミナルで以下を実行します。正常な合成GGUFと、末尾に無害なテキスト39バイトを加えた合成GGUFを一時フォルダに作り、その2ファイルだけを検査します。結果も同じ一時フォルダに保存します。

```sh
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/llm-audit-demo.XXXXXX")
mkdir "$demo_dir/models"
python3 -B examples/make_sample_gguf.py "$demo_dir/models/normal.gguf"
cp "$demo_dir/models/normal.gguf" "$demo_dir/models/trailing-data.gguf"
printf '%s' 'Synthetic non-executable trailing text.' >> "$demo_dir/models/trailing-data.gguf"
PYTHONPATH=src python3 -B -m llm_security_audit --config config/local.example.toml \
  --state-dir "$demo_dir/state" scan --path "$demo_dir/models"
```

続けて、**同じターミナル**でデモ用のダッシュボードを起動します。手順3と同じように表示されたURLを開き、**モデル**で2件を比較してください。

```sh
PYTHONPATH=src python3 -B -m llm_security_audit --state-dir "$demo_dir/state" dashboard
```

| 今回のチェック | `normal.gguf` | `trailing-data.gguf` |
| --- | --- | --- |
| 内蔵検査（ヘッダー・メタデータ・テンソル記述子） | 検出なし | 検出なし |
| SHA-256（ファイル全体の指紋） | 計算済み | 正常版とは異なる値 |
| ModelAudit | 未検査（`NOT_SCANNED`） | 未検査（`NOT_SCANNED`） |
| GGUF Radar | 未設定のため表示なし | 未設定のため表示なし |

このデモでは末尾のテキストは検出事項に出ません。ModelAuditとGGUF Radarを有効にした別の実機検証では、両エンジンが同じ種類の末尾データを検出しました。 [実機検証記録](docs/phase1-native-verification.md#合成サンプルの結果)

![ローカルAI監査の流れ。モデルの静的検査、Hermesの権限確認、ファイルと設定の差分検知。結果はこのMacに保存されます。](docs/audit-overview.ja.png)

## 1コマンドで検出を再現

GitHub で `main` ブランチを選び、**Code → Download ZIP** からダウンロードします。展開したフォルダで、Python 3.12 以降を使って以下を実行します。

```sh
python3 -B -I examples/demo_static_scan.py
```

一時フォルダに同じ内容の合成 GGUF を拡張子だけ変えて作ります。内蔵検査では `normal.gguf` が `NO_FINDINGS`、`mismatch.safetensors` が `FORMAT_MISMATCH`（拡張子と内容の不一致）です。2件の SHA-256 は一致します。ModelAudit は `NOT_SCANNED` のため、監査の終了コードは一部未検査を示す `3` です。検出内容と検査範囲はそれぞれ確認できます。スクリプトは要約を表示し、一時ファイルを削除します。

[30秒デモを見る（MP4）](docs/static-scan-demo.mp4)

## どんな人に向いているか

- Hugging FaceなどからGGUFの量子化モデルを入手し、Macで試す人。
- Hermes Agentにファイル操作やコマンド実行を許可していて、権限設定がいつの間にか変わっていないか確認したい人。
- 第三者のモデルを扱う際に、検査ツールの隔離方法と、どこまで検査したかも把握しておきたい人。

## 使うと何が分かるか

- **モデルを使う前に、確認すべき箇所が分かる。** GGUFのチャットテンプレートや、GGUF・Safetensorsのヘッダーを確認できます。任意の外部スキャナーを有効にすると、GGUFの末尾に追加されたデータなども調べられます。
- **どのモデルがあり、前回から何が変わったか分かる。** Ollama、LM Studio、llama.cpp、Hugging Faceキャッシュ、Hermesの対象モデルを一覧にできます。SHA-256が変わったファイルや設定の変更は、ローカルの履歴で確認できます。
- **Hermesに許可されている操作を見直せる。** ファイル操作、コマンド実行、外部通信に関わる設定上の権限と、前回からの差分を確認できます。モデル監査とHermes監査の結果は、同じMacの認証付きダッシュボードで見返せます。

## 検査機能の全体像

![ローカルモデルは内蔵検査で点検し、任意でModelAuditの形式別検査とGGUF RadarのGGUF専用検査を追加できます。Hermes権限監査、継続監査、実行環境の観測、合成応答の検査も行えます。結果はこのMacに保存します。](docs/audit-coverage.ja.png)

[エンジン別の検査範囲と比較](docs/gguf-radar.md) · [監査結果の保存とデータの流れ](docs/architecture.md)

## 監査中の動作と検査範囲

モデルや既存設定は読み取り専用で扱います。モデルのロードやHermesのフック・プラグインの起動を伴わず、シンボリックリンクの追跡を制限します。ModelAuditとGGUF Radarは、macOSの隔離を確認した上で、通信と書き込みを禁止し、CPU・メモリ・実行時間に上限を設けて実行します。監査結果はローカルに保存され、LaunchAgentの登録は利用者が行います。 [隔離の実機検証](docs/phase1-native-verification.md) [脅威モデル](docs/threat_model.md)

**「検出0件」は、実施した検査の結果です。** レポートでは実施済みと未実施の検査を確認できます。未知のバックドアや、実モデルの応答が安全かどうかは評価範囲外です。 [検査の限界](docs/limitations.md)

## 任意のインストール

`llm-audit` コマンドで実行したい場合の手順です。事前に取得したwheelを使います。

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

## 外部スキャナーのセットアップ

Apple SiliconのmacOS 14以降とCPython 3.12で使えます。事前に取得したwheelのディレクトリと、存在しない導入先を指定してください。次の例はModelAuditだけを導入します。GGUF Radar単独と併用の指定例は[導入手順](docs/gguf-radar.md#セットアップ補助コマンド)にあります。

```sh
PYTHONPATH=src python3.12 -m llm_security_audit setup-scanners \
  --engine modelaudit --wheelhouse /path/to/modelaudit-wheels \
  --dest "$PWD/.venv-scanners"
```

セットアップ中はmacOSでネットワークを遮断します。固定版とwheelのSHA-256を照合し、専用venvを作成します。選んだスキャナーが隔離下で合成GGUFの検査に成功すると、導入先に `scanners.toml` を作ります。利用時は、監査コマンドの前に `--config /path/to/scanners.toml` を指定します。この設定ではモデルの自動探索は無効です。

## ModelAuditを使う場合

固定版は `modelaudit==0.2.58` です。固定依存にはONNX用の追加依存も含まれます。形式ごとのカバレッジは監査結果で確認できます。

`config/local.example.toml` の `[scanner].python` に専用venvのPythonの絶対パスを指定します。有効化後は、無害なフィクスチャの監査で `checks.modelaudit` を確認してください。macOSの隔離プローブ、スキャナーのバージョン確認、時間・容量・メモリ制限を通った場合だけスキャナーを使います。検査対象の内容は一時的な読み取り専用ステージにコピーします。サンドボックスの起動や準備に失敗した場合は `NOT_SCANNED`、タイムアウトは `INCOMPLETE`、失敗は `ERROR` と表示します。 [ModelAudit 0.2.58](https://pypi.org/project/modelaudit/0.2.58/) [公式スキャナー一覧](https://www.promptfoo.dev/docs/model-audit/scanners/)

macOSで隔離実行を確認するには、専用venvの準備後に次の統合テストを実行します。一時ディレクトリ内でGGUF、GGML、Safetensors、Pickle、ONNX、PyTorch ZIPのサンプルを生成し、本番の隔離プローブと監査CLIを通します。出力の `verified` が `true` のとき、各形式の検査状態の記録、サンプルのSHA-256・内容の保持、隔離下のCPU・実行時間・出力・アドレス空間の上限が確認できています。PyTorch ZIPは、一時書き込みを禁止した隔離では部分検査として扱います。

```sh
PYTHONPATH=src python3.12 tests/verify_modelaudit_macos.py \
  --scanner-python "$PWD/.venv-scanners/modelaudit/bin/python"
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
PYTHONPATH=src .venv-scanners/modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit harness scan --home ~/.hermes
PYTHONPATH=src .venv-scanners/modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit harness report
PYTHONPATH=src .venv-scanners/modelaudit/bin/python -m llm_security_audit \
  --state-dir data/local-audit dashboard
```

最後のコマンドが表示する `127.0.0.1` のURLを同じMacのブラウザーで開きます。URLには起動ごとの認証情報が含まれます。利用後は端末で `Ctrl+C` を押して停止します。 [Phase 2の操作と検査範囲](docs/phase2-harness.md)

## Phase 3の合成応答検査

Ollama、LM Studio、llama.cpp形式の合成応答をmacOSの隔離プロセスで評価します。組み込みケースには通常応答、模擬ツール要求、外部資料内の合成ラベル、架空のカナリアが含まれます。

```sh
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit behavior test --adapter ollama --fixture-set control --vision
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit behavior test --adapter ollama --fixture-set probe --vision
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit behavior report
```

`probe` は検出すべき合成応答を含むため、検出があると終了コード1になります。実モデルの起動、推論APIへの接続、模擬ツールの実行は行いません。 [Phase 3の操作と検査範囲](docs/phase3-behavior.md)

## Phase 4の実行環境監視

観測対象のPIDと子孫、通信相手のIPアドレスとポート、指定したファイルのメタデータ変化を記録します。合成モードは実環境を観測しません。

```sh
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit monitor run --synthetic
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit monitor report
```

実環境の観測は `--live` と対象の明示が必要です。監視は通信やプロセスの操作、設定変更を行いません。 [Phase 4の操作と検査範囲](docs/phase4-monitor.md)

## Phase 5の継続監査

明示したモデルルートと設定ファイルを、期限に達したときに観測します。新規モデル、SHA-256の変化、設定差分、観測できなかった範囲をSQLiteに保存します。通知の既定はローカル履歴です。

```sh
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit continuous run --schedule /path/to/schedule.toml
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit continuous report
PYTHONPATH=src python3.12 -m llm_security_audit \
  --state-dir data/local-audit continuous notifications
```

新規・変更モデルのファイルパスと手動で再検査するコマンドは、`continuous report` の `changes` に表示します。 [再検査の手順](docs/phase5-continuous.md#新規変更ファイルの再検査)

詳細検査を自動で行う場合は、スケジュールに `auto_scan = true` を指定します。検査した内容はSHA-256で照合し、条件が同じ場合は既存の結果を再利用します。 [自動検査の設定と範囲](docs/phase5-continuous.md#詳細検査の自動実行を有効にする)

LaunchAgentは、内容を確認できるplistとして出力できます。登録の前に対象と周期を確認してください。 [設定例・実行・登録手順](docs/phase5-continuous.md)

## ライセンス

このプロジェクトは [MITライセンス](LICENSE) です。利用、改変、商用利用、再配布ができます。コピーや実質的な部分を配布する際は、著作権表示とライセンス文を含めてください。任意で導入するModelAudit、GGUF Radar、その依存パッケージにはそれぞれのライセンスが適用されます。
