# GGUF Radarの導入評価とModelAudit比較

評価対象はGGUF Radar **v0.1.3 / 4e10c418dd70c9d9b483af513930f3e6f7c20a8a** と、現在の連携が固定しているModelAudit **0.2.58**。GitHubで署名済みと表示されたRadarのリリースコミットを確認し、同コミットのコードを読んだ。Malsparkの調査はGGUFのテンプレートとテンソル領域外のデータを組み合わせた事例を報告している。事例に含まれるモデルやファイルは取得していない。 [Radarリリース](https://github.com/Root0ne/gguf-radar/releases/tag/v0.1.3) [固定コミット](https://github.com/Root0ne/gguf-radar/commit/4e10c418dd70c9d9b483af513930f3e6f7c20a8a) [Malsparkの調査](https://malspark.com/blog/malicious-gguf-models-hugging-face/)

## 採用判断

ローカルGGUFの補完エンジンとして、任意設定で有効になるアダプターを採用する。ゼロスケール領域とテンプレートの条件分岐は、ModelAuditの構造検査に加える価値がある。入力は本体の読み取り上限付きプリフライトを通ったリトルエンディアンGGUF 1ファイルに限定する。モデルディレクトリの探索や不足ファイルの扱いは本体が担う。スキャナーの起動にはmacOS隔離、リソース上限、固定バージョン・コミット・依存関係の照合が必要。

| 評価項目 | 固定コミットで確認した内容 |
| --- | --- |
| インストール | setuptoolsの標準ビルドバックエンドとCLIエントリポイント。プロジェクトのビルド定義に独自のインストールフックは見当たらない。実行時はNumPy、Jinja2、推移依存のMarkupSafeを使用。上流の指定は下限のみなので、アダプターは実行前に固定版を照合し、導入候補のmacOS arm64 / Python 3.12用wheelのハッシュを記録した。 |
| 外部通信 | ローカルファイルはパーサーへ渡す。Hugging Face用経路は `urllib` でリポジトリ情報とRangeを取得し、クロスオリジンのリダイレクトでは認証ヘッダーを外す。配信先の明示的な許可リストはなく、Rangeが無視された際もレスポンスを一括で読む経路がある。今回のアダプターは絶対パスと `--no-token` を指定し、OS側でも通信を禁止する。 |
| 書き込み・一時ファイル・プロセス | ローカル検査本体は入力を `rb` で開く。CLIの `--json` にパスを指定すると書き込むため、標準出力の `--json -` を使用する。別コマンドの `sanitize` は出力ファイルを作る。調査したローカル経路にsubprocess起動や一時ファイル生成は見当たらず、並列ターゲット用のスレッドプールは `--workers 1` で回避する。ステージと終了時の削除は本体が管理する。 |
| Jinja | `Environment.parse` とASTの走査。テンプレートをコンパイル・レンダリングせず、属性・式、ユーザー入力に対する条件、固定文字列、URLやツール指示の規則を調べる。構文エラー時は文字列検査へ移る。上流JSONの抜粋・例外・テンソル名は任意文字列なので、アダプターの保存対象から除外する。 |
| 巨大・異常入力 | ファイル読み取りとseekで解析し、ゼロスケールは約64MiBずつ処理する。NumPyの中間配列ができるのでチャンク長はピークメモリの上限にならない。文字列・配列には個別上限がある一方、一部の大きなカウントは警告後もループし、入れ子のメタデータも再帰で読む。ローカルテンプレート単体の処理は全体を読み取ってから切り詰める。アダプターはその入口を公開せず、GGUFにも本体の上限とOS制限を適用する。 |
| テスト・既知の問題 | 固定版のテストには合成GGUF、パディング、末尾のアーカイブ構造、正常な量子化の残留データ、ゼロスケール、Jinjaタグと条件、ローカル設定、リモートエラー時の扱いがある。CIはYARAルールのコンパイルも行う。この版で分割名のリモート対象漏れと端末制御文字の問題の修正が告知された。公開Advisoriesに掲載がなかったことと、未知の問題が残る可能性は両立する。上流テストは実行していない。 |
| ライセンス | コード・テスト・ビルド定義はMIT、README・文書・ロゴ・YARAルールはCC BY 4.0。© 2026 @Root0ne。本プロジェクトは公式ソースとライセンスへリンクし、上流コードやルールを同梱していない。 |

[ビルド定義](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/pyproject.toml) · [CLI](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/src/gguf_radar/cli.py) · [パーサー](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/src/gguf_radar/parser.py) · [ローカル／リモート経路](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/src/gguf_radar/hf_scanner.py) · [テンプレート解析](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/src/gguf_radar/template_ast.py) · [テスト](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/tests/test_gguf_radar.py) · [Advisories](https://github.com/Root0ne/gguf-radar/security/advisories) · [MIT](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/LICENSE) · [資産のライセンス表記](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/LICENSE-ASSETS) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

## 検査能力

| 検査 | ModelAudit 0.2.58 | GGUF Radar v0.1.3 |
| --- | --- | --- |
| GGUFヘッダー・メタデータ | サイズ・宣言・型・アラインメント。上限超過、重複キーや解析不能を不完全として記録する。メタデータ内のコマンド・ネットワーク・関連パターンも検出する。 | マジック、バージョン、カウント、メタデータ型、重複キー、アラインメント。上流パーサーはv1も分岐するが、アダプターは本体のプリフライトが対応するリトルエンディアンv2/v3に限定する。 |
| テンソル構造・本数 | 既定で最大50,000記述子・16MiBの記述子領域。型表に基づくサイズ、形状、境界、重複・重なりを検査する。上限超過で不完全。出力の記述子一覧は最大1,024件。 | 記述子を読み型別のブロック寸法で末尾を算出し、要素数の割り切れと範囲の重なりを調べる。未知の型があると末尾算出ができない。ゼロスケール本数はパーサー内部にあるがCLI JSONには含まれず、疑わしいテンソル明細は最大20件。 |
| チャットテンプレート・Jinja注入 | GGUFから抽出したテンプレート等の式・文をSSTIパターンで検査する。上流の動的レンダリング経路は本プロジェクトが無効化しており、静的な字句・パターン検査を使用する。 | Jinja ASTの属性や呼び出し、難読化、構文異常を検査する。条件付きコードや定数を調べるがテンプレートをレンダリングしない。 |
| 条件付き指示・ツール要求・外部参照 | テンプレート内のインジェクションパターンと、GGUFメタデータ値のコマンドや通信の手掛かりを検査する。利用者の入力に対する条件とその枝の指示を結び付けるRadar相当の専用ルールは確認できない。 | 入力本文やツール引数を含む条件の固定値、枝の静的文字列、ツール誘導、取得指示、URLなどを規則で検査する。通常の条件分岐も誤検出しうる。 |
| 末尾追加データ | 最終テンソルから算出した論理末尾以降の未説明データとZIPポリグロットを検査する。条件を満たす短いゼロパディングは許容する。 | 追加長、先頭最大4MiBと最後最大64KiBのサンプル、エントロピー、シグネチャを確認。短いゼロのみの末尾は警告されない場合がある。追加長を算出できても中間領域はサンプリングの対象外。 |
| パディング | アラインメントと構造整合計算、末尾パディングを検査する。Radarにあるヘッダー・テンソル間の非ゼロデータ検査と同等の処理は確認できない。 | ヘッダー後のパディングは最大16MiB、テンソル間は各4MiB以下の隙間を調べる。上流JSONの非ゼロバイト数は保持された検査結果の合計であり、全パディングの総量ではない。 |
| ゼロスケール・量子化 | Q系・IQ系・TQ系・浮動小数点等の型を使って構造上のサイズを検証する。ゼロスケールの未使用部分に対するRadar相当の検査は確認できない。 | Q8_0、Q4_0、Q5_0、Q2_K、Q3_K、Q4_K、Q5_K、Q6_Kが対象。署名や可読性などを検査。型によって平坦性検査・負のゼロの扱いが異なる。IQや浮動小数点等のテンソルはこの検査の対象外。対象候補はファイル全体の量子化ラベルではなく記述子の型から数える。 |
| YARA | 確認したGGUFスキャナーは組み込み規則とパターンを使用する。 | CC BY 4.0のYARAルールは別途公開されている。調査したCLIのローカルスキャン経路は組み込みのシグネチャ・規則を使う。本プロジェクトはルールを実行・配布しない。 |
| Safetensors | ヘッダー、データ範囲、メタデータ等の専用スキャナーがある。 | リモート経路にはSafetensorsヘッダー／末尾の補助検査があり、関連するテンプレート設定も検査する。このアダプターの適用外。 |
| PyTorch・Pickle | PyTorchや内包するPickle、単体Pickleの専用静的スキャナーがある。 | PyTorchモデルに付属するチャットテンプレートを検査できる。PyTorchコンテナやPickle命令を検査するエンジンではない。 |
| JSON・エラー・タイムアウト | `scan --format json`。エラー、非対応、部分検査を終了コードとJSONで記録する。ラッパーが時間・出力上限を追加する。 | `scan --json - --workers 1 --no-token -- ABSOLUTE_PATH`。CLEAN=0、SUSPICIOUS/MALICIOUS=2、ERROR=1。上流の `--timeout` はHTTP用のため、ローカル実行には本体の上限を適用する。 |

[ModelAuditのGGUFコード](https://github.com/promptfoo/modelaudit/blob/v0.2.58/modelaudit/scanners/gguf_scanner.py) · [ModelAuditのJinjaコード](https://github.com/promptfoo/modelaudit/blob/v0.2.58/modelaudit/scanners/jinja2_template_scanner.py) · [ModelAuditの形式一覧](https://www.promptfoo.dev/docs/model-audit/scanners/) · [Radarの検査の限界](https://github.com/Root0ne/gguf-radar/blob/4e10c418dd70c9d9b483af513930f3e6f7c20a8a/docs/limitations.md)

## 有効化と検査範囲

- `[gguf_radar].python` に、別途用意した専用venvの絶対パスを指定する。ランタイム用wheelは `config/gguf-radar-requirements.txt` の固定版とSHA-256を使用する。ソースのビルドにも同プロジェクトの固定版setuptools 83.0.0を使用する。導入対象は署名を照合したローカルGitチェックアウトの固定コミット。Pythonのインストール記録 `direct_url.json` にコミットを残す方式で、事前に取得済みの依存のみを使う。インストール記録は版の照合用であり、署名検証の代用にはならない。 [NumPy](https://pypi.org/project/numpy/2.5.5/) [Jinja2](https://pypi.org/project/Jinja2/3.1.6/) [MarkupSafe](https://pypi.org/project/MarkupSafe/3.0.4/)
- ステージは元ファイルとSHA-256を照合した読み取り専用コピー。子プロセスには接続情報のない環境を明示して渡す。プローブではループバックbindとconnect、ステージ外の読み取り、ステージへの書き込みが拒否されることを要求する。アドレス空間などの上限設定やmacOS隔離が使えない場合は起動しない。
- JSONレポートの `checks.gguf_radar` に固定版、元の判定、終了コード、確認できた数値とシグネチャの種別を保存する。検査範囲は `NOT_APPLICABLE`、`NOT_RUN`、`FAILED`、`PARTIAL` で表示する。ローカルファイルを対象に処理が完了しても、量子化形式と領域の制限があるため全領域検査の扱いにはしない。
- ゼロスケール検査の対象候補本数は、監査本体が確認したテンソル記述子から計算する。実際に検査された本数はCLI出力にないため `null` とする。末尾位置を算出できない場合も、追加バイトの有無・総量は不明と記録する。
- 両エンジンの結果は維持する。ファイルとSHA-256が同一で検出カテゴリが一致する場合に限り、`related_findings` に関連を記録する。判定だけで悪意を確認済みとは扱わない。
- 固定コミットの専用venvを用意し、macOSで両エンジンの隔離、リソース上限、合成GGUFの末尾検出を確認した。 [実機検証記録](phase1-native-verification.md)

承認のうえで準備したローカルwheelhouseとGitミラーがある場合は、専用venvに固定したビルドツールと依存wheelをオフラインで導入する。署名が確認できたコミットを指定してGitミラーからインストールし、`--radar-python` を付けて合成フィクスチャの実機検証を行う。

```sh
python3.12 -m venv .venv-gguf-radar
.venv-gguf-radar/bin/python -m pip install --no-index --only-binary=:all: \
  --find-links /path/to/approved-wheelhouse 'setuptools==83.0.0'
.venv-gguf-radar/bin/python -m pip install --no-index --only-binary=:all: \
  --find-links /path/to/approved-wheelhouse --require-hashes -r config/gguf-radar-requirements.txt
.venv-gguf-radar/bin/python -m pip install --no-index --no-deps --no-build-isolation \
  'gguf-radar @ git+file:///path/to/verified-gguf-radar@4e10c418dd70c9d9b483af513930f3e6f7c20a8a'
PYTHONPATH=src .venv-modelaudit/bin/python tests/verify_modelaudit_macos.py \
  --scanner-python "$PWD/.venv-modelaudit/bin/python" \
  --radar-python "$PWD/.venv-gguf-radar/bin/python"
```

## ModelAuditの通信とテンプレート対策

0.2.56以降のスタンドアロンには、環境にOpenAIのキーがある場合に文書の検出結果と抜粋を送信する任意のトリアージ経路がある。0.2.58のラッパーは `--no-triage`、`--no-cache`、テレメトリー禁止、Hugging Faceオフライン設定を適用する。OpenAI、Hugging Face、クラウド共有等の認証情報やプロキシは子プロセスへ渡さない。OS側の通信禁止も必須。上流のJinja動的レンダリング機能は、固定版の起動コードで無効化し、想定したガードが存在しない場合は実行を中止する。 [公式ModelAudit文書](https://www.promptfoo.dev/docs/model-audit/) [0.2.58のCLI実装](https://github.com/promptfoo/modelaudit/blob/v0.2.58/modelaudit/cli.py) [Jinjaスキャナー](https://github.com/promptfoo/modelaudit/blob/v0.2.58/modelaudit/scanners/jinja2_template_scanner.py)

## 検証結果と後続作業

Python 3.12と3.14で50件ずつのテストに合格した。新規テストでは固定版・依存関係の照合、段階的な隔離失敗、子プロセス環境からの認証情報除外、ModelAuditのトリアージ引数とレンダリング禁止、GGUFの元ファイル保持、検出結果の変換と関連付けを確認した。実機の統合テストでは、両エンジンが正常な合成GGUFを処理し、合成末尾データの検出を関連付けることまで確認した。隔離が使えない環境で未検査を返す経路も検証済み。

ダウンロード前検査は後続Phaseに回す。実装時は明示実行、固定リビジョン、リダイレクト先ごとの正規配信先確認、認証ヘッダーの送信先確認、`206` と応答範囲の検証、受信バイト総量の上限、部分検査の表示、取得後のハッシュ・ローカル監査が必要。サニタイズAPI、リモートのテンプレート比較、ダッシュボード、YARA実行は今回のアダプターに含まれない。上流の解析は未知のウェイトバックドアやモデルの振る舞いを検証しない。
