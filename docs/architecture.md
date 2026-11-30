# Phase 1 アーキテクチャ

`cli.py` が運用者の対象範囲を受け取り、`discovery.py` がアプリ別の候補からモデルと構成ファイルを関連付けます。`localfs.py` はディレクトリFDと `O_NOFOLLOW` でファイルを開き、`audit.py` が形式、SHA-256、内部検査、任意のModelAuditの結果をまとめます。`storage.py` がファイルごとにチェックポイントをコミットし、`snapshot.py` と `reports.py` が無害化したデータからインベントリ、ベースライン、レポートを生成します。

| コンポーネント | 入力と入出力 |
| --- | --- |
| 検出 | アプリ別の候補パス、運用者TOML、Ollama manifest、Hugging Faceキャッシュ構造。モデルと関連パスを得る |
| ファイル検査 | 読み取り専用FD、ファイル識別情報、ヘッダー、SHA-256。既定で直列、同時実行は最大4。外部スキャナーのメモリ上限の合計は16GiBまで |
| 設定・テンプレート | JSON/TOMLの構造、YAMLの文字列、Python AST、GGUFメタデータ。固定文の検出根拠と参照の識別子を得る |
| ModelAudit | SHA-256で確認した一時ファイル、隔離された専用Python、制限付きJSON標準出力。定型の検出事項とカバレッジのみ抽出する |
| GGUF Radar | 同じ隔離境界で固定コミットを実行する任意の補完エンジン。末尾・パディング・ゼロスケール・Jinjaの指標と部分検査の範囲を記録する |
| 保存 | 専用SQLite。ルール版とエンジン版、実行時刻、SHA-256履歴、検出事項と確認情報、ベースラインを記録する |
| レポート | JSON、HTML、CSVを標準出力へ出力。HTMLはローカルで完結し、参照文字列をリンクに変換しない |

Ollamaのmanifestのダイジェストは、同じモデルストアの `blobs/sha256-…` を開くための識別子です。Hugging Faceのsnapshotでは、対象リポジトリ内の `blobs` を指す規定形のキャッシュリンクだけをパスとして組み直し、読み取り時はリンクをたどらずに正規ファイルを開きます。その他のシンボリックリンクは検出範囲の記録に残します。

SQLiteの `models` と `model_files` は独立したIDを持ちます。`run_models` と `model_file_links` が実行ごとの多対多の対応を持ち、`file_inspections` が正規化済みのメタデータ、外部参照、検出事項を保持します。`scan_results` はエンジンごとの状態を保持します。`file_hashes` は各実行で確認したSHA-256を保持し、初回、前回、今回の値を求められます。監査中に同一ファイルと確認できるデバイス・inode・サイズ・mtime・ctimeには再計算済みのハッシュを再利用します。

比較スナップショットは実行時刻と確認状況を除外し、モデル、関連ファイル、SHA-256、検査状態、外部参照、メタデータ、テンプレート指紋を保持します。承認時は対象のチェックサムを確認し、スナップショットと承認をローカル鍵に紐づけます。監査DBは実行ごとに排他ロックで保護します。同じ状態ディレクトリに対する同時実行は即時にエラーで返します。

### 形式と依存関係

GGUFはllama.cppの仕様に沿ってv2とv3のメタデータとテンソル記述子を上限付きで解析します。公式の `gguf-py 0.19.0` はMITライセンスでPython 3.10以上に対応し、NumPy、tqdm、PyYAML、requestsに依存します。公式リーダーは `np.memmap` でファイル全体をマップするため、既定の実装では標準ライブラリによるヘッダー専用リーダーを使います。 [GGUF仕様](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md) [公式リーダー](https://github.com/ggml-org/llama.cpp/blob/master/gguf-py/gguf/gguf_reader.py) [gguf 0.19.0](https://pypi.org/project/gguf/0.19.0/)

ModelAudit 0.2.58はMITライセンスでPython 3.10〜3.14に対応します。NumPy、SciPyとネイティブのmodelaudit-picklescanなどに依存し、一部形式には追加の依存関係が必要です。Phase 1の本体とは分離した環境でバージョンを固定します。 [ModelAuditの依存関係とライセンス](https://github.com/promptfoo/modelaudit/blob/v0.2.58/pyproject.toml) [v0.2.58 CLI実装](https://github.com/promptfoo/modelaudit/blob/v0.2.58/modelaudit/cli.py)

GGUF Radarの採用条件、上流と本体の検査範囲、OS隔離が利用できない場合の扱いをまとめています。 [GGUF Radarの導入評価と比較](gguf-radar.md)
