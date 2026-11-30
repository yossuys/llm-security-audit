# Phase 1 実装・検証記録

## モデル保存先の仕様

モデルの自動検出は対応アプリの既定パスを基にし、個別の保存先は設定で指定できます。 [Ollamaのモデル保存先](https://docs.ollama.com/faq) [LM Studio CLI](https://lmstudio.ai/docs/cli) [Hermesのローカルモデル](https://hermes-agent.nousresearch.com/docs/user-guide/local-models) [llama.cppのモデル保存先](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)

## 実装とテスト

| 項目 | 合成データでの検証 |
| --- | --- |
| 対象範囲・インベントリ | Ollama manifest、HF共有blob、シャード、マルチモーダル追加ファイル、外部リンク拒否、ディレクトリ上限 |
| ファイル保護・ハッシュ | 32MiBスパースファイル、SHA-256履歴、再計算、同一inode、差し替え、権限エラー、DBのロックと権限 |
| 静的解析 | GGUFの通常・ビッグエンディアン・破損・未知バージョン・異常長、Safetensorsレイアウト、設定とAST、テンプレート、URL、難読化、認証情報の非保存 |
| 外部スキャナー | 模擬JSONの変換、隔離失敗時の停止、ステージの照合、失敗・未対応・時間・出力上限。既定実行ではソケットと外部コマンドをモックで禁止 |
| 運用 | CLI、同じ範囲のベースライン承認・改変検知・比較、検出と削除／観測不能の区別、レビュー、再開、JSON・HTML・CSV |

ModelAuditとGGUF RadarのOS隔離は専用環境と合成サンプルで検証しました。 [実機検証記録](phase1-native-verification.md)
