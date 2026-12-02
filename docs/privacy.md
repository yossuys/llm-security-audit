# Network and data handling / 通信とデータの取り扱い

## English

- **Static model scan.** The default scan reads files in its selected local scope and writes audit state locally. It makes no model downloads, fetches no references found in model files, and has no audit telemetry. Optional ModelAudit and GGUF Radar run after an isolation check, with network access denied. A failed isolation check leaves that engine unscanned.
- **Other workflows.** The authenticated dashboard serves results on loopback. Its launch link contains a temporary credential. Hermes configuration auditing reads local settings. Behavior tests use synthetic responses. Runtime monitoring can record local process, connection, and file observations. Scheduled audits store local history and support an opt-in macOS notification.
- **Local storage and exports.** The default state directory is `~/.local/state/llm-security-audit`. The database can include file names, paths, SHA-256 values, rule results, and review notes. Model and configuration free text and raw scanner output are excluded from static audit records. Treat JSON, HTML, and CSV exports as local audit data and review them before sharing.
- **Setup.** The optional engine setup uses wheel files and a GGUF Radar source mirror supplied by the operator. Obtaining those files, visiting GitHub, and sharing a report are separate network activities.

## 日本語

- **モデルの静的検査。** 既定の検査は指定された範囲のローカルファイルを読み、監査状態をローカルに保存します。モデルのダウンロード、ファイル中の参照先へのアクセス、監査テレメトリーの送信は行いません。任意の ModelAudit と GGUF Radar は隔離を確認し、ネットワークを禁止して実行します。確認に失敗したエンジンは未検査になります。
- **追加機能。** 認証付きダッシュボードはループバックで待ち受け、起動時のリンクに一時認証情報を含みます。Hermes 監査はローカル設定を読み取ります。振る舞い検査は合成応答を使います。実行環境監視はプロセス、接続、ファイルの観測結果を記録できます。継続監査はローカルに履歴を保存し、明示的に有効化した場合は macOS の通知を使えます。
- **保存と出力。** 既定の状態ディレクトリは `~/.local/state/llm-security-audit` です。DB にはファイル名、パス、SHA-256、ルールの判定、レビュー理由などが含まれます。モデルや設定の自由記述、スキャナーの生出力は静的監査記録から除外します。JSON・HTML・CSV の出力もローカルの監査データとして扱い、共有前に内容を確認してください。
- **セットアップ。** 任意のエンジンの導入に使う wheel と GGUF Radar のソースミラーは利用者が用意します。それらの取得、GitHub の閲覧、レポートの共有には、それぞれ通信が発生します。

[Architecture / アーキテクチャ](architecture.md) · [Audit limits / 検査の限界](limitations.md) · [Scanner isolation verification / スキャナー隔離の実機検証](phase1-native-verification.md)
