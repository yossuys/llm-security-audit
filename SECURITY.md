# Security policy / セキュリティポリシー

## Report a vulnerability / 脆弱性を報告する

If **Report a vulnerability** is available on the repository's **Security → Advisories** page, use it to contact the maintainer privately. Otherwise, open an issue asking how to contact the maintainer privately. Keep the vulnerability details out of that issue.

リポジトリの **Security → Advisories** に **Report a vulnerability** が表示される場合は、そこからメンテナーに非公開で報告してください。表示されない場合は、公開 Issue で非公開の連絡方法だけを問い合わせてください。

Include the application and scanner versions, macOS version and architecture, the affected command, the expected and observed behavior, and the potential impact. Use a harmless synthetic sample when possible. Omit credentials, dashboard access links, personal paths, real model or configuration content, and raw scanner output.

アプリとスキャナーのバージョン、macOS のバージョンとアーキテクチャ、該当コマンド、期待した結果と実際の結果、想定される影響を添えてください。再現には可能な限り無害な合成サンプルを使い、認証情報、ダッシュボードのアクセスリンク、個人のパス、実モデルや設定の内容、スキャナーの生出力は記載しないでください。

## Security boundaries / セキュリティ境界

The macOS CLI treats model files, configuration, templates, and scanner output as untrusted data. Audit targets are read-only. File identity and scope are checked before use. Optional scanners must pass the macOS isolation checks before running. The dashboard listens on loopback and requires authentication. Reports can still contain local file names and paths.

macOS の CLI はモデルファイル、設定、テンプレート、スキャナーの出力を信頼できないデータとして扱います。監査対象は読み取り専用で、ファイルの識別情報と範囲を確認します。外部スキャナーは macOS の隔離確認に成功した場合に実行します。ダッシュボードはループバックで待ち受け、認証を要求します。レポートにはローカルのファイル名やパスが含まれる場合があります。

Please report issues that break those boundaries, such as code execution during static inspection, an out-of-scope read or write, scanner isolation failure that still permits execution, disclosure of sensitive data, or dashboard authentication bypass. Include the conditions under which the issue is reachable.

静的検査中のコード実行、範囲外の読み書き、隔離確認が失敗した状態でのスキャナー実行、機密情報の露出、ダッシュボードの認証回避など、上記の境界を破る問題を報告してください。どの条件で発生するかを記載してください。

[Threat model / 脅威モデル](docs/threat_model.md) · [Audit limits / 検査の限界](docs/limitations.md) · [Network and data handling / 通信とデータの取り扱い](docs/privacy.md)
