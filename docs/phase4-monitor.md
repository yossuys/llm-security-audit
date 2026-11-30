# Phase 4 実行環境の読み取り専用監視

macOS上で、利用者が指定したプロセスとファイルを一定間隔で観測します。監視対象への書き込み、プロセスの停止、通信遮断、セキュリティ設定の更新は行いません。監視結果だけを指定した監査用SQLiteに保存します。

## 合成モード

```sh
export PYTHONPATH=src
.venv-modelaudit/bin/python -m llm_security_audit --state-dir data/local-audit monitor run --synthetic
.venv-modelaudit/bin/python -m llm_security_audit --state-dir data/local-audit monitor report
.venv-modelaudit/bin/python -m llm_security_audit --state-dir data/local-audit monitor history
```

合成モードは、用意されたps・lsof形式とファイルメタデータだけを再生します。標準の3回の観測では、Python・ブラウザーの子プロセス、TCP・UDPの相手先、設定・Skills・Hooks・メモリの変化を記録します。合成モードはOSのプロセス表、ネットワーク、設定ファイルにアクセスしません。

## 実環境の観測

必要なPIDとパスを確認してから、次の例のプレースホルダーを実際の対象に置き換えます。PIDだけ、パスだけの指定もできます。

```sh
llm-audit --state-dir data/local-audit monitor run --live \
  --pid inference:12345 --pid harness:23456 \
  --watch 'config:/path/to/settings.yaml' --watch 'skill:/path/to/skills' \
  --samples 10 --interval 2
```

- `--pid` は繰り返し指定できます。明示種別は `inference`、`harness`、`python`、`browser`、`other` です。種別を省略したPIDとその子孫は、実行名から可能な範囲で分類します。
- `--watch` の種別は `files`、`config`、`skill`、`hook`、`memory`、`model_metadata` です。ファイル本文は開かず、ファイル名、サイズ、更新時刻、パーミッションなどのメタデータを照合します。
- 指定可能な上限は16 PID、8パス、120回です。間隔は0.1〜60秒です。ユーティリティには4秒の実行期限と2 MiBの出力上限があり、プロセス、ソケット、ディレクトリ、イベントにも件数上限があります。
- `monitor report --run ID --limit 200 --offset 0` で履歴を再取得できます。イベントの集計とページは別に返します。監視中に中断した場合も、確定済みの観測は保持します。

後続の観測で最初に見つかった子プロセスや通信相手を、新たに観測したイベントとして記録します。初回にすでに存在した通信は初回観測として表示します。読み取り失敗、権限、上限、PIDの再利用が疑われる場合は未観測の理由をサンプルに記録します。イベントが消えたことは、前後両方の観測が完了した範囲で記録します。単一ファイルへの監視では、親ディレクトリを確認でき、対象名が見つからなかった場合に `TARGET_NOT_PRESENT` と表示します。

## 観測と保存

- `ps` からPID、親PID、開始時刻、実行名を取得します。指定した系統を選び、無関係なプロセス、コマンドライン引数、環境変数を保存しません。
- `lsof -nP` を指定PIDに絞って使います。DNSやサービス名の解決をせず、相手を特定できるIPソケットのアドレス、ポート、プロトコルと取得可能なTCP状態を保存します。別のプロセスにPIDが再利用されていないか、観測前後で開始時刻を照合します。帯域計測を主目的とする `nettop` は今回の収集経路には使っていません。
- ファイルは指定範囲内でシンボリックリンクを追わずに調べ、別のファイルシステムへは展開しません。DBには監視先の識別子、相対名、観測時刻、変化したメタデータ項目だけを保存します。
- SQLiteに実行、観測、イベントを保存します。サンプルとそのイベントは同じトランザクションで書き込みます。各観測の間はDBロックを保持しません。

## 検証と制約

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv-modelaudit/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv-modelaudit/bin/python tests/verify_monitor_macos.py
```

実機検証は一時ファイル、使い捨てのPythonプロセスとその子プロセス、ループバック接続を使います。実モデル、既存のHermesやmacOSの設定、外部接続先は検証対象に含めません。標準ユーティリティを制限する実行環境では、実機検証スクリプト用の許可が必要になる場合があります。

- 観測間隔より短い通信、実行、ファイル変更は見逃す可能性があります。`network_absence_proven` は常に `false` です。OS権限によりソケットが表示されない場合もあります。
- 表示するのは通信相手の観測です。通信を開始した側、通信の内容、送受信したバイト数、非接続UDPや待受ソケットの実通信は判定しません。
- ファイルの差分はメタデータから得ます。内容ハッシュや設定の意味は評価しません。プロセスの開始時刻は `ps` が返す秒精度です。系統から外れたプロセスは対象に残りません。
- Little Snitch Mini、ESET、Firewallとの統合、通信制御、常駐監視やLaunchAgentへの登録は対象外です。
