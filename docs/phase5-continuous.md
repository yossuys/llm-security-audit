# Phase 5 継続監査

明示した対象だけを読み取り専用で観測し、差分と通知履歴を専用のSQLiteに保存します。監査対象の変更やアプリの起動は行いません。初回の観測値は比較の起点として保存し、既にあったモデルを新規追加とは扱いません。既存のPhase 1ベースラインは書き換えません。

## スケジュール設定

監査対象および監査DBと分離した場所にTOMLを用意します。次は値を置き換えて使う例です。

```toml
interval_seconds = 300
full_hash_interval_seconds = 86400
budget_seconds = 600
notification = "local"
settings = ["/path/to/app/config.yaml", "/path/to/app/.env"]

[model_roots]
custom = ["/path/to/models"]
# ollama = ["/path/to/ollama/models"]
# huggingface = ["/path/to/huggingface/hub"]
```

- モデルの検出にはPhase 1のモデル探索を再利用します。モデルルートは明示指定で、環境の自動探索は行いません。新規または識別情報が変化したファイルはその回に、識別情報が同じファイルはハッシュ期限に達した回に再計算します。
- 個別ファイルだけを監査する場合は、TOMLのトップレベルに `model_files = ["/path/to/model.gguf"]` と指定します。指定パスがディレクトリやシンボリックリンクに変わった場合は未観測として記録し、その先は調べません。
- 観測周期は60〜86,400秒、再ハッシュ周期は60秒〜30日、1回の予算は1〜7,200秒です。時間や件数の上限、読み取りエラー、接続解除は未観測として記録し、前回の確認値を保持します。
- 設定は個別ファイル、またはモデルに関連付けられた対応形式が対象です。内容の指紋とファイル権限で変更を検出し、本文は保存しません。`.env` と `.env.*` はメタデータだけを確認します。
- `notification = "local"` は通知履歴に保存します。`notification = "macos"` を明示すると、macOSのローカル通知に固定文と件数だけを渡します。`REQUESTED` は通知コマンドの成功、`FAILED` は失敗、`SENDING` は実行結果を確定できなかった状態です。通知失敗でも差分は保存されます。同じ通知を自動で繰り返し送る処理はありません。

## 手動実行と差分

```sh
llm-audit --state-dir /path/to/audit continuous run --schedule /path/to/schedule.toml
llm-audit --state-dir /path/to/audit continuous report
llm-audit --state-dir /path/to/audit continuous notifications
```

`--force` は観測時刻の判定を省略します。`--full-hash` は観測時刻とハッシュ期限の両方にかかわらず再計算します。通常の期限前呼び出しは `NOT_DUE` を返します。設定した対象集合を変更すると別の比較範囲として初期観測します。

レポートはモデルの追加・消失、重みファイルの追加・消失、SHA-256の変化、設定の追加・変更・消失、観測不足の発生・解消を記録します。モデルの内容変更時は前後のSHA-256を表示し、設定の本文や生のハッシュは表示しません。終了コードは0が差分なしまたは期限前、1が対象差分あり、2が操作エラー、3が一部未観測、130が中断です。

## LaunchAgentを登録する場合

出力コマンドはplistを生成するだけです。登録によって定期的に指定範囲の読み取りが始まるため、内容を確認してから登録を承認してください。

1. 実行するPython環境で候補plistを作成します。候補はまず監査ワークスペースなどの確認用パスに保存します。

   ```sh
   umask 077
   llm-audit --state-dir /path/to/audit continuous launch-agent --schedule /path/to/schedule.toml \
     > /path/to/review/continuous-candidate.plist
   /usr/bin/plutil -lint -- /path/to/review/continuous-candidate.plist
   /usr/bin/plutil -p -- /path/to/review/continuous-candidate.plist
   ```

2. `Label`、`ProgramArguments`、`StartInterval` と、参照するTOMLの対象範囲を確認します。承認した場合だけ、同名の既存ファイルがないことを確認して、`~/Library/LaunchAgents/<Label>.plist` に配置します。
3. 自分のログインセッションで登録し、状態を確認します。

   ```sh
   /bin/launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/<Label>.plist"
   /bin/launchctl print "gui/$(id -u)/<Label>"
   ```

一時的に停止するときは `/bin/launchctl bootout "gui/$(id -u)/<Label>"` を使います。登録を将来も解除する場合は、この手順で追加したplistも確認して取り除きます。監査ツールから登録や解除を自動実行する機能はありません。

## 検証と制約

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv-modelaudit/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv-modelaudit/bin/python tests/verify_continuous_macos.py
```

macOS向け検証は、合成モデル、合成設定、専用の一時DBを使用します。生成したplistを `plutil -lint` で確認し、その起動引数を合成対象で直接実行します。LaunchAgentの登録や通知バナーの表示は検証に含めません。macOS通知の要求と失敗処理は模擬コマンドで検証します。

- バイト単位の同一性と観測された構成差分を扱います。モデルの出所や実行時の安全性、設定の意味上の差分を評価する機能ではありません。
- 監査の間に起きて元に戻った変更を見逃す可能性があります。期限前のハッシュ再利用はファイルの識別情報に依存します。予算内に確認できなかった対象は未観測として残ります。
- 脆弱性情報の取得、外部サービスへの通知、セキュリティルールの自動更新は今回の対象外です。
