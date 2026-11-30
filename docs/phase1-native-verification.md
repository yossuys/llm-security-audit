# Phase 1 macOS実機検証

合成サンプルを対象に、macOSの隔離下で両スキャナーが動作することを確認した。

## 専用環境

| エンジン | 検証した版 | 導入方法 |
| --- | --- | --- |
| ModelAudit | 0.2.58 | 公式wheelのSHA-256をPyPIの値と照合。ONNX用の追加依存を含む83件のwheelの版とSHA-256を固定し、オフラインで `.venv-modelaudit` へ導入 |
| GGUF Radar | 0.1.3、コミット `4e10c418dd70c9d9b483af513930f3e6f7c20a8a` | 公式タグの実コミットを照合。SHA-256を照合済みの依存wheelとビルドツールを使い、ローカルGitミラーから `.venv-gguf-radar` へ導入。インストール記録のコミットも照合 |

両venvで `pip check` が依存エラーなく終了した。 [ModelAuditの配布情報](https://pypi.org/project/modelaudit/0.2.58/) [ModelAudit依存ロック](../config/modelaudit-requirements-macos-arm64.txt) [Radarの固定コミット](https://github.com/Root0ne/gguf-radar/commit/4e10c418dd70c9d9b483af513930f3e6f7c20a8a) [Radar依存ロック](../config/gguf-radar-requirements.txt)

## 隔離とリソース上限

両方で、ループバックのbind・connect、ステージ外の合成ファイルの読み取り、ステージへの書き込みが拒否された。ステージは読み取り専用で、元の合成サンプルのSHA-256とバイト列を監査前後で照合した。macOSのローダーの起動にはシステム提供の `dyld-support.sb` を読み込み、プロファイルでネットワーク、ファイル書き込み、子プロセスを拒否する。ステージは実行可能マッピングの許可対象から外している。

| 上限 | 実測した結果 |
| --- | --- |
| 仮想アドレス空間 | 小さい匿名マッピングが成功し、3GiBの追加予算を超えるマッピングは `ENOMEM` で失敗 |
| CPU | CPU上限を1秒にした同じ起動経路で、テスト用のCPUループがOSにより停止 |
| 実行時間 | 実行期限0.5秒を超えるテスト用の待機プロセスを監督側で停止 |
| 標準出力 | 2MiBを超えるテスト出力を監督側で拒否し、プロセスを停止 |

起動時の仮想空間の予約量に追加割り当て予算を足した値を `RLIMIT_AS` のハード上限とする。適用値を読み戻し、上限超過が拒否されることをプローブで確認してから実行する。`RLIMIT_AS` の対象は仮想アドレス空間である。隔離・上限プローブが失敗した場合は未検査として扱う。 [Apple XNUの上限設定](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_resource.c) [Apple Machタスク情報](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task_info.h)

## 合成サンプルの結果

| サンプル | ModelAudit | GGUF Radar |
| --- | --- | --- |
| 正常なGGUF、Jinjaテンプレートあり | NO_FINDINGS | CLEAN、部分検査 |
| Q8_0のGGUF | NO_FINDINGS | CLEAN、ゼロスケール検査対象候補1本 |
| 無害な39バイトを末尾に追加したGGUF | FINDINGS | SUSPICIOUS、追加39バイト |
| 正常なSafetensors | NO_FINDINGS | 対象外 |
| 正常なPickle | NO_FINDINGS | 対象外 |
| GGMLの合成ヘッダー | NO_FINDINGS | 対象外 |
| Identity演算だけのONNX | NO_FINDINGS | 対象外 |
| PyTorch ZIPの合成コンテナ | INCOMPLETE | 対象外 |

ModelAuditのPyTorch ZIP検査は内部で一時ファイルを必要とするため、書き込み禁止の隔離では部分検査となった。このケースを含む監査全体は終了コード3を返した。

SQLiteにエンジン別の版と状態が保存され、末尾データの検出が両エンジン間で関連付けられた。この検証時の自動テストはPython 3.12と3.14で各50件通過した。 [実機検証スクリプト](../tests/verify_modelaudit_macos.py)
