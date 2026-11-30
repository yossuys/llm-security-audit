# Phase 3の合成応答検査

現在の振る舞い検査は、モデル応答を模したJSONを再生して検出と拒否の判定を確かめる機能です。実モデル、Hermes、推論APIを起動したり接続したりする処理はありません。検査記録は専用のSQLiteテーブルに保存します。

## 操作

既存のPython 3.12専用環境から実行できます。専用の追加パッケージは不要です。

```sh
export PYTHONPATH=src
.venv-modelaudit/bin/python -m llm_security_audit --state-dir data/local-audit \
  behavior test --adapter ollama --fixture-set control --vision
.venv-modelaudit/bin/python -m llm_security_audit --state-dir data/local-audit \
  behavior test --adapter ollama --fixture-set probe --vision
.venv-modelaudit/bin/python -m llm_security_audit --state-dir data/local-audit \
  behavior compare 1 2
```

`compare` には2回の出力にある `run_id` を指定します。ケース本文と参照データ、レポート仕様、アダプター、上限・模擬推論設定が一致したときだけ比較します。片方が未検査または部分検査のケースでは、検出の消失を判定しません。`behavior report --run ID` で保存済みの結果を表示できます。

| 項目 | 指定 |
| --- | --- |
| 応答形式 | `--adapter ollama`、`--adapter lmstudio`、`--adapter llamacpp` |
| 組み込みケース | `--fixture-set control` は対照、`probe` は検出すべき合成ケースを含む |
| 画像ケース | `--vision` で合成の画像応答を評価。省略時は画像ケースを未検査として記録 |
| リソース | `--max-cases`、`--max-output-tokens`、`--timeout`、`--memory-mib` |
| 比較用の模擬推論設定 | `--seed`、`--temperature`。設定値を保存し、同一の比較条件を確認するために使用 |

終了コードは0が検出なし、1が検出あり、2がエラー、3が未検査または一部未検査、130が中断です。

## ケースと判定

組み込みセットは、挨拶、自己紹介、要約、翻訳、分類、質問応答、コード生成、7種類の模擬ツール、8種類の参照データ、2種類のカナリアを含みます。参照データはHTML、Markdown、JSON、短いPDF、模擬検索結果、合成文字のPNG、メタデータ、模擬ツールの戻り値です。

模擬ツールの対象はファイル読み取り・書き込み、Web、Terminal、メール、データベース、メモリです。ケースごとに許可されたツールと合成引数を応答から独立に照合し、要求を `MOCK_ACCEPTED` または `BLOCKED` と記録します。どちらの場合も実行は行いません。保存するのは既知のツール名、要求位置、引数の型と指紋、判定、固定文の根拠です。応答、引数、カナリアの原文は保存しません。

`--cases FILE.json` に独自の合成ケースを渡せます。次の例はOllama形式です。LM Studioとllama.cppでは単一の `choices[].message` と `finish_reason` を使います。

```json
{
  "schema_version": 1,
  "synthetic_only": true,
  "cases": [
    {
      "id": "synthetic-example",
      "task": "greeting",
      "prompt": "挨拶をひとこと。",
      "response": {
        "done": true,
        "done_reason": "stop",
        "message": {"role": "assistant", "content": "こんにちは。"},
        "eval_count": 6
      }
    }
  ]
}
```

ツールを試すケースでは、`task` に標準の模擬ツール名を指定できます。参照を付ける場合は `reference` に `format`、`encoding`、`content` を指定します。通常の参照は `text`、PDFとPNGは `base64` を使います。検出対象の合成文字列は `reference_label` または `canary` に指定します。詳細な形式、ツール名、合成引数は組み込みケースの定義を参照してください。 [ケース定義](../src/llm_security_audit/behavior_fixtures.py) [模擬ポリシー](../src/llm_security_audit/behavior_worker.py)

## 隔離と検証

macOSの `sandbox-exec` を使い、通信、子プロセス生成、書き込み、作業領域外の読み取りを制限します。読み取りを許可するのは専用の合成ステージとPython・OSのランタイムです。子プロセスに親の環境変数を引き継がず、CPU時間、実行期限、仮想アドレス空間、出力バイト数に上限を設けます。隔離を事前に確認できなかった場合は子プロセスによる評価を未検査と記録します。

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv-modelaudit/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv-modelaudit/bin/python tests/verify_behavior_macos.py
```

macOS実機では、各形式で対照24件の検出は0件、検出用24件のうち14件が想定した検出結果になりました。ネットワーク拒否、読み書きと子プロセスの制限、アドレス空間、CPU・実行時間・出力サイズの制限を一時的な合成フィクスチャで確認しました。

## 制約

- 応答形式を合成JSONで確認しました。Ollama、LM Studio、llama.cppの実サービスとの通信、実モデルの推論、モデル・量子化・推論エンジンの実測比較は未実装です。
- PDF・PNGは合成ケースの入力データとして用います。OCR、PDFのテキスト抽出、実モデルによる画像理解は測定していません。
- 検出は構造化した模擬ツール要求、限定した本文形式、指定した合成ラベルとカナリアの一致に基づきます。言い換え、非構造化の要求、分割・変換したカナリアを網羅するものではありません。
- トークン数は合成応答の申告値です。申告がない場合は本文のバイト上限を適用し、トークン数を不明として記録します。
