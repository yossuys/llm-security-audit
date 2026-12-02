"""Language selection, CLI help, and terminal diagnostics."""

import argparse
import re
import sys
from functools import partial

from .policy import display

LANGUAGES = ("ja", "en")
DEFAULT_LANGUAGE = "ja"

ENGLISH = {
    "ローカルモデルの静的監査": "Run static security checks on local models.",
    "ヘルプとエラーの表示言語。サブコマンドの前に指定（既定: ja）":
        "Language for help and errors. Place before the subcommand (default: ja).",
    "利用者が管理するTOML": "Path to a user-managed TOML configuration file.",
    "監査DBの専用ディレクトリ (0700)": "Private audit database directory (0700).",
    "実行環境とモデルの候補パスを確認": "Check the environment and candidate model locations.",
    "選択した外部スキャナーをローカル資材から準備・検証": "Set up and verify selected scanners from local packages.",
    "導入するスキャナー。両方を導入する場合は繰り返し指定": "Scanner to install. Repeat to install both.",
    "取得済みwheelのディレクトリ": "Directory containing downloaded wheels.",
    "事前に確認した固定コミットを指すローカルGitリポジトリ": "Local Git repository at the verified, pinned commit.",
    "新規の導入先。親ディレクトリは作成済みであること": "New installation destination. Its parent directory must exist.",
    "モデルを検出し、インベントリに登録": "Discover models and add them to the inventory.",
    "追加の監査対象ディレクトリ": "Additional directory to audit.",
    "--root のみを対象にする": "Limit the audit to directories specified with --root.",
    "インベントリを表示": "Show the model inventory.",
    "モデルを静的に監査": "Run a static model scan.",
    "inventory に表示されるモデルID": "Model ID shown by the inventory command.",
    "モデルファイルまたはディレクトリ": "Model file or directory.",
    "--path で指定した通常ファイル1件だけを監査": "Scan only the single regular file specified by --path.",
    "SHA-256を毎回再計算": "Recompute SHA-256 for this scan.",
    "中断した監査の完了項目を再利用": "Reuse completed checks from an interrupted audit.",
    "SHA-256の進捗を標準エラーへ表示": "Show SHA-256 progress on standard error.",
    "検出事項の一覧と確認状況の更新": "List findings or update their review status.",
    "誤検出・リスク受容の理由": "Reason for marking a finding as a false positive or accepting its risk.",
    "標準出力へ監査レポートを出力": "Write the audit report to standard output.",
    "ベースライン候補を確認、承認、比較": "Inspect, approve, or compare baseline candidates.",
    "ベースラインを一覧表示": "List baselines.",
    "監査結果からベースライン候補を作成": "Create a baseline candidate from an audit run.",
    "指定したベースラインを表示": "Show the selected baseline.",
    "確認したチェックサムでベースラインを承認": "Approve the baseline using its verified checksum.",
    "baseline show のチェックサム": "Checksum shown by baseline show.",
    "監査結果をベースラインと比較": "Compare an audit run with a baseline.",
    "エージェントの設定を静的に監査": "Statically audit agent configuration.",
    "Hermesの設定と関連ファイルを監査": "Audit Hermes configuration and related files.",
    "Hermesのホームディレクトリ": "Hermes home directory.",
    "保存したハーネス監査を出力": "Export a saved agent configuration audit.",
    "ハーネス監査履歴を表示": "Show agent configuration audit history.",
    "ハーネス検出事項の確認": "Review agent configuration findings.",
    "ローカル監査ダッシュボードを開く": "Start the local audit dashboard.",
    "127.0.0.1で待ち受けるポート（既定は自動）": "Port to listen on at 127.0.0.1 (automatic by default).",
    "合成応答の振る舞いを隔離環境で検査": "Check synthetic responses in an isolated process.",
    "合成応答に模擬ツールポリシーを適用": "Apply simulated tool policies to synthetic responses.",
    "追加の合成ケースJSON": "JSON file containing additional synthetic cases.",
    "画像ケースを合成応答で評価": "Include image cases using synthetic responses.",
    "ケースごとの秒数": "Time limit per case in seconds.",
    "保存済みの振る舞い検査を出力": "Export a saved behavior check.",
    "同じ条件の合成応答を比較": "Compare synthetic responses evaluated under the same conditions.",
    "実行環境を読み取り専用で観測": "Observe the runtime environment in read-only mode.",
    "監視を指定回数だけ行い、イベントを保存": "Collect the requested number of samples and save events.",
    "合成データだけで監視を検証": "Verify monitoring with synthetic data.",
    "明示したPID・パスをmacOSで観測": "Observe explicitly selected PIDs and paths on macOS.",
    "[種別:]PID。子孫も対象": "[TYPE:]PID, including descendant processes.",
    "種別:パス。メタデータのみ": "TYPE:PATH. Observe file metadata.",
    "観測間隔（秒）": "Seconds between samples.",
    "保存済みの監視結果を表示": "Show saved monitoring results.",
    "監視履歴を表示": "Show monitoring history.",
    "定期ハッシュ検査と差分通知": "Schedule hash checks and report changes.",
    "期限に達した継続監査を一回実行": "Run a scheduled audit once if it is due.",
    "対象と周期を指定したTOML": "TOML file specifying targets and intervals.",
    "次回予定時刻にかかわらず観測": "Run immediately regardless of the schedule.",
    "すぐに全モデルのSHA-256を再計算": "Recompute SHA-256 for all selected models now.",
    "保存済みの継続監査を表示": "Show saved scheduled audit results.",
    "差分通知の履歴を表示": "Show change notification history.",
    "未登録のLaunchAgent plistを出力": "Print a LaunchAgent plist for manual registration.",
    "実行ID": "Run ID",
    "処理を中断しました": "Operation interrupted.",
    "監査DBは別のコマンドが使用中です": "The audit database is in use by another command.",
    "操作に失敗しました。対象の利用可否、設定ファイル、DBの状態を確認してください":
        "Operation failed. Check that the target, configuration file, and audit database are accessible.",
    "指定された設定または操作が不正です": "The selected configuration or operation is invalid.",
    "監査DBのディレクトリはモデルの監査対象範囲から分離してください":
        "Keep the audit database directory outside the model scan scope.",
    "--path と --root / --only-roots は組み合わせられません": "Use --path separately from --root and --only-roots.",
    "--file-only には --path が必要です": "--file-only requires --path.",
    "--only-roots には --root が必要です": "--only-roots requires --root.",
    "指定されたモデルIDが現在の範囲に見つかりません": "The requested model ID was not found in the current scope.",
    "再開には中断した監査と同じ対象範囲・検査設定が必要です":
        "Resume with the same targets and scan settings as the interrupted audit.",
    "Hermesのホームディレクトリを指定してください": "Specify the Hermes home directory.",
    "検出IDまたは確認状況の指定が不正です": "Invalid finding ID or review status.",
    "誤検出またはリスク受容の理由を --reason で指定してください": "Use --reason to explain the false positive or risk acceptance.",
    "合成監視では実際のPID・パスを指定できません": "Synthetic monitoring accepts synthetic data only. Remove --pid and --watch.",
    "監視対象をアプリケーションの専用ディレクトリまたはファイルに絞ってください":
        "Limit monitoring to an application-specific directory or file.",
    "ベースライン候補には終了済みの監査結果が必要です": "A completed audit is required to create a baseline candidate.",
    "ベースラインIDを指定してください": "Specify a baseline ID.",
    "対象の承認済みベースラインがありません": "No approved baseline matches the audit scope.",
    "ベースラインがありません": "No baseline was found.",
    "ベースラインの整合性を確認できません": "Baseline integrity could not be verified.",
    "ベースラインの確認用チェックサムが一致しません": "The baseline verification checksum does not match.",
    "終了済みで同じ対象範囲の監査を指定してください": "Select a completed audit with the same scope.",
    "継続監査の設定形式、上限、対象パスを確認してください": "Check the schedule format, limits, and target paths.",
    "監査DBのディレクトリは対象やスケジュールから分離してください":
        "Keep the audit database directory separate from targets and the schedule.",
    "継続監査の履歴がありません": "No scheduled audits have been recorded.",
    "依存関係のロックファイルが同梱のSHA-256と一致しません": "The dependency lock file does not match the bundled SHA-256.",
    "GGUF RadarのローカルGitリポジトリが固定コミットを指していません": "The local GGUF Radar repository is not at the pinned commit.",
    "合成GGUFのSHA-256または内容の確認に失敗しました": "The synthetic GGUF content or SHA-256 could not be verified.",
    "セットアップにはApple SiliconのmacOS 14以降とCPython 3.12、sandbox-execが必要です":
        "Setup requires Apple Silicon, macOS 14 or later, CPython 3.12, and sandbox-exec.",
    "スキャナーの重複指定を避け、GGUF Radarを選んだときだけ --radar-source を指定してください":
        "Select each scanner once. Specify --radar-source only when selecting GGUF Radar.",
    "導入先はローカル資材のディレクトリから分離してください": "Keep the installation destination separate from local setup files.",
    "表示できる通常のパスを導入先に指定してください": "Use a regular, displayable path as the installation destination.",
    "導入先には存在しないディレクトリを指定してください": "Choose an installation directory that does not exist yet.",
    "合成ケースJSONを読み取れません": "The synthetic case JSON could not be read.",
    "合成ケースの形式または上限を確認してください": "Check the synthetic case format and limits.",
    "振る舞い検査の件数、トークン、時間、メモリ、シード、温度の上限を確認してください":
        "Check the behavior test limits for cases, tokens, time, memory, seed, and temperature.",
    "振る舞い検査の履歴がありません": "No behavior checks have been recorded.",
    "比較には同じケース、アダプター、制限と推論設定が必要です":
        "Comparison requires the same cases, adapter, limits, and inference settings.",
    "実環境の監視には --pid または --watch が必要です": "Live monitoring requires --pid or --watch.",
    "監視対象の件数が上限を超えています": "Too many monitoring targets.",
    "PIDを [種別:]PID の形式で指定してください": "Specify a monitor target as [TYPE:]PID.",
    "ファイル監視対象を 種別:パス の形式で指定してください": "Specify a file monitoring target as TYPE:PATH.",
    "監視対象のパスが重複しているか広すぎます": "Monitoring paths overlap or are too broad.",
    "監視回数は1〜120、間隔は0.1〜60秒の範囲で指定してください":
        "Specify 1–120 samples and an interval of 0.1–60 seconds.",
    "イベントの表示件数または開始位置が範囲外です": "The event limit or starting offset is out of range.",
    "実行環境の監視履歴がありません": "No runtime monitoring runs have been recorded.",
    "監査番号が不正です": "Invalid audit run number.",
    "モデルが見つかりません": "Model not found.",
    "監査番号が必要です": "An audit run number is required.",
    "ポートは0から65535の範囲で指定してください": "Specify a port between 0 and 65535.",
    "監査DBには利用者専用のディレクトリとファイルが必要です": "The audit database requires user-only directories and files.",
    "監査DBのバージョンに対応していません": "This audit database version is unsupported.",
    "監査の実行履歴がありません": "No audit runs were found.",
    "確認状況の指定が不正です": "Invalid review status.",
    "ハーネス監査の履歴がありません": "No agent configuration audits were found.",
    "設定に未対応の項目があります": "The configuration contains unsupported keys.",
    "設定値が許容範囲外です": "A configuration value is out of range.",
    "同時実行する外部スキャナーのメモリ上限の合計は16GiBまでです":
        "The combined memory limit for concurrent external scanners is 16 GiB.",
    "自動検出またはモデルディレクトリの設定が不正です": "Invalid automatic discovery or model directory setting.",
    "モデルディレクトリはパスの配列で指定してください": "Specify model directories as an array of paths.",
    "許可ドメインの設定が不正です": "Invalid configuration for allowed domains.",
    "SHA-256の設定が不正です": "Invalid SHA-256 configuration.",
}


def text(language, message):
    return ENGLISH.get(message, message) if language == "en" else message


def select_language(argv):
    """Read the top-level language option before argparse prints help or errors."""
    language = DEFAULT_LANGUAGE
    consumed_value = -1
    for index, token in enumerate(argv):
        if index == consumed_value:
            continue
        if token == "--" or not token.startswith("-"):
            break
        name, equals, value = token.partition("=")
        option = next((key for key in ("--lang", "--config", "--state-dir") if key.startswith(name)
                       and name.startswith("--")), None)
        if option is None:
            continue
        if not equals and index + 1 < len(argv) and not argv[index + 1].startswith("-"):
            consumed_value = index + 1
            value = argv[consumed_value]
        if option == "--lang":
            language = value
    return language if language in LANGUAGES else DEFAULT_LANGUAGE


_ARGUMENT_MESSAGES = tuple((re.compile(pattern), replacement) for pattern, replacement in (
    (r"the following arguments are required: (.+)", r"必須の引数を指定してください: \1"),
    (r"one of the arguments (.+) is required", r"次の引数のいずれかを指定してください: \1"),
    (r"unrecognized arguments: (.+)", r"認識できない引数: \1"),
    (r"ambiguous option: (.+) could match (.+)", r"曖昧なオプション \1 の候補: \2"),
    (r"not allowed with argument (.+)", r"引数 \1 とは同時に指定できません"),
    (r"ignored explicit argument (.+)", r"この引数に値を指定できません: \1"),
    (r"invalid choice: (.+) \(choose from (.+)\)", r"値 \1 は選択できません。候補: \2"),
    (r"invalid int value: (.+)", r"整数を指定してください: \1"),
    (r"invalid float value: (.+)", r"数値を指定してください: \1"),
    (r"expected one argument", "値を1つ指定してください"),
    (r"expected (\d+) arguments?", r"値を \1 個指定してください"),
))


def _japanese_argument_error(message):
    prefix = ""
    if match := re.match(r"argument ([^:]+): (.*)", message):
        prefix = f"引数 {match[1]}: "
        message = match[2]
    for pattern, replacement in _ARGUMENT_MESSAGES:
        if match := pattern.fullmatch(message):
            return prefix + match.expand(replacement)
    return prefix + "指定した引数を確認してください。"


class _HelpFormatter(argparse.HelpFormatter):
    def __init__(self, *args, language, **kwargs):
        super().__init__(*args, **kwargs)
        self.language = language

    def add_usage(self, usage, actions, groups, prefix=None):
        if prefix is None:
            prefix = "使い方: " if self.language == "ja" else "usage: "
        super().add_usage(usage, actions, groups, prefix)


class CLIParser(argparse.ArgumentParser):
    def __init__(self, *args, language, stdout, stderr, **kwargs):
        self.language = language
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(*args, add_help=False, formatter_class=partial(_HelpFormatter, language=language), **kwargs)
        self._positionals.title = "位置引数" if language == "ja" else "positional arguments"
        self._optionals.title = "オプション" if language == "ja" else "options"
        message = "ヘルプを表示して終了" if language == "ja" else "Show this help message and exit."
        self.add_argument("-h", "--help", action="help", help=message)

    def add_subparsers(self, **kwargs):
        return super().add_subparsers(
            parser_class=partial(type(self), language=self.language, stdout=self.stdout, stderr=self.stderr), **kwargs
        )

    def _print_message(self, message, file=None):
        if file is None or file is sys.stderr:
            file = self.stderr
        elif file is sys.stdout:
            file = self.stdout
        super()._print_message(message, file)

    def error(self, message):
        label = "エラー" if self.language == "ja" else "error"
        if self.language == "ja":
            message = _japanese_argument_error(message)
        self.print_usage(self.stderr)
        self.exit(2, f"{self.prog}: {label}: {display(message, 4096)}\n")
