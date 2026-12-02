"""Local model and harness audit command-line interface."""

import os
import platform
import plistlib
import re
import resource
import shutil
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from pathlib import Path
from time import monotonic
from xml.parsers.expat import ExpatError

from . import __version__
from . import behavior, continuous, harness, monitor
from .audit import HashPool, inspect, probe
from .cli_text import CLIParser, LANGUAGES, select_language, text
from .discovery import Discovery, Root, allowed_root, discover, roots_for
from .gguf_radar import RadarScanner
from .localfs import path_of, read_small
from .modelaudit import SANDBOX, ExternalScanner
from .policy import MODELAUDIT_VERSION, REVIEWS, RULE_VERSION, UserError, canonical, display, load
from .reports import write_report
from .snapshot import approve_baseline, create_baseline, diff, exit_code, get_baseline, view
from .storage import open_store

STATE_DEFAULT = "~/.local/state/llm-security-audit"


def _parser(language, out, err):
    def t(message):
        return text(language, message)

    def command(group, name, message):
        label = t(message)
        return group.add_parser(name, help=label, description=label)

    parser = CLIParser(prog="llm-audit", description=t("ローカルモデルの静的監査"),
                       language=language, stdout=out, stderr=err)
    parser.add_argument("--lang", choices=LANGUAGES, default=language, help=t("ヘルプとエラーの表示言語。サブコマンドの前に指定（既定: ja）"))
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--config", help=t("利用者が管理するTOML"))
    parser.add_argument("--state-dir", default=STATE_DEFAULT, help=t("監査DBの専用ディレクトリ (0700)"))
    commands = parser.add_subparsers(dest="command", required=True)
    command(commands, "doctor", "実行環境とモデルの候補パスを確認")
    setup = command(commands, "setup-scanners", "選択した外部スキャナーをローカル資材から準備・検証")
    setup.add_argument("--engine", action="append", required=True, choices=("modelaudit", "gguf-radar"),
                       help=t("導入するスキャナー。両方を導入する場合は繰り返し指定"))
    setup.add_argument("--wheelhouse", action="append", required=True, help=t("取得済みwheelのディレクトリ"))
    setup.add_argument("--radar-source", help=t("事前に確認した固定コミットを指すローカルGitリポジトリ"))
    setup.add_argument("--dest", required=True, help=t("新規の導入先。親ディレクトリは作成済みであること"))
    discovery = command(commands, "discover", "モデルを検出し、インベントリに登録")
    discovery.add_argument("--root", action="append", default=[], help=t("追加の監査対象ディレクトリ"))
    discovery.add_argument("--only-roots", action="store_true", help=t("--root のみを対象にする"))
    inventory = command(commands, "inventory", "インベントリを表示")
    inventory.add_argument("--run", type=int)
    scan = command(commands, "scan", "モデルを静的に監査")
    target = scan.add_mutually_exclusive_group(required=True)
    target.add_argument("--all", action="store_true")
    target.add_argument("--model", help=t("inventory に表示されるモデルID"))
    target.add_argument("--path", help=t("モデルファイルまたはディレクトリ"))
    scan.add_argument("--file-only", action="store_true", help=t("--path で指定した通常ファイル1件だけを監査"))
    scan.add_argument("--root", action="append", default=[], help=t("追加の監査対象ディレクトリ"))
    scan.add_argument("--only-roots", action="store_true")
    scan.add_argument("--full-hash", action="store_true", help=t("SHA-256を毎回再計算"))
    scan.add_argument("--resume", type=int, metavar="RUN_ID", help=t("中断した監査の完了項目を再利用"))
    scan.add_argument("--progress", action="store_true", help=t("SHA-256の進捗を標準エラーへ表示"))
    findings = command(commands, "findings", "検出事項の一覧と確認状況の更新")
    findings.add_argument("--run", type=int)
    findings.add_argument("--reason", help=t("誤検出・リスク受容の理由"))
    findings.add_argument("--review", nargs=2, metavar=("FINDING_ID", "STATUS"))
    report = command(commands, "report", "標準出力へ監査レポートを出力")
    report.add_argument("--run", type=int)
    report.add_argument("--format", choices=("json", "html", "csv"), default="json")
    baseline = command(commands, "baseline", "ベースライン候補を確認、承認、比較")
    actions = baseline.add_subparsers(dest="action", required=True)
    command(actions, "list", "ベースラインを一覧表示")
    create = command(actions, "create", "監査結果からベースライン候補を作成")
    create.add_argument("--run", type=int)
    show = command(actions, "show", "指定したベースラインを表示")
    show.add_argument("id", type=int)
    approve = command(actions, "approve", "確認したチェックサムでベースラインを承認")
    approve.add_argument("id", type=int)
    approve.add_argument("--checksum", required=True, help=t("baseline show のチェックサム"))
    difference = command(actions, "diff", "監査結果をベースラインと比較")
    difference.add_argument("--baseline", type=int)
    difference.add_argument("--run", type=int)
    adapters = command(commands, "harness", "エージェントの設定を静的に監査")
    harness_actions = adapters.add_subparsers(dest="action", required=True)
    harness_scan = command(harness_actions, "scan", "Hermesの設定と関連ファイルを監査")
    harness_scan.add_argument("--home", help=t("Hermesのホームディレクトリ"))
    harness_scan.add_argument("--adapter", choices=harness.ADAPTERS, default="hermes")
    harness_report = command(harness_actions, "report", "保存したハーネス監査を出力")
    harness_report.add_argument("--run", type=int)
    command(harness_actions, "history", "ハーネス監査履歴を表示")
    harness_findings = command(harness_actions, "findings", "ハーネス検出事項の確認")
    harness_findings.add_argument("--run", type=int)
    harness_findings.add_argument("--review", nargs=2, metavar=("FINDING_ID", "STATUS"))
    harness_findings.add_argument("--reason")
    dashboard = command(commands, "dashboard", "ローカル監査ダッシュボードを開く")
    dashboard.add_argument("--port", type=int, default=0, help=t("127.0.0.1で待ち受けるポート（既定は自動）"))
    evaluations = command(commands, "behavior", "合成応答の振る舞いを隔離環境で検査")
    behavior_actions = evaluations.add_subparsers(dest="action", required=True)
    behavior_test = command(behavior_actions, "test", "合成応答に模擬ツールポリシーを適用")
    behavior_test.add_argument("--adapter", choices=behavior.ADAPTERS, default="ollama")
    behavior_test.add_argument("--fixture-set", choices=("control", "probe"), default="probe")
    behavior_test.add_argument("--cases", help=t("追加の合成ケースJSON"))
    behavior_test.add_argument("--vision", action="store_true", help=t("画像ケースを合成応答で評価"))
    behavior_test.add_argument("--max-cases", type=int, default=behavior.MAX_CASES)
    behavior_test.add_argument("--max-output-tokens", type=int, default=256)
    behavior_test.add_argument("--timeout", type=int, default=8, help=t("ケースごとの秒数"))
    behavior_test.add_argument("--memory-mib", type=int, default=512)
    behavior_test.add_argument("--seed", type=int, default=17)
    behavior_test.add_argument("--temperature", type=float, default=0.0)
    behavior_report = command(behavior_actions, "report", "保存済みの振る舞い検査を出力")
    behavior_report.add_argument("--run", type=int)
    behavior_compare = command(behavior_actions, "compare", "同じ条件の合成応答を比較")
    behavior_compare.add_argument("left", type=int)
    behavior_compare.add_argument("right", type=int)
    monitors = command(commands, "monitor", "実行環境を読み取り専用で観測")
    monitor_actions = monitors.add_subparsers(dest="action", required=True)
    monitor_run = command(monitor_actions, "run", "監視を指定回数だけ行い、イベントを保存")
    source = monitor_run.add_mutually_exclusive_group(required=True)
    source.add_argument("--synthetic", action="store_true", help=t("合成データだけで監視を検証"))
    source.add_argument("--live", action="store_true", help=t("明示したPID・パスをmacOSで観測"))
    monitor_run.add_argument("--pid", action="append", default=[], help=t("[種別:]PID。子孫も対象"))
    monitor_run.add_argument("--watch", action="append", default=[], help=t("種別:パス。メタデータのみ"))
    monitor_run.add_argument("--samples", type=int, default=3)
    monitor_run.add_argument("--interval", type=float, default=2.0, help=t("観測間隔（秒）"))
    monitor_report = command(monitor_actions, "report", "保存済みの監視結果を表示")
    monitor_report.add_argument("--run", type=int)
    monitor_report.add_argument("--limit", type=int, default=200)
    monitor_report.add_argument("--offset", type=int, default=0)
    command(monitor_actions, "history", "監視履歴を表示")
    schedules = command(commands, "continuous", "定期ハッシュ検査と差分通知")
    schedule_actions = schedules.add_subparsers(dest="action", required=True)
    continuous_run = command(schedule_actions, "run", "期限に達した継続監査を一回実行")
    continuous_run.add_argument("--schedule", required=True, help=t("対象と周期を指定したTOML"))
    continuous_run.add_argument("--force", action="store_true", help=t("次回予定時刻にかかわらず観測"))
    continuous_run.add_argument("--full-hash", action="store_true", help=t("すぐに全モデルのSHA-256を再計算"))
    continuous_report = command(schedule_actions, "report", "保存済みの継続監査を表示")
    continuous_report.add_argument("--run", type=int)
    command(schedule_actions, "notifications", "差分通知の履歴を表示")
    launch_agent = command(schedule_actions, "launch-agent", "未登録のLaunchAgent plistを出力")
    launch_agent.add_argument("--schedule", required=True)
    return parser


def _json(value, out):
    write_report(value, "json", out)


def _bundle_version(bundle, directories):
    if bundle is None:
        return "unknown"
    for folder in directories:
        plist = path_of(folder / (bundle + ".app") / "Contents/Info.plist")
        try:
            contents = plistlib.loads(read_small(plist, 256 * 1024))
            value = contents.get("CFBundleShortVersionString") if isinstance(contents, dict) else None
            if isinstance(value, str) and re.fullmatch(r"[0-9][0-9.A-Za-z+-]{0,79}", value):
                return value
        except (OSError, ValueError, RecursionError, OverflowError, ExpatError):
            continue
    return "unknown"


def _doctor(policy, out):
    home = Path.home()
    apps = {}
    versions = {}
    app_directories = (Path("/Applications"), home / "Applications")
    for name, command, bundle in (
        ("ollama", "ollama", "Ollama"), ("lmstudio", "lms", "LM Studio"),
        ("llamacpp", "llama-cli", None), ("hermes", "hermes", "Hermes"),
    ):
        apps[name] = bool(shutil.which(command) or (bundle and any(
            (parent / (bundle + ".app")).is_dir() for parent in app_directories
        )))
        versions[name] = _bundle_version(bundle, app_directories)
    _json({
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version, "os": sys.platform,
        "machine": platform.machine(), "applications": apps, "bundle_versions": versions,
        "roots": [{"application": root.app, "path": display(str(root.path))} for root in roots_for(policy, [])],
        "modelaudit": {"required_version": MODELAUDIT_VERSION, "configured": policy.scanner_python is not None,
                       "sandbox_executable_present": SANDBOX.is_file(), "isolation_probe": "runs_before_scan"},
        "gguf_radar": {"required_version": RadarScanner.version, "required_commit": RadarScanner.commit,
                       "configured": policy.radar_python is not None},
        "network": "offline",
    }, out)
    return 0


def _protect_state(state, roots):
    # Both readers and the database traversal independently reject symbolic links.
    if not state.name or any(
        state.is_relative_to(root.path) or root.path.is_relative_to(state) for root in roots
    ):
        raise UserError("監査DBのディレクトリはモデルの監査対象範囲から分離してください")


def _source(args, policy) -> list[Root]:
    if args.command == "scan":
        if args.path is not None:
            if args.root or args.only_roots:
                raise UserError("--path と --root / --only-roots は組み合わせられません")
            return [Root("custom", path_of(args.path), True, file_only=args.file_only)]
        if args.file_only:
            raise UserError("--file-only には --path が必要です")
    if args.only_roots and not args.root:
        raise UserError("--only-roots には --root が必要です")
    return roots_for(policy, args.root, args.only_roots)


def _progress(artifact, enabled, err, stop):
    last = 0.0
    label = display(artifact.logical.name, 100)

    def progress(done, total):
        nonlocal last
        if stop.is_set():
            raise InterruptedError
        clock = monotonic()
        if enabled and (done == total or clock - last >= 1):
            print(f"SHA-256 {done}/{total} bytes  {label}", file=err, flush=True)
            last = clock
    return progress


def _execute(store, state, args, policy, discovery: Discovery, out, err):
    register_only = args.command == "discover"
    mode = "discover" if register_only else "model" if args.model else "path" if args.path else "all"
    if mode == "model":
        discovery.models = [m for m in discovery.models if store.id("model", m.app, m.key) == args.model]
        if not discovery.models:
            raise UserError("指定されたモデルIDが現在の範囲に見つかりません")
    root_rows = [{"application": root.app, "path": display(str(root.path))} for root in discovery.roots]
    issues = [{"application": app, "path": display(str(path)), "reason": reason}
              for app, path, reason in sorted(discovery.issues)]
    scope = store.id("scope", mode, getattr(args, "model", None) or "",
                     canonical([[r.app, str(r.path), "file_only"] if r.file_only else [r.app, str(r.path)]
                                for r in discovery.roots]))
    forbidden = [r.path for r in discovery.roots] + [state]
    scanner = None if register_only else ExternalScanner(policy, state, forbidden)
    radar = RadarScanner(policy, state, forbidden) if not register_only and policy.radar_python else None
    policy_id = store.id("policy", RULE_VERSION, MODELAUDIT_VERSION,
                         canonical({
                             "metadata_bytes": policy.metadata_bytes, "text_bytes": policy.text_bytes,
                             "allowed_domains": list(policy.allowed_domains), "scanner_seconds": policy.scanner_seconds,
                             "scanner_bytes": policy.scanner_bytes, "scanner_memory_mib": policy.scanner_memory_mib,
                             "scanner": scanner.cache_key if scanner else "",
                             "gguf_radar": radar.cache_key if radar else "",
                         }))
    previous = None
    if not register_only and args.resume is not None:
        previous = store.run(args.resume)
        if previous["state"] not in {"RUNNING", "INTERRUPTED", "FAILED"} or (
            previous["scope"] != scope or previous["policy"] != policy_id
        ):
            raise UserError("再開には中断した監査と同じ対象範囲・検査設定が必要です")
    started = monotonic()
    usage = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    run_id = store.start(mode, scope, root_rows, issues, policy_id)
    print(f"{text(args.lang, '実行ID')} {run_id}", file=err, flush=True)
    state_name = "FAILED"
    try:
        todo = store.register(run_id, discovery.models)
        if register_only:
            for analysis_id, (file_id, artifact) in todo.items():
                data = store.inventory_match(probe(artifact), run_id, analysis_id)
                store.record(run_id, analysis_id, file_id, data, False)
        else:
            _scan_files(store, run_id, todo, policy, policy_id, args, scanner, previous, err, radar)
        state_name = "FINISHED"
    except KeyboardInterrupt:
        state_name = "INTERRUPTED"
    finally:
        end_usage = resource.getrusage(resource.RUSAGE_SELF)
        end_children = resource.getrusage(resource.RUSAGE_CHILDREN)
        store.finish(run_id, state_name, {
            "elapsed_seconds": round(monotonic() - started, 3),
            "cpu_seconds": round(end_usage.ru_utime + end_usage.ru_stime - usage.ru_utime - usage.ru_stime
                                 + end_children.ru_utime + end_children.ru_stime
                                 - children.ru_utime - children.ru_stime, 3),
            "process_peak_rss_bytes": end_usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
            "resumed_from": previous["id"] if previous else None,
            "full_hash": getattr(args, "full_hash", False),
        })
    payload = view(store, store.run(run_id))
    if state_name == "FINISHED" and not register_only:
        payload["baseline_candidate_id"] = create_baseline(store, payload, only_first=True)
    if register_only:
        _json(payload, out)
        return 3 if issues or not todo or any(m["status"] == "ERROR" for m in payload["models"]) else 0
    _json({"run": payload["run"], "counts": payload["counts"], "findings": len(payload["findings"]),
           "baseline_candidate_id": payload.get("baseline_candidate_id")}, out)
    return exit_code(payload)


def _scan_files(store, run_id, todo, policy, policy_id, args, scanner, previous, err, radar):
    pending = iter(todo.items())
    stop = Event()
    scanner.stop = stop
    if radar:
        radar.stop = stop
    hashes = HashPool()

    def task(analysis_id, artifact):
        may_resume = previous and (not args.full_hash or previous["metrics"].get("full_hash"))
        resumed = store.saved_inspection(previous["id"], analysis_id) if may_resume else None
        cached = resumed or store.cached(run_id, analysis_id, policy_id)
        return (artifact, policy, scanner, store.key, cached, args.full_hash and not resumed,
                _progress(artifact, args.progress or err.isatty(), err, stop), hashes, radar)

    def save(analysis_id, file_id, artifact, data):
        data["operator_reference"] = policy.expected_sha256.get(str(artifact.path))
        store.record(run_id, analysis_id, file_id, data, True)

    if policy.jobs == 1:
        for analysis_id, (file_id, artifact) in pending:
            save(analysis_id, file_id, artifact, inspect(*task(analysis_id, artifact)))
        return

    with ThreadPoolExecutor(max_workers=policy.jobs) as workers:
        try:
            while True:
                batch = []
                for _ in range(policy.jobs):
                    entry = next(pending, None)
                    if entry is None:
                        break
                    analysis_id, (file_id, artifact) = entry
                    future = workers.submit(inspect, *task(analysis_id, artifact))
                    batch.append((analysis_id, file_id, artifact, future))
                if not batch:
                    return
                for analysis_id, file_id, artifact, future in batch:
                    save(analysis_id, file_id, artifact, future.result())
        finally:
            stop.set()


def _baseline(store, args, out):
    if args.action == "list":
        _json([dict(row) for row in store.conn.execute(
            "SELECT id,run_id,scope,checksum,created,approved FROM baselines ORDER BY id"
        )], out)
    elif args.action == "approve":
        _json(approve_baseline(store, args.id, args.checksum), out)
    elif args.action == "create":
        baseline_id = create_baseline(store, view(store, store.run(args.run)))
        _json(get_baseline(store, baseline_id)[0], out)
    elif args.action == "show":
        info, items = get_baseline(store, args.id)
        _json({"baseline": info, "counts": view(store, store.run(info["run_id"]))["counts"], "items": items}, out)
    else:
        run = store.run(args.run)
        comparison = diff(store, view(store, run), args.baseline)
        _json(comparison, out)
        if not comparison["discovery_complete"]:
            return 3
        return int(any(comparison[key] for key in ("added", "removed", "updated")))
    return 0


def _harness(args, state, policy, out):
    if args.action == "scan":
        home = path_of(args.home or os.environ.get("HERMES_HOME") or Path.home() / ".hermes")
        if not allowed_root(home):
            raise UserError("Hermesのホームディレクトリを指定してください")
        _protect_state(state, [Root("hermes", home, True)])
    with open_store(state) as store:
        if args.action == "scan":
            payload = harness.run_scan(store, home, policy, args.adapter)
            _json(payload, out)
            return {"ERROR": 2, "INCOMPLETE": 3, "NOT_SCANNED": 3, "FINDINGS": 1, "NO_FINDINGS": 0}[payload["status"]]
        if args.action == "history":
            _json(harness.history(store), out)
            return 0
        payload = harness.load_run(store, args.run)
        if args.action == "report":
            _json(payload, out)
        else:
            items = [item for profile in payload["profiles"] for item in profile["findings"]]
            if args.review:
                ident, status = args.review
                _review(store, items, ident, status, args.reason)
                _json({"id": ident, "review_status": status}, out)
            else:
                _json(items, out)
    return 0


def _review(store, items, ident, status, reason):
    if status not in REVIEWS or not any(f["id"] == ident for f in items):
        raise UserError("検出IDまたは確認状況の指定が不正です")
    if status in {"FALSE_POSITIVE", "ACCEPTED_RISK"} and not (reason or "").strip():
        raise UserError("誤検出またはリスク受容の理由を --reason で指定してください")
    store.review(ident, status, display(reason or "", 280))


def _behavior(args, state, out):
    if args.action == "test":
        bounds = behavior.limits(args.max_cases, args.max_output_tokens, args.timeout, args.memory_mib,
                                 args.seed, args.temperature)
        source = path_of(args.cases) if args.cases else None
        if source is not None:
            _protect_state(state, [Root("synthetic", source, True)])
        cases = behavior.load_cases(source, args.adapter, args.fixture_set)
    with open_store(state) as store:
        if args.action == "test":
            payload = behavior.run_suite(store, state, cases, args.adapter,
                                         "custom" if source else args.fixture_set, bounds, args.vision)
            _json(payload, out)
            return {"NO_FINDINGS": 0, "FINDINGS": 1, "ERROR": 2, "INCOMPLETE": 3, "NOT_SCANNED": 3}[payload["status"]]
        if args.action == "report":
            _json(behavior.load_run(store, args.run), out)
        else:
            _json(behavior.compare(behavior.load_run(store, args.left), behavior.load_run(store, args.right)), out)
    return 0


def _monitor(args, state, out):
    if args.action != "run":
        with open_store(state) as store:
            payload = monitor.history(store) if args.action == "history" else (
                monitor.report(store, args.run, args.limit, args.offset))
            _json(payload, out)
        return 0
    if args.synthetic:
        if args.pid or args.watch:
            raise UserError("合成監視では実際のPID・パスを指定できません")
        roots, watches = {}, []
    else:
        roots, watches = monitor.live_scope(args.pid, args.watch)
        if any(not allowed_root(path) for _, path in watches):
            raise UserError("監視対象をアプリケーションの専用ディレクトリまたはファイルに絞ってください")
        _protect_state(state, [Root("monitor", path, True) for _, path in watches])
    payload = monitor.run(state, "synthetic" if args.synthetic else "live", roots, watches, args.samples, args.interval)
    _json(payload, out)
    return {"COMPLETE": 0, "INCOMPLETE": 3, "ERROR": 2, "INTERRUPTED": 130}[payload["status"]]


def _continuous(args, state, policy, out):
    if args.action in {"run", "launch-agent"}:
        plan = continuous.load_schedule(path_of(args.schedule))
        continuous.protect_state(plan, state)
        config = path_of(args.config) if args.config else None
        if args.action == "launch-agent":
            out.write(continuous.launch_agent(state, plan, config))
            return 0
        payload = continuous.run(state, plan, policy, force=args.force, full_hash=args.full_hash, config=config)
        _json(payload, out)
        return 3 if payload["status"] == "INCOMPLETE" else int(bool(payload.get("changes")))
    with open_store(state) as store:
        payload = continuous.notifications(store) if args.action == "notifications" else continuous.report(store, args.run)
        _json(payload, out)
    return 0


def main(argv=None, *, stdout=None, stderr=None) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    argv = list(sys.argv[1:] if argv is None else argv)
    language = select_language(argv)
    args = _parser(language, out, err).parse_args(argv)
    language = args.lang
    try:
        if args.command == "setup-scanners":
            from .scanner_setup import setup
            _json(setup(args.engine, args.wheelhouse, args.dest, args.radar_source), out)
            return 0
        policy = load(args.config)
        if args.command == "doctor":
            return _doctor(policy, out)
        state = path_of(args.state_dir)
        if args.command == "harness":
            return _harness(args, state, policy, out)
        if args.command == "behavior":
            return _behavior(args, state, out)
        if args.command == "monitor":
            return _monitor(args, state, out)
        if args.command == "continuous":
            return _continuous(args, state, policy, out)
        if args.command == "dashboard":
            from .dashboard import serve
            return serve(state, policy, args.port, out)
        scanning = args.command in {"discover", "scan"}
        roots = _source(args, policy) if scanning else []
        _protect_state(state, roots)
        with open_store(state) as store:
            if scanning:
                return _execute(store, state, args, policy, discover(roots, policy), out, err)
            if args.command == "baseline":
                return _baseline(store, args, out)
            payload = view(store, store.run(args.run, kind="any" if args.command == "inventory" else "audit"))
            if args.command == "inventory":
                _json(payload, out)
            elif args.command == "report":
                write_report(payload, args.format, out)
            elif args.review:
                finding_id, status = args.review
                _review(store, payload["findings"], finding_id, status, args.reason)
                _json({"id": finding_id, "review_status": status}, out)
            else:
                _json(payload["findings"], out)
        return 0
    except BrokenPipeError:
        return 2
    except KeyboardInterrupt:
        print(text(language, "処理を中断しました"), file=err)
        return 130
    except BlockingIOError:
        print(text(language, "監査DBは別のコマンドが使用中です"), file=err)
    except (OSError, sqlite3.Error, RecursionError, KeyError, UnicodeError, OverflowError):
        print(text(language, "操作に失敗しました。対象の利用可否、設定ファイル、DBの状態を確認してください"), file=err)
    except UserError as error:
        message = error.english if language == "en" and error.english else text(language, str(error))
        print(message, file=err)
    except ValueError:
        print(text(language, "指定された設定または操作が不正です"), file=err)
    return 2
