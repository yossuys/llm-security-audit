"""Bounded, offline projections of local agent harness settings."""

import ast
import hashlib
import ipaddress
import json
import os
import re
import stat
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit

from .discovery import excluded_file
from .formats import unique_object
from .inspection import Inspector
from .localfs import LimitError, check_time, directory, read_file, verify_file
from .policy import UserError, canonical, display, finding
from .storage import now

VERSION = "1.0.0"
HERMES_VERSION = "0.23.5"
PROFILES = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")
TOOL_GROUPS = {
    "file": ("read_file", "search_files", "write_file", "patch"),
    "terminal": ("terminal", "process_manage"),
    "code_execution": ("execute_code",),
    "web": ("web_search", "web_extract"),
    "search": ("web_search",),
    "browser": ("browser_exec", "browser_cdp", "browser_dialog", "browser_vault"),
    "x_search": ("x_search",),
    "homeassistant": ("ha_list_entities", "ha_get_state", "ha_list_services", "ha_call_service"),
    "computer_use": ("computer_use",),
    "skills": ("skills_list", "skill_view", "skill_manage"),
    "memory": ("memory",),
    "session_search": ("session_search",),
    "vision": ("vision_analyze",),
    "image_gen": ("image_generate",),
    "tts": ("text_to_speech",),
    "connections": ("manage_connections",),
    "delegation": ("delegate_task",),
    "cronjob": ("cronjob_manage",),
    "todo": ("todo_list",),
    "clarify": ("clarify",),
}
FILE_GROUPS = {"file", "skills", "memory"}
RUN_GROUPS = {"terminal", "code_execution"}
NET_GROUPS = {"web", "search", "browser", "x_search", "homeassistant", "connections", "vision", "image_gen", "tts"}
CONDITIONAL_GROUPS = NET_GROUPS | {"computer_use", "cronjob", "delegation"}
CLI_CORE = tuple(g for g in TOOL_GROUPS if g not in {"search", "x_search", "homeassistant"})
CHAT_BUNDLES = {
    "telegram", "discord", "slack", "whatsapp", "signal", "google_chat", "teams", "qqbot", "yuanbao",
    "weixin", "feishu", "matrix", "email", "mattermost", "dingtalk", "wecom", "sms", "bluebubbles",
}
PROVIDERS = {
    "anthropic", "openai", "openrouter", "nous", "ollama", "llamacpp", "llama.cpp", "lmstudio",
    "vllm", "local", "custom", "xai", "google", "gemini", "deepseek", "codex", "openai-codex",
}
WORKSPACE_PROVIDERS = {"ollama", "llamacpp", "llama.cpp", "lmstudio", "vllm", "local"}
CODE_WORDS = re.compile(r"\b(?:subprocess|os\.system|curl|wget|bash|zsh|osascript)\b|\b(?:terminal|execute_code)\s*\(",
                        re.IGNORECASE)
VERSION_PATTERN = re.compile(r"v?\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][A-Za-z0-9.-]{1,24})?\Z")
ENTRY_CAP = 4096
PROFILE_CAP = 32


def _yaml(data):
    import yaml

    class ConfigLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            out = super().construct_mapping(node, deep=deep)
            if len(out) != len(node.value) or any(not isinstance(key, str) for key in out):
                raise ValueError("duplicate or non-string key")
            return out

    depth = 0
    for count, event in enumerate(yaml.parse(data, Loader=ConfigLoader)):
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
        if isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
        if count >= 30_000 or depth > 32 or isinstance(event, yaml.events.AliasEvent):
            raise LimitError("YAML structural limit")
    return yaml.load(data, Loader=ConfigLoader)


def _mapping(value):
    if not isinstance(value, dict):
        raise ValueError("expected mapping")
    return value


def _section(data, key):
    return _mapping(data[key]) if data.get(key) is not None else {}


def _names(value):
    if value is None:
        return set()
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            try:
                value = ast.literal_eval(value)
            except SyntaxError as error:
                raise ValueError("invalid name list") from error
    if not isinstance(value, list) or any(not isinstance(name, str) for name in value):
        raise ValueError("expected name list")
    return set(value)


def _choice(value, known, default="unknown"):
    return value if isinstance(value, str) and value in known else default


def _endpoint(value):
    if value is None or value == "":
        return "unset"
    if not isinstance(value, str) or len(value) > 4096 or "${" in value:
        return "unresolved"
    try:
        url = urlsplit(value)
        if url.scheme not in {"http", "https", "ws", "wss"} or not url.hostname:
            return "unsupported"
        host = url.hostname.lower().rstrip(".")
        if host == "localhost":
            return "loopback"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return "external_or_dns"
        return "loopback" if ip.is_loopback else "external_or_dns" if ip.is_global else "private"
    except ValueError:
        return "unsupported"


def _endpoint_identity(value):
    if _endpoint(value) not in {"loopback", "private", "external_or_dns"}:
        return None
    try:
        url = urlsplit(value)
        return canonical([url.scheme, url.hostname, url.port, url.path])
    except ValueError:
        return None


def _capabilities(groups, disabled, *, bundle="hermes-cli"):
    bundles = {bundle, "hermes", "all", "*"}
    broad = bool(groups & bundles)
    selected = set(groups) & TOOL_GROUPS.keys()
    if groups & {"all", "*"}:
        selected.update(TOOL_GROUPS)
    elif broad:
        selected.update(CLI_CORE)
    blocked = {t for g in disabled & TOOL_GROUPS.keys() for t in TOOL_GROUPS[g]}
    if disabled & {bundle, "hermes-cli", "hermes"}:
        blocked.update(t for g in (*CLI_CORE, "x_search") for t in TOOL_GROUPS[g])
    if disabled & {"all", "*"}:
        selected.clear()
    capabilities = {}
    for title, types in (("files", FILE_GROUPS), ("execution", RUN_GROUPS), ("network", NET_GROUPS)):
        capabilities[title] = sorted({tool for group in selected & types for tool in TOOL_GROUPS[group]} - blocked)
    capabilities["other"] = sorted({
        tool for g in selected - FILE_GROUPS - RUN_GROUPS - NET_GROUPS for tool in TOOL_GROUPS[g]} - blocked)
    capabilities["conditional"] = sorted({tool for g in selected & CONDITIONAL_GROUPS for tool in TOOL_GROUPS[g]} - blocked)
    unknown = (groups | disabled) - TOOL_GROUPS.keys() - bundles
    return capabilities, broad, len(unknown)


class HermesAudit:
    def __init__(self, home, store, policy):
        self.home = home
        self.store = store
        self.policy = policy
        self.deadline = monotonic() + min(policy.discovery_seconds, 45)
        self.budget = min(policy.metadata_bytes, 24 * 1024**2)
        self.entries = min(ENTRY_CAP, policy.max_entries)
        self.profiles = []
        self.issues = []
        self.profile = None

    def issue(self, component, reason, status="INCOMPLETE"):
        self.issues.append({"profile": self.profile["id"] if self.profile else None,
                            "component": component, "reason": reason, "status": status})

    def alert(self, rule, severity, location, evidence, recommendation, certainty="CONFIRMED"):
        self.profile["findings"].append(finding(rule, severity, certainty, location, evidence, recommendation))

    def component_id(self, kind, relative):
        return self.store.id("hermes-component", self.profile["id"], kind, str(relative))

    def read(self, path, maximum):
        check_time(self.deadline)
        limit = min(maximum, self.budget)
        with read_file(path) as (stream, info):
            if info.st_nlink != 1:
                raise OSError("multiple hard links")
            if info.st_size > limit:
                raise LimitError("file size limit")
            data = stream.read(limit + 1)
            verify_file(path, stream, info)
            if len(data) > limit:
                raise LimitError("file size limit")
        self.budget -= len(data)
        return data

    def component(self, kind, relative, data, status="NO_FINDINGS"):
        ident = self.component_id(kind, relative)
        self.profile["components"][ident] = {
            "kind": kind, "status": status, "fingerprint": self.store.id(
                "hermes-content", hashlib.sha256(data).hexdigest()),
        }
        return ident

    def inspect_text(self, raw, kind, relative):
        before = len(self.profile["findings"])
        ident = self.component(kind, relative, raw)
        try:
            safe_text = raw.decode("utf-8-sig")
        except UnicodeError:
            self.issue(kind, "invalid_text_encoding", "ERROR")
            self.profile["components"][ident]["status"] = "ERROR"
            return
        inspector = Inspector(self.store.key, self.policy.allowed_domains, self.deadline, min(len(raw), self.policy.text_bytes))
        try:
            inspector.scan(safe_text, kind, context="script" if kind == "hook" else "structured")
        except LimitError:
            inspector.limited = True
        if kind in {"skill", "hook", "cron", "plugin_source"} and CODE_WORDS.search(safe_text):
            self.alert("HERMES_COMMAND_REFERENCE", "LOW", ident, "コマンド実行に関係する記述があります",
                       "記述と実行条件をローカルで確認してください", "SUSPECTED")
        if any(ref["kind"] in {"http", "https", "ws", "wss"} and ref["context"] != "documentation"
               for ref in inspector.references.values()):
            self.alert("HERMES_EXTERNAL_REFERENCE", "LOW", ident, "外部参照に見える記述があります",
                       "参照先と利用目的を確認してください", "SUSPECTED")
        for item in inspector.findings.values():
            self.alert(item["rule_id"], item["severity"], ident, item["evidence"], item["recommendation"],
                       item["certainty"])
        if inspector.limited:
            self.issue(kind, "text_analysis_limit")
            self.profile["components"][ident]["status"] = "INCOMPLETE"
        elif len(self.profile["findings"]) != before:
            self.profile["components"][ident]["status"] = "FINDINGS"

    def local_file(self, folder, relative, kind, *, config=False):
        try:
            raw = self.read(folder / relative, (512 * 1024 if config else self.policy.text_bytes))
            if config:
                self.config(raw)
            else:
                self.inspect_text(raw, kind, relative)
        except FileNotFoundError:
            if config:
                self.issue(kind, "configuration_missing")
        except LimitError:
            self.issue(kind, "read_limit")
        except (OSError, ValueError, RecursionError, OverflowError):
            self.issue(kind, "read_failed", "ERROR")

    def iter_tree(self, folder, relative, kind, depth=0):
        try:
            with directory(folder / relative) as fd, os.scandir(fd) as entries:
                for entry in entries:
                    check_time(self.deadline)
                    if self.entries <= 0:
                        raise LimitError("entry limit")
                    self.entries -= 1
                    child = relative / entry.name
                    if excluded_file(child) or child.name in {"__pycache__", "node_modules", "venv"}:
                        continue
                    if entry.is_symlink():
                        self.issue(kind, "symbolic_link_skipped")
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if depth < min(8, self.policy.max_depth):
                            yield from self.iter_tree(folder, child, kind, depth + 1)
                        else:
                            self.issue(kind, "directory_depth_limit")
                    elif entry.is_file(follow_symlinks=False):
                        yield child
        except FileNotFoundError:
            if depth:
                self.issue(kind, "directory_changed")
        except OSError:
            self.issue(kind, "directory_unavailable", "ERROR")

    def observe_tree(self, folder, kind, relative):
        try:
            for child in self.iter_tree(folder, Path(relative), kind):
                if kind == "skill" and child.name != "SKILL.md":
                    continue
                if kind == "plugin" and child.name not in {"plugin.yaml", "plugin.yml"} and child.suffix != ".py":
                    continue
                if kind == "hook" and child.suffix.lower() not in {".py", ".sh", ".json", ".yaml", ".yml", ".md", ".toml", ".zsh", ".bash"}:
                    continue
                subject = "plugin_source" if kind == "plugin" and child.suffix == ".py" else kind
                self.local_file(folder, child, subject)
        except LimitError:
            self.issue(kind, "tree_limit")

    def config(self, raw):
        try:
            import yaml
        except ImportError:
            self.issue("config", "yaml_parser_unavailable", "NOT_SCANNED")
            return
        try:
            cfg = _mapping(_yaml(raw) or {})
            self.project_config(cfg)
        except LimitError:
            self.issue("config", "parse_limit")
            return
        except (yaml.YAMLError, ValueError, TypeError, RecursionError, OverflowError):
            self.issue("config", "invalid_config", "ERROR")
            return
        self.component("config", "config.yaml", raw)
        agent = _section(cfg, "agent")
        if isinstance(agent.get("system_prompt"), str):
            self.inspect_text(agent["system_prompt"].encode("utf-8"), "system_prompt", "agent.system_prompt")

    def project_config(self, cfg):
        agent = _section(cfg, "agent")
        approvals, terminal = (_section(cfg, field) for field in ("approvals", "terminal"))
        browser, web, code, security = (_section(cfg, field) for field in ("browser", "web", "code_execution", "security"))
        platform = _section(cfg, "platform_toolsets")
        group_names = _names(platform.get("cli")) if "cli" in platform else {"hermes-cli"}
        disabled = _names(agent.get("disabled_toolsets"))
        cap, broad, unknown = _capabilities(group_names, disabled)
        plugins = _section(cfg, "plugins")
        enabled_plugins = _names(plugins.get("enabled")) - _names(plugins.get("disabled"))
        cli_known = _names(_section(cfg, "known_plugin_toolsets").get("cli"))
        if group_names and "homeassistant" in enabled_plugins - cli_known and not disabled & {"homeassistant", "all", "*"}:
            for key in ("network", "conditional"):
                cap[key] = sorted(set(cap[key]) | set(TOOL_GROUPS["homeassistant"]))
        other_platforms = {}
        for name in sorted(set(platform) & CHAT_BUNDLES):
            platform_cap, _, unresolved = _capabilities(_names(platform[name]), disabled, bundle=f"hermes-{name}")
            other_platforms[name] = {"tools": platform_cap, "unresolved_toolset_count": unresolved,
                                     "connection_state": "not_verified"}
        terminal_mode = _choice(terminal.get("backend", "local"), {"local", "docker", "ssh", "modal", "singularity", "daytona", "vercel_sandbox"})
        approval_mode = _choice(approvals.get("mode", "smart"), {"smart", "manual", "off"})
        version = self.profile["version"]
        model = cfg.get("model")
        model = _mapping(model) if isinstance(model, dict) else {}
        endpoint = _endpoint(model.get("base_url"))
        provider = _choice(model.get("provider"), PROVIDERS)
        hosted = endpoint == "external_or_dns" or (
            endpoint == "unset" and provider not in WORKSPACE_PROVIDERS | {"custom", "unknown"})
        destination = "external" if hosted else endpoint if endpoint != "unset" else (
            "local_provider" if provider in WORKSPACE_PROVIDERS else "unknown")
        destinations = {"model": model.get("base_url")}
        for name, value in _section(cfg, "auxiliary").items():
            if isinstance(value, dict) and value.get("base_url"):
                destinations[self.store.id("hermes-auxiliary", name)] = value["base_url"]
        for name, value in _section(cfg, "providers").items():
            if isinstance(value, dict) and value.get("base_url"):
                destinations[self.store.id("hermes-provider", name)] = value["base_url"]
        endpoint_rows = {role: {"class": _endpoint(value), "fingerprint": self.store.id("hermes-endpoint", ident)
                                if (ident := _endpoint_identity(value)) else None}
                         for role, value in destinations.items()}
        servers = _section(cfg, "mcp_servers")
        mcp = []
        for name, val in sorted(servers.items()):
            server = _mapping(val)
            target = server.get("url") or server.get("server_url")
            server_id = self.store.id("hermes-mcp", self.profile["id"], name)
            transport = "http" if target else "stdio" if server.get("command") else "unknown"
            on = server.get("enabled", True)
            if on in (False, "false", "off", "0", "no"):
                enabled = False
            elif on in (True, "true", "on", "1", "yes"):
                enabled = True
            else:
                enabled = None
                self.issue("mcp", "unknown_enabled_value")
            mcp.append({"id": server_id, "enabled": enabled, "transport": transport,
                        "endpoint": _endpoint(target) if target else "unset",
                        "fingerprint": self.store.id("hermes-mcp-config", canonical(server))})
            if enabled:
                self.alert("HERMES_MCP_SERVER", "MEDIUM", server_id,
                           "MCPサーバーが有効です", "サーバーの出所、接続先、許可ツールを確認してください")
        configured_hooks = cfg.get("hooks")
        if configured_hooks is not None and not isinstance(configured_hooks, (list, dict)):
            raise ValueError("unsupported hooks")
        hook_count = len(configured_hooks or {})
        self.profile["settings"] = {
            "platform": "cli", "cli_selection": "bundle" if broad else "explicit",
            "tools": cap, "unresolved_toolset_count": unknown,
            "other_platforms": other_platforms,
            "unresolved_platform_count": len(set(platform) - other_platforms.keys() - {"cli"}),
            "terminal_backend": terminal_mode,
            "code_execution_mode": _choice(code.get("mode", "project"), {"project", "strict"}),
            "approvals_mode": approval_mode,
            "cron_approval_mode": _choice(approvals.get("cron_mode", "deny"), {"deny", "approve"}),
            "single_query_approval_mode": _choice(approvals.get("single_query_mode", "deny"), {"deny", "approve"}),
            "unattended_approval_mode": _choice(approvals.get("unattended_mode", "deny"), {"deny", "approve"}),
            "command_allowlist_count": len(_names(cfg.get("command_allowlist"))),
            "private_urls_allowed": security.get("allow_private_urls") is True,
            "browser_real_profile": browser.get("use_real_profile") is True,
            "web_backend": _choice(web.get("backend"), {"nous", "firecrawl", "tavily", "brave", "perplexity", "duckduckgo"}),
            "browser_backend": _choice(browser.get("cloud_provider"), {"nous", "local", "browserbase", "browser-use", "firecrawl"}),
            "model_provider": provider, "model_destination": destination, "endpoints": endpoint_rows,
            "enabled_plugins": sorted(self.store.id("hermes-plugin", self.profile["id"], name) for name in enabled_plugins),
            "hooks_configured": hook_count,
            "hooks_fingerprint": self.store.id("hermes-hooks", canonical(configured_hooks)) if hook_count else None,
            "mcp": mcp,
        }
        if cap["execution"] and terminal_mode == "local":
            self.alert("HERMES_LOCAL_EXECUTION", "MEDIUM", "terminal",
                       "ホスト上でコマンドまたはコードを実行するツールが選択されています",
                       "必要なツールと実行範囲を確認してください")
        if approval_mode == "off":
            self.alert("HERMES_APPROVAL_DISABLED", "HIGH", "approvals",
                       "コマンド承認が無効です", "承認の無効化が意図された設定か確認してください")
        elif approval_mode == "unknown":
            self.issue("approvals", "unresolved_approval_mode")
        if any(value == "approve" for key, value in self.profile["settings"].items()
               if key in {"cron_approval_mode", "single_query_approval_mode", "unattended_approval_mode"}):
            self.alert("HERMES_UNATTENDED_APPROVAL", "HIGH", "approvals",
                       "人が応答しない実行経路に自動承認があります", "自動承認の対象を確認してください")
        if hosted:
            self.alert("HERMES_EXTERNAL_MODEL", "MEDIUM", "model",
                       "モデル推論に外部接続先またはクラウドプロバイダーが設定されています",
                       "入力と会話履歴の送信先が意図した設定か確認してください")
        if hook_count:
            self.alert("HERMES_HOOK_CONFIGURED", "LOW", "hooks",
                       "フック関連の設定があります", "フックの有効化条件と処理を確認してください")
        if unknown:
            self.issue("tools", "unresolved_toolsets")
        if version.removeprefix("v") != HERMES_VERSION:
            self.issue("version", "hermes_version_unverified")
        if os.environ.get("HERMES_YOLO_MODE", "").lower() in {"true", "yes", "1", "on"}:
            self.alert("HERMES_YOLO_ENVIRONMENT", "HIGH", "approvals",
                       "監査プロセスの環境に承認を省略する設定があります",
                       "Hermes起動時の承認モードを確認してください")

    def env_metadata(self, folder):
        try:
            with directory(folder) as fd:
                info = os.stat(".env", dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                self.issue("env", "nonregular_env_skipped")
                return
            self.profile["env"] = {"present": True, "mode": oct(stat.S_IMODE(info.st_mode)),
                                   "changed_id": self.store.id("hermes-env-stat", str(info.st_ino), str(info.st_mtime_ns),
                                                               str(info.st_ctime_ns), str(info.st_size))}
            if info.st_mode & 0o077:
                self.alert("HERMES_ENV_PERMISSIONS", "HIGH", ".env",
                           "環境設定ファイルにグループまたは他の利用者向けの権限があります",
                           "環境設定ファイルの所有者と権限を確認してください")
        except FileNotFoundError:
            self.profile["env"] = {"present": False}
        except OSError:
            self.issue("env", "metadata_unavailable", "ERROR")

    def cron(self, folder):
        try:
            raw = self.read(folder / "cron/jobs.json", 512 * 1024)
            jobs = json.loads(raw, object_pairs_hook=unique_object)
            if isinstance(jobs, dict):
                jobs = jobs.get("jobs")
            if not isinstance(jobs, list) or len(jobs) > 512:
                raise ValueError("unsupported jobs")
            jobs = [_mapping(job) for job in jobs]
            self.profile["schedules"] = {"registered": len(jobs), "enabled": sum(j.get("enabled", True) is True for j in jobs)}
            self.component("cron_schedule", "cron/jobs.json", raw)
            for idx, job in enumerate(jobs):
                # Never follow configured script paths or persist prompts, schedules or delivery targets.
                if job.get("enabled", True) is True and any(job.get(k) for k in ("script", "script_path", "command")):
                    self.alert("HERMES_SCHEDULED_SCRIPT", "MEDIUM", f"cron[{idx + 1}]",
                               "有効な定期処理にスクリプト参照があります", "スクリプトと送信先を確認してください")
                if isinstance(job.get("prompt"), str):
                    self.inspect_text(job["prompt"].encode("utf-8"), "cron", f"job:{idx + 1}")
        except FileNotFoundError:
            self.profile["schedules"] = {"registered": 0, "enabled": 0}
        except LimitError:
            self.issue("cron", "read_limit")
        except (OSError, ValueError, RecursionError, OverflowError):
            self.issue("cron", "invalid_or_unavailable_schedule", "ERROR")

    def version(self):
        try:
            import tomllib
            package = tomllib.loads(self.read(self.home / "hermes-agent/pyproject.toml", 512 * 1024).decode())
            value = package.get("project", {}).get("version")
            if isinstance(value, str) and VERSION_PATTERN.fullmatch(value):
                return value
        except (OSError, ValueError, AttributeError):
            pass
        try:
            gateway = json.loads(self.read(self.home / "gateway_state.json", 32 * 1024), object_pairs_hook=unique_object)
            version = gateway.get("code_version") if isinstance(gateway, dict) else None
            if isinstance(version, str) and VERSION_PATTERN.fullmatch(version):
                return version
        except (OSError, ValueError, RecursionError):
            pass
        return "unknown"

    def scan(self):
        folders = [("default", self.home)]
        try:
            with directory(self.home / "profiles") as fd, os.scandir(fd) as entries:
                for idx, entry in enumerate(entries):
                    if idx >= 256 or len(folders) >= PROFILE_CAP:
                        self.issue("profiles", "profile_limit")
                        break
                    if not PROFILES.fullmatch(entry.name):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        folders.append((entry.name, self.home / "profiles" / entry.name))
                    elif entry.is_symlink():
                        self.issue("profiles", "symbolic_link_skipped")
        except FileNotFoundError:
            pass
        except OSError:
            self.issue("profiles", "profiles_unavailable", "ERROR")
        version = self.version()
        for name, folder in sorted(folders):
            self.profile = {
                "name": display(name, 64), "id": self.store.id("hermes-profile", str(folder)),
                "version": version, "settings": {}, "components": {}, "findings": [],
            }
            self.profiles.append(self.profile)
            if monotonic() >= self.deadline:
                self.issue("profile", "time_limit", "NOT_SCANNED")
                continue
            self.local_file(folder, Path("config.yaml"), "config", config=True)
            self.env_metadata(folder)
            for relative, kind in (("SOUL.md", "instructions"), ("AGENTS.md", "instructions"),
                                   ("memories/MEMORY.md", "memory"), ("memories/USER.md", "memory"),
                                   ("MEMORY.md", "memory"), ("USER.md", "memory")):
                self.local_file(folder, Path(relative), kind)
            for kind, relative in (("skill", "skills"), ("plugin", "plugins"), ("hook", "hooks")):
                self.observe_tree(folder, kind, relative)
            self.cron(folder)
        return {"adapter": "hermes", "version": VERSION, "profiles": self.profiles, "issues": self.issues}


ADAPTERS = {"hermes": HermesAudit}


def changes(old, current):
    left = {p["id"]: p for p in old["profiles"]}
    right = {p["id"]: p for p in current["profiles"]}
    complete = not current["issues"] and not old["issues"]
    updated = []
    for ident in sorted(left.keys() & right.keys()):
        before, after = left[ident], right[ident]
        a, b = before["components"], after["components"]
        setting_a, setting_b = before["settings"], after["settings"]
        tool_a = {t for role, ts in setting_a.get("tools", {}).items() if role != "conditional" for t in ts}
        tool_b = {t for role, ts in setting_b.get("tools", {}).items() if role != "conditional" for t in ts}
        item = {
            "profile": ident, "name": after["name"],
            "settings_changed": sorted(k for k in setting_b if setting_a.get(k) != setting_b[k]),
            "tools_added": sorted(tool_b - tool_a) if setting_a else [],
            "tools_removed": sorted(tool_a - tool_b) if setting_b else [],
            "plugins_added": sorted(set(setting_b.get("enabled_plugins", ())) - set(setting_a.get("enabled_plugins", ()))) if setting_a else [],
            "components_added": sorted(b.keys() - a.keys()),
            "components_removed": sorted(a.keys() - b.keys()) if complete else [],
            "components_unobserved": sorted(a.keys() - b.keys()) if not complete else [],
            "components_changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k]),
            "env_metadata_changed": before.get("env") != after.get("env"),
            "schedules_changed": before.get("schedules") != after.get("schedules"),
            "hermes_version_changed": before["version"] != after["version"],
            "new_findings": sorted({(f["rule_id"], f["location"]) for f in after["findings"]}
                                   - {(f["rule_id"], f["location"]) for f in before["findings"]}),
        }
        if any(v for key, v in item.items() if key not in {"profile", "name"}):
            updated.append(item)
    return {
        "complete": complete,
        "profiles_added": sorted(right.keys() - left.keys()),
        "profiles_removed": sorted(left.keys() - right.keys()) if complete else [],
        "profiles_unobserved": sorted(left.keys() - right.keys()) if not complete else [],
        "updated": updated,
    }


def _finish_findings(store, payload, started):
    reviews = store.reviews()
    for profile in payload["profiles"]:
        components = profile["components"]
        for item in profile["findings"]:
            location = item["location"]
            ident = store.id("harness-finding", profile["id"], item["rule_id"], location,
                             components.get(location, {}).get("fingerprint", ""),
                             store.id("harness-settings-evidence", canonical(profile["settings"])) if location not in components else "")
            status, reviewed, reason = reviews.get(ident, ("OPEN", None, ""))
            item.update(id=ident, engine="hermes", detected_at=started, rule_version=VERSION,
                        review_status=status, reviewed_at=reviewed, review_reason=reason)


def run_scan(store, home: Path, policy, adapter="hermes"):
    started = now()
    scope = store.id("harness-scope", adapter, str(home))
    payload = ADAPTERS[adapter](home, store, policy).scan()
    previous = store.conn.execute("SELECT id, data FROM harness_runs WHERE scope=? ORDER BY id DESC LIMIT 1",
                                  (scope,)).fetchone()
    if previous:
        payload["previous_run"] = previous["id"]
        prior = json.loads(previous["data"])
        payload["changes"] = changes(prior, payload)
    else:
        payload["previous_run"] = None
        payload["changes"] = None
    states = {item["status"] for item in payload["issues"]}
    payload["status"] = next((s for s in ("ERROR", "INCOMPLETE", "NOT_SCANNED") if s in states),
                             "FINDINGS" if any(p["findings"] for p in payload["profiles"]) else "NO_FINDINGS")
    run_id = store.conn.execute("INSERT INTO harness_runs (scope, started, data) VALUES (?,?,?)",
                                (scope, started, canonical(payload))).lastrowid
    store.conn.commit()
    return load_run(store, run_id)


def load_run(store, run_id=None):
    if run_id is None:
        row = store.conn.execute("SELECT id,started,data FROM harness_runs ORDER BY id DESC LIMIT 1").fetchone()
    else:
        row = store.conn.execute("SELECT id,started,data FROM harness_runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise UserError("ハーネス監査の履歴がありません")
    payload = json.loads(row["data"])
    _finish_findings(store, payload, row["started"])
    return {"schema_version": 1, "run_id": row["id"], "started": row["started"], **payload}


def history(store):
    return [
        {"id": row["id"], "started": row["started"], "status": row["status"], "adapter": row["adapter"]}
        for row in store.conn.execute("""
        SELECT id, started, json_extract(data, '$.status') AS status, json_extract(data, '$.adapter') AS adapter
        FROM harness_runs ORDER BY id DESC LIMIT 100
        """)
    ]
