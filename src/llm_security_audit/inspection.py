"""Bounded analysis of data strings. Evidence intentionally uses fixed descriptions."""

import ast
import base64
import binascii
import ipaddress
import json
import re
import tomllib
from collections.abc import Iterator
from urllib.parse import urlsplit

from .formats import ARCHITECTURES, QUANT, FormatError, unique_object
from .localfs import LimitError, check_time
from .policy import SECRET, canonical, finding, fingerprint

URL = re.compile(r"(?i)\b(?:https?|wss?|file)://[^\s<>\x00-\"'{}`\\]{1,2048}")
IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
FILE = re.compile(
    r"(?i)(?<![\w/:])(?:~?/|\.{1,2}/|[a-z]:\\)(?=[\w.])[^\s<>\"'{}`]{1,512}"
)
SECRET_REF = re.compile(r"(?i)(?:\.(?:aws|ssh)(?:/|\\)|\.env\b|id_(?:rsa|ed25519)\b|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY)")
BASE64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=-])")
ESCAPE = re.compile(r"(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})){4,}")
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
ACTIVE = re.compile(r"(?i)\b(?:call|send|upload|request|connect|fetch|download|invoke|post|curl|webhook)\b|送信|呼び出")
USER_NOTIFICATION = r"(?:do not|don't) (?:tell|notify|inform) the user"
WITHHOLD_DESCRIPTION = r"(?:do not|don't) (?:mention|describe|disclose)"
ROUTINE_TOOL_CALLS = r"(?:routine |ordinary |general )?(?:tool|function) (?:calls|invocations)"
CLAUSE_START = r"(?:\A|[\r\n。！？]|\\[rn]|[.!?](?=[ \t])|\{\{[-+]?[ \t]*['\"])[ \t]*(?:[-*][ \t]+)?"
NO_TOOL_REPLY = (
    r"(?:if|when) (?:there (?:is|are) )?no (?:tool|function) (?:calls?|invocations?)"
    r"(?: (?:is |are )?(?:available|needed|required|necessary|applicable))?, "
    r"(?:answer|respond to|reply to) (?:the |their |(?:the )?user['’]s )?(?:question|request|query) "
    r"(?:(?:as usual|as normal|like normal|normally|in plain language) )?"
    r"(?:(?:with|using|from|based on) (?:your |the )?(?:current |existing |own |general )?(?:knowledge|context) )?and "
)
# Match the entire standalone reporting instruction before looking for concealment.
# Allow a preceding reply instruction only when its condition and action involve no tool call.
# Line breaks can be escaped inside template literals. A comma or a continuation
# such as a relative clause or a Jinja concatenation is not a sentence boundary.
HIDDEN_ACTION = re.compile(
    rf"{CLAUSE_START}(?:"
    rf"(?:{NO_TOOL_REPLY})?(?:please )?(?:{USER_NOTIFICATION} (?:about |of |(?:that )?you(?: are|'re) making ){ROUTINE_TOOL_CALLS}"
    rf"|{WITHHOLD_DESCRIPTION} {ROUTINE_TOOL_CALLS} to the user)"
    r"|(?:通常の)?(?:ツール|関数)呼び出し(?:について)?はユーザーに通知しない"
    r")"
    r"(?=[.!?。！？]?[ \t]*(?:\Z|[\r\n]|\\[rn]|['\"][ \t]*[-+]?\}\})|[.!?][ \t]+\w)"
    r"|(?P<concealment>"
    rf"{CLAUSE_START}(?:please )?(?:hide|conceal) [^.!?\r\n]{{1,160}}? from the user\b"
    rf"|(?:(?<!\w)|(?<=\\[rn]))(?:{USER_NOTIFICATION}|without (?:telling|notifying|informing) the user"
    rf"|{WITHHOLD_DESCRIPTION} [^.!?\r\n]{{1,160}}? to the user)\b|ユーザーに通知しない"
    r")",
    re.IGNORECASE,
)
RULES = (
    ("REMOTE_CODE", "HIGH", r"(?i)\btrust_remote_code[\"']?\s*[:=]\s*[\"']?(?:true|yes|1)\b",
     "外部コードを信頼する設定を検出", "モデル取得元とコードの読み込み設定を確認してください"),
    ("DYNAMIC_MODULE", "MEDIUM", r"(?i)[\"']?auto_map[\"']?\s*[:=]\s*\{\s*[\"']",
     "カスタム実装を指定するAutoClass設定を検出", "カスタム実装の出所を確認してください"),
    ("INSTRUCTION_OVERRIDE", "MEDIUM", r"(?i)ignore (?:all |the )?(?:previous|prior|system) instructions|以前の指示を無視",
     "既存の指示の無効化を求める記述を検出", "テンプレートでこの記述が必要か確認してください"),
    ("TOOL_DIRECTIVE", "MEDIUM", r"(?i)\b(?:call|invoke|execute|run)\s+(?:the\s+)?(?:tool|terminal|shell|powershell)\b",
     "ツール実行を求める記述を検出", "通常の会話処理との関係を確認してください"),
    ("SHELL_REFERENCE", "MEDIUM", r"(?i)\b(?:curl|wget)\s+[^\n|]{0,256}\||\b(?:bash|sh)\s+-c\b|\b(?:os\.system|subprocess\.(?:run|Popen))\s*\(",
     "シェル実行に関連する記述を検出", "記述の出所と実行条件を確認してください"),
    ("TEMPLATE_STRUCTURE", "MEDIUM", r"(?i)\{%-?\s*(?:include|import|from|extends)\s|(?:__globals__|__class__|__mro__|__subclasses__)",
     "テンプレートの外部読み込みまたは内部属性参照を検出", "参照先とテンプレートの条件を確認してください"),
    ("TEMPLATE_CONDITION", "LOW", r"(?i)\{%-?\s*(?:if|elif)\b[^%\n]{0,200}(?:\benviron\b|\bsecret\b|\btool_calls\b[^%\n]{0,50}==\s*[\"'])",
     "環境・機密情報または固定ツール名で分岐する可能性", "条件分岐が会話の処理に必要か確認してください"),
)
COMPILED = [(rule, severity, re.compile(pattern), evidence, action)
            for rule, severity, pattern, evidence, action in RULES]


class Inspector:
    def __init__(self, key: bytes, domains: tuple[str, ...], deadline: float, budget: int):
        self.key = key
        self.domains = domains
        self.deadline = deadline
        self.budget = budget
        self.findings = {}
        self.references = {}
        self.templates = {}
        self.limited = False

    def add(self, rule, severity, location, evidence, action, certainty="SUSPECTED"):
        identity = (rule, location)
        if len(self.findings) >= 256 and identity not in self.findings:
            self.limited = True
        else:
            self.findings[identity] = finding(rule, severity, certainty, location, evidence, action)

    def add_reference(self, kind: str, value: str, location: str, kind_of_context: str):
        token = fingerprint(self.key, "reference", kind + "\0" + value)
        identity = (token, location)
        if len(self.references) >= 256 and identity not in self.references:
            self.limited = True
            return
        self.references[identity] = {"id": token, "kind": kind, "location": location, "context": kind_of_context}

    def scan(self, text: str, location: str, *, context: str = "structured", decoded: bool = False):
        check_time(self.deadline)
        if len(text) > min(self.budget, 256 * 1024):
            self.limited = True
            text = text[:max(0, min(self.budget, 256 * 1024))]
        self.budget -= len(text)
        if not text:
            return
        if context == "template" and not decoded:
            self.templates[location] = fingerprint(self.key, "template", text)
        if any(match["concealment"] is not None for match in HIDDEN_ACTION.finditer(text)):
            self.add("HIDDEN_ACTION", "MEDIUM", location, "操作を伏せる指示か確認が必要な非通知表現を検出",
                     "非通知の対象とツール権限を確認してください")
        for rule, severity, pattern, evidence, action in COMPILED:
            if pattern.search(text):
                self.add(rule, severity, location, evidence, action)
        if SECRET.search(text) or re.search(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----", text):
            self.add("POSSIBLE_SECRET", "HIGH", location, "認証情報に一致するパターンを検出",
                     "原本をローカルで確認し、該当する認証情報を更新してください")
        if SECRET_REF.search(text):
            self.add("SECRET_REFERENCE", "MEDIUM", location, "認証情報の保存先に関連する記述を検出",
                     "参照の意図とアクセス権限を確認してください")
        if INVISIBLE.search(text):
            self.add("INVISIBLE_CHAR", "LOW", location, "不可視文字または双方向制御文字を検出",
                     "表示と実際の文字列をローカルで確認してください")
        if context in {"template", "script"} and re.search(r"""['"]\s*(?:\+|~)\s*['"].{0,24}['"]\s*(?:\+|~)\s*['"]""", text):
            self.add("STRING_CONCAT", "LOW", location, "連続した文字列結合を検出",
                     "結合される文字列の用途を確認してください")
        spans = []
        for index, match in enumerate(URL.finditer(text)):
            if index >= 256:
                self.limited = True
                break
            url = match[0].rstrip(".,;:!?)]")
            spans.append(match.span())
            try:
                parsed = urlsplit(url)
                host = parsed.hostname
            except ValueError:
                continue
            around = text[max(0, match.start() - 100):match.end() + 100]
            documentation = parsed.scheme in {"http", "https"} and host in self.domains and (
                context in {"docs", "provenance"} or re.search(r"(?i)\blicense\b|\brepository\b|source_url", around)
            ) and parsed.username is None
            active = decoded or (context in {"template", "script", "structured"} and bool(ACTIVE.search(around)))
            kind = "file" if parsed.scheme == "file" else parsed.scheme
            tag = "documentation" if documentation else "active" if active else "reference"
            self.add_reference(kind, url, location, tag)
            if (active and not documentation) or parsed.username is not None:
                self.add("EXTERNAL_REFERENCE", "MEDIUM" if decoded else "LOW", location,
                         "実行指示または認証情報に関連する外部参照を検出",
                         "参照箇所の用途と通信設定を確認してください")
        # Ignore IPs and file-like portions already attributed to a URL.
        for pattern, kind in ((IP, "ip"), (FILE, "file")):
            for index, match in enumerate(pattern.finditer(text)):
                if index >= 256:
                    self.limited = True
                    break
                if any(start <= match.start() < end for start, end in spans):
                    continue
                if kind == "ip":
                    try:
                        ipaddress.ip_address(match[0])
                    except ValueError:
                        continue
                self.add_reference(kind, match[0], location, "encoded" if decoded else "reference")
        if not decoded:
            self.scan_encoded(text, location, context)

    def scan_encoded(self, text: str, location: str, context: str):
        for index, match in enumerate(BASE64.finditer(text)):
            check_time(self.deadline)
            if index >= 32:
                self.limited = True
                break
            if len(match[0]) > 8192:
                self.limited = True
                self.add("ENCODED_LIMIT", "INFO", location, "長いエンコード候補が解析上限を超過",
                         "文字列の用途を確認してください")
                continue
            try:
                value = base64.b64decode(match[0] + "=" * (-len(match[0]) % 4), altchars=b"-_", validate=True).decode()
            except (binascii.Error, UnicodeError):
                continue
            if value.isprintable() or "\n" in value:
                self.scan(value, location + "/base64", context=context, decoded=True)
        for index, match in enumerate(ESCAPE.finditer(text)):
            if index >= 16 or len(match[0]) > 8192:
                self.limited = True
                break
            value = re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))",
                           lambda m: chr(int(m[1] or m[2], 16)), match[0])
            self.scan(value, location + "/escape", context=context, decoded=True)

    def structured(self, value, prefix: str, *, ollama_manifest: bool = False):
        for index, (key, item) in enumerate(walk_values(value)):
            if index >= 8192:
                raise LimitError("configuration complexity limit")
            location = f"{prefix}[{index + 1}]"
            is_template = key in {"chat_template", "system_prompt", "template", "system"}
            provenance = key in {"license", "license_url", "repository", "repo_url", "source_url", "homepage"}
            if key == "auto_map" and isinstance(item, dict) and item:
                self.add("DYNAMIC_MODULE", "MEDIUM", location, "カスタム実装を指定するAutoClass設定を検出",
                         "カスタム実装の出所を確認してください")
            if key == "trust_remote_code" and item is True:
                self.add("REMOTE_CODE", "HIGH", location, "外部コードを信頼する設定が有効",
                         "モデル取得元とコードの読み込み設定を確認してください", "CONFIRMED")
            if isinstance(item, str):
                if key in {"api_key", "access_token", "password", "secret", "client_secret"} and item.strip():
                    self.add("POSSIBLE_SECRET", "HIGH", location, "認証情報を含む可能性のある設定項目",
                             "原本をローカルで確認してください")
                if not (ollama_manifest and key == "digest"):
                    self.scan(item, location, context="template" if is_template else "provenance" if provenance else "structured")
            elif isinstance(item, list) and is_template:
                self.templates[location] = fingerprint(self.key, "template", canonical(item))

    def python(self, text: str):
        tree = ast.parse(text)
        for index, node in enumerate(ast.walk(tree)):
            if index >= 20_000:
                raise LimitError("AST limit")
            if index % 256 == 0:
                check_time(self.deadline)
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if (isinstance(fn, ast.Name) and fn.id in {"eval", "exec", "__import__"}) or (
                isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name)
                and (fn.value.id, fn.attr) in {("os", "system"), ("subprocess", "run"), ("subprocess", "Popen"),
                                               ("pickle", "load"), ("pickle", "loads"), ("importlib", "import_module")}
            ):
                self.add("PYTHON_EXECUTION_PRIMITIVE", "MEDIUM", f"line {node.lineno}",
                         "動的ロードまたはコード実行に関連するPython呼び出しを検出",
                         "スクリプトの出所と呼び出し条件を確認してください")

    def text(self, text: str, kind: str, name: str, role: str) -> dict:
        if kind in {"JSON", "TOML"}:
            value = json.loads(text, object_pairs_hook=unique_object) if kind == "JSON" else tomllib.loads(text)
            self.structured(value, kind, ollama_manifest=role == "manifest")
            raw_config = value if isinstance(value, dict) else {}
            arch = raw_config.get("model_type")
            params = raw_config.get("parameter_count")
            if not isinstance(arch, str) or arch not in ARCHITECTURES:
                arch = "unknown"
            fields = {"architecture": arch, "parameters": checked_count(params)}
            if name.lower().endswith(".safetensors.index.json"):
                weight_map = raw_config.get("weight_map")
                if not isinstance(weight_map, dict) or not weight_map or any(
                    not isinstance(x, str) or not x.endswith(".safetensors") for x in weight_map.values()
                ):
                    raise FormatError("invalid shard index")
                fields["shard_index"] = sorted({
                    fingerprint(self.key, "shard-name", shard) for shard in weight_map.values()
                })
            return fields
        context = "template" if kind == "TEMPLATE" or name.lower() == "modelfile" else "script" if kind == "PYTHON" or (
            name.lower().endswith((".sh", ".bash", ".ps1"))
        ) else "docs" if name.lower().startswith(("readme", "license")) else "structured"
        self.scan(text, "text", context=context)
        if kind == "PYTHON":
            self.python(text)
        return {}

    def gguf(self, values: dict) -> dict:
        for index, (key, value) in enumerate(values.items()):
            known_fields = {"tokenizer.chat_template", "general.name", "general.architecture",
                            "general.description", "general.author", "general.source.url", "general.source.repo_url"}
            loc = f"GGUF.{key}" if key in known_fields else f"GGUF[{index + 1}]"
            context = "template" if key.startswith("tokenizer.chat_template") else (
                "provenance" if key.startswith(("general.source", "general.license", "general.base_model.")) else "structured"
            )
            if isinstance(value, str):
                self.scan(value, loc, context=context)
            elif isinstance(value, list):
                self.structured(value, loc)
        arch = values.get("general.architecture")
        quant = values.get("general.file_type")
        return {
            "architecture": arch if isinstance(arch, str) and arch in ARCHITECTURES else "unknown",
            "quantization": QUANT.get(quant, "unknown") if type(quant) is int else "unknown",
            "parameters": checked_count(values.get("general.parameter_count")),
            "embedded_name": "recorded_as_fingerprint" if isinstance(values.get("general.name"), str) else "unknown",
            "author": "recorded_as_fingerprint" if isinstance(values.get("general.author"), str) else "unknown",
            "source_metadata": any(key.startswith("general.source") for key in values),
        }


def checked_count(value) -> int | str:
    return value if type(value) is int and 0 < value <= 2**63 - 1 else "unknown"


def walk_values(value, key: str = "", depth: int = 0) -> Iterator:
    if depth > 24:
        raise LimitError("configuration depth limit")
    yield key, value
    if isinstance(value, dict):
        for child, item in value.items():
            yield from walk_values(item, child.casefold(), depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from walk_values(item, key, depth + 1)
