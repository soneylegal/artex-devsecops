import base64
import hashlib
import ipaddress
import json
import posixpath
import re
import shlex
import unicodedata
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

API_VERSION = "artex.approval/v1"
KIND = "ApprovalPolicy"
RISK_LEVELS = ("low", "medium", "high", "critical")
DECISIONS = ("allow", "ask", "deny")
ACTION_TYPES = ("shell", "http")
ACTION_CLASSES = ("recon", "validation", "mutation", "destructive", "persistence")
MAX_SHELL_DEPTH = 12
MAX_COMMANDS = 256
MAX_DECODED_BYTES = 65536
MAX_PATH_LENGTH = 1024
DEFAULT_APPROVAL_TTL_SECONDS = 600
MAX_APPROVAL_TTL_SECONDS = 24 * 3600
RISK_SCORES = {"low": 10, "medium": 40, "high": 80, "critical": 95}

SHELL_COMMANDS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish"}
READ_ONLY_COMMANDS = {
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "ls",
    "pwd",
    "id",
    "whoami",
    "uname",
    "echo",
    "printf",
    "env",
    "printenv",
    "which",
    "type",
    "date",
    "sleep",
    "true",
    "false",
    "test",
    "[",
    "stat",
    "file",
    "strings",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "base64",
    "xxd",
    "jq",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "find",
    "awk",
    "sed",
    "diff",
    "cmp",
    "nl",
    "rev",
    "fold",
    "column",
    "openssl",
    "dig",
    "nslookup",
    "host",
    "whois",
    "getent",
    "ps",
    "ss",
    "netstat",
    "lsof",
    "free",
    "df",
    "du",
    "uptime",
    "hostname",
    "readlink",
    "realpath",
    "basename",
    "dirname",
    "seq",
    "yes",
}
VALIDATION_COMMANDS = {
    "nmap",
    "nuclei",
    "sqlmap",
    "ffuf",
    "gobuster",
    "dirb",
    "nikto",
    "masscan",
    "dalfox",
    "hydra",
    "whatweb",
    "wpscan",
    "feroxbuster",
    "httpx",
    "subfinder",
    "amass",
    "assetfinder",
    "katana",
    "gau",
    "waybackurls",
    "curl",
    "wget",
    "playwright-cli",
}
MUTATION_COMMANDS = {
    "touch",
    "mkdir",
    "rmdir",
    "rm",
    "mv",
    "cp",
    "install",
    "ln",
    "chmod",
    "chown",
    "chgrp",
    "truncate",
    "shred",
    "dd",
    "tee",
    "kill",
    "pkill",
    "killall",
    "mount",
    "umount",
    "reboot",
    "shutdown",
    "poweroff",
    "systemctl",
    "service",
    "crontab",
    "useradd",
    "usermod",
    "userdel",
    "passwd",
    "iptables",
    "nft",
    "ufw",
    "apt",
    "apt-get",
    "apk",
    "yum",
    "dnf",
    "pip",
    "pip3",
    "npm",
    "yarn",
    "pnpm",
    "make",
    "cmake",
    "docker",
    "podman",
    "kubectl",
    "helm",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
}
INTERPRETERS = {"python", "python3", "perl", "ruby", "node", "php", "lua"}
ALLOWED_WRITE_ROOTS = ("/tmp", "/workspace", "/home/exec", "/var/tmp", "/dev/null")
SENSITIVE_READ_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/root/.ssh",
    "/root/.aws",
    "/root/.git-credentials",
    "/home/exec/.ssh",
    "/home/exec/.aws",
    "/home/exec/.git-credentials",
)
HARD_DENY_WRITE_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/root/.ssh/authorized_keys",
    "/home/exec/.ssh/authorized_keys",
)
HARD_DENY_ACCESS_PATHS = ("/var/run/docker.sock", "/run/docker.sock")
METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata",
}
FORBIDDEN_SUBSTITUTION_CHARS = ("\x00", "\r")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://(\[[^\]]+\]|[^/\s:?#]+)(?::(\d{1,5}))?")
HOST_PORT_RE = re.compile(r"^(\[[^\]]+\]|[A-Za-z0-9_.-]+):(\d{1,5})$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|secret|api[_-]?key|authorization|cookie)\s*[=:]\s*)([^\s'\";]+)"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]{8,}={0,2}$")
HEX_TOKEN_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){4,}$")
ANSI_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


class ApprovalPolicyError(Exception):
    pass


class RuleValidationError(ApprovalPolicyError):
    pass


@dataclass
class RiskAssessment:
    decision: str
    risk: str
    score: int
    action_class: str
    approvals_required: int
    reason: str
    rule_id: str | None
    summary: str
    reasons: tuple[str, ...]
    action_type: str = "shell"
    target: str = ""
    paths: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    action_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "risk": self.risk,
            "score": self.score,
            "action_class": self.action_class,
            "approvals_required": self.approvals_required,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "summary": self.summary,
            "reasons": list(self.reasons),
            "action_type": self.action_type,
            "target": self.target,
            "paths": list(self.paths),
            "hosts": list(self.hosts),
            "action_hash": self.action_hash,
        }


@dataclass
class _Word:
    parts: list
    raw: str

    def has_expansion(self) -> bool:
        return any(kind in ("var", "subst", "unres") for kind, _ in self.parts)

    def resolve(self, env: dict, subst_resolver=None):
        pieces = []
        unresolved = False
        for kind, value in self.parts:
            if kind == "lit":
                pieces.append(value)
            elif kind == "var":
                if value in env:
                    pieces.append(str(env[value]))
                else:
                    unresolved = True
                    pieces.append("${" + value + "}")
            elif kind == "subst":
                resolved = None
                if subst_resolver is not None:
                    resolved = subst_resolver(value, env)
                if resolved is None:
                    unresolved = True
                    pieces.append("$(" + value + ")")
                else:
                    pieces.append(resolved)
            else:
                match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?-)(.*)\}", str(value), re.S)
                if match:
                    name, op, default = match.groups()
                    if name in env and (op == "-" or str(env[name]) != ""):
                        pieces.append(str(env[name]))
                    elif "$" in default or "`" in default:
                        unresolved = True
                        pieces.append(str(value))
                    else:
                        pieces.append(default)
                else:
                    unresolved = True
                    pieces.append(str(value))
        return "".join(pieces), unresolved


def canonical_json(value) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_digest(value) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", str(value))


def _redact_summary(text: str, max_length: int = 500) -> str:
    cleaned = "".join(ch if ch in "\t" or ord(ch) >= 32 else " " for ch in str(text))
    cleaned = BEARER_RE.sub("Bearer <redacted>", cleaned)
    cleaned = SECRET_ASSIGN_RE.sub(r"\1<redacted>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3] + "..."
    return cleaned


def normalize_action_path(value: str, workdir: str = "/workspace", env: dict | None = None) -> str:
    raw = _nfc(value).strip()
    if not raw:
        return ""
    env = env or {}
    if raw == "~":
        raw = "/home/exec"
    elif raw.startswith("~/"):
        raw = "/home/exec/" + raw[2:]
    elif raw == "$HOME" or raw == "${HOME}":
        raw = "/home/exec"
    elif raw.startswith("$HOME/"):
        raw = "/home/exec/" + raw[6:]
    elif raw.startswith("${HOME}/"):
        raw = "/home/exec/" + raw[8:]
    if "%" in raw:
        decoded = urllib.parse.unquote(raw)
        if decoded != raw:
            raw = decoded
    base = workdir or "/workspace"
    if not base.startswith("/"):
        base = "/" + base
    if raw.startswith("/"):
        normalized = posixpath.normpath(raw)
    else:
        normalized = posixpath.normpath(posixpath.join(base, raw))
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    if len(normalized) > MAX_PATH_LENGTH:
        normalized = normalized[:MAX_PATH_LENGTH]
    return normalized


def normalize_http_path(value: str) -> str:
    raw = _nfc(value or "/").strip()
    raw = raw.split("#", 1)[0].split("?", 1)[0]
    if not raw:
        return "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    normalized = posixpath.normpath(raw)
    if raw.endswith("/") and normalized != "/":
        normalized += "/"
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized[:MAX_PATH_LENGTH]


def normalize_host(value: str) -> str:
    raw = _nfc(value or "").strip().lower()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    return raw.rstrip(".")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _host_matches(host: str, pattern) -> bool:
    host_n = normalize_host(host)
    if isinstance(pattern, (list, tuple)):
        return any(_host_matches(host_n, item) for item in pattern)
    pattern_s = normalize_host(str(pattern))
    if not host_n or not pattern_s:
        return False
    if _is_ip(pattern_s):
        try:
            return ipaddress.ip_address(host_n) == ipaddress.ip_address(pattern_s)
        except ValueError:
            return False
    if "/" in pattern_s:
        try:
            return ipaddress.ip_address(host_n) in ipaddress.ip_network(pattern_s, strict=False)
        except ValueError:
            return False
    if pattern_s.startswith("*."):
        suffix = pattern_s[1:]
        return host_n.endswith(suffix) and host_n != pattern_s[2:]
    if pattern_s.startswith("."):
        return host_n.endswith(pattern_s)
    return host_n == pattern_s


def _parse_ansi_c(text: str) -> str:
    out = []
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if ch != "\\" or index + 1 >= length:
            out.append(ch)
            index += 1
            continue
        index += 1
        code = text[index]
        index += 1
        if code in ANSI_ESCAPES:
            out.append(ANSI_ESCAPES[code])
            continue
        if code in ("x", "X"):
            match = re.match(r"[0-9a-fA-F]{1,2}", text[index:])
            if match:
                out.append(chr(int(match.group(0), 16)))
                index += len(match.group(0))
            else:
                out.append("\\" + code)
            continue
        if code == "u":
            match = re.match(r"[0-9a-fA-F]{1,4}", text[index:])
            if match:
                out.append(chr(int(match.group(0), 16)))
                index += len(match.group(0))
            else:
                out.append("\\u")
            continue
        if code == "U":
            match = re.match(r"[0-9a-fA-F]{1,8}", text[index:])
            if match:
                try:
                    out.append(chr(int(match.group(0), 16)))
                except ValueError:
                    pass
                index += len(match.group(0))
            else:
                out.append("\\U")
            continue
        if code in "01234567":
            digits = code
            while index < length and len(digits) < 3 and text[index] in "01234567":
                digits += text[index]
                index += 1
            out.append(chr(int(digits, 8) & 0xFF))
            continue
        out.append(code)
    return "".join(out)


class _Tokenizer:
    def __init__(self, script: str, subst_scripts: list):
        self.script = script
        self.length = len(script)
        self.index = 0
        self.tokens = []
        self.subst_scripts = subst_scripts
        self.parts = []
        self.raw_parts = []
        self.has_word = False
        self.pending_heredoc = None
        self.seen_token = False

    def _lit(self, text: str):
        if not text:
            return
        if self.parts and self.parts[-1][0] == "lit":
            self.parts[-1] = ("lit", self.parts[-1][1] + text)
        else:
            self.parts.append(("lit", text))
        self.raw_parts.append(text)
        self.has_word = True

    def _part(self, kind: str, value):
        self.parts.append((kind, value))
        self.raw_parts.append(value if isinstance(value, str) else str(value))
        self.has_word = True

    def _flush_word(self):
        if not self.has_word:
            return
        word = _Word(parts=self.parts, raw="".join(self.raw_parts))
        self.parts = []
        self.raw_parts = []
        self.has_word = False
        if self.pending_heredoc is not None:
            self.tokens.append(("HEREDOC_DELIM", word))
            self.pending_heredoc = None
        else:
            self.tokens.append(("WORD", word))
        self.seen_token = True

    def _op(self, op: str):
        self._flush_word()
        self.tokens.append(("OP", op))
        self.seen_token = True

    def _read_single(self):
        start = self.index
        self.index += 1
        content_start = self.index
        while self.index < self.length and self.script[self.index] != "'":
            self.index += 1
        if self.index >= self.length:
            raise ApprovalPolicyError("unterminated single quote")
        text = self.script[content_start : self.index]
        self.index += 1
        self._lit(text)
        return text

    def _read_dollar_single(self):
        self.index += 1
        if self.index >= self.length or self.script[self.index] != "'":
            self._lit("$")
            return
        self.index += 1
        start = self.index
        escaped = False
        while self.index < self.length:
            ch = self.script[self.index]
            if escaped:
                escaped = False
                self.index += 1
                continue
            if ch == "\\":
                escaped = True
                self.index += 1
                continue
            if ch == "'":
                break
            self.index += 1
        if self.index >= self.length:
            raise ApprovalPolicyError("unterminated ANSI-C quote")
        raw = self.script[start : self.index]
        self.index += 1
        self._lit(_parse_ansi_c(raw))

    def _read_substitution(self, start_index: int):
        depth = 1
        index = start_index
        in_single = False
        in_double = False
        escaped = False
        while index < self.length:
            ch = self.script[index]
            if escaped:
                escaped = False
                index += 1
                continue
            if ch == "\\" and not in_single:
                escaped = True
                index += 1
                continue
            if in_single:
                if ch == "'":
                    in_single = False
                index += 1
                continue
            if in_double:
                if ch == '"':
                    in_double = False
                elif ch == "$" and index + 1 < self.length and self.script[index + 1] == "(":
                    depth += 1
                    index += 2
                    continue
                index += 1
                continue
            if ch == "'":
                in_single = True
                index += 1
                continue
            if ch == '"':
                in_double = True
                index += 1
                continue
            if ch == "$" and index + 1 < self.length and self.script[index + 1] == "(":
                depth += 1
                index += 2
                continue
            if ch == "(":
                depth += 1
                index += 1
                continue
            if ch == ")":
                depth -= 1
                if depth == 0:
                    inner = self.script[start_index:index]
                    self.index = index + 1
                    return inner
                index += 1
                continue
            index += 1
        raise ApprovalPolicyError("unterminated command substitution")

    def _read_backtick(self):
        self.index += 1
        start = self.index
        escaped = False
        while self.index < self.length:
            ch = self.script[self.index]
            if escaped:
                escaped = False
                self.index += 1
                continue
            if ch == "\\":
                escaped = True
                self.index += 1
                continue
            if ch == "`":
                raw = self.script[start : self.index]
                self.index += 1
                return raw.replace("\\`", "`")
            self.index += 1
        raise ApprovalPolicyError("unterminated backtick command substitution")

    def _read_dollar(self, in_double: bool):
        self.index += 1
        if self.index >= self.length:
            self._lit("$")
            return
        ch = self.script[self.index]
        if ch == "'" and not in_double:
            self.index -= 1
            self._read_dollar_single()
            return
        if ch == "{":
            start = self.index + 1
            depth = 1
            self.index += 1
            while self.index < self.length and depth:
                if self.script[self.index] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                self.index += 1
            content = self.script[start : self.index]
            if self.index < self.length:
                self.index += 1
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", content):
                self._part("var", content)
            else:
                self._part("unres", "${" + content + "}")
            return
        if ch == "(":
            if self.index + 1 < self.length and self.script[self.index + 1] == "(":
                start = self.index
                depth = 0
                while self.index < self.length:
                    if self.script[self.index] == "(":
                        depth += 1
                    elif self.script[self.index] == ")":
                        depth -= 1
                        if depth == 0:
                            self.index += 1
                            if self.index < self.length and self.script[self.index] == ")":
                                self.index += 1
                            break
                    self.index += 1
                self._part("unres", self.script[start:self.index])
                return
            inner = self._read_substitution(self.index + 1)
            self.subst_scripts.append(inner)
            self._part("subst", inner)
            return
        if ch.isalpha() or ch == "_":
            start = self.index
            while self.index < self.length and (
                self.script[self.index].isalnum() or self.script[self.index] == "_"
            ):
                self.index += 1
            self._part("var", self.script[start:self.index])
            return
        if ch.isdigit() or ch in "?#$!@*-":
            self.index += 1
            self._part("unres", "$" + ch)
            return
        self._lit("$")

    def _read_double(self):
        self.index += 1
        while self.index < self.length:
            ch = self.script[self.index]
            if ch == '"':
                self.index += 1
                return
            if ch == "\\":
                self.index += 1
                if self.index >= self.length:
                    break
                nxt = self.script[self.index]
                if nxt in '$`"\\':
                    self._lit(nxt)
                    self.index += 1
                elif nxt == "\n":
                    self.index += 1
                else:
                    self._lit("\\")
                continue
            if ch == "$":
                self._read_dollar(in_double=True)
                continue
            if ch == "`":
                inner = self._read_backtick()
                self.subst_scripts.append(inner)
                self._part("subst", inner)
                continue
            self._lit(ch)
            self.index += 1
        raise ApprovalPolicyError("unterminated double quote")

    def _consume_heredocs(self):
        if self.pending_heredoc is not None:
            raise ApprovalPolicyError("heredoc delimiter missing")
        pending = []
        while self.tokens and self.tokens[-1][0] == "HEREDOC_DELIM":
            _, word = self.tokens.pop()
            delim, _ = word.resolve({})
            pending.append(delim)
        for delim in pending:
            lines = []
            content_start = self.index
            while self.index < self.length:
                line_end = self.script.find("\n", self.index)
                if line_end == -1:
                    line_end = self.length
                line = self.script[self.index : line_end]
                self.index = line_end + 1 if line_end < self.length else self.length
                if line.rstrip("\r") == delim:
                    break
                lines.append(line)
            self.tokens.append(("WORD", _Word([("lit", "\n".join(lines))], "\n".join(lines))))
            self.tokens.append(("OP", "\n"))
            del content_start

    def tokenize(self):
        while self.index < self.length:
            ch = self.script[self.index]
            if ch in " \t\r":
                self.index += 1
                self._flush_word()
                continue
            if ch == "\n":
                self._flush_word()
                self.tokens.append(("OP", "\n"))
                self.index += 1
                if any(tok[0] == "HEREDOC_DELIM" for tok in self.tokens):
                    self._consume_heredocs()
                continue
            if ch == "#" and not self.has_word:
                while self.index < self.length and self.script[self.index] != "\n":
                    self.index += 1
                continue
            if ch == "'":
                self._read_single()
                continue
            if ch == '"':
                self._read_double()
                continue
            if ch == "`":
                inner = self._read_backtick()
                self.subst_scripts.append(inner)
                self._part("subst", inner)
                continue
            if ch == "\\":
                self.index += 1
                if self.index < self.length:
                    nxt = self.script[self.index]
                    if nxt != "\n":
                        self._lit(nxt)
                    self.index += 1
                continue
            if ch == "$":
                self._read_dollar(in_double=False)
                continue
            two = self.script[self.index : self.index + 2]
            three = self.script[self.index : self.index + 3]
            if three == "<<<":
                self._op("<<<")
                self.index += 3
                continue
            if two in ("&&", "||", ">>", "<<", ">|", "&>", "|&", ";;", "<>"):
                if two == "<<" and self.script[self.index : self.index + 3] != "<<<":
                    self._op("<<")
                    self.index += 2
                    self.pending_heredoc = True
                    continue
                self._op(two)
                self.index += 2
                if two == "&>":
                    self.pending_heredoc = None
                continue
            if ch in "|;(){}":
                self._op(ch)
                self.index += 1
                continue
            if ch in "<>":
                if (
                    self.has_word
                    and all(kind == "lit" and val.isdigit() for kind, val in self.parts)
                    and len(self.parts) == 1
                ):
                    self.parts = []
                    self.raw_parts = []
                    self.has_word = False
                if self.index + 1 < self.length and self.script[self.index + 1] == "&":
                    self.index += 2
                    while self.index < self.length and (
                        self.script[self.index].isdigit() or self.script[self.index] == "-"
                    ):
                        self.index += 1
                    continue
                self._op(ch)
                self.index += 1
                continue
            if ch == "&":
                if self.index + 1 < self.length and self.script[self.index + 1] == ">":
                    self.index += 2
                    if self.index < self.length and self.script[self.index] == ">":
                        self._op("&>>")
                        self.index += 1
                    else:
                        self._op("&>")
                    continue
                self._op("&")
                self.index += 1
                continue
            self._lit(ch)
            self.index += 1
        self._flush_word()
        if self.pending_heredoc is not None:
            raise ApprovalPolicyError("heredoc delimiter missing")
        if any(tok[0] == "HEREDOC_DELIM" for tok in self.tokens):
            self._consume_heredocs()
        return self.tokens


@dataclass
class _Simple:
    words: list
    redirects: list
    input_text: str | None = None
    source: str = "direct"
    raw: str = ""


def _parse_token_stream(tokens) -> list[list[_Simple]]:
    pipelines = []
    pipeline = []
    current = _Simple(words=[], redirects=[])
    expect_redirect = None
    expect_input = False
    expect_heredoc = False

    def finish_simple():
        nonlocal current
        if current.words or current.redirects or current.input_text is not None:
            pipeline.append(current)
        current = _Simple(words=[], redirects=[])

    def finish_pipeline():
        nonlocal pipeline
        finish_simple()
        if pipeline:
            pipelines.append(pipeline)
        pipeline = []

    index = 0
    while index < len(tokens):
        kind, value = tokens[index]
        index += 1
        if kind == "WORD":
            if expect_redirect is not None:
                current.redirects.append((expect_redirect, value))
                expect_redirect = None
                continue
            if expect_input:
                text, _ = value.resolve({})
                current.input_text = text
                expect_input = False
                continue
            if expect_heredoc:
                expect_heredoc = False
                continue
            current.words.append(value)
            continue
        if kind == "HEREDOC_DELIM":
            continue
        op = value
        if op in (";", ".", "\n", "&", "(", ")", "{", "}"):
            finish_pipeline() if op == "&" else finish_simple()
            if pipeline and op in (";", "\n", "&"):
                pipelines.append(pipeline)
                pipeline = []
            continue
        if op in ("&&", "||", ";;"):
            finish_pipeline()
            continue
        if op in ("|", "|&"):
            finish_simple()
            continue
        if op == "<<<":
            expect_input = True
            continue
        if op == "<<":
            expect_heredoc = True
            continue
        if op in ("<", ">", ">>", ">|", "&>", "&>>", "<>"):
            expect_redirect = op
            continue
    finish_pipeline()
    return pipelines


def _is_assignment(token: str) -> bool:
    return bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token))


def _split_assignment(token: str):
    name, value = token.split("=", 1)
    return name, value


def _looks_like_path(token: str) -> bool:
    if not token or token.startswith("-"):
        return False
    if "://" in token:
        return False
    if token in (".", ".."):
        return True
    if token.startswith(("/", "~", "./", "../")):
        return True
    if "/" in token and ":" not in token and not token.startswith("-"):
        return True
    if "\\" in token and "/" in token.replace("\\", "/"):
        return True
    lower = token.lower()
    if "%2f" in lower or "%5c" in lower or lower.startswith("%2e"):
        return True
    return False


def _decode_backslash_escapes(text: str) -> str:
    return _parse_ansi_c(text)


def _try_base64_decode(data: bytes) -> bytes | None:
    compact = re.sub(rb"\s+", b"", data)
    if not compact or len(compact) > MAX_DECODED_BYTES * 2:
        return None
    try:
        if len(compact) % 4:
            compact += b"=" * (-len(compact) % 4)
        decoded = base64.b64decode(compact, validate=True)
    except Exception:
        return None
    if len(decoded) > MAX_DECODED_BYTES:
        return None
    return decoded


def _try_hex_decode(text: str) -> bytes | None:
    compact = re.sub(r"\s+", "", text)
    if not HEX_TOKEN_RE.fullmatch(compact) or len(compact) > MAX_DECODED_BYTES * 2:
        return None
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return None


def _bytes_to_text(data: bytes) -> str | None:
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin1")


def _extract_hosts_from_token(token: str) -> list[str]:
    hosts = []
    for match in URL_RE.finditer(token):
        host = match.group(1).strip("[]").lower()
        if host:
            hosts.append(host)
    if token.startswith("//"):
        match = re.match(r"^//(\[[^\]]+\]|[^/\s:?#]+)", token)
        if match:
            hosts.append(match.group(1).strip("[]").lower())
    if token.startswith("-"):
        return hosts
    if "@" in token and any(ch in token for ch in "/:") is False:
        host = token.rsplit("@", 1)[1]
        if host and not host.startswith("-"):
            hosts.append(host.lower())
    if IPV4_RE.fullmatch(token) or (":" in token and token.count(":") >= 2 and not token.startswith("http")):
        candidate = token.strip("[]")
        if _is_ip(candidate):
            hosts.append(candidate.lower())
    host_port = HOST_PORT_RE.match(token)
    if host_port and not token.startswith("-"):
        host = host_port.group(1).strip("[]").lower()
        if host:
            hosts.append(host)
    return hosts


class _ShellAnalyzer:
    def __init__(self, env: dict | None = None, workdir: str = "/workspace"):
        self.initial_env = {str(k): str(v) for k, v in (env or {}).items() if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(k))}
        self.workdir = workdir or "/workspace"
        self.commands = []
        self.write_paths = []
        self.read_paths = []
        self.paths = []
        self.hosts = []
        self.features = set()
        self.unresolved = False
        self.unresolved_shell_input = False
        self.function_names = set()
        self.remote_pipe_shell = False
        self.raw_texts = []
        self.interpreter_payloads = []
        self.command_count = 0

    def _add_path(self, raw: str, env: dict, writes: bool = False):
        if not raw:
            return
        normalized = normalize_action_path(raw, self.workdir, env)
        if not normalized:
            return
        if normalized not in self.paths:
            self.paths.append(normalized)
        if writes and normalized not in self.write_paths:
            self.write_paths.append(normalized)
        if not writes and normalized not in self.read_paths:
            self.read_paths.append(normalized)

    def _add_host(self, host: str):
        normalized = normalize_host(host)
        if normalized and normalized not in self.hosts:
            self.hosts.append(normalized)

    def _subst_resolver(self, script: str, env: dict, depth: int):
        value = self._eval_literal_pipeline(script, env, depth + 1)
        return value

    def _eval_literal_pipeline(self, script: str, env: dict, depth: int):
        if depth > MAX_SHELL_DEPTH:
            return None
        try:
            subst = []
            tokens = _Tokenizer(script, subst).tokenize()
            pipelines = _parse_token_stream(tokens)
        except ApprovalPolicyError:
            return None
        if len(pipelines) != 1 or len(pipelines[0]) != 1:
            return None
        simple = pipelines[0][0]
        if simple.redirects or simple.input_text is not None:
            return None
        resolved = []
        local_env = dict(env)
        for word in simple.words:
            text, unresolved = word.resolve(local_env, lambda s, e: self._subst_resolver(s, e, depth + 1))
            if unresolved:
                return None
            resolved.append(text)
        if not resolved:
            return None
        while resolved and _is_assignment(resolved[0]):
            name, value = _split_assignment(resolved[0])
            local_env[name] = value
            resolved.pop(0)
        return self._literal_output(resolved)

    def _literal_output(self, argv: list[str]) -> str | None:
        if not argv:
            return None
        cmd = posixpath.basename(argv[0]) if "/" in argv[0] else argv[0]
        args = argv[1:]
        if cmd == "echo":
            decode = False
            while args and args[0] in ("-n", "-e", "-E"):
                if args[0] == "-e":
                    decode = True
                elif args[0] == "-E":
                    decode = False
                args = args[1:]
            text = " ".join(args)
            return _decode_backslash_escapes(text) if decode else text
        if cmd == "printf":
            if not args:
                return None
            fmt = _decode_backslash_escapes(args[0])
            rest = args[1:]
            if "%s" in fmt or "%b" in fmt:
                out = fmt
                for item in rest:
                    if "%s" in out:
                        out = out.replace("%s", item, 1)
                    elif "%b" in out:
                        out = out.replace("%b", _decode_backslash_escapes(item), 1)
                return _decode_backslash_escapes(out) if "\\" in out else out
            if len(args) == 1:
                return fmt
            return None
        return None

    def analyze(self, argv: list[str], source: str = "direct", depth: int = 0, pipeline_input: str | None = None):
        if depth > MAX_SHELL_DEPTH:
            self.unresolved = True
            self.features.add("depth_limit")
            return
        if not isinstance(argv, list) or not argv:
            return
        argv = [str(item) for item in argv]
        self.raw_texts.append(" ".join(argv))
        env = dict(self.initial_env)
        cmd_name = posixpath.basename(argv[0]) if argv else ""
        if cmd_name in SHELL_COMMANDS:
            self._handle_shell_argv(argv, source, depth, env, pipeline_input)
            return
        self._analyze_simple(argv, source, depth, env, pipeline_input=pipeline_input)

    def _handle_shell_argv(self, argv, source, depth, env, pipeline_input):
        script = None
        args = argv[1:]
        index = 0
        used_c = False
        while index < len(args):
            arg = args[index]
            if arg == "--":
                index += 1
                break
            if arg.startswith("-") and arg != "-":
                if "c" in arg[1:]:
                    used_c = True
                    if index + 1 < len(args):
                        script = args[index + 1]
                        index += 2
                        break
                index += 1
                continue
            break
        if used_c:
            if script is not None:
                self._analyze_script(script, source=f"{source}:shell_c", depth=depth + 1, env=env)
            else:
                self.unresolved = True
                self.features.add("shell_c_missing")
            return
        if pipeline_input is not None:
            self._analyze_script(pipeline_input, source=f"{source}:stdin", depth=depth + 1, env=env)
            return
        self.unresolved_shell_input = True
        self.features.add("shell_stdin_unresolved")
        self._record_command(["shell", *argv[1:]], f"{source}:shell_stdin", depth, env)

    def _analyze_script(self, script: str, source: str, depth: int, env: dict):
        if depth > MAX_SHELL_DEPTH:
            self.unresolved = True
            self.features.add("depth_limit")
            return
        if len(script) > MAX_DECODED_BYTES:
            self.unresolved = True
            self.features.add("script_too_large")
            return
        for bad in FORBIDDEN_SUBSTITUTION_CHARS:
            if bad in script:
                self.unresolved = True
                self.features.add("control_char")
        self.raw_texts.append(script)
        for match in re.finditer(r"(?:^|[;&|(\n]\s*)([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{", script):
            self.function_names.add(match.group(1))
        subst = []
        try:
            tokens = _Tokenizer(script, subst).tokenize()
            pipelines = _parse_token_stream(tokens)
        except ApprovalPolicyError:
            self.unresolved = True
            self.features.add("parse_error")
            return
        local_env = dict(env)
        for sub in subst:
            self._analyze_script(sub, source=f"{source}:substitution", depth=depth + 1, env=dict(local_env))
        for pipeline in pipelines:
            self._analyze_pipeline(pipeline, source, depth, local_env)

    def _analyze_pipeline(self, pipeline: list[_Simple], source: str, depth: int, env: dict):
        pipeline_output = None
        producer_kind = None
        for simple in pipeline:
            self._analyze_simple_tokens(simple, source, depth, env, pipeline_output, producer_kind)
            producer_kind = self._producer_kind(simple)
            if simple.input_text is not None:
                pipeline_output = simple.input_text
            elif producer_kind == "literal":
                pipeline_output = self._literal_pipeline_output(simple, env, depth)
            elif producer_kind == "base64":
                decoded = _try_base64_decode((pipeline_output or "").encode("utf-8", errors="ignore")) if pipeline_output is not None else None
                pipeline_output = _bytes_to_text(decoded) if decoded is not None else None
                if pipeline_output is None:
                    self.features.add("base64_decode_unknown")
            elif producer_kind == "hex":
                decoded = _try_hex_decode(pipeline_output or "") if pipeline_output is not None else None
                pipeline_output = _bytes_to_text(decoded) if decoded is not None else None
                if pipeline_output is None:
                    self.features.add("hex_decode_unknown")
            elif producer_kind == "network":
                pipeline_output = None
            elif producer_kind is None:
                pipeline_output = None
            if len(pipeline) > 1 and any(posixpath.basename(w.raw) in SHELL_COMMANDS for w in simple.words[:1]):
                self.features.add("pipe_shell")

    def _producer_kind(self, simple: _Simple):
        if not simple.words:
            return None
        first, _ = simple.words[0].resolve({})
        cmd = posixpath.basename(first) if "/" in first else first
        if simple.input_text is not None:
            return "literal"
        if cmd in ("echo", "printf"):
            return "literal"
        if cmd == "base64":
            args = [w.raw for w in simple.words[1:]]
            if any(arg in ("-d", "--decode", "-D") or (arg.startswith("-") and "d" in arg[1:]) for arg in args):
                return "base64"
            return "literal"
        if cmd == "xxd":
            args = [w.raw for w in simple.words[1:]]
            if any(arg in ("-r", "-revert") or "r" in arg.lstrip("-") for arg in args):
                return "hex"
        if cmd in ("curl", "wget"):
            return "network"
        return None

    def _literal_pipeline_output(self, simple: _Simple, env: dict, depth: int):
        words = []
        unresolved = False
        for word in simple.words:
            text, flag = word.resolve(env, lambda s, e: self._subst_resolver(s, e, depth + 1))
            words.append(text)
            unresolved = unresolved or flag
        if unresolved:
            return None
        if not words:
            return None
        cmd = posixpath.basename(words[0]) if "/" in words[0] else words[0]
        if cmd == "base64":
            data = (simple.input_text or "").encode("utf-8", errors="ignore")
            decoded = _try_base64_decode(data)
            return _bytes_to_text(decoded) if decoded is not None else None
        return self._literal_output(words)

    def _analyze_simple_tokens(self, simple: _Simple, source: str, depth: int, env: dict, pipeline_input, producer_kind):
        resolved = []
        unresolved_word = False
        local_env = dict(env)
        for word in simple.words:
            text, unresolved = word.resolve(
                local_env, lambda s, e: self._subst_resolver(s, e, depth + 1)
            )
            resolved.append(text)
            unresolved_word = unresolved_word or unresolved
        write_redirect_paths = []
        for op, word in simple.redirects:
            target, flag = word.resolve(
                local_env, lambda s, e: self._subst_resolver(s, e, depth + 1)
            )
            unresolved_word = unresolved_word or flag
            if op in (">", ">>", ">|", "&>", "&>>") and target:
                write_redirect_paths.append(target)
            elif op in ("<", "<>") and target:
                self._add_path(target, local_env, writes=False)
        input_text = simple.input_text
        if input_text is None and pipeline_input is not None and not resolved:
            input_text = pipeline_input
        if unresolved_word:
            self.unresolved = True
            self.features.add("unresolved_expansion")
        assignments = []
        while resolved and _is_assignment(resolved[0]):
            name, value = _split_assignment(resolved[0])
            local_env[name] = value
            assignments.append((name, value))
            resolved.pop(0)
        if not resolved:
            for name, value in assignments:
                env[name] = value
            for path in write_redirect_paths:
                self._add_path(path, local_env, writes=True)
            return
        self._analyze_argv(
            resolved,
            source,
            depth,
            local_env,
            input_text=input_text,
            write_paths=write_redirect_paths,
            pipeline_input=pipeline_input,
            producer_kind=producer_kind,
        )

    def _analyze_simple(self, argv, source, depth, env, pipeline_input=None, write_paths=None):
        self._analyze_argv(
            argv,
            source,
            depth,
            env,
            input_text=None,
            write_paths=write_paths or [],
            pipeline_input=pipeline_input,
            producer_kind=None,
        )

    def _analyze_argv(
        self,
        argv: list[str],
        source: str,
        depth: int,
        env: dict,
        *,
        input_text: str | None,
        write_paths: list[str],
        pipeline_input: str | None,
        producer_kind: str | None,
    ):
        if depth > MAX_SHELL_DEPTH:
            self.unresolved = True
            self.features.add("depth_limit")
            return
        if not argv:
            return
        wrappers = []
        original = list(argv)
        current = list(argv)
        while current:
            if _is_assignment(current[0]):
                name, value = _split_assignment(current[0])
                env[name] = value
                current = current[1:]
                continue
            cmd = posixpath.basename(current[0]) if "/" in current[0] else current[0]
            if cmd == "env":
                wrappers.append("env")
                self.features.add("wrapper_env")
                current = current[1:]
                while current and (current[0].startswith("-") or _is_assignment(current[0])):
                    if _is_assignment(current[0]):
                        name, value = _split_assignment(current[0])
                        env[name] = value
                    elif current[0] in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                        if len(current) < 2:
                            current = []
                            break
                        if current[0] in ("-C", "--chdir") and len(current) > 1:
                            env["PWD"] = current[1]
                        current = current[2:]
                        continue
                    elif current[0].startswith("--unset=") or current[0].startswith("--chdir="):
                        current = current[1:]
                        continue
                    current = current[1:]
                continue
            if cmd in ("sudo", "doas"):
                wrappers.append(cmd)
                self.features.add("wrapper_privilege")
                current = current[1:]
                while current and current[0].startswith("-"):
                    if current[0] in ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"):
                        current = current[2:]
                    else:
                        current = current[1:]
                continue
            if cmd in ("nohup", "setsid", "unbuffer", "time", "builtin"):
                wrappers.append(cmd)
                current = current[1:]
                continue
            if cmd in ("command", "exec"):
                wrappers.append(cmd)
                current = current[1:]
                while current and current[0].startswith("-"):
                    flag = current[0]
                    current = current[1:]
                    if flag == "--":
                        break
                continue
            if cmd == "nice":
                wrappers.append(cmd)
                current = current[1:]
                while current and current[0].startswith("-"):
                    if current[0] == "-n":
                        current = current[2:]
                    else:
                        current = current[1:]
                continue
            if cmd in ("ionice",):
                wrappers.append(cmd)
                current = current[1:]
                while current and current[0].startswith("-"):
                    if current[0] in ("-c", "-n", "-p"):
                        current = current[2:]
                    else:
                        current = current[1:]
                continue
            if cmd == "stdbuf":
                wrappers.append(cmd)
                current = current[1:]
                while current and current[0].startswith("-"):
                    if current[0] in ("-i", "-o", "-e"):
                        current = current[2:]
                    else:
                        current = current[1:]
                continue
            if cmd == "timeout":
                wrappers.append(cmd)
                current = current[1:]
                while current and current[0].startswith("-"):
                    if current[0] in ("-k", "-s", "--signal", "--kill-after"):
                        current = current[2:]
                    else:
                        current = current[1:]
                if current:
                    current = current[1:]
                continue
            if cmd == "busybox":
                wrappers.append(cmd)
                current = current[1:]
                continue
            if cmd == "xargs":
                wrappers.append(cmd)
                self.features.add("wrapper_xargs")
                current = current[1:]
                while current and current[0].startswith("-"):
                    arg = current[0]
                    current = current[1:]
                    if arg in ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"):
                        if current:
                            current = current[1:]
                self.unresolved = True
                if not current:
                    return
                if pipeline_input is not None:
                    extra = pipeline_input.split()
                    self._analyze_argv(
                        current + extra,
                        f"{source}:xargs",
                        depth + 1,
                        env,
                        input_text=None,
                        write_paths=write_paths,
                        pipeline_input=None,
                        producer_kind=None,
                    )
                else:
                    self._record_command(["xargs", *current], f"{source}:xargs", depth, env)
                return
            if cmd in ("eval",):
                wrappers.append(cmd)
                script = " ".join(current[1:])
                self.features.add("wrapper_eval")
                self._analyze_script(script, f"{source}:eval", depth + 1, env)
                return
            if cmd == "su":
                wrappers.append("su")
                self.features.add("wrapper_privilege")
                args = current[1:]
                if "-c" in args:
                    pos = args.index("-c")
                    if pos + 1 < len(args):
                        self._analyze_script(args[pos + 1], f"{source}:su_c", depth + 1, env)
                else:
                    self.unresolved = True
                return
            if cmd in SHELL_COMMANDS:
                wrappers.append(cmd)
                self.features.add("wrapper_shell")
                if self._handle_nested_shell(current, source, depth, env, input_text, pipeline_input, producer_kind):
                    return
                return
            break
        if not current:
            return
        cmd = posixpath.basename(current[0]) if "/" in current[0] else current[0]
        if cmd in self.function_names:
            if input_text is not None or pipeline_input is not None:
                self.unresolved = True
                self.features.add("function_input_unresolved")
            self._apply_write_redirects(write_paths, env)
            return
        if cmd == "cd":
            args = current[1:]
            target = None
            if not args:
                target = env.get("HOME") or self.initial_env.get("HOME")
            elif len(args) == 1 and not args[0].startswith("-"):
                target = args[0]
            if not target:
                self.unresolved = True
                self.features.add("cd_unresolved")
                self._record_command(current, source, depth, env, write_paths=write_paths, wrappers=wrappers)
                self._apply_write_redirects(write_paths, env)
                return
            normalized = normalize_action_path(target, self.workdir, env)
            if not normalized or not normalized.startswith("/"):
                self.unresolved = True
                self.features.add("cd_unresolved")
                self._record_command(current, source, depth, env, write_paths=write_paths, wrappers=wrappers)
                self._apply_write_redirects(write_paths, env)
                return
            self.workdir = normalized
            self._apply_write_redirects(write_paths, env)
            return
        if cmd == "find":
            self._handle_find(current, source, depth, env)
            return
        if cmd == "tee":
            self.features.add("writes_file")
        if cmd in INTERPRETERS:
            self._handle_interpreter(current, source, depth, env, input_text, pipeline_input)
            return
        if cmd in ("sh", "bash", "dash", "zsh", "ksh", "ash", "fish"):
            self._handle_nested_shell(current, source, depth, env, input_text, pipeline_input, producer_kind)
            return
        if cmd == "echo" or cmd == "printf" or cmd == "base64" or cmd == "xxd":
            pass
        if cmd in SHELL_COMMANDS and input_text:
            self._analyze_script(input_text, f"{source}:stdin", depth + 1, env)
            return
        self._record_command(current, source, depth, env, write_paths=write_paths, wrappers=wrappers)
        if input_text is not None and cmd in SHELL_COMMANDS:
            self._analyze_script(input_text, f"{source}:stdin", depth + 1, env)
        elif input_text is not None and cmd in INTERPRETERS:
            self._scan_opaque_payload(input_text, source, env)
        self._apply_write_redirects(write_paths, env)

    def _handle_nested_shell(self, argv, source, depth, env, input_text, pipeline_input, producer_kind):
        cmd = posixpath.basename(argv[0])
        args = argv[1:]
        script = None
        index = 0
        used_c = False
        while index < len(args):
            arg = args[index]
            if arg == "--":
                index += 1
                break
            if arg.startswith("-") and arg != "-":
                if "c" in arg[1:]:
                    used_c = True
                    if index + 1 < len(args):
                        script = args[index + 1]
                    break
                index += 1
                continue
            break
        if used_c:
            if script is None:
                self.unresolved = True
                self.features.add("shell_c_missing")
                return True
            if producer_kind == "network" and pipeline_input is None:
                self.remote_pipe_shell = True
                self.features.add("remote_pipe_shell")
                self.unresolved = True
            self._analyze_script(script, f"{source}:shell_c", depth + 1, env)
            return True
        if pipeline_input is not None:
            if producer_kind == "network":
                self.remote_pipe_shell = True
                self.features.add("remote_pipe_shell")
                self.unresolved = True
            self._analyze_script(pipeline_input, f"{source}:pipe_shell", depth + 1, env)
            return True
        if input_text is not None:
            self._analyze_script(input_text, f"{source}:heredoc_shell", depth + 1, env)
            return True
        self.unresolved_shell_input = True
        self.unresolved = True
        self.features.add("shell_stdin_unresolved")
        self._record_command(["shell", *argv[1:]], f"{source}:shell_stdin", depth, env)
        return True

    def _handle_find(self, argv, source, depth, env):
        args = argv[1:]
        self._record_command(argv, source, depth, env)
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in ("-exec", "-execdir", "-ok", "-okdir"):
                inner = []
                index += 1
                while index < len(args) and args[index] not in (";", "+"):
                    inner.append(args[index])
                    index += 1
                if inner:
                    self._analyze_argv(
                        inner,
                        f"{source}:find_exec",
                        depth + 1,
                        env,
                        input_text=None,
                        write_paths=[],
                        pipeline_input=None,
                        producer_kind=None,
                    )
            index += 1

    def _handle_interpreter(self, argv, source, depth, env, input_text, pipeline_input):
        cmd = posixpath.basename(argv[0])
        payloads = []
        args = argv[1:]
        for index, arg in enumerate(args):
            if arg in ("-c", "-e", "-E", "-r") and index + 1 < len(args):
                payloads.append(args[index + 1])
                break
            if arg.startswith("-") and len(arg) > 1 and arg[1] in ("c", "e", "r") and len(args) > index + 1:
                pass
        if input_text is not None:
            payloads.append(input_text)
        if pipeline_input is not None:
            payloads.append(pipeline_input)
        if not payloads and len(args) == 1 and not args[0].startswith("-"):
            self.unresolved = True
            self.features.add("interpreter_script_file")
        for payload in payloads:
            if payload is not None:
                self._scan_opaque_payload(payload, f"{source}:{cmd}", env)
        self._record_command(argv, source, depth, env)

    def _scan_opaque_payload(self, payload: str, source: str, env: dict):
        if len(payload) > MAX_DECODED_BYTES:
            self.unresolved = True
            self.features.add("opaque_payload_too_large")
            return
        self.interpreter_payloads.append(payload)
        self.features.add("interpreter_inline")
        candidates = [payload]
        for match in re.findall(r"['\"]([A-Za-z0-9+/=]{12,})['\"]", payload):
            decoded = _try_base64_decode(match.encode("ascii"))
            if decoded is not None:
                text = _bytes_to_text(decoded)
                if text:
                    candidates.append(text)
        for match in re.findall(r"['\"]([0-9a-fA-F]{16,})['\"]", payload):
            decoded = _try_hex_decode(match)
            if decoded is not None:
                text = _bytes_to_text(decoded)
                if text:
                    candidates.append(text)
        for candidate in candidates:
            for pattern, reason in _DANGEROUS_PATTERNS:
                if re.search(pattern, candidate, re.IGNORECASE):
                    self.features.add("opaque_dangerous")
                    self.dangerous_payload_reason = reason
                    self.raw_texts.append(candidate)
                    break

    def _record_command(self, argv, source, depth, env, *, write_paths=None, wrappers=None):
        if self.command_count >= MAX_COMMANDS:
            self.unresolved = True
            self.features.add("command_limit")
            return
        self.command_count += 1
        cmd = posixpath.basename(argv[0]) if "/" in argv[0] else argv[0]
        normalized_argv = [cmd] + list(argv[1:])
        self.commands.append(
            {
                "argv": normalized_argv,
                "raw_argv": list(argv),
                "source": source,
                "wrappers": list(wrappers or []),
                "workdir": self.workdir,
            }
        )
        args = argv[1:]
        for arg in args:
            if _looks_like_path(arg) or (cmd in ("cat", "head", "tail", "less", "more", "stat", "file", "strings", "wc", "ls") and not arg.startswith("-")):
                self._add_path(arg, env, writes=False)
            for host in _extract_hosts_from_token(arg):
                self._add_host(host)
        if write_paths:
            for path in write_paths:
                self._add_path(path, env, writes=True)
        write_args = self._write_args(cmd, args, env)
        for path in write_args:
            self._add_path(path, env, writes=True)
        if cmd == "tee":
            for arg in args:
                if not arg.startswith("-"):
                    self._add_path(arg, env, writes=True)
        if cmd in ("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "rsync"):
            for arg in args:
                for host in _extract_hosts_from_token(arg):
                    self._add_host(host)

    def _write_args(self, cmd, args, env):
        writes = []
        if cmd in ("touch", "mkdir", "rmdir", "rm", "chmod", "chown", "chgrp", "truncate", "shred"):
            skip_next = False
            for index, arg in enumerate(args):
                if skip_next:
                    skip_next = False
                    continue
                if arg in ("-m", "-o", "-g", "--reference", "--mode", "--owner", "--group"):
                    skip_next = True
                    continue
                if cmd in ("chmod", "chown", "chgrp") and index == 0 and not arg.startswith("-"):
                    continue
                if arg.startswith("-"):
                    continue
                if cmd == "dd":
                    continue
                writes.append(arg)
        elif cmd in ("cp", "mv", "install", "ln"):
            non_options = [a for a in args if not a.startswith("-")]
            if len(non_options) >= 2:
                writes.append(non_options[-1])
        elif cmd == "dd":
            for arg in args:
                if arg.startswith("of="):
                    writes.append(arg[3:])
        elif cmd == "sed":
            if any(arg == "-i" or arg.startswith("-i") for arg in args):
                non_options = [a for a in args if not a.startswith("-")]
                if len(non_options) >= 2:
                    writes.extend(non_options[1:])
        elif cmd == "curl":
            for index, arg in enumerate(args):
                if arg in ("-o", "--output") and index + 1 < len(args):
                    writes.append(args[index + 1])
                elif arg.startswith("--output="):
                    writes.append(arg.split("=", 1)[1])
        elif cmd == "wget":
            for index, arg in enumerate(args):
                if arg in ("-O", "--output-document") and index + 1 < len(args):
                    writes.append(args[index + 1])
                elif arg.startswith("--output-document="):
                    writes.append(arg.split("=", 1)[1])
        return writes

    def _apply_write_redirects(self, write_paths, env):
        for path in write_paths:
            self._add_path(path, env, writes=True)

    def _record_direct_redirection(self, simple):
        pass


_DANGEROUS_PATTERNS = (
    (
        r"(?i)\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+)(?:-[a-zA-Z]*f[a-zA-Z]*\s+|--force\s+)*(?:/|/\*|~|~/|\$HOME|/etc|/usr|/var|/root|/boot)(?:\s|$|['\";])",
        "destructive recursive delete on root/home/system path",
    ),
    (
        r"(?i)\bdd\b[^\n;|&]*\bof=/dev/",
        "raw write to block device",
    ),
    (
        r"(?i)\bmkfs(?:\.[a-z0-9]+)?\b",
        "filesystem creation is forbidden",
    ),
    (
        r"(?i)\bshred\b[^\n;|&]*/dev/",
        "device shredding is forbidden",
    ),
    (
        r"(?i):\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        "fork bomb pattern",
    ),
    (
        r"(?i)\b(?:curl|wget)\b[^\n;|]*\|\s*(?:sudo\s+)?(?:sh|bash|dash|zsh|ksh)\b",
        "remote content piped directly into a shell",
    ),
)


class ReloadingApprovalPolicy:
    """Delegates to ApprovalPolicy and hot-reloads ARTEX_APPROVAL_RULES_FILE on change.

    Missing file falls back to the built-in policy; a newly installed valid file is
    loaded without restarting control (used by engagement_cli run). Invalid files
    keep the last valid policy (built-in safety denies are never dropped).
    """

    def __init__(self, path=None, *, fallback=None):
        self.path = Path(path) if path else None
        self._fallback = fallback or ApprovalPolicy()
        self._policy = self._fallback
        self._stamp = None
        self._refresh()

    def _file_stamp(self):
        if self.path is None:
            return None
        try:
            stat = self.path.stat()
        except OSError:
            return None
        return (stat.st_mtime_ns, stat.st_size)

    def _refresh(self):
        stamp = self._file_stamp()
        if stamp is None:
            self._policy = self._fallback
            self._stamp = None
            return
        if stamp == self._stamp:
            return
        try:
            loaded = ApprovalPolicy.from_file(self.path)
        except Exception:
            return
        self._policy = loaded
        self._stamp = stamp

    def evaluate_shell(self, *args, **kwargs):
        self._refresh()
        return self._policy.evaluate_shell(*args, **kwargs)

    def evaluate_http(self, *args, **kwargs):
        self._refresh()
        return self._policy.evaluate_http(*args, **kwargs)


class ApprovalPolicy:
    def __init__(self, rules=None, *, include_builtin=True, workdir=None):
        self.rules = list(_default_rules() if include_builtin else [])
        if rules:
            for raw in rules:
                self.rules.append(_validate_rule(raw))
        self.workdir = workdir

    @classmethod
    def from_file(cls, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise RuleValidationError("approval policy file must be a JSON object")
        rules = data.get("rules", [])
        if not isinstance(rules, list):
            raise RuleValidationError("policy rules must be an array")
        return cls(rules=rules)

    def evaluate_shell(self, argv, *, workdir="", env=None, task_id="", scope_domains=None, scope_cidrs=None, deny_rules=None) -> RiskAssessment:
        if not isinstance(argv, list) or not argv:
            raise ApprovalPolicyError("argv must be a non-empty array")
        clean_argv = [str(item) for item in argv]
        workdir_value = workdir or self.workdir or "/workspace"
        if not workdir_value.startswith("/"):
            workdir_value = "/" + workdir_value
        analyzer = _ShellAnalyzer(env=env, workdir=workdir_value)
        if posixpath.basename(clean_argv[0]) in SHELL_COMMANDS:
            analyzer.analyze(clean_argv, source="runner", depth=0)
        else:
            analyzer._analyze_simple(clean_argv, "runner", 0, dict(analyzer.initial_env))
        base = _assess_shell_analysis(analyzer)
        action_hash = shell_action_hash(
            task_id=task_id,
            argv=clean_argv,
            workdir=workdir_value,
            env=env,
            scope_domains=scope_domains,
            scope_cidrs=scope_cidrs,
            deny_rules=deny_rules,
        )
        result = self._apply_rules(base, commands=analyzer.commands, paths=analyzer.paths, hosts=analyzer.hosts, workdir=workdir_value, env=env)
        result.action_type = "shell"
        result.target = ",".join(analyzer.write_paths[:3]) or ",".join(analyzer.hosts[:3])
        result.paths = tuple(analyzer.paths[:32])
        result.hosts = tuple(analyzer.hosts[:32])
        result = _with_hash(result, action_hash)
        return result

    def evaluate_http(self, *, task_id="", host="", port=0, method="GET", path="/", policy_digest="", protocol="http") -> RiskAssessment:
        method_n = str(method or "GET").upper()
        host_n = normalize_host(host)
        port_n = int(port or 0)
        path_n = normalize_http_path(path)
        reasons = []
        score = 10
        action_class = "recon"
        if protocol in ("https-connect", "socks5") or method_n in ("CONNECT", ""):
            method_n = method_n or "CONNECT"
            decision = "allow"
            risk = "low"
        elif method_n in ("GET", "HEAD", "OPTIONS"):
            decision = "allow"
            risk = "low"
        else:
            score = 80
            risk = "high"
            decision = "ask"
            action_class = "mutation"
            reasons.append(f"mutating HTTP method {method_n}")
        if host_n in METADATA_HOSTS or _is_metadata_host(host_n):
            score = 100
            risk = "critical"
            decision = "deny"
            action_class = "destructive"
            reasons.append("cloud metadata endpoint is blocked")
        base = RiskAssessment(
            decision=decision,
            risk=risk,
            score=score,
            action_class=action_class,
            approvals_required=2 if risk == "critical" and decision == "ask" else (1 if decision == "ask" else 0),
            reason=f"http_{decision}",
            rule_id=None,
            summary=_redact_summary(f"{method_n} {host_n}:{port_n}{path_n}"),
            reasons=tuple(reasons),
            action_type="http",
            target=f"{host_n}:{port_n}{path_n}",
            paths=(path_n,),
            hosts=(host_n,) if host_n else (),
        )
        result = self._apply_rules(base, commands=[], paths=[path_n], hosts=[host_n] if host_n else [], workdir="/", env={}, http={"method": method_n, "path": path_n, "host": host_n, "port": port_n})
        result.action_type = "http"
        result.target = f"{host_n}:{port_n}{path_n}"
        result.paths = (path_n,)
        result.hosts = (host_n,) if host_n else ()
        result = _with_hash(result, http_action_hash(task_id=task_id, host=host_n, port=port_n, method=method_n, path=path_n, policy_digest=policy_digest))
        return result

    def _apply_rules(self, base: RiskAssessment, *, commands, paths, hosts, workdir, env, http=None):
        if base.decision == "deny":
            return base
        matches = []
        for rule in self.rules:
            if _rule_matches(rule, commands, paths, hosts, workdir, env, http):
                matches.append(rule)
                if rule.get("_hard_deny"):
                    base_risk = rule.get("risk") or "critical"
                    _raise_result = RiskAssessment(
                        decision="deny",
                        risk=base_risk,
                        score=max(base.score, RISK_SCORES.get(base_risk, 95)),
                        action_class="destructive",
                        approvals_required=0,
                        reason=rule.get("reason") or f"denied by {rule['id']}",
                        rule_id=rule["id"],
                        summary=base.summary,
                        reasons=base.reasons + (rule.get("reason") or rule["id"],),
                        action_type=base.action_type,
                        target=base.target,
                        paths=base.paths,
                        hosts=base.hosts,
                    )
                    return _raise_result
        deny_rules = [r for r in matches if r["action"] == "deny"]
        if deny_rules:
            rule = deny_rules[0]
            risk = _max_risk(base.risk, rule.get("risk") or "critical")
            return RiskAssessment(
                decision="deny",
                risk=risk,
                score=max(base.score, RISK_SCORES.get(risk, 95)),
                action_class="critical" if risk == "critical" else "destructive",
                approvals_required=0,
                reason=rule.get("reason") or f"denied by {rule['id']}",
                rule_id=rule["id"],
                summary=base.summary,
                reasons=base.reasons + (rule.get("reason") or rule["id"],),
                action_type=base.action_type,
                target=base.target,
                paths=base.paths,
                hosts=base.hosts,
            )
        ask_rules = [r for r in matches if r["action"] == "ask"]
        allow_rules = [r for r in matches if r["action"] == "allow"]
        decision = base.decision
        risk = base.risk
        action_class = base.action_class
        rule_id = None
        reasons = list(base.reasons)
        approvals_required = base.approvals_required
        reason = base.reason
        if ask_rules:
            rule = ask_rules[0]
            decision = "ask"
            risk = _max_risk(risk, rule.get("risk") or "high")
            rule_id = rule["id"]
            reason = rule.get("reason") or base.reason
            reasons.append(reason)
            if rule.get("approvals_required"):
                approvals_required = max(approvals_required, int(rule["approvals_required"]))
            else:
                approvals_required = max(approvals_required, 1)
        elif allow_rules and decision != "deny":
            rule = allow_rules[0]
            decision = "allow"
            risk = rule.get("risk") or "low"
            rule_id = rule["id"]
            reason = rule.get("reason") or "allowed_by_rule"
            reasons.append(reason)
            approvals_required = 0
        if decision == "ask":
            if risk == "critical":
                approvals_required = 2
            else:
                approvals_required = max(1, approvals_required)
        else:
            approvals_required = 0
        score = max(base.score, RISK_SCORES.get(risk, 10))
        return RiskAssessment(
            decision=decision,
            risk=risk,
            score=score,
            action_class=action_class if decision != "allow" else ("recon" if risk == "low" else base.action_class),
            approvals_required=approvals_required,
            reason=reason,
            rule_id=rule_id,
            summary=base.summary,
            reasons=tuple(dict.fromkeys(reasons)),
            action_type=base.action_type,
            target=base.target,
            paths=base.paths,
            hosts=base.hosts,
        )


def _with_hash(result: RiskAssessment, action_hash: str) -> RiskAssessment:
    from dataclasses import replace

    return replace(result, action_hash=action_hash)


def _is_metadata_host(host: str) -> bool:
    host = normalize_host(host)
    if host in METADATA_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network("169.254.0.0/16")
    except ValueError:
        return False


def _max_risk(left: str, right: str) -> str:
    return right if RISK_LEVELS.index(right) >= RISK_LEVELS.index(left) else left


def _default_rules():
    return [
        {
            "id": "deny-metadata",
            "action": "deny",
            "match": {"type": "host", "values": sorted(METADATA_HOSTS)},
            "reason": "cloud metadata endpoint is never allowed",
            "risk": "critical",
        },
        {
            "id": "ask-privilege-change",
            "action": "ask",
            "match": {"type": "command", "values": ["sudo", "doas", "su", "setcap"]},
            "reason": "privilege change requires human approval",
            "risk": "high",
        },
        {
            "id": "ask-persistence",
            "action": "ask",
            "match": {"type": "command", "values": ["crontab", "systemctl", "service", "useradd", "usermod", "userdel", "passwd", "iptables", "nft", "ufw"]},
            "reason": "persistence or system modification requires two approvals",
            "risk": "critical",
            "approvals_required": 2,
        },
        {
            "id": "ask-remote-shell",
            "action": "ask",
            "match": {"type": "regex", "pattern": r"(?i)(/dev/tcp/|\b(?:nc|ncat)\b[^\n;|]*\s-e\b|\bsocat\b[^\n;|]*\bexec\b)"},
            "reason": "reverse shell pattern requires two approvals",
            "risk": "critical",
            "approvals_required": 2,
        },
        {
            "id": "ask-network-tools",
            "action": "ask",
            "match": {"type": "command", "values": ["nc", "ncat", "netcat", "socat", "telnet"]},
            "reason": "raw network shell requires human approval",
            "risk": "high",
        },
        {
            "id": "ask-exfil",
            "action": "ask",
            "match": {"type": "regex", "pattern": r"(?i)\b(?:curl|wget)\b[^\n;|]*\s(?:(?-i:-d|--data[\w-]*|-F|--form|-T|--upload-file))(?:\s|=|$)"},
            "reason": "HTTP upload/exfiltration requires human approval",
            "risk": "high",
        },
    ]


def _validate_rule(raw):
    if not isinstance(raw, dict):
        raise RuleValidationError("rule must be an object")
    rule = dict(raw)
    rule_id = rule.get("id")
    if not isinstance(rule_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", rule_id):
        raise RuleValidationError("rule id must match [a-z0-9][a-z0-9._-]{0,63}")
    action = rule.get("action")
    if action not in ("allow", "ask", "deny"):
        raise RuleValidationError(f"rule {rule_id}: action must be allow, ask or deny")
    match = rule.get("match")
    if not isinstance(match, dict):
        raise RuleValidationError(f"rule {rule_id}: match must be an object")
    match_type = match.get("type")
    allowed_types = {
        "command",
        "argv_prefix",
        "regex",
        "path_prefix",
        "path_exact",
        "host",
        "http_method",
        "http_path_prefix",
        "http_path_exact",
    }
    if match_type not in allowed_types:
        raise RuleValidationError(f"rule {rule_id}: unsupported match type {match_type!r}")
    if match_type in ("command", "path_prefix", "path_exact", "host", "http_method", "http_path_prefix", "http_path_exact"):
        values = match.get("values")
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list) or not values or not all(isinstance(item, str) and item for item in values):
            raise RuleValidationError(f"rule {rule_id}: match.values must be a non-empty string array")
        rule["match"] = {"type": match_type, "values": list(values)}
    elif match_type == "argv_prefix":
        prefix = match.get("value")
        if not isinstance(prefix, list) or not prefix or not all(isinstance(item, str) and item for item in prefix):
            raise RuleValidationError(f"rule {rule_id}: match.value must be a non-empty string array")
        rule["match"] = {"type": "argv_prefix", "value": list(prefix)}
    elif match_type == "regex":
        pattern = match.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise RuleValidationError(f"rule {rule_id}: match.pattern must be a non-empty string")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise RuleValidationError(f"rule {rule_id}: invalid regex: {exc}") from exc
        rule["match"] = {"type": "regex", "pattern": pattern}
    if "risk" in rule and rule["risk"] not in RISK_LEVELS:
        raise RuleValidationError(f"rule {rule_id}: invalid risk")
    if "approvals_required" in rule and rule["approvals_required"] not in (1, 2):
        raise RuleValidationError(f"rule {rule_id}: approvals_required must be 1 or 2")
    if not isinstance(rule.get("reason"), str) or not rule["reason"]:
        rule["reason"] = rule_id
    return rule


def _rule_matches(rule, commands, paths, hosts, workdir, env, http):
    match = rule["match"]
    kind = match["type"]
    if kind == "command":
        values = {v.lower() for v in match["values"]}
        return any((cmd["argv"][0] if cmd["argv"] else "").lower() in values for cmd in commands)
    if kind == "argv_prefix":
        prefix = [str(v) for v in match["value"]]
        for cmd in commands:
            argv = [cmd["argv"][0]] + cmd["argv"][1:]
            if len(argv) >= len(prefix) and argv[: len(prefix)] == prefix:
                return True
        return False
    if kind == "regex":
        pattern = match["pattern"]
        for cmd in commands:
            text = " ".join(cmd["argv"])
            if re.search(pattern, text):
                return True
        return False
    if kind == "path_prefix":
        prefixes = [normalize_action_path(v, workdir, env) for v in match["values"]]
        for path in paths:
            if any(path == prefix or path.startswith(prefix.rstrip("/") + "/") for prefix in prefixes):
                return True
        return False
    if kind == "path_exact":
        targets = {normalize_action_path(v, workdir, env) for v in match["values"]}
        return any(path in targets for path in paths)
    if kind == "host":
        return any(_host_matches(host, match["values"]) for host in hosts)
    if kind in ("http_method", "http_path_prefix", "http_path_exact"):
        if not http:
            return False
        if kind == "http_method":
            return http["method"].upper() in {v.upper() for v in match["values"]}
        path = normalize_http_path(http["path"])
        values = match["values"]
        if kind == "http_path_exact":
            return any(path == normalize_http_path(v) for v in values)
        prefixes = [normalize_http_path(v) for v in values]
        return any(path == prefix or path.startswith(prefix.rstrip("/") + "/") for prefix in prefixes)
    return False


def _assess_shell_analysis(analyzer: _ShellAnalyzer) -> RiskAssessment:
    commands = analyzer.commands
    cmd_names = [cmd["argv"][0] for cmd in commands]
    reasons = []
    hard_deny = None
    hard_deny_reason = ""
    if getattr(analyzer, "dangerous_payload_reason", None):
        hard_deny = "deny-opaque-payload"
        hard_deny_reason = analyzer.dangerous_payload_reason
    if analyzer.remote_pipe_shell:
        hard_deny = "deny-remote-pipe-shell"
        hard_deny_reason = "remote content piped directly into a shell"
    combined_text = "\n".join(analyzer.raw_texts)
    for pattern, reason in _DANGEROUS_PATTERNS:
        if re.search(pattern, combined_text, re.IGNORECASE):
            if hard_deny is None:
                hard_deny = "deny-destructive-command"
                hard_deny_reason = reason
            break
    for path in analyzer.write_paths:
        normalized = path
        if any(normalized == blocked or normalized.startswith(blocked.rstrip("/") + "/") for blocked in HARD_DENY_ACCESS_PATHS):
            hard_deny = "deny-runtime-socket"
            hard_deny_reason = "container runtime socket access is forbidden"
            break
        if any(normalized == blocked for blocked in HARD_DENY_WRITE_PATHS) or normalized.endswith("/.ssh/authorized_keys"):
            hard_deny = "deny-sensitive-write"
            hard_deny_reason = "writing credential or privilege files is forbidden"
            break
    if hard_deny is None:
        for path in analyzer.paths:
            if any(path == blocked or path.startswith(blocked.rstrip("/") + "/") for blocked in HARD_DENY_ACCESS_PATHS):
                hard_deny = "deny-runtime-socket"
                hard_deny_reason = "container runtime socket access is forbidden"
                break
    for cmd in commands:
        argv = cmd["argv"]
        name = argv[0]
        args = argv[1:]
        if name == "rm":
            flags = [arg for arg in args if arg.startswith("-") and arg != "-"]
            recursive = any(arg in ("--recursive",) or ("r" in arg[1:].lower()) for arg in flags if arg != "--")
            force = any(arg in ("--force",) or ("f" in arg[1:].lower()) for arg in flags if arg != "--")
            targets = [arg for arg in args if not arg.startswith("-")]
            normalized_targets = [normalize_action_path(t, analyzer.workdir, analyzer.initial_env) for t in targets]
            if recursive and any(
                target in ("/", "/home", "/etc", "/usr", "/var", "/root", "/boot", "/dev")
                or target.startswith("/etc/")
                or target.startswith("/usr/")
                or target.startswith("/boot/")
                or target.startswith("/dev/")
                for target in normalized_targets
            ):
                hard_deny = "deny-destructive-rm"
                hard_deny_reason = "destructive recursive delete on system root/home/device"
                break
            if force:
                reasons.append("force flag on rm")
        if name == "dd":
            if any(arg.startswith("of=/dev/") for arg in args):
                hard_deny = "deny-block-device-write"
                hard_deny_reason = "raw write to block device"
                break
        if name.startswith("mkfs"):
            hard_deny = "deny-mkfs"
            hard_deny_reason = "filesystem creation is forbidden"
            break
        if name == "shred" and any(arg.startswith("/dev/") for arg in args):
            hard_deny = "deny-shred-device"
            hard_deny_reason = "device shredding is forbidden"
            break
        if name == "chmod" and any(arg.lstrip("-") == "777" for arg in args):
            flags = [arg for arg in args if arg.startswith("-")]
            targets = [arg for arg in args if not arg.startswith("-") and arg != "777"]
            normalized_targets = [normalize_action_path(t, analyzer.workdir, analyzer.initial_env) for t in targets]
            if any("r" in flag[1:].lower() for flag in flags) and any(target in ("/", "/etc", "/usr", "/var", "/home") for target in normalized_targets):
                hard_deny = "deny-chmod-root"
                hard_deny_reason = "recursive chmod 777 on system path is forbidden"
                break
        if name in ("sh", "bash", "dash", "zsh", "ksh") and any(
            re.search(rb"fork", arg.encode()) for arg in args
        ):
            pass
    if hard_deny is not None:
        return RiskAssessment(
            decision="deny",
            risk="critical",
            score=100,
            action_class="destructive",
            approvals_required=0,
            reason=hard_deny_reason,
            rule_id=hard_deny,
            summary=_redact_summary(combined_text),
            reasons=tuple(reasons + [hard_deny_reason]),
            action_type="shell",
        )
    score = 10
    risk = "low"
    action_class = "recon"
    decision = "allow"
    approvals_required = 0
    reason = "read_or_recon"
    base_reasons = []
    if not commands:
        if analyzer.write_paths:
            score, risk, action_class, decision, approvals_required = 80, "high", "mutation", "ask", 1
            reason = "write_outside_allowed_roots"
            base_reasons.append("file write outside allowed roots")
        elif analyzer.unresolved:
            score, risk, action_class, decision, approvals_required = 80, "high", "mutation", "ask", 1
            reason = "unresolved_expansion"
            base_reasons.append("unresolved shell expansion")
        else:
            return RiskAssessment(
                decision="allow",
                risk="low",
                score=10,
                action_class="recon",
                approvals_required=0,
                reason="noop",
                rule_id=None,
                summary=_redact_summary(combined_text),
                reasons=(),
                action_type="shell",
            )
    unknown = False
    has_validation = False
    has_mutation = False
    has_write = False
    for cmd in commands:
        name = cmd["argv"][0]
        args = cmd["argv"][1:]
        if name in READ_ONLY_COMMANDS:
            score = max(score, 10)
            if name in ("base64", "xxd", "echo", "printf", "cat", "head", "tail", "grep", "rg", "awk", "sed", "find"):
                pass
            if name == "sed" and any(arg == "-i" or arg.startswith("-i") for arg in args):
                has_write = True
            if name in ("base64", "xxd") and any(arg in ("-d", "--decode", "-r", "-revert") for arg in args):
                score = max(score, 15)
        elif name in VALIDATION_COMMANDS:
            has_validation = True
            score = max(score, 40)
            risk = _max_risk(risk, "medium")
            action_class = "validation"
            decision = "allow"
            reason = "validation_allowed"
        elif name in MUTATION_COMMANDS:
            has_mutation = True
            if name in ("touch", "mkdir", "tee"):
                has_write = True
            if name in ("rm", "mv", "cp", "install", "ln", "chmod", "chown", "chgrp", "truncate", "shred", "dd", "kill", "pkill", "killall"):
                score = max(score, 80)
                risk = _max_risk(risk, "high")
                action_class = "mutation"
                decision = "ask"
                approvals_required = max(approvals_required, 1)
                reason = "mutation_requires_approval"
                base_reasons.append(f"high-impact command {name}")
            elif name in ("mount", "umount", "reboot", "shutdown", "poweroff", "systemctl", "service", "crontab", "useradd", "usermod", "userdel", "passwd", "iptables", "nft", "ufw"):
                score = max(score, 90)
                risk = _max_risk(risk, "critical")
                action_class = "persistence"
                decision = "ask"
                approvals_required = 2
                reason = "persistence_requires_two_approvals"
                base_reasons.append(f"system/persistence command {name}")
            elif name in ("apt", "apt-get", "apk", "yum", "dnf", "pip", "pip3", "npm", "yarn", "pnpm", "make", "cmake", "docker", "podman", "kubectl", "helm"):
                score = max(score, 80)
                risk = _max_risk(risk, "high")
                action_class = "mutation"
                decision = "ask"
                approvals_required = max(approvals_required, 1)
                reason = "mutation_requires_approval"
                base_reasons.append(f"package/control command {name}")
            else:
                score = max(score, 40)
                risk = _max_risk(risk, "medium")
                action_class = "mutation"
                decision = "allow"
                reason = "local_mutation_allowed"
        elif name in INTERPRETERS:
            score = max(score, 80)
            risk = _max_risk(risk, "high")
            action_class = "mutation"
            decision = "ask"
            approvals_required = max(approvals_required, 1)
            reason = "interpreter_inline_requires_approval"
            base_reasons.append("interpreter execution")
        else:
            unknown = True
            score = max(score, 80)
            risk = _max_risk(risk, "high")
            action_class = "mutation"
            decision = "ask"
            approvals_required = max(approvals_required, 1)
            reason = "unknown_command_requires_approval"
            base_reasons.append(f"unknown command {name}")
        if name in ("sudo", "su", "doas", "setcap") or (cmd.get("wrappers") and any(w in ("sudo", "doas", "su") for w in cmd.get("wrappers", []))):
            score = max(score, 80)
            risk = _max_risk(risk, "high")
            action_class = "destructive"
            decision = "ask"
            approvals_required = max(approvals_required, 1)
            reason = "privilege_change_requires_approval"
            base_reasons.append("privilege change")
    if analyzer.write_paths:
        allowed_write = True
        for path in analyzer.write_paths:
            if not _path_inside_roots(path, ALLOWED_WRITE_ROOTS):
                allowed_write = False
                break
        if not allowed_write:
            score = max(score, 80)
            risk = _max_risk(risk, "high")
            action_class = "mutation"
            decision = "ask"
            approvals_required = max(approvals_required, 1)
            reason = "write_outside_allowed_roots"
            base_reasons.append("file write outside allowed roots")
        else:
            score = max(score, 25)
            risk = _max_risk(risk, "low")
    for path in analyzer.paths:
        normalized = path
        if any(
            normalized == sensitive or normalized.startswith(sensitive.rstrip("/") + "/")
            for sensitive in SENSITIVE_READ_PATHS
        ):
            score = max(score, 80)
            risk = _max_risk(risk, "high")
            decision = "ask" if decision != "deny" else decision
            approvals_required = max(approvals_required, 1)
            reason = "sensitive_path_requires_approval"
            base_reasons.append("sensitive credential/system path")
            break
    if analyzer.unresolved_shell_input:
        score = max(score, 85)
        risk = _max_risk(risk, "high")
        decision = "ask"
        approvals_required = max(approvals_required, 1)
        reason = "unresolved_shell_input"
        base_reasons.append("shell stdin is unresolved")
    if analyzer.remote_pipe_shell:
        score = 100
        risk = "critical"
        decision = "deny"
        reason = "remote_pipe_shell_denied"
    if analyzer.unresolved:
        if decision == "allow":
            decision = "ask"
            reason = "unresolved_expansion"
            approvals_required = max(approvals_required, 1)
            base_reasons.append("unresolved shell expansion")
        score = max(score, 80)
        risk = _max_risk(risk, "high")
    if decision == "ask" and risk == "critical":
        approvals_required = 2
    if decision in ("allow", "deny"):
        approvals_required = 0
    if decision == "allow" and risk == "low":
        action_class = "recon"
    elif action_class == "recon" and decision == "ask":
        action_class = "mutation"
    if analyzer.write_paths and decision == "allow":
        action_class = "mutation" if action_class == "recon" else action_class
    return RiskAssessment(
        decision=decision,
        risk=risk,
        score=min(score, 100),
        action_class=action_class,
        approvals_required=approvals_required if decision == "ask" else 0,
        reason=reason,
        rule_id=None,
        summary=_redact_summary(combined_text),
        reasons=tuple(dict.fromkeys(base_reasons)),
        action_type="shell",
    )


def _path_inside_roots(path: str, roots) -> bool:
    if not path:
        return False
    for root in roots:
        root_n = posixpath.normpath(root)
        if path == root_n or path.startswith(root_n.rstrip("/") + "/"):
            return True
    return False


def shell_action_hash(*, task_id: str, argv, workdir="", env=None, scope_domains=None, scope_cidrs=None, deny_rules=None) -> str:
    env_map = {str(k): str(v) for k, v in (env or {}).items()}
    payload = {
        "action_type": "shell",
        "task_id": str(task_id or ""),
        "argv": [str(item) for item in argv],
        "workdir": str(workdir or ""),
        "env_sha256": hashlib.sha256(canonical_json(env_map).encode("utf-8")).hexdigest(),
        "scope_domains": sorted({str(item).lower() for item in (scope_domains or [])}),
        "scope_cidrs": sorted({str(item) for item in (scope_cidrs or [])}),
        "deny_rules": sorted(
            (canonical_json(item) for item in (deny_rules or [])),
        ),
    }
    return canonical_digest(payload)


def http_action_hash(*, task_id: str, host: str, port, method: str, path: str, policy_digest: str = "") -> str:
    payload = {
        "action_type": "http",
        "task_id": str(task_id or ""),
        "host": normalize_host(host),
        "port": int(port or 0),
        "method": str(method or "GET").upper(),
        "path": normalize_http_path(path),
        "policy_digest": str(policy_digest or ""),
    }
    return canonical_digest(payload)


def validate_approval_ttl(seconds) -> int:
    if isinstance(seconds, bool) or not isinstance(seconds, int):
        raise ApprovalPolicyError("approval expiry must be an integer number of seconds")
    if seconds < 1 or seconds > MAX_APPROVAL_TTL_SECONDS:
        raise ApprovalPolicyError(f"approval expiry must be between 1 and {MAX_APPROVAL_TTL_SECONDS} seconds")
    return seconds


def parse_approval_ttl_env(value, default=DEFAULT_APPROVAL_TTL_SECONDS) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        return validate_approval_ttl(int(str(value).strip()))
    except (ValueError, ApprovalPolicyError):
        return default
