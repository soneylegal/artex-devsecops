import json
import re

SCHEMA = "artex.redaction/v1"
ALL_CATEGORIES = ("secrets", "email", "cpf", "phone", "credit_card")
DEFAULT_CATEGORIES = ALL_CATEGORIES
DEFAULT_CONTENT_FIELDS = frozenset({
    "content", "text", "prompt", "input", "instructions", "system", "arguments", "description",
})
JSON_CONTENT_FIELDS = frozenset({"arguments", "parameters"})
STRUCTURAL_FIELDS = frozenset({
    "model", "stream", "role", "type", "id", "name", "tool_call_id", "response_format", "tool_choice",
    "stop", "temperature", "top_p", "max_tokens", "n", "presence_penalty", "frequency_penalty", "seed",
    "logit_bias", "parallel_tool_calls", "encoding_format", "dimensions", "object",
})
MARKERS = {
    "secrets": "[REDACTED:SECRET]",
    "email": "[REDACTED:EMAIL]",
    "cpf": "[REDACTED:CPF]",
    "phone": "[REDACTED:PHONE]",
    "credit_card": "[REDACTED:CARD]",
}

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bartx_svc_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)
_URL_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|access[_-]?key|private[_-]?key)\b"
    r"(\s*[:=]\s*)(\\?[\"']?)([^\"'\s,;\\]{4,})"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SENSITIVE_KEY_RE = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|access[_-]?key|private[_-]?key|credential|bearer)")
_CPF_RE = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_CPF_RAW_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PHONE_RE = re.compile(r"(?<![\d+])(?:\+55\s?)?(?:\(\d{2}\)\s?|\d{2}\s?)(?:9\d{4}|\d{4})[-\s]?\d{4}(?![\d-])")
# Technical record IDs such as the traffic store's "<unix>-<counter>"
# (e.g. 1798313966-0498) can resemble a phone/card pattern; they are not PII.
_TECHNICAL_ID_RE = re.compile(r"^\d{9,13}-\d{1,6}$")


class RedactionConfig:
    def __init__(self, *, categories=None, fields=None, allowlist=None, custom_patterns=None):
        requested = DEFAULT_CATEGORIES if categories is None else categories
        if not isinstance(requested, (list, tuple, set)):
            raise ValueError("redaction categories must be a list")
        cleaned = []
        for item in requested:
            name = str(item).strip().lower()
            if name not in ALL_CATEGORIES:
                raise ValueError(f"unknown redaction category: {name}")
            if name not in cleaned:
                cleaned.append(name)
        self.categories = tuple(cleaned)
        if fields is None:
            self.fields = DEFAULT_CONTENT_FIELDS
            self.explicit_fields = False
        else:
            if not isinstance(fields, (list, tuple, set)):
                raise ValueError("redaction fields must be a list")
            self.fields = frozenset(str(item) for item in fields if isinstance(item, str) and item)
            self.explicit_fields = True
        allow = allowlist if isinstance(allowlist, list) else []
        self.allowlist = []
        for item in allow[:200]:
            if not isinstance(item, str) or not item or len(item) > 256:
                continue
            try:
                self.allowlist.append(re.compile(item))
            except re.error as exc:
                raise ValueError("invalid redaction allowlist pattern") from exc
        custom = custom_patterns if isinstance(custom_patterns, list) else []
        self.custom_patterns = []
        for item in custom[:100]:
            if not isinstance(item, str) or not item or len(item) > 512:
                raise ValueError("invalid custom redaction pattern")
            try:
                self.custom_patterns.append(re.compile(item))
            except re.error as exc:
                raise ValueError("invalid custom redaction pattern") from exc

    @classmethod
    def from_policy(cls, data=None):
        if not isinstance(data, dict):
            return cls()
        categories = data.get("categories")
        if isinstance(categories, dict):
            categories = [name for name, enabled in categories.items() if enabled]
        return cls(
            categories=categories,
            fields=data.get("fields"),
            allowlist=data.get("allowlist"),
            custom_patterns=data.get("patterns"),
        )

    def allow(self, value):
        text = str(value or "")
        if not self.allowlist:
            return False
        return any(pattern.fullmatch(text) for pattern in self.allowlist)


def _valid_cpf(value):
    digits = [int(ch) for ch in value if ch.isdigit()]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for size in (9, 10):
        total = sum(digits[index] * (size + 1 - index) for index in range(size))
        digit = ((total * 10) % 11) % 10
        if digit != digits[size]:
            return False
    return True


def _luhn(value):
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


class Redactor:
    def __init__(self, config=None):
        self.config = config or RedactionConfig()

    def _replace_regex(self, text, pattern, marker, category, counts, *, validator=None, allow=True):
        def repl(match):
            value = match.group(0)
            if _TECHNICAL_ID_RE.fullmatch(value):
                return value
            if allow and self.config.allow(value):
                return value
            if validator is not None and not validator(value):
                return value
            counts[category] = counts.get(category, 0) + 1
            return marker
        return pattern.sub(repl, text)

    def redact_text(self, text, *, counts=None, allow=True):
        if not isinstance(text, str) or not text:
            return text, counts or {}
        counts = counts if counts is not None else {}
        result = text
        if "secrets" in self.config.categories:
            marker = MARKERS["secrets"]
            for pattern in _SECRET_PATTERNS:
                result = self._replace_regex(result, pattern, marker, "secrets", counts, allow=allow)
            result = self._replace_regex(result, _URL_CRED_RE, r"\1" + marker + "@", "secrets", counts, allow=allow)
            def assignment(match):
                if allow and self.config.allow(match.group(4)):
                    return match.group(0)
                counts["secrets"] = counts.get("secrets", 0) + 1
                return f"{match.group(1)}{match.group(2)}{match.group(3)}{marker}"
            result = _ASSIGNMENT_RE.sub(assignment, result)
            for pattern in self.config.custom_patterns:
                result = self._replace_regex(result, pattern, marker, "secrets", counts, allow=allow)
        if "email" in self.config.categories:
            result = self._replace_regex(result, _EMAIL_RE, MARKERS["email"], "email", counts, allow=allow)
        if "cpf" in self.config.categories:
            result = self._replace_regex(result, _CPF_RE, MARKERS["cpf"], "cpf", counts, allow=allow, validator=_valid_cpf)
            result = self._replace_regex(result, _CPF_RAW_RE, MARKERS["cpf"], "cpf", counts, allow=allow, validator=_valid_cpf)
        if "credit_card" in self.config.categories:
            result = self._replace_regex(result, _CARD_RE, MARKERS["credit_card"], "credit_card", counts, allow=allow, validator=_luhn)
        if "phone" in self.config.categories:
            result = self._replace_regex(result, _PHONE_RE, MARKERS["phone"], "phone", counts, allow=allow)
        return result, counts

    def redact_json_string(self, text, *, counts=None, allow=True):
        stripped = text.strip()
        if not stripped or stripped[0] not in "[{":
            return self.redact_text(text, counts=counts, allow=allow)
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return self.redact_text(text, counts=counts, allow=allow)
        changed = False
        counts = counts if counts is not None else {}

        def walk(value):
            nonlocal changed
            if isinstance(value, str):
                cleaned, _ = self.redact_text(value, counts=counts, allow=allow)
                if cleaned != value:
                    changed = True
                return cleaned
            if isinstance(value, list):
                return [walk(item) for item in value]
            if isinstance(value, dict):
                out = {}
                for key, item in value.items():
                    if isinstance(item, str) and item and _SENSITIVE_KEY_RE.search(str(key)) and not (allow and self.config.allow(item)):
                        counts["secrets"] = counts.get("secrets", 0) + 1
                        out[key] = MARKERS["secrets"]
                        changed = True
                    else:
                        out[key] = walk(item)
                return out
            return value

        cleaned_value = walk(parsed)
        if not changed:
            return text, counts
        return json.dumps(cleaned_value, ensure_ascii=False, separators=(",", ":")), counts

    def redact_payload(self, payload):
        counts = {}
        fields = []
        if not isinstance(payload, (dict, list)):
            return payload, _report(counts, fields)

        def walk(value, path, key=None, inspect=False):
            if isinstance(value, str):
                if inspect:
                    if key in JSON_CONTENT_FIELDS:
                        cleaned, local_counts = self.redact_json_string(value, counts=counts)
                    else:
                        cleaned, local_counts = self.redact_text(value, counts=counts)
                    if cleaned != value:
                        fields.append(path)
                    return cleaned
                return value
            if isinstance(value, list):
                return [walk(item, f"{path}[{index}]", key=key, inspect=inspect) for index, item in enumerate(value)]
            if isinstance(value, dict):
                out = {}
                for name, item in value.items():
                    child_path = f"{path}.{name}" if path else name
                    if inspect:
                        child_inspect = True
                    elif self.config.explicit_fields:
                        child_inspect = name in self.config.fields
                    else:
                        child_inspect = name not in STRUCTURAL_FIELDS
                    if child_inspect and isinstance(item, str) and item and _SENSITIVE_KEY_RE.search(str(name)) and not self.config.allow(item):
                        if "secrets" not in self.config.categories:
                            out[name] = item
                        else:
                            counts["secrets"] = counts.get("secrets", 0) + 1
                            fields.append(child_path)
                            out[name] = MARKERS["secrets"]
                    else:
                        out[name] = walk(item, child_path, key=name, inspect=child_inspect)
                return out
            return value

        cleaned_payload = walk(payload, "", key=None, inspect=False)
        return cleaned_payload, _report(counts, fields)


def _report(counts, fields):
    cleaned_counts = {key: int(counts.get(key, 0)) for key in ALL_CATEGORIES if counts.get(key)}
    return {
        "schema_version": SCHEMA,
        "changed": bool(cleaned_counts),
        "categories": cleaned_counts,
        "total": sum(cleaned_counts.values()),
        "fields": sorted(set(fields)),
    }


def redact_payload(payload, config=None):
    return Redactor(config).redact_payload(payload)


def redact_text(text, config=None, allow=True):
    return Redactor(config).redact_text(text, allow=allow)
