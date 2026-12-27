import hashlib
import json
import re
import subprocess
from pathlib import Path

import yaml

from gateway import redaction

SCHEMA = "artex.source-context/v1"
LLM_SCHEMA = "artex.llm-source-context/v1"
MAX_DIFF_BYTES = 2 * 1024 * 1024
MAX_OPENAPI_BYTES = 2 * 1024 * 1024
MAX_SBOM_BYTES = 4 * 1024 * 1024
MAX_FILES = 2000
MAX_ROUTE_HINTS = 200
MAX_OPENAPI_PATHS = 1000
MAX_OPERATIONS = 5000
MAX_PARAMS = 100
MAX_MATCHED_OPERATIONS = 500
MAX_SBOM_COMPONENTS = 5000
MAX_SBOM_OUTPUT = 500
MAX_PRIORITIZED_COMPONENTS = 50
MAX_PRIORITIZED_ROUTES = 200
MAX_LLM_CONTEXT_CHARS = 6000
MAX_LLM_FILES = 200
MAX_LLM_ROUTES = 50
MAX_LLM_COMPONENTS = 20
PROBE_METHODS = ("GET", "HEAD")
HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")
PARAM_LOCATIONS = ("path", "query", "header", "cookie")
PARAM_TYPES = ("string", "integer", "number", "boolean", "array", "object")
FILE_RE = re.compile(r"^[A-Za-z0-9._@+\-\[\]][A-Za-z0-9._@+\-\[\]/]{0,511}$")
ROUTE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%{}\[\]/\-]{0,511}$")
ROUTE_HINT_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%{}\[\]/\-]{1,255}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9._:@/\-]{1,128}$")
SHA_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
REF_RE = re.compile(r"^[A-Za-z0-9._:@/\-]{1,128}$")
MANIFEST_NAMES = frozenset({
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt",
    "poetry.lock", "pipfile", "pipfile.lock", "go.mod", "go.sum", "pom.xml", "build.gradle",
    "build.gradle.kts", "gemfile", "gemfile.lock", "cargo.toml", "cargo.lock", "composer.json",
    "composer.lock", "dockerfile",
})
_OPENAPI_HINT_PATTERNS = (
    re.compile(r"(?:app|router|api)\.(?:get|post|put|patch|delete|head|options)\(\s*[\"'](/[^\"'\s]{1,255})[\"']"),
    re.compile(r"@\w+(?:\.\w+)?\.(?:get|post|put|patch|delete|head|route)\(\s*[\"'](/[^\"'\s]{1,255})[\"']"),
    re.compile(r"(?:path|route|url)\s*[:=]\s*[\"'](/[A-Za-z0-9._~!$&'()*+,;=:@%{}\[\]/\-]{1,255})[\"']"),
)
_DIFF_ROUTE_PATTERNS = (
    (re.compile(r"(?:^|/)app/api/(.+)/route\.[A-Za-z0-9]+$"), "/api/{}"),
    (re.compile(r"(?:^|/)api/(.+)/route\.[A-Za-z0-9]+$"), "/api/{}"),
    (re.compile(r"(?:^|/)routes/api/(.+)\.[A-Za-z0-9]+$"), "/api/{}"),
    (re.compile(r"(?:^|/)pages/api/(.+)\.[A-Za-z0-9]+$"), "/api/{}"),
    (re.compile(r"(?:^|/)app/(.+)/page\.[A-Za-z0-9]+$"), "/{}"),
    (re.compile(r"(?:^|/)pages/(.+)\.[A-Za-z0-9]+$"), "/{}"),
    (re.compile(r"(?:^|/)src/routes/(.+)\.[A-Za-z0-9]+$"), "/{}"),
    (re.compile(r"(?:^|/)routes/(.+)\.[A-Za-z0-9]+$"), "/{}"),
    (re.compile(r"(?:^|/)handlers/(.+)\.[A-Za-z0-9]+$"), "/{}"),
)


class SourceContextError(ValueError):
    pass


def _sha256_text(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _decode_text(value, field, max_bytes):
    if isinstance(value, bytes):
        if len(value) > max_bytes:
            raise SourceContextError(f"{field} exceeds size limit")
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SourceContextError(f"{field} must be UTF-8") from exc
    if not isinstance(value, str):
        raise SourceContextError(f"{field} must be text")
    if len(value.encode("utf-8")) > max_bytes:
        raise SourceContextError(f"{field} exceeds size limit")
    return value


def _clean_label(value, max_len=128):
    text = str(value or "")
    text, _ = redaction.redact_text(text[: max_len * 2])
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text).strip()
    return text[:max_len]


def _clean_purl(value):
    text = str(value or "")
    if len(text) > 512:
        text = text[:512]
    text, _ = redaction.redact_text(text)
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in text):
        return ""
    return text[:512]


def normalize_changed_files(value, *, field="diff_files"):
    if value is None:
        return None
    if not isinstance(value, list):
        raise SourceContextError(f"{field} must be an array")
    if len(value) > MAX_FILES:
        raise SourceContextError(f"{field} exceeds maximum of {MAX_FILES} entries")
    cleaned = []
    seen = set()
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 512:
            raise SourceContextError(f"invalid {field} entry")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item) or "\\" in item:
            raise SourceContextError(f"invalid {field} entry")
        normalized = item.strip()
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if not normalized or normalized.startswith("/") or normalized.startswith("~"):
            raise SourceContextError(f"invalid {field} entry")
        parts = [part for part in normalized.split("/") if part not in ("", ".")]
        if not parts or any(part == ".." for part in parts):
            raise SourceContextError(f"invalid {field} entry")
        normalized = "/".join(parts)
        if not FILE_RE.match(normalized):
            raise SourceContextError(f"invalid {field} entry")
        if normalized not in seen:
            seen.add(normalized)
            cleaned.append(normalized)
    return sorted(cleaned)


def normalize_route_path(value):
    if not isinstance(value, str):
        raise SourceContextError("route path must be a string")
    path = value.strip()
    if not path.startswith("/") or len(path) > 512 or not ROUTE_PATH_RE.match(path):
        raise SourceContextError("invalid route path")
    if ".." in path or "//" in path:
        raise SourceContextError("invalid route path")
    return path


def canonical_route_key(path):
    text = normalize_route_path(path)
    text = re.sub(r"\[[^\]]+\]", "{}", text)
    text = re.sub(r"\{[^}]+\}", "{}", text)
    return text.rstrip("/") or "/"


def is_dynamic_route(path):
    return "{" in path or "[" in path


def _strip_diff_path(raw):
    text = str(raw or "").strip().split("\t", 1)[0].strip()
    if text in ("/dev/null", ""):
        return None
    if text.startswith("a/") or text.startswith("b/"):
        text = text[2:]
    normalized = normalize_changed_files([text])
    return normalized[0] if normalized else None


def parse_unified_diff(text):
    text = _decode_text(text, "diff_patch", MAX_DIFF_BYTES)
    files = {}
    route_hints = set()
    pending_old = None
    current = None
    in_hunk = False
    binary = False
    for line in text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            pending_old = None
            current = None
            parts = line.split()
            if len(parts) >= 4:
                pending_old = _strip_diff_path(parts[2])
                current = pending_old
            continue
        if line.startswith("--- ") and not in_hunk:
            pending_old = _strip_diff_path(line[4:])
            continue
        if line.startswith("+++ ") and not in_hunk:
            new_path = _strip_diff_path(line[4:])
            chosen = new_path or pending_old
            if chosen:
                current = chosen
                files.setdefault(current, {"added_lines": 0, "removed_lines": 0})
            continue
        if line.startswith("@@ "):
            in_hunk = True
            continue
        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            binary = True
            if current:
                files.setdefault(current, {"added_lines": 0, "removed_lines": 0})["binary"] = True
            continue
        if not in_hunk or current is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            files[current]["added_lines"] += 1
            candidate = line[1:].strip()
            for pattern in _OPENAPI_HINT_PATTERNS:
                match = pattern.search(candidate)
                if match:
                    hint = match.group(1).strip()
                    if ROUTE_HINT_RE.match(hint) and ".." not in hint and len(route_hints) < MAX_ROUTE_HINTS:
                        route_hints.add(hint)
                    break
        elif line.startswith("-") and not line.startswith("---"):
            files[current]["removed_lines"] += 1
    if not files and text.strip():
        raise SourceContextError("diff_patch contains no recognized file headers")
    changed = sorted(files)
    return {
        "changed_files": changed,
        "files_count": len(changed),
        "added_lines": sum(int(item.get("added_lines") or 0) for item in files.values()),
        "removed_lines": sum(int(item.get("removed_lines") or 0) for item in files.values()),
        "route_hints": sorted(route_hints),
        "binary_files": len([name for name, item in files.items() if item.get("binary")]),
        "patch_sha256": _sha256_text(text),
        "files": {name: {"added_lines": int(item.get("added_lines") or 0), "removed_lines": int(item.get("removed_lines") or 0), "binary": bool(item.get("binary"))} for name, item in sorted(files.items())},
    }


def _resolve_ref(doc, node, depth=0):
    if depth > 8 or not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return node
    target = doc
    for segment in ref[2:].split("/"):
        segment = segment.replace("~1", "/").replace("~0", "~")
        if isinstance(target, dict) and segment in target:
            target = target[segment]
        elif isinstance(target, list) and segment.isdigit() and int(segment) < len(target):
            target = target[int(segment)]
        else:
            return node
    return _resolve_ref(doc, target, depth + 1)


def _parameter_summary(doc, item):
    item = _resolve_ref(doc, item)
    if not isinstance(item, dict):
        return None
    name = item.get("name")
    location = item.get("in")
    if not isinstance(name, str) or not PARAM_NAME_RE.match(name):
        return None
    if location not in PARAM_LOCATIONS:
        return None
    schema = _resolve_ref(doc, item.get("schema"))
    if not isinstance(schema, dict):
        schema = item
    ptype = schema.get("type") if isinstance(schema.get("type"), str) else ""
    if ptype not in PARAM_TYPES:
        ptype = "string" if ptype else ""
    fmt = schema.get("format") if isinstance(schema.get("format"), str) else ""
    fmt = fmt[:32] if LABEL_RE.match(fmt or "x") else ""
    return {
        "name": name,
        "in": location,
        "required": bool(item.get("required", location == "path")),
        "type": ptype,
        "format": fmt,
    }


def parse_openapi(value):
    if isinstance(value, (bytes, bytearray)):
        value = _decode_text(bytes(value), "openapi", MAX_OPENAPI_BYTES)
    if isinstance(value, str):
        text = _decode_text(value, "openapi", MAX_OPENAPI_BYTES)
        try:
            doc = json.loads(text) if text.lstrip().startswith(("{", "[")) else yaml.safe_load(text)
        except Exception as exc:
            raise SourceContextError("openapi document is not valid JSON/YAML") from exc
        spec_sha256 = _sha256_text(text)
    elif isinstance(value, dict):
        doc = value
        try:
            spec_sha256 = _sha256_text(json.dumps(doc, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            raise SourceContextError("openapi document is not serializable") from exc
    else:
        raise SourceContextError("openapi document must be JSON/YAML text or object")
    if not isinstance(doc, dict):
        raise SourceContextError("openapi document must be an object")
    openapi_version = doc.get("openapi")
    swagger_version = doc.get("swagger")
    if not isinstance(openapi_version, str) and not isinstance(swagger_version, str):
        raise SourceContextError("openapi document lacks openapi/swagger version")
    source_type = "openapi" if isinstance(openapi_version, str) else "swagger"
    version = _clean_label(openapi_version or swagger_version, 32)
    if not version or not re.match(r"^[23]\.[0-9]", version):
        raise SourceContextError("unsupported openapi/swagger version")
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise SourceContextError("openapi document lacks paths")
    if len(paths) > MAX_OPENAPI_PATHS:
        raise SourceContextError("openapi paths exceed limit")
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = _clean_label(info.get("title") or "", 128)
    operations = []
    for raw_path, path_item in sorted(paths.items()):
        normalized_path = normalize_route_path(raw_path)
        path_item = _resolve_ref(doc, path_item)
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method in HTTP_METHODS:
            operation = path_item.get(method) or path_item.get(method.lower())
            if not isinstance(operation, dict):
                continue
            if len(operations) >= MAX_OPERATIONS:
                raise SourceContextError("openapi operations exceed limit")
            params = []
            seen_params = set()
            for raw_param in list(path_params) + (operation.get("parameters") if isinstance(operation.get("parameters"), list) else []):
                summary = _parameter_summary(doc, raw_param)
                if not summary:
                    continue
                key = (summary["name"], summary["in"])
                if key in seen_params:
                    continue
                seen_params.add(key)
                if len(params) >= MAX_PARAMS:
                    raise SourceContextError("openapi operation parameters exceed limit")
                params.append(summary)
            operation_id = operation.get("operationId")
            operation_id = _clean_label(operation_id, 128) if isinstance(operation_id, str) else ""
            if operation_id and not LABEL_RE.match(operation_id):
                operation_id = ""
            operations.append({
                "path": normalized_path,
                "method": method,
                "operation_id": operation_id,
                "parameters": params,
            })
    if not operations:
        raise SourceContextError("openapi document has no supported operations")
    operations.sort(key=lambda item: (item["path"], item["method"]))
    return {
        "provided": True,
        "source_type": source_type,
        "version": version,
        "title": title,
        "spec_sha256": spec_sha256,
        "paths_count": len(paths),
        "operations_count": len(operations),
        "matched_operations": operations,
    }


def parse_cyclonedx(value, *, changed_files=None):
    if isinstance(value, (bytes, bytearray)):
        value = _decode_text(bytes(value), "sbom", MAX_SBOM_BYTES)
    if isinstance(value, str):
        text = _decode_text(value, "sbom", MAX_SBOM_BYTES)
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SourceContextError("sbom must be valid CycloneDX JSON") from exc
    elif isinstance(value, dict):
        doc = value
    else:
        raise SourceContextError("sbom must be JSON text or object")
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise SourceContextError("sbom must be CycloneDX (bomFormat=CycloneDX)")
    raw_components = doc.get("components") if isinstance(doc.get("components"), list) else []
    if len(raw_components) > MAX_SBOM_COMPONENTS:
        raise SourceContextError("sbom components exceed limit")
    changed = set(changed_files or [])
    changed_lower = {name.lower() for name in changed}
    manifests_changed = any(Path(name).name.lower() in MANIFEST_NAMES for name in changed)
    components = []
    seen = set()
    for item in raw_components:
        if not isinstance(item, dict):
            continue
        name = _clean_label(item.get("name"), 200)
        if not name:
            continue
        version = _clean_label(item.get("version"), 128)
        ctype = _clean_label(item.get("type"), 32) or "library"
        purl = _clean_purl(item.get("purl"))
        key = (name.lower(), version, purl)
        if key in seen:
            continue
        seen.add(key)
        components.append({"name": name, "version": version, "type": ctype, "purl": purl})
        if len(components) >= MAX_SBOM_OUTPUT:
            break
    prioritized = []
    for component in components:
        reasons = []
        name_lower = component["name"].lower()
        purl_lower = component["purl"].lower()
        if any(name_lower in path or (len(name_lower) >= 3 and name_lower in Path(path).stem.lower()) for path in changed_lower):
            reasons.append("name_match")
        if manifests_changed:
            if "pkg:npm/" in purl_lower and any(Path(name).name.lower() in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml") for name in changed_lower):
                reasons.append("changed_manifest")
            elif "pkg:pypi/" in purl_lower and any(Path(name).name.lower() in ("requirements.txt", "poetry.lock", "pipfile", "pipfile.lock") for name in changed_lower):
                reasons.append("changed_manifest")
            elif "pkg:golang/" in purl_lower and any(Path(name).name.lower() in ("go.mod", "go.sum") for name in changed_lower):
                reasons.append("changed_manifest")
            elif "pkg:maven/" in purl_lower and any(Path(name).name.lower() in ("pom.xml", "build.gradle", "build.gradle.kts") for name in changed_lower):
                reasons.append("changed_manifest")
        priority = "high" if "name_match" in reasons else "medium" if "changed_manifest" in reasons else "low"
        reason = reasons[0] if reasons else "listed"
        prioritized.append({**component, "priority": priority, "reason": reason})
    order = {"high": 0, "medium": 1, "low": 2}
    prioritized.sort(key=lambda item: (order[item["priority"]], item["name"].lower(), item["version"]))
    return {
        "provided": True,
        "format": "cyclonedx-json",
        "spec_version": _clean_label(doc.get("specVersion"), 16),
        "component_count": len(components),
        "prioritized_components": prioritized[:MAX_PRIORITIZED_COMPONENTS],
    }


def mapped_paths_from_files(diff_files):
    mapped = {}
    for filename in diff_files or []:
        for pattern, prefix in _DIFF_ROUTE_PATTERNS:
            match = pattern.search(filename)
            if not match:
                continue
            route = match.group(1).strip("/")
            if not route or route.startswith("_") or any(part.startswith("_") for part in route.split("/")):
                continue
            if prefix == "/api/{}" and route.startswith("api/"):
                route = route[4:]
            path = prefix.format(route)
            if ".." not in path and not path.startswith("//"):
                try:
                    path = normalize_route_path(path)
                except SourceContextError:
                    break
                mapped.setdefault(path, set()).add(filename)
            break
    return mapped


def mapped_paths_from_diff(diff_files):
    return sorted(mapped_paths_from_files(diff_files))


def _openapi_file_matches(path, changed_files):
    literal = []
    for segment in path.strip("/").split("/"):
        if not segment or segment.startswith("{") or segment.startswith("["):
            continue
        if segment.lower() in ("api", "app", "src", "index", "route", "page", "handler", "handlers", "pages"):
            continue
        if len(segment) >= 2:
            literal.append(segment.lower())
    if not literal:
        return []
    matched = []
    for filename in changed_files:
        lower = filename.lower()
        parts = lower.split("/")
        if all(segment in parts or segment in lower for segment in literal):
            matched.append(filename)
    return sorted(matched)


def _normalize_operations(operations):
    if operations is None:
        return []
    if not isinstance(operations, list):
        raise SourceContextError("openapi operations must be a list")
    if len(operations) > MAX_MATCHED_OPERATIONS:
        raise SourceContextError("openapi operations exceed context limit")
    cleaned = []
    seen = set()
    for item in operations:
        if not isinstance(item, dict):
            raise SourceContextError("invalid openapi operation")
        path = normalize_route_path(item.get("path"))
        method = str(item.get("method") or "").upper()
        if method not in HTTP_METHODS:
            raise SourceContextError("invalid openapi operation method")
        key = (path, method)
        if key in seen:
            continue
        seen.add(key)
        params = []
        raw_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        if len(raw_params) > MAX_PARAMS:
            raise SourceContextError("openapi operation parameters exceed limit")
        seen_params = set()
        for raw in raw_params:
            if not isinstance(raw, dict):
                continue
            name = raw.get("name")
            location = raw.get("in")
            if not isinstance(name, str) or not PARAM_NAME_RE.match(name) or location not in PARAM_LOCATIONS:
                continue
            param_key = (name, location)
            if param_key in seen_params:
                continue
            seen_params.add(param_key)
            ptype = raw.get("type") if raw.get("type") in PARAM_TYPES else ""
            fmt = raw.get("format") if isinstance(raw.get("format"), str) and LABEL_RE.match(raw.get("format") or "") else ""
            params.append({
                "name": name, "in": location, "required": bool(raw.get("required", location == "path")),
                "type": ptype, "format": fmt[:32],
            })
        operation_id = _clean_label(item.get("operation_id"), 128) if isinstance(item.get("operation_id"), str) else ""
        if operation_id and not LABEL_RE.match(operation_id):
            operation_id = ""
        cleaned.append({"path": path, "method": method, "operation_id": operation_id, "parameters": params})
    cleaned.sort(key=lambda op: (op["path"], op["method"]))
    return cleaned


def _normalize_openapi_summary(data):
    if data is None:
        return {"provided": False, "source_type": "", "version": "", "title": "", "spec_sha256": "", "paths_count": 0, "operations_count": 0, "matched_operations": []}
    if not isinstance(data, dict):
        raise SourceContextError("openapi context must be an object")
    operations = _normalize_operations(data.get("matched_operations") or data.get("operations"))
    spec_sha = data.get("spec_sha256") or ""
    if spec_sha and not SHA_RE.match(str(spec_sha)):
        raise SourceContextError("invalid openapi spec_sha256")
    return {
        "provided": bool(data.get("provided", bool(operations))),
        "source_type": _clean_label(data.get("source_type"), 16) if data.get("source_type") in ("openapi", "swagger") else "openapi",
        "version": _clean_label(data.get("version"), 32),
        "title": _clean_label(data.get("title"), 128),
        "spec_sha256": str(spec_sha),
        "paths_count": max(int(data.get("paths_count") or 0), 0),
        "operations_count": max(int(data.get("operations_count") or len(operations)), 0),
        "matched_operations": operations,
    }


def _normalize_sbom_summary(data):
    if data is None:
        return {"provided": False, "format": "cyclonedx-json", "spec_version": "", "component_count": 0, "prioritized_components": []}
    if not isinstance(data, dict):
        raise SourceContextError("sbom context must be an object")
    raw = data.get("prioritized_components") if isinstance(data.get("prioritized_components"), list) else []
    if len(raw) > MAX_PRIORITIZED_COMPONENTS:
        raise SourceContextError("sbom prioritized components exceed limit")
    prioritized = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = _clean_label(item.get("name"), 200)
        if not name:
            continue
        version = _clean_label(item.get("version"), 128)
        purl = _clean_purl(item.get("purl"))
        key = (name.lower(), version, purl)
        if key in seen:
            continue
        seen.add(key)
        priority = item.get("priority") if item.get("priority") in ("high", "medium", "low") else "low"
        reason = item.get("reason") if item.get("reason") in ("name_match", "changed_manifest", "listed") else "listed"
        prioritized.append({
            "name": name, "version": version,
            "type": _clean_label(item.get("type"), 32) or "library", "purl": purl,
            "priority": priority, "reason": reason,
        })
    return {
        "provided": bool(data.get("provided", bool(prioritized))),
        "format": "cyclonedx-json",
        "spec_version": _clean_label(data.get("spec_version"), 16),
        "component_count": max(int(data.get("component_count") or len(prioritized)), 0),
        "prioritized_components": prioritized,
    }


def _route_hints(value):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_ROUTE_HINTS:
        raise SourceContextError("route_hints exceed limit")
    cleaned = []
    for item in value:
        path = str(item or "").strip()
        if not ROUTE_HINT_RE.match(path) or ".." in path:
            raise SourceContextError("invalid route hint")
        if path not in cleaned:
            cleaned.append(path)
    return sorted(cleaned)


def _build_llm_context(context):
    routes = []
    for route in context.get("prioritized_routes") or []:
        if len(routes) >= MAX_LLM_ROUTES:
            break
        routes.append({
            "path": route["path"],
            "method": route["method"],
            "parameters": [
                {"name": item["name"], "in": item["in"], "required": item["required"], "type": item["type"]}
                for item in (route.get("parameters") or [])[:20]
            ],
            "justification": {
                "files": (route.get("justification") or {}).get("files", [])[:10],
                "contracts": (route.get("justification") or {}).get("contracts", [])[:10],
            },
        })
    components = []
    for item in (context.get("sbom") or {}).get("prioritized_components") or []:
        if len(components) >= MAX_LLM_COMPONENTS:
            break
        components.append({key: item.get(key, "") for key in ("name", "version", "type", "purl", "priority", "reason")})
    base = {
        "schema_version": LLM_SCHEMA,
        "changed_files": (context.get("changed_files") or [])[:MAX_LLM_FILES],
        "route_hints": (context.get("route_hints") or [])[:50],
        "prioritized_routes": routes,
        "sbom_prioritized": components,
        "privacy": {
            "source_code_included": False,
            "raw_diff_included": False,
            "openapi_descriptions_included": False,
        },
        "limits": {"max_chars": MAX_LLM_CONTEXT_CHARS, "files": MAX_LLM_FILES, "routes": MAX_LLM_ROUTES, "components": MAX_LLM_COMPONENTS},
    }
    serialized = json.dumps(base, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(serialized) <= MAX_LLM_CONTEXT_CHARS:
        return base, len(serialized)
    trimmed = dict(base)
    trimmed["truncated"] = True
    while len(json.dumps(trimmed, ensure_ascii=False, sort_keys=True, separators=(",", ":"))) > MAX_LLM_CONTEXT_CHARS:
        changed = False
        if len(trimmed.get("prioritized_routes") or []) > 1:
            trimmed["prioritized_routes"] = trimmed["prioritized_routes"][:-1]
            changed = True
        elif len(trimmed.get("changed_files") or []) > 1:
            trimmed["changed_files"] = trimmed["changed_files"][:-1]
            changed = True
        elif len(trimmed.get("route_hints") or []) > 1:
            trimmed["route_hints"] = trimmed["route_hints"][:-1]
            changed = True
        elif len(trimmed.get("sbom_prioritized") or []) > 1:
            trimmed["sbom_prioritized"] = trimmed["sbom_prioritized"][:-1]
            changed = True
        if not changed:
            trimmed["changed_files"] = []
            trimmed["route_hints"] = []
            trimmed["prioritized_routes"] = []
            trimmed["sbom_prioritized"] = []
            break
    serialized = json.dumps(trimmed, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return trimmed, len(serialized)


def _assemble(*, changed_files, route_hints, diff_provided, diff_summary, openapi_summary, sbom):
    file_map = mapped_paths_from_files(changed_files)
    operations = openapi_summary.get("matched_operations") or []
    diff_routes = {}
    for path, files in file_map.items():
        diff_routes.setdefault((path, "GET"), {"files": set(), "contracts": [], "params": [], "sources": set()})
        diff_routes[(path, "GET")]["files"].update(files)
        diff_routes[(path, "GET")]["sources"].add("diff_files")
    for hint in route_hints:
        diff_routes.setdefault((hint, "GET"), {"files": set(), "contracts": [], "params": [], "sources": set()})
        diff_routes[(hint, "GET")]["sources"].add("route_hint")
    mapped_keys = {canonical_route_key(path): path for path in list(file_map) + list(route_hints)}
    operation_matches = []
    if not changes_present(changed_files, route_hints, diff_provided):
        operation_matches = list(operations)
    else:
        for operation in operations:
            key = canonical_route_key(operation["path"])
            matched = []
            if key in mapped_keys:
                matched = [mapped_keys[key]]
            else:
                matched = _openapi_file_matches(operation["path"], changed_files)
                if matched:
                    diff_routes.setdefault((operation["path"], operation["method"]), {"files": set(), "contracts": [], "params": [], "sources": set()})
                    diff_routes[(operation["path"], operation["method"])]["files"].update(matched)
                    diff_routes[(operation["path"], operation["method"])]["sources"].add("openapi_file_match")
            if matched:
                operation_matches.append(operation)
    if operation_matches:
        matched_ops = operation_matches
    else:
        matched_ops = []
    for operation in matched_ops:
        key = (operation["path"], operation["method"])
        if key not in diff_routes:
            # align dynamic diff route to OpenAPI concrete pattern if canonical matches
            candidate_path = mapped_keys.get(canonical_route_key(operation["path"]))
            if candidate_path and canonical_route_key(operation["path"]) == canonical_route_key(candidate_path):
                key = (candidate_path, operation["method"])
        entry = diff_routes.setdefault(key, {"files": set(), "contracts": [], "params": [], "sources": set()})
        files = []
        for diff_key, diff_entry in diff_routes.items():
            if canonical_route_key(diff_key[0]) == canonical_route_key(operation["path"]):
                files.extend(diff_entry.get("files", []))
        if not files:
            files = _openapi_file_matches(operation["path"], changed_files)
            if files:
                entry["sources"].add("openapi_file_match")
                entry["files"].update(files)
        contract = f"openapi:{operation['method']} {operation['path']}"
        if contract not in entry["contracts"]:
            entry["contracts"].append(contract)
        if operation.get("parameters") and not entry["params"]:
            entry["params"] = operation["parameters"]
    routes = []
    for (path, method), entry in sorted(diff_routes.items(), key=lambda item: (canonical_route_key(item[0][0]), item[0][1])):
        if not entry.get("files") and not entry.get("contracts") and not entry.get("sources"):
            continue
        justification = {
            "files": sorted(entry.get("files") or []),
            "contracts": sorted(entry.get("contracts") or []),
        }
        routes.append({
            "path": path,
            "method": method,
            "parameters": entry.get("params") or [],
            "justification": justification,
        })
        if len(routes) >= MAX_PRIORITIZED_ROUTES:
            break
    mapped_paths = sorted({route["path"] for route in routes})
    unsupported = [route for route in routes if route["method"] not in PROBE_METHODS]
    context = {
        "schema_version": SCHEMA,
        "enabled": bool(diff_provided or changed_files or route_hints or openapi_summary.get("provided") or sbom.get("provided")),
        "diff_provided": bool(diff_provided),
        "changed_files": list(changed_files),
        "changed_files_count": len(changed_files),
        "diff_summary": diff_summary,
        "route_hints": list(route_hints),
        "mapped_paths": mapped_paths,
        "prioritized_routes": routes,
        "scope_justification": [
            {
                "path": route["path"],
                "method": route["method"],
                "files": route["justification"]["files"],
                "contracts": route["justification"]["contracts"],
                "parameters": route["parameters"],
            }
            for route in routes
        ],
        "openapi": {
            **openapi_summary,
            "matched_operations": matched_ops,
            "matched_count": len(matched_ops),
            "operations_count": openapi_summary.get("operations_count", len(operations)),
        },
        "sbom": sbom,
        "coverage": {
            "changed_endpoints": len([route for route in routes if route["method"] in PROBE_METHODS]),
            "justified_routes": len(routes),
            "unsupported_methods": len(unsupported),
            "probed": 0,
            "skipped_by_policy": 0,
            "skipped_by_diff": 0,
            "coverage_ratio": 0.0,
            "probed_paths": [],
            "unsupported_examples": [f"{route['method']} {route['path']}" for route in unsupported[:10]],
        },
        "llm_context": {},
        "llm_context_chars": 0,
        "limitations": [
            "Source-aware context complements and does not replace SAST/SCA/DAST.",
            "Only policy-allowed GET/HEAD probes from deterministic scan checks are executed; findings coverage is limited to implemented checks.",
            "No repository contents, diff lines, OpenAPI descriptions/examples or SBOM properties are included in LLM context or reports.",
        ],
    }
    llm, chars = _build_llm_context(context)
    context["llm_context"] = llm
    context["llm_context_chars"] = chars
    return context


def changes_present(changed_files, route_hints, diff_provided):
    return bool(diff_provided or changed_files or route_hints)


def build_source_context(*, diff_files=None, diff_patch=None, openapi=None, sbom=None, supplied=None):
    if supplied is not None:
        return validate_source_context(supplied)
    normalized_files = normalize_changed_files(diff_files) if diff_files is not None else []
    patch_summary = None
    patch_files = []
    route_hints = []
    if diff_patch is not None:
        patch_summary = parse_unified_diff(diff_patch)
        patch_files = patch_summary.get("changed_files") or []
        route_hints.extend(patch_summary.get("route_hints") or [])
    openapi_summary = {"provided": False, "source_type": "", "version": "", "title": "", "spec_sha256": "", "paths_count": 0, "operations_count": 0, "matched_operations": []}
    if openapi is not None:
        openapi_summary = parse_openapi(openapi)
    sbom_summary = {"provided": False, "format": "cyclonedx-json", "spec_version": "", "component_count": 0, "prioritized_components": []}
    if sbom is not None:
        sbom_summary = parse_cyclonedx(sbom, changed_files=sorted(set(normalized_files + patch_files)))
    changed = sorted(set(normalized_files + patch_files))
    diff_summary = {
        "provided": bool(diff_files is not None or diff_patch is not None),
        "changed_files_count": len(changed),
        "added_lines": int((patch_summary or {}).get("added_lines") or 0),
        "removed_lines": int((patch_summary or {}).get("removed_lines") or 0),
        "binary_files": int((patch_summary or {}).get("binary_files") or 0),
        "route_hints_count": len(route_hints),
        "patch_sha256": (patch_summary or {}).get("patch_sha256", ""),
    }
    return _assemble(
        changed_files=changed,
        route_hints=sorted(set(route_hints)),
        diff_provided=bool(diff_files is not None or diff_patch is not None),
        diff_summary=diff_summary,
        openapi_summary=openapi_summary,
        sbom=sbom_summary,
    )


def validate_source_context(data):
    if not isinstance(data, dict):
        raise SourceContextError("source_context must be an object")
    if data.get("schema_version") != SCHEMA:
        raise SourceContextError("unsupported source_context schema_version")
    changed = normalize_changed_files(data.get("changed_files") or [], field="changed_files") or []
    hints = _route_hints(data.get("route_hints"))
    diff_provided = bool(data.get("diff_provided", bool(changed or hints)))
    raw_diff = data.get("diff_summary") if isinstance(data.get("diff_summary"), dict) else {}
    patch_sha = raw_diff.get("patch_sha256") or ""
    if patch_sha and not SHA_RE.match(str(patch_sha)):
        raise SourceContextError("invalid diff patch_sha256")
    diff_summary = {
        "provided": bool(raw_diff.get("provided", diff_provided)),
        "changed_files_count": len(changed),
        "added_lines": max(int(raw_diff.get("added_lines") or 0), 0),
        "removed_lines": max(int(raw_diff.get("removed_lines") or 0), 0),
        "binary_files": max(int(raw_diff.get("binary_files") or 0), 0),
        "route_hints_count": len(hints),
        "patch_sha256": str(patch_sha),
    }
    openapi_summary = _normalize_openapi_summary(data.get("openapi"))
    sbom_summary = _normalize_sbom_summary(data.get("sbom"))
    return _assemble(
        changed_files=changed,
        route_hints=hints,
        diff_provided=diff_provided,
        diff_summary=diff_summary,
        openapi_summary=openapi_summary,
        sbom=sbom_summary,
    )


def compute_coverage(context, allowed, skipped):
    result = dict(context or {})
    routes = result.get("prioritized_routes") or []
    probeable = [route for route in routes if route.get("method") in PROBE_METHODS]
    unsupported = [route for route in routes if route.get("method") not in PROBE_METHODS]
    allowed_keys = {(item.get("path"), item.get("method", "GET")) for item in allowed or []}
    skipped_policy = len([item for item in skipped or [] if item.get("outcome") == "skipped_by_policy"])
    skipped_diff = len([item for item in skipped or [] if item.get("outcome") == "skipped_by_diff"])
    probed = len([route for route in probeable if (route.get("path"), route.get("method", "GET")) in allowed_keys])
    if not routes and allowed:
        probed = len(allowed)
    denominator = len(probeable)
    ratio = round(min(probed / denominator, 1.0), 3) if denominator else 0.0
    result["coverage"] = {
        "changed_endpoints": denominator,
        "justified_routes": len(routes),
        "unsupported_methods": len(unsupported),
        "probed": probed,
        "skipped_by_policy": skipped_policy,
        "skipped_by_diff": skipped_diff,
        "coverage_ratio": ratio,
        "probed_paths": sorted({route.get("path") for route in probeable if (route.get("path"), route.get("method", "GET")) in allowed_keys}),
        "unsupported_examples": [f"{route['method']} {route['path']}" for route in unsupported[:10]],
    }
    llm, chars = _build_llm_context(result)
    result["llm_context"] = llm
    result["llm_context_chars"] = chars
    return result


def collect_git_diff(repo_dir, base, head="HEAD"):
    for value in (base, head):
        if not isinstance(value, str) or not value or not REF_RE.match(value) or value.startswith("-"):
            raise SourceContextError("invalid git ref")
    try:
        names = subprocess.run(
            ["git", "-C", str(repo_dir), "diff", "--name-only", f"{base}...{head}"],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceContextError("git diff unavailable") from exc
    if names.returncode != 0:
        raise SourceContextError("git diff base/head unavailable")
    files = [line.strip() for line in names.stdout.splitlines() if line.strip()]
    try:
        patch = subprocess.run(
            ["git", "-C", str(repo_dir), "diff", "--no-color", "--unified=0", f"{base}...{head}"],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceContextError("git diff patch unavailable") from exc
    if patch.returncode != 0:
        raise SourceContextError("git diff patch unavailable")
    if len(patch.stdout.encode("utf-8")) > MAX_DIFF_BYTES:
        raise SourceContextError("git diff patch exceeds size limit")
    return files, patch.stdout
