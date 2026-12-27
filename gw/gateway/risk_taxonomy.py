import copy
import re
from datetime import date

from gateway import redaction

MAPPING_SCHEMA = "artex.risk-mapping/v1"
CATALOG_VERSION = "artex.risk-catalog/v1"
ASVS_VERSION = "5.0.0"
WSTG_VERSION = "4.2"
CWE_VERSION = "4.16"
CVSS_VERSION = "4.0"
FRAMEWORK_VERSIONS = {
    "asvs": ASVS_VERSION,
    "wstg": WSTG_VERSION,
    "cwe": CWE_VERSION,
    "cvss": CVSS_VERSION,
}
DISCLAIMER = (
    "Mapeamento sugestivo/proposto para apoio à priorização; não constitui certificação, "
    "conformidade ou cobertura completa. Requer revisão por especialista."
)
DEFAULT_LIMITATIONS = [
    DISCLAIMER,
    "IDs de ASVS/WSTG/CWE são propostos e devem ser revisados por especialista antes de uso formal.",
    "CVSS 4.0 é representado pelo vetor; score numérico não é calculado localmente.",
    "EPSS/KEV são opcionais, não consultados automaticamente e devem citar data/fonte.",
]
SOURCES = {
    "asvs": "https://owasp.org/www-project-application-security-verification-standard/",
    "wstg": "https://owasp.org/www-project-web-security-testing-guide/",
    "cwe": "https://cwe.mitre.org/",
    "cvss": "https://www.first.org/cvss/v4.0/specification-document",
    "epss": "https://www.first.org/epss/",
    "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
}
STATUSES = ("proposed", "suggested", "curated", "user_provided", "unmapped")
ID_PATTERNS = {
    "asvs": re.compile(r"^v5\.0\.0-\d+(?:\.\d+){1,3}$"),
    "wstg": re.compile(r"^WSTG-[A-Z]+-\d{2}$"),
    "cwe": re.compile(r"^CWE-\d+$"),
}
ASVS_IDS = ["v5.0.0-13.1.1", "v5.0.0-14.2.1"]
WSTG_IDS = {
    "artex/health-disclosure": ["WSTG-INFO-05", "WSTG-CONF-02"],
    "artex/admin-exposure": ["WSTG-ATHZ-02"],
}
CWE_IDS = {
    "artex/health-disclosure": ["CWE-200"],
    "artex/admin-exposure": ["CWE-306", "CWE-862"],
}
CVSS_VECTORS = {
    "artex/health-disclosure": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "artex/admin-exposure": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
}
CATALOG = {
    "artex/health-disclosure": {
        "schema_version": MAPPING_SCHEMA,
        "status": "proposed",
        "source": "artex.risk-catalog/v1",
        "asvs": {"version": ASVS_VERSION, "ids": ASVS_IDS, "status": "proposed", "note": "Sugerido para exposição de informação em endpoint de saúde."},
        "wstg": {"version": WSTG_VERSION, "ids": WSTG_IDS["artex/health-disclosure"], "status": "proposed", "note": "Sugerido (revisão de conteúdo/configuração)."},
        "cwe": {"version": CWE_VERSION, "ids": CWE_IDS["artex/health-disclosure"], "status": "proposed", "note": "Sugerido para exposição de informação."},
        "cvss": {
            "version": CVSS_VERSION,
            "vector": CVSS_VECTORS["artex/health-disclosure"],
            "status": "proposed",
            "score_note": "Vetor sugerido; score não calculado localmente.",
        },
        "notes": "Mapeamento inicial proposto para disclosure de metadados em /api/health.",
    },
    "artex/admin-exposure": {
        "schema_version": MAPPING_SCHEMA,
        "status": "proposed",
        "source": "artex.risk-catalog/v1",
        "asvs": {"version": ASVS_VERSION, "ids": ASVS_IDS, "status": "proposed", "note": "Sugerido para controle de acesso/autorização."},
        "wstg": {"version": WSTG_VERSION, "ids": WSTG_IDS["artex/admin-exposure"], "status": "proposed", "note": "Sugerido para bypass de autorização/autenticação."},
        "cwe": {"version": CWE_VERSION, "ids": CWE_IDS["artex/admin-exposure"], "status": "proposed", "note": "Sugerido para autenticação/autorização ausente."},
        "cvss": {
            "version": CVSS_VERSION,
            "vector": CVSS_VECTORS["artex/health-disclosure"],
            "status": "proposed",
            "score_note": "Vetor sugerido; score não calculado localmente.",
        },
        "notes": "Mapeamento inicial proposto para console administrativo sem autenticação.",
    },
}
CATALOG["artex/admin-exposure"]["cvss"]["vector"] = CVSS_VECTORS["artex/admin-exposure"]
CVSS_BASE_VALUES = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
}
CVSS_OPTIONAL = {
    "E": {"A", "P", "U"},
    "CR": {"H", "M", "L"},
    "IR": {"H", "M", "L"},
    "AR": {"H", "M", "L"},
    "MAV": {"N", "A", "L", "P"},
    "MAC": {"L", "H"},
    "MAT": {"N", "P"},
    "MPR": {"N", "L", "H"},
    "MUI": {"N", "P", "A"},
    "MVC": {"H", "L", "N"},
    "MVI": {"H", "L", "N"},
    "MVA": {"H", "L", "N"},
    "MSC": {"H", "L", "N"},
    "MSI": {"H", "L", "N"},
    "MSA": {"H", "L", "N"},
}
CLAIM_PATTERNS = (
    re.compile(r"(?i)\bcertified\b"),
    re.compile(r"(?i)\bcompliance\s+guaranteed\b"),
    re.compile(r"(?i)\b100%\s*(?:de\s*)?(?:coverage|cobertura)\b"),
    re.compile(r"(?i)\b(?:full|complete)\s+coverage\b"),
    re.compile(r"(?i)\bcobertura\s+completa\b"),
)
NEGATION_RE = re.compile(r"(?i)\b(?:not|no|não|nao|sem|never|nunca)\b[^.;]{0,128}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class MappingError(ValueError):
    pass


def _clean(value, limit=256):
    if value is None:
        return ""
    text = str(value)
    text, _ = redaction.redact_text(text)
    text = "".join(ch if ch in "\t\n" else (ch if ord(ch) >= 32 and ord(ch) != 127 else " ") for ch in text).strip()
    if len(text) > limit:
        text = text[: max(limit - 12, 0)] + " [truncated]"
    return text


def _positive_claim(text):
    for pattern in CLAIM_PATTERNS:
        for match in pattern.finditer(text):
            prefix = text[max(0, match.start() - 128): match.start()]
            if not NEGATION_RE.search(prefix):
                return True
    return False


def _validate_claims(value, field):
    if _positive_claim(value):
        raise MappingError(f"{field} must not claim certification or complete coverage")


def _validate_date(value, field):
    if value in (None, ""):
        return ""
    if not isinstance(value, str) or not DATE_RE.match(value):
        raise MappingError(f"{field} must be YYYY-MM-DD")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise MappingError(f"{field} is invalid") from exc
    return value


def validate_cvss4_vector(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:4.0/"):
        raise MappingError("CVSS 4.0 vector must start with CVSS:4.0/")
    if len(vector) > 512 or any(ord(ch) < 33 or ord(ch) > 126 for ch in vector):
        raise MappingError("CVSS 4.0 vector is invalid")
    parts = vector.split("/")[1:]
    if not parts:
        raise MappingError("CVSS 4.0 vector requires base metrics")
    values = {}
    for part in parts:
        if ":" not in part:
            raise MappingError("CVSS 4.0 vector metric is invalid")
        key, value = part.split(":", 1)
        if key in values:
            raise MappingError("CVSS 4.0 vector has duplicate metric")
        if key in CVSS_BASE_VALUES:
            allowed = CVSS_BASE_VALUES[key]
        elif key in CVSS_OPTIONAL:
            allowed = CVSS_OPTIONAL[key]
        else:
            raise MappingError(f"CVSS 4.0 metric {key} is not supported")
        if value not in allowed:
            raise MappingError(f"CVSS 4.0 metric {key} has invalid value")
        values[key] = value
    missing = sorted(set(CVSS_BASE_VALUES) - set(values))
    if missing:
        raise MappingError(f"CVSS 4.0 vector missing base metrics: {', '.join(missing)}")
    ordered = ["CVSS:4.0"] + [f"{key}:{values[key]}" for key in list(CVSS_BASE_VALUES) + list(CVSS_OPTIONAL) if key in values]
    return "/".join(ordered)


def _normalize_ids(value, framework, required_version):
    if not isinstance(value, dict):
        raise MappingError(f"{framework} mapping must be an object")
    version = value.get("version")
    if not isinstance(version, str) or not version.strip():
        raise MappingError(f"{framework} version is required")
    version = _clean(version, 16)
    if required_version and version != required_version:
        raise MappingError(f"{framework} version must be {required_version}")
    raw_ids = value.get("ids")
    if raw_ids is None:
        raw_ids = []
    if not isinstance(raw_ids, list) or len(raw_ids) > 20:
        raise MappingError(f"{framework} ids must be a list of at most 20 entries")
    ids = []
    pattern = ID_PATTERNS[framework]
    for item in raw_ids:
        if not isinstance(item, str) or not pattern.match(item.strip()):
            raise MappingError(f"invalid {framework} id")
        if item.strip() not in ids:
            ids.append(item.strip())
    status = value.get("status") or "proposed"
    if status not in STATUSES:
        raise MappingError(f"invalid {framework} status")
    note = _clean(value.get("note"), 512)
    _validate_claims(note, f"{framework}.note")
    result = {"version": version, "ids": ids, "status": status}
    if note:
        result["note"] = note
    return result


def validate_mapping(value, *, finding_class=None):
    if value is None or value == {}:
        return {}
    if not isinstance(value, dict):
        raise MappingError("risk_mapping must be an object")
    allowed = {
        "schema_version", "status", "source", "asvs", "wstg", "cwe", "cvss", "epss", "kev",
        "notes", "limitations", "disclaimer", "framework_versions", "sources",
    }
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise MappingError(f"unsupported risk_mapping field(s): {', '.join(unknown[:5])}")
    schema = value.get("schema_version", MAPPING_SCHEMA)
    if schema != MAPPING_SCHEMA:
        raise MappingError("unsupported risk_mapping schema_version")
    status = value.get("status") or "user_provided"
    if status not in STATUSES:
        raise MappingError("invalid risk_mapping status")
    out = {"schema_version": MAPPING_SCHEMA, "status": status}
    for framework, required in (("asvs", ASVS_VERSION), ("wstg", WSTG_VERSION), ("cwe", None)):
        if framework in value and value[framework] is not None:
            out[framework] = _normalize_ids(value[framework], framework, required)
    if "cvss" in value and value["cvss"] is not None:
        cvss = value["cvss"]
        if not isinstance(cvss, dict):
            raise MappingError("cvss mapping must be an object")
        if cvss.get("version") != CVSS_VERSION:
            raise MappingError(f"cvss version must be {CVSS_VERSION}")
        vector = validate_cvss4_vector(cvss.get("vector"))
        cvss_out = {"version": CVSS_VERSION, "vector": vector, "status": cvss.get("status") if cvss.get("status") in STATUSES else "proposed"}
        if cvss.get("score") is not None:
            score = cvss.get("score")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0.0 <= float(score) <= 10.0:
                raise MappingError("cvss score must be between 0 and 10")
            cvss_out["score"] = round(float(score), 1)
        note = _clean(cvss.get("score_note"), 256)
        _validate_claims(note, "cvss.score_note")
        if note:
            cvss_out["score_note"] = note
        out["cvss"] = cvss_out
    if "epss" in value and value["epss"] is not None:
        epss = value["epss"]
        if not isinstance(epss, dict):
            raise MappingError("epss mapping must be an object")
        score = epss.get("score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0.0 <= float(score) <= 1.0:
            raise MappingError("epss score must be between 0 and 1")
        epss_out = {"score": round(float(score), 6), "status": epss.get("status") if epss.get("status") in STATUSES else "user_provided"}
        if epss.get("percentile") is not None:
            percentile = epss.get("percentile")
            if isinstance(percentile, bool) or not isinstance(percentile, (int, float)) or not 0.0 <= float(percentile) <= 1.0:
                raise MappingError("epss percentile must be between 0 and 1")
            epss_out["percentile"] = round(float(percentile), 6)
        if epss.get("date"):
            epss_out["date"] = _validate_date(epss.get("date"), "epss.date")
        source = _clean(epss.get("source"), 128)
        _validate_claims(source, "epss.source")
        if source:
            epss_out["source"] = source
        out["epss"] = epss_out
    if "kev" in value and value["kev"] is not None:
        kev = value["kev"]
        if not isinstance(kev, dict) or not isinstance(kev.get("listed"), bool):
            raise MappingError("kev mapping requires boolean listed")
        kev_out = {"listed": bool(kev["listed"]), "status": kev.get("status") if kev.get("status") in STATUSES else "user_provided"}
        for field in ("date_added", "due_date"):
            if kev.get(field):
                kev_out[field] = _validate_date(kev.get(field), f"kev.{field}")
        source = _clean(kev.get("source"), 128)
        _validate_claims(source, "kev.source")
        if source:
            kev_out["source"] = source
        out["kev"] = kev_out
    notes = _clean(value.get("notes"), 1024)
    _validate_claims(notes, "notes")
    if notes:
        out["notes"] = notes
    raw_limits = value.get("limitations")
    limits = []
    if raw_limits is not None:
        if not isinstance(raw_limits, list) or len(raw_limits) > 20:
            raise MappingError("limitations must be a list of at most 20 entries")
        for item in raw_limits:
            text = _clean(item, 256)
            if text:
                _validate_claims(text, "limitations")
                if text not in limits:
                    limits.append(text)
    out["limitations"] = limits
    source = _clean(value.get("source"), 128)
    if source:
        out["source"] = source
    out["disclaimer"] = DISCLAIMER
    out["framework_versions"] = dict(FRAMEWORK_VERSIONS)
    out["sources"] = dict(SOURCES)
    return out


def catalog_for_class(finding_class):
    key = finding_class if finding_class in CATALOG else "artex/finding"
    base = copy.deepcopy(CATALOG.get(key)) or {
        "schema_version": MAPPING_SCHEMA,
        "status": "unmapped",
        "source": "artex.risk-catalog/v1",
        "asvs": {"version": ASVS_VERSION, "ids": [], "status": "unmapped"},
        "wstg": {"version": WSTG_VERSION, "ids": [], "status": "unmapped"},
        "cwe": {"version": CWE_VERSION, "ids": [], "status": "unmapped"},
        "cvss": {"version": CVSS_VERSION, "vector": "", "status": "unmapped", "score_note": "Sem mapeamento automático."},
        "notes": "Sem mapeamento automático para esta classe; forneça mapping opcional revisado.",
    }
    base["disclaimer"] = DISCLAIMER
    base["framework_versions"] = dict(FRAMEWORK_VERSIONS)
    base["sources"] = dict(SOURCES)
    base["limitations"] = list(DEFAULT_LIMITATIONS)
    return base


def effective_mapping(finding_class, stored=None):
    base = catalog_for_class(finding_class)
    if not stored:
        return base
    try:
        norm = validate_mapping(stored, finding_class=finding_class)
    except MappingError:
        return base
    if not norm:
        return base
    merged = copy.deepcopy(base)
    for key in ("asvs", "wstg", "cwe", "cvss", "epss", "kev"):
        if key in norm and norm[key]:
            merged[key] = copy.deepcopy(norm[key])
    if norm.get("notes"):
        merged["notes"] = norm["notes"]
    if norm.get("source"):
        merged["source"] = norm["source"]
    elif norm.get("status") == "user_provided":
        merged["source"] = "user"
    merged["status"] = norm.get("status") or "user_provided"
    for key in ("epss", "kev"):
        if key in norm and norm[key]:
            merged[key] = copy.deepcopy(norm[key])
    limits = []
    for item in list(DEFAULT_LIMITATIONS) + list(norm.get("limitations") or []):
        if item and item not in limits:
            limits.append(item)
    merged["limitations"] = limits
    merged["disclaimer"] = DISCLAIMER
    merged["framework_versions"] = dict(FRAMEWORK_VERSIONS)
    merged["sources"] = dict(SOURCES)
    return merged


def mapping_for_finding(finding):
    if not isinstance(finding, dict):
        return catalog_for_class("artex/finding")
    class_value = finding.get("finding_class") or finding.get("rule_id") or finding.get("check") or "artex/finding"
    stored = finding.get("risk_mapping")
    if isinstance(stored, dict) and stored.get("schema_version") == MAPPING_SCHEMA and stored.get("disclaimer"):
        return stored
    return effective_mapping(class_value, stored if isinstance(stored, dict) else None)


def proof_strength(*, evidence=None, evidence_count=None, verified_evidence_count=None, verification_status="unverified"):
    rows = evidence if isinstance(evidence, list) else None
    roles = {}
    verified = 0
    total = 0
    if rows is not None:
        total = len(rows)
        for row in rows:
            if not isinstance(row, dict):
                continue
            role = str(row.get("role") or "unknown")[:32]
            roles[role] = roles.get(role, 0) + 1
            if row.get("verification_status") == "verified":
                verified += 1
        strong = any(
            isinstance(row, dict) and row.get("verification_status") == "verified" and row.get("role") in ("proof", "verification")
            for row in rows
        )
        if strong:
            level = "strong"
        elif verified > 0:
            level = "moderate"
        elif total > 0:
            level = "weak"
        else:
            level = "none"
    else:
        total = max(int(evidence_count or 0), 0)
        verified = max(int(verified_evidence_count or 0), 0)
        if verified > 0:
            level = "strong"
        elif total > 0:
            level = "weak"
        else:
            level = "none"
    return {
        "level": level,
        "total_evidence": total,
        "verified_evidence": verified,
        "verification_status": verification_status if verification_status in ("unverified", "verified", "rejected", "inconclusive") else "unverified",
        "roles": roles,
    }


def remediation_summary(finding, *, retest=None):
    finding = finding if isinstance(finding, dict) else {}
    status = finding.get("effective_status") or finding.get("status") or "open"
    if status == "fixed":
        guidance = "Correção declarada exige evidência de reteste verificada; preserve a evidência original."
    elif status == "risk_accepted":
        risk = finding.get("risk_acceptance") if isinstance(finding.get("risk_acceptance"), dict) else {}
        guidance = f"Risco aceito com compensação até {risk.get('expires_at') or 'expiração definida'}; reabre automaticamente no vencimento."
    elif status == "confirmed":
        guidance = "Achado confirmado; corrija e valide com reteste pela receita armazenada."
    else:
        guidance = "Achado aberto; colete evidência, corrija e valide com reteste pela receita armazenada."
    retest_doc = retest if isinstance(retest, dict) else (finding.get("retest") if isinstance(finding.get("retest"), dict) else {})
    return {
        "status": status,
        "verification_status": finding.get("verification_status") or "unverified",
        "fixed": status == "fixed",
        "risk_accepted": status == "risk_accepted",
        "retest_available": bool(finding.get("verification_recipe")),
        "retest_required_for_fixed": True,
        "last_retest_at": finding.get("last_retest_at"),
        "retest_outcome": retest_doc.get("outcome") if isinstance(retest_doc, dict) else None,
        "guidance": guidance,
    }


def report_metadata():
    return {
        "schema_version": MAPPING_SCHEMA,
        "catalog_version": CATALOG_VERSION,
        "framework_versions": dict(FRAMEWORK_VERSIONS),
        "disclaimer": DISCLAIMER,
        "limitations": list(DEFAULT_LIMITATIONS),
        "sources": dict(SOURCES),
        "epss_kev_optional": True,
    }
