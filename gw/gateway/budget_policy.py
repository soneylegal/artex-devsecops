import os
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

DIMENSIONS = ("tokens", "cost_micros", "turns", "requests", "wall_clock_seconds")
USAGE_DIMENSIONS = ("tokens", "cost_micros", "turns", "requests")
LIMIT_UNITS = {
    "tokens": "tokens",
    "cost_micros": "usd_micros",
    "turns": "turns",
    "requests": "requests",
    "wall_clock_seconds": "seconds",
}
ALERT_THRESHOLDS = (50, 80, 100)
MAX_LIMIT = 2**63 - 1


class BudgetPolicyError(Exception):
    pass


def parse_positive_limit(value, field):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise BudgetPolicyError(f"{field} must be an integer")
    if isinstance(value, str):
        try:
            value = int(value.strip())
        except ValueError as exc:
            raise BudgetPolicyError(f"{field} must be an integer") from exc
    if isinstance(value, float):
        if not value.is_integer():
            raise BudgetPolicyError(f"{field} must be an integer")
        value = int(value)
    if not isinstance(value, int):
        raise BudgetPolicyError(f"{field} must be an integer")
    if value < 0:
        raise BudgetPolicyError(f"{field} must not be negative")
    if value > MAX_LIMIT:
        raise BudgetPolicyError(f"{field} is too large")
    return value or None


def parse_cost_micros(value, field="cost_usd"):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise BudgetPolicyError(f"{field} must be a non-negative number")
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            dec = Decimal(raw)
        except InvalidOperation as exc:
            raise BudgetPolicyError(f"{field} must be a non-negative number") from exc
    elif isinstance(value, (int, float)):
        dec = Decimal(str(value))
    else:
        raise BudgetPolicyError(f"{field} must be a non-negative number")
    if not dec.is_finite() or dec < 0:
        raise BudgetPolicyError(f"{field} must be a non-negative finite number")
    micros = (dec * Decimal(1_000_000)).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    if micros > MAX_LIMIT:
        raise BudgetPolicyError(f"{field} is too large")
    return int(micros) or None


def limits_from_payload(payload):
    if not isinstance(payload, dict):
        raise BudgetPolicyError("limits must be an object")
    unknown = sorted(set(payload) - set(DIMENSIONS) - {"cost_usd"})
    if unknown:
        raise BudgetPolicyError(f"unknown limit field(s): {', '.join(unknown)}")
    if "cost_micros" in payload and "cost_usd" in payload:
        raise BudgetPolicyError("provide cost_usd or cost_micros, not both")
    limits = {}
    limits["tokens"] = parse_positive_limit(payload.get("tokens"), "tokens")
    limits["turns"] = parse_positive_limit(payload.get("turns"), "turns")
    limits["requests"] = parse_positive_limit(payload.get("requests"), "requests")
    limits["wall_clock_seconds"] = parse_positive_limit(
        payload.get("wall_clock_seconds"), "wall_clock_seconds"
    )
    if "cost_usd" in payload:
        limits["cost_micros"] = parse_cost_micros(payload.get("cost_usd"), "cost_usd")
    elif "cost_micros" in payload:
        limits["cost_micros"] = parse_positive_limit(payload.get("cost_micros"), "cost_micros")
    else:
        limits["cost_micros"] = None
    if not any(value is not None for value in limits.values()):
        raise BudgetPolicyError("at least one limit must be configured")
    return limits


def limits_to_public(limits):
    result = {}
    for dimension in DIMENSIONS:
        value = limits.get(dimension) if limits else None
        if value is not None:
            result[dimension] = value
            if dimension == "cost_micros":
                result["cost_usd"] = format_usd(value)
    return result


def format_usd(micros):
    micros = int(micros or 0)
    return f"{micros / 1_000_000:.6f}".rstrip("0").rstrip(".") or "0"


def price_from_env():
    def parse(name):
        raw = os.environ.get(name, "").strip()
        if not raw:
            return 0.0
        try:
            value = float(raw)
        except ValueError as exc:
            raise BudgetPolicyError(f"{name} must be a number") from exc
        if value < 0 or value != value or value in (float("inf"), float("-inf")):
            raise BudgetPolicyError(f"{name} must be a non-negative finite number")
        return value

    return parse("ARTEX_BUDGET_PRICE_INPUT_PER_M"), parse("ARTEX_BUDGET_PRICE_OUTPUT_PER_M")


def estimate_cost_micros(input_tokens, output_tokens, price_input_per_m, price_output_per_m):
    input_tokens = max(int(input_tokens or 0), 0)
    output_tokens = max(int(output_tokens or 0), 0)
    price_in = Decimal(str(price_input_per_m or 0))
    price_out = Decimal(str(price_output_per_m or 0))
    if price_in < 0 or price_out < 0:
        raise BudgetPolicyError("prices must not be negative")
    micros = (Decimal(input_tokens) * price_in + Decimal(output_tokens) * price_out).quantize(
        Decimal("1"), rounding=ROUND_HALF_UP
    )
    if micros < 0:
        return 0
    if micros > MAX_LIMIT:
        return MAX_LIMIT
    return int(micros)


def percent_used(used, limit):
    used = max(int(used or 0), 0)
    limit = int(limit)
    if limit <= 0:
        return 0
    return (used * 100) // limit


def crossed_thresholds(used, limit):
    used = max(int(used or 0), 0)
    limit = int(limit)
    if limit <= 0:
        return []
    return [threshold for threshold in ALERT_THRESHOLDS if used * 100 >= limit * threshold]


def limit_exceeded(used, limit):
    return limit is not None and int(used or 0) > int(limit)


def limit_reached(used, limit):
    return limit is not None and int(used or 0) >= int(limit)


def remaining(used, limit):
    if limit is None:
        return None
    return max(int(limit) - max(int(used or 0), 0), 0)


def stop_reason_for(scope_type, scope_key, dimension):
    return f"{scope_type}_budget_exhausted:{scope_key}:{dimension}"
