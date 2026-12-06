"""AWS IAM authorization: wildcard matching, condition operators and deny precedence."""

from __future__ import annotations

import re

ERROR = "invalid iam authorization request"
VERSION = "2012-10-17"
EFFECTS = ("Allow", "Deny")
OPERATORS = (
    "StringEquals",
    "StringNotEquals",
    "StringLike",
    "StringNotLike",
    "ArnLike",
    "Bool",
    "NumericEquals",
    "NumericLessThan",
    "NumericLessThanEquals",
    "NumericGreaterThan",
    "NumericGreaterThanEquals",
    "DateLessThan",
    "DateGreaterThan",
    "IpAddress",
    "NotIpAddress",
    "Null",
)
NEGATED = {
    "StringNotEquals": "StringEquals",
    "StringNotLike": "StringLike",
    "NotIpAddress": "IpAddress",
}
SET_PREFIXES = ("ForAllValues:", "ForAnyValue:")
STAGES = ("policy", "statements", "conditions", "decision", "verdict")
MAX_STATEMENTS = 8
MAX_VALUES = 8
MAX_CONTEXT = 16
MAX_TEXT = 64
MAX_VALUE_TEXT = 256
MAX_ITEMS = 4


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _items(raw, limit=MAX_VALUES):
    if not isinstance(raw, (list, tuple)) or not 1 <= len(raw) <= limit:
        raise ValueError(ERROR)
    return [_text(item, MAX_VALUE_TEXT) for item in raw]


def _like(pattern, value, fold=False):
    out = []
    for char in pattern:
        if char == "*":
            # 星号匹配任意长度（含零长度）。
            out.append(".*")
        elif char == "?":
            # 问号只吞一个字符。
            out.append(".")
        else:
            out.append(re.escape(char))
    flags = re.IGNORECASE if fold else 0
    return re.fullmatch("".join(out), value, flags) is not None


def _ipv4(value):
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    total = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        piece = int(part)
        if piece > 255:
            raise ValueError(ERROR)
        total = total * 256 + piece
    return total


def _cidr_contains(network, address):
    if "/" in network:
        base, _, bits = network.partition("/")
        if not bits.isdigit():
            raise ValueError(ERROR)
        prefix = int(bits)
        if not 0 <= prefix <= 32:
            raise ValueError(ERROR)
    else:
        # 单址等价于三十二位前缀。
        base, prefix = network, 32
    base_addr = _ipv4(base)
    addr = _ipv4(address)
    # 按掩码判断归属：只比较前缀位。
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (addr & mask) == (base_addr & mask)


def _lookup(context, key):
    # 键名不区分大小写：先按原样命中，再做大小写折叠匹配。
    if key in context:
        return context[key]
    folded = key.lower()
    for name, value in context.items():
        if isinstance(name, str) and name.lower() == folded:
            return value
    return None


def _compare(operator, pattern, value):
    requested = int(value)
    expected = int(pattern)
    if operator == "NumericEquals":
        return requested == expected
    if operator == "NumericLessThan":
        # 按整数比较，等于边界不算小于。
        return requested < expected
    if operator == "NumericLessThanEquals":
        return requested <= expected
    if operator == "NumericGreaterThan":
        return requested > expected
    if operator == "NumericGreaterThanEquals":
        return requested >= expected
    if operator == "DateLessThan":
        return requested < expected
    if operator == "DateGreaterThan":
        return requested > expected
    raise ValueError(ERROR)


def _one_match(operator, pattern, value):
    if operator == "StringEquals":
        return pattern == value
    if operator in ("StringLike", "ArnLike"):
        return _like(pattern, value)
    if operator == "Bool":
        return pattern.lower() == value.lower() and pattern.lower() in ("true", "false")
    if operator in (
        "NumericEquals",
        "NumericLessThan",
        "NumericLessThanEquals",
        "NumericGreaterThan",
        "NumericGreaterThanEquals",
        "DateLessThan",
        "DateGreaterThan",
    ):
        return _compare(operator, pattern, value)
    if operator == "IpAddress":
        return _cidr_contains(pattern, value)
    raise ValueError(ERROR)


def _operator(text):
    value = _text(text, 48)
    core = value[: -len("IfExists")] if value.endswith("IfExists") else value
    for prefix in SET_PREFIXES:
        if core.startswith(prefix):
            core = core[len(prefix):]
            break
    if core not in OPERATORS:
        raise ValueError(ERROR)
    return value


def _parse_operator(operator):
    """Split an operator name into (set mode, base operator, IfExists guard).

    Operator names are case-sensitive; the set prefix and the IfExists
    suffix are grammatical layers around a base operator from OPERATORS.
    """
    text = _operator(operator)
    exists_guard = text.endswith("IfExists")
    base = text[: -len("IfExists")] if exists_guard else text
    mode = ""
    for prefix in SET_PREFIXES:
        if base.startswith(prefix):
            mode = prefix[:-1]
            base = base[len(prefix):]
            break
    return mode, base, exists_guard


def _condition_true(operator, key, patterns, context):
    mode, base, exists_guard = _parse_operator(operator)
    present = _lookup(context, key)

    if base == "Null":
        if len(patterns) != 1 or patterns[0].lower() not in ("true", "false"):
            raise ValueError(ERROR)
        # 取真表示键必须缺失，取假表示键必须存在。
        want_absent = patterns[0].lower() == "true"
        return want_absent == (present is None)

    if base not in OPERATORS:
        raise ValueError(ERROR)

    # 带存在性后缀的运算符在键缺失时直接成立。
    if exists_guard and present is None:
        return True

    values = []
    if present is not None:
        values = [present] if isinstance(present, str) else list(present)

    if mode == "ForAllValues":
        # 全部上下文值都至少命中一个取值；键缺失时空集全称成立。
        if not values:
            return True
        return all(
            any(_one_match(base, pattern, value) for pattern in patterns)
            for value in values
        )
    if mode == "ForAnyValue":
        # 至少一个上下文值命中；键缺失时不成立。
        if not values:
            return False
        return any(
            any(_one_match(base, pattern, value) for pattern in patterns)
            for value in values
        )
    if present is None:
        return False
    if base in NEGATED:
        positive = NEGATED[base]
        return not any(
            _one_match(positive, pattern, value)
            for pattern in patterns
            for value in values
        )
    return any(
        _one_match(base, pattern, value)
        for pattern in patterns
        for value in values
    )


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "version": VERSION,
        "effects": list(EFFECTS),
        "operators": list(OPERATORS),
        "stages": list(STAGES),
        "max_statements": MAX_STATEMENTS,
        "max_values": MAX_VALUES,
        "max_context": MAX_CONTEXT,
    }


def normalize_request(request):
    """Validate one authorization request into a plain dictionary."""
    if not isinstance(request, dict) or set(request) != {"action", "resource", "context"}:
        raise ValueError(ERROR)
    context = request["context"]
    if not isinstance(context, dict) or len(context) > MAX_CONTEXT:
        raise ValueError(ERROR)
    folded = {}
    for key in sorted(context):
        name = _text(key, 96)
        raw = context[key]
        if isinstance(raw, str):
            values = [_text(raw, MAX_VALUE_TEXT)]
        else:
            values = _items(raw)
        if name in folded:
            raise ValueError(ERROR)
        folded[name] = values
    return {
        "action": _text(request["action"], 128),
        "resource": _text(request["resource"], 256),
        "context": folded,
    }


def parse_policy(policy):
    """Validate the policy envelope and the statement list."""
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    if set(policy) != {"version", "statements"}:
        raise ValueError(ERROR)
    if policy["version"] != VERSION:
        raise ValueError(ERROR)
    raw = policy["statements"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_STATEMENTS:
        raise ValueError(ERROR)
    statements = []
    seen_sids = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if not set(item) <= {"sid", "effect", "action", "resource", "condition"}:
            raise ValueError(ERROR)
        if not {"sid", "effect", "action", "resource"} <= set(item):
            raise ValueError(ERROR)
        sid = _text(item["sid"], 16)
        if sid in seen_sids:
            # 标识十六字符内不得重复，重了整份作废。
            raise ValueError(ERROR)
        seen_sids.add(sid)
        effect = item["effect"]
        if effect not in EFFECTS:
            raise ValueError(ERROR)
        actions = _items(item["action"])
        if len(set(actions)) != len(actions):
            raise ValueError(ERROR)
        resources = _items(item["resource"])
        if len(set(resources)) != len(resources):
            raise ValueError(ERROR)
        block = item.get("condition", {})
        if not isinstance(block, dict) or len(block) > MAX_ITEMS:
            raise ValueError(ERROR)
        conditions = {}
        for operator in sorted(block):
            pairs = block[operator]
            if not isinstance(pairs, dict) or not 1 <= len(pairs) <= MAX_ITEMS:
                raise ValueError(ERROR)
            keyed = {}
            for key in sorted(pairs):
                name = _text(key, 96)
                raw_value = pairs[key]
                if isinstance(raw_value, str):
                    members = [_text(raw_value, MAX_VALUE_TEXT)]
                else:
                    members = _items(raw_value)
                keyed[name] = members
            conditions[_operator(operator)] = keyed
        statements.append(
            {
                "sid": sid,
                "effect": effect,
                "action": sorted(actions),
                "resource": sorted(resources),
                "condition": conditions,
            }
        )
    statements.sort(key=lambda record: record["sid"])
    return {
        "state": "policy",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "version": VERSION,
        "statements": statements,
    }


def match_statements(state, request):
    """Keep the statements whose action and resource patterns cover the request."""
    if state.get("state") != "policy":
        return state
    normalized = normalize_request(request)
    candidates = []
    for record in state["statements"]:
        action_ok = any(
            _like(pattern, normalized["action"], fold=True) for pattern in record["action"]
        )
        resource_ok = any(
            _like(pattern, normalized["resource"]) for pattern in record["resource"]
        )
        if action_ok and resource_ok:
            candidates.append(record)
    out = dict(state)
    out["request"] = normalized
    out["candidates"] = candidates
    out["state"] = "statements"
    out["stage"] = "statements"
    out["stages"] = list(STAGES[:2])
    return out


def evaluate_conditions(state):
    """Evaluate the condition block of every candidate statement."""
    if state.get("state") != "statements":
        return state
    context = state["request"]["context"]
    matched = []
    for record in state["candidates"]:
        healthy = True
        for operator in sorted(record["condition"]):
            pairs = record["condition"][operator]
            for key in sorted(pairs):
                if not _condition_true(operator, key, pairs[key], context):
                    healthy = False
                    break
            if not healthy:
                break
        matched.append(
            {"sid": record["sid"], "effect": record["effect"], "ok": healthy}
        )
    out = dict(state)
    out["matched"] = matched
    out["state"] = "conditions"
    out["stage"] = "conditions"
    out["stages"] = list(STAGES[:3])
    return out


def decide(state):
    """Apply explicit deny precedence over every allow."""
    if state.get("state") != "conditions":
        return state
    matched = state["matched"]
    denies = sorted(item["sid"] for item in matched if item["ok"] and item["effect"] == "Deny")
    allows = sorted(item["sid"] for item in matched if item["ok"] and item["effect"] == "Allow")
    out = dict(state)
    if denies:
        # 显式拒绝压过任何允许，与语句次序无关。
        out["decision"], out["reason"], out["decided_by"] = "Deny", "explicit_deny", denies
    elif allows:
        out["decision"], out["reason"], out["decided_by"] = "Allow", "allowed", allows
    else:
        # 没有语句成立按隐式拒绝处理，不给出致拒标识。
        out["decision"], out["reason"], out["decided_by"] = "Deny", "implicit_deny", []
    out["state"] = "decided"
    out["stage"] = "decision"
    out["stages"] = list(STAGES[:4])
    return out


def verdict(state):
    """Settle a decided state into the final authorization verdict."""
    if state.get("state") != "decided":
        return state
    return {
        "state": "authorized",
        "stage": "verdict",
        "reason": state["reason"],
        "stages": list(STAGES),
        "decision": state["decision"],
        "matched": [item["sid"] for item in state["matched"] if item["ok"]],
        "decided_by": list(state["decided_by"]),
        "action": state["request"]["action"],
        "version": state["version"],
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "decision": "",
        "matched": [],
        "decided_by": [],
        "action": "",
        "version": "",
    }


def run_authorize(policy, request):
    """Walk policy, statements, conditions, decision and verdict."""
    try:
        parsed = parse_policy(policy)
    except ValueError:
        return _reject("policy", "policy_malformed")
    try:
        scoring = match_statements(parsed, request)
    except ValueError:
        return _reject("statements", "request_malformed")
    try:
        evaluated = evaluate_conditions(scoring)
    except ValueError:
        return _reject("conditions", "condition_refused")
    try:
        decided = decide(evaluated)
    except ValueError:
        return _reject("decision", "decision_refused")
    return verdict(decided)