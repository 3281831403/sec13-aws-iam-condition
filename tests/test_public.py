"""Public smoke tests for IAM authorization."""

from __future__ import annotations

import pytest

from iamcond import (
    STAGES,
    decide,
    evaluate_conditions,
    match_statements,
    normalize_request,
    parse_policy,
    profile,
    run_authorize,
)

NOW = 1_700_000_000
LATER = NOW + 86_400
S3 = "arn:aws:s3:::alpha/report.csv"


def statement(sid, effect="Allow", action=("s3:GetObject",), resource=("arn:aws:s3:::alpha/*",), condition=None):
    item = {"sid": sid, "effect": effect, "action": list(action), "resource": list(resource)}
    if condition is not None:
        item["condition"] = condition
    return item


def policy(*statements):
    return {"version": "2012-10-17", "statements": list(statements)}


def request(action="s3:GetObject", resource=S3, context=None):
    return {"action": action, "resource": resource, "context": dict(context or {})}


def test_profile_and_policy_envelope():
    front = profile()
    assert front["version"] == "2012-10-17"
    assert front["stages"] == list(STAGES)
    assert front["max_statements"] == 8
    assert "Bool" in front["operators"] and "Null" in front["operators"]

    parsed = parse_policy(policy(statement("b"), statement("a", action=("s3:*",))))
    assert parsed["state"] == "policy" and parsed["stages"] == ["policy"]
    assert [item["sid"] for item in parsed["statements"]] == ["a", "b"]

    with pytest.raises(ValueError):
        parse_policy(dict(policy(statement("a")), version="2020-01-01"))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("a", effect="Maybe")))
    with pytest.raises(ValueError):
        parse_policy(policy({"sid": "a", "effect": "Allow", "action": ["s3:GetObject"]}))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("dup"), statement("dup", effect="Deny")))
    with pytest.raises(ValueError):
        parse_policy(policy(*[statement("s%d" % index) for index in range(9)]))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("a", action=())))


def test_action_and_resource_wildcards():
    doc = parse_policy(policy(statement("read", action=("s3:GetObject", "s3:GetObjec?"))))
    allowed = match_statements(doc, request(action="s3:getobject"))
    assert [item["sid"] for item in allowed["candidates"]] == ["read"]
    assert allowed["stages"] == list(STAGES[:2])

    single = match_statements(doc, request(action="s3:GetObjec7"))
    assert [item["sid"] for item in single["candidates"]] == ["read"]

    assert match_statements(doc, request(action="s3:PutObject"))["candidates"] == []

    sensitive = parse_policy(policy(statement("case", resource=("arn:aws:s3:::Alpha/*",))))
    assert match_statements(sensitive, request())["candidates"] == []

    normalized = normalize_request(request())
    assert normalized["context"] == {}
    with pytest.raises(ValueError):
        normalize_request({"action": "s3:GetObject", "resource": S3, "context": {}, "extra": 1})
    with pytest.raises(ValueError):
        normalize_request({"action": "s3:GetObject", "resource": S3, "context": {"aws:TagKeys": []}})


def test_numeric_date_string_and_bool_conditions():
    limited = policy(
        statement(
            "limit",
            condition={
                "NumericLessThan": {"s3:max-keys": "10"},
                "DateGreaterThan": {"aws:CurrentTime": str(NOW)},
            },
        )
    )
    inside = run_authorize(limited, request(context={"s3:max-keys": "9", "aws:CurrentTime": str(LATER)}))
    assert inside["decision"] == "Allow" and inside["matched"] == ["limit"]
    edge = run_authorize(limited, request(context={"s3:max-keys": "10", "aws:CurrentTime": str(LATER)}))
    assert edge["decision"] == "Deny" and edge["reason"] == "implicit_deny"

    strict = policy(statement("tier", condition={"StringEquals": {"s3:x-amz-storage-class": "STANDARD"}}))
    assert run_authorize(strict, request(context={"s3:x-amz-storage-class": "STANDARD"}))["decision"] == "Allow"
    assert run_authorize(strict, request(context={"s3:x-amz-storage-class": "standard"}))["decision"] == "Deny"

    secure = policy(statement("tls", condition={"Bool": {"aws:SecureTransport": "true"}}))
    assert run_authorize(secure, request(context={"aws:SecureTransport": "true"}))["decision"] == "Allow"
    assert run_authorize(secure, request(context={"aws:SecureTransport": "false"}))["decision"] == "Deny"


def test_network_null_foreach_and_exists_guards():
    cidr = policy(statement("net", condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}))
    assert run_authorize(cidr, request(context={"aws:SourceIp": "10.1.2.3"}))["decision"] == "Allow"
    assert run_authorize(cidr, request(context={"aws:SourceIp": "192.168.1.4"}))["decision"] == "Deny"

    absent = policy(statement("none", condition={"Null": {"aws:TokenIssueTime": "true"}}))
    assert run_authorize(absent, request())["decision"] == "Allow"
    assert run_authorize(absent, request(context={"aws:TokenIssueTime": "noon"}))["decision"] == "Deny"

    every = policy(
        statement(
            "tags",
            condition={"ForAllValues:StringEquals": {"aws:TagKeys": ["env", "team"]}},
        )
    )
    assert run_authorize(every, request())["decision"] == "Allow"
    both = request(context={"aws:TagKeys": ["env", "team"]})
    assert run_authorize(every, both)["decision"] == "Allow"
    mixed = request(context={"aws:TagKeys": ["env", "untagged"]})
    assert run_authorize(every, mixed)["decision"] == "Deny"

    optional = policy(statement("opt", condition={"StringEqualsIfExists": {"aws:userid": "AIDAEXAMPLE"}}))
    assert run_authorize(optional, request())["decision"] == "Allow"
    present = request(context={"aws:userid": "AIDAOTHER"})
    assert run_authorize(optional, present)["decision"] == "Deny"


def test_deny_precedence_and_stage_refusals():
    both = policy(
        statement("allow", action=("s3:*",)),
        statement("deny", effect="Deny", action=("s3:DeleteObject",)),
    )
    out = run_authorize(both, request(action="s3:DeleteObject"))
    assert out["decision"] == "Deny" and out["decided_by"] == ["deny"]
    assert out["matched"] == ["allow", "deny"]
    assert out["state"] == "authorized" and out["stages"] == list(STAGES)

    quiet = run_authorize(policy(statement("elsewhere", action=("s3:PutObject",))), request())
    assert quiet["decision"] == "Deny" and quiet["reason"] == "implicit_deny" and quiet["decided_by"] == []

    assert run_authorize({"version": "x", "statements": []}, request())["stage"] == "policy"
    refused = run_authorize(policy(statement("a")), {"action": "s3:GetObject"})
    assert refused["stage"] == "statements" and refused["stages"] == list(STAGES[:2])
    assert refused["decision"] == "" and refused["matched"] == []

    decided = decide(evaluate_conditions(match_statements(parse_policy(both), request(action="s3:DeleteObject"))))
    assert decided["stages"] == list(STAGES[:4])