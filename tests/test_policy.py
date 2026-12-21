from __future__ import annotations

import pytest
from pydantic import ValidationError

from kube_triage_mcp.policy import (
    PolicyConfig,
    PolicyDenied,
    PolicyEngine,
    Rule,
    is_unbounded_regex,
    parse_duration,
)


def violation(fn, *args, **kwargs) -> Rule:
    with pytest.raises(PolicyDenied) as exc:
        fn(*args, **kwargs)
    return exc.value.violation.rule


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine()


# --- namespaces --------------------------------------------------------------


@pytest.mark.parametrize("ns", ["kube-system", "kube-public", "secrets", "KUBE-SYSTEM"])
def test_default_denied_namespaces(engine: PolicyEngine, ns: str) -> None:
    assert violation(engine.check_namespace, ns) == Rule.NAMESPACE_DENIED


def test_denied_namespace_allowed_when_explicitly_permitted() -> None:
    engine = PolicyEngine(
        PolicyConfig.model_validate({"namespaces": {"allowed": ["payments", "kube-system"]}})
    )
    assert engine.check_namespace("kube-system") == "kube-system"
    assert violation(engine.check_namespace, "secrets") == Rule.NAMESPACE_DENIED


def test_namespace_allowlist() -> None:
    engine = PolicyEngine(PolicyConfig.model_validate({"namespaces": {"allowed": ["payments"]}}))
    assert engine.check_namespace("payments") == "payments"
    assert violation(engine.check_namespace, "checkout") == Rule.NAMESPACE_NOT_ALLOWED


def test_namespace_required(engine: PolicyEngine) -> None:
    assert violation(engine.check_namespace, None) == Rule.NAMESPACE_REQUIRED
    assert violation(engine.check_namespace, None, allow_all=True) == Rule.NAMESPACE_ALL_NOT_ALLOWED


def test_all_namespaces_when_enabled() -> None:
    engine = PolicyEngine(
        PolicyConfig.model_validate({"namespaces": {"allow_all_namespaces": True}})
    )
    assert engine.check_namespace(None, allow_all=True) is None


@pytest.mark.parametrize("ns", ["../etc", "Pay ments", "a/b", "-bad"])
def test_invalid_namespace_names(engine: PolicyEngine, ns: str) -> None:
    assert violation(engine.check_namespace, ns) == Rule.INPUT_INVALID_NAME


def test_denial_carries_rule_and_detail(engine: PolicyEngine) -> None:
    with pytest.raises(PolicyDenied) as exc:
        engine.check_namespace("kube-system")
    v = exc.value.violation
    assert v.rule == Rule.NAMESPACE_DENIED
    assert v.detail["namespace"] == "kube-system"
    assert "kube-system" in v.message


# --- resources and verbs -----------------------------------------------------


@pytest.mark.parametrize(
    "resource",
    ["pods", "po", "events", "deployments", "deploy", "replicasets", "services", "nodes"],
)
def test_allowed_resources(engine: PolicyEngine, resource: str) -> None:
    engine.check_resource(resource, "get")


@pytest.mark.parametrize(
    "resource", ["secrets", "secret", "pods/exec", "pods/attach", "nodes/proxy"]
)
def test_hard_denied_resources(engine: PolicyEngine, resource: str) -> None:
    assert violation(engine.check_resource, resource, "get") == Rule.RESOURCE_HARD_DENIED


def test_secrets_cannot_be_configured_as_allowed() -> None:
    with pytest.raises(ValidationError, match="never be allowed"):
        PolicyConfig.model_validate({"resources": {"allowed": ["pods", "secrets"]}})


def test_configmaps_not_allowed_by_default(engine: PolicyEngine) -> None:
    assert violation(engine.check_resource, "configmaps", "get") == Rule.RESOURCE_NOT_ALLOWED


def test_configmaps_sensitive_keys_blocked_when_configmaps_allowed() -> None:
    engine = PolicyEngine(
        PolicyConfig.model_validate({"resources": {"allowed": ["pods", "configmaps"]}})
    )
    engine.check_resource("configmaps", "get", configmap_keys=["LOG_LEVEL", "FEATURE_X"])
    assert (
        violation(engine.check_resource, "configmaps", "get", configmap_keys=["db_password"])
        == Rule.CONFIGMAP_SENSITIVE_KEY
    )
    assert (
        violation(engine.check_resource, "configmaps", "get", configmap_keys=["API_TOKEN"])
        == Rule.CONFIGMAP_SENSITIVE_KEY
    )
    assert violation(engine.check_resource, "configmaps", "get") == Rule.CONFIGMAP_SENSITIVE_KEY


def test_unknown_resource_not_allowed(engine: PolicyEngine) -> None:
    assert violation(engine.check_resource, "clusterroles", "list") == Rule.RESOURCE_NOT_ALLOWED


@pytest.mark.parametrize(
    "verb",
    [
        "delete",
        "patch",
        "exec",
        "apply",
        "scale",
        "create",
        "update",
        "port-forward",
        "deletecollection",
    ],
)
def test_mutating_verbs_rejected(engine: PolicyEngine, verb: str) -> None:
    assert violation(engine.check_resource, "pods", verb) == Rule.VERB_MUTATING


def test_unknown_verb_rejected(engine: PolicyEngine) -> None:
    assert violation(engine.check_verb, "frobnicate") == Rule.VERB_UNKNOWN


def test_verb_checked_before_resource(engine: PolicyEngine) -> None:
    assert violation(engine.check_resource, "secrets", "delete") == Rule.VERB_MUTATING


# --- logs --------------------------------------------------------------------


def test_log_defaults(engine: PolicyEngine) -> None:
    limit = engine.check_log_limits(None)
    assert (limit.tail_lines, limit.limit_bytes, limit.clamped) == (100, 65536, [])


def test_log_limits_clamped(engine: PolicyEngine) -> None:
    limit = engine.check_log_limits(100_000, 10_000_000)
    assert limit.tail_lines == 500
    assert limit.limit_bytes == 65536
    assert len(limit.clamped) == 2


def test_log_limits_denied_when_configured() -> None:
    engine = PolicyEngine(PolicyConfig.model_validate({"logs": {"on_exceed": "deny"}}))
    assert violation(engine.check_log_limits, 501) == Rule.LOGS_LINES_EXCEEDED
    assert violation(engine.check_log_limits, 10, 65537) == Rule.LOGS_BYTES_EXCEEDED


@pytest.mark.parametrize("tail", [0, -1])
def test_unbounded_log_request_rejected(engine: PolicyEngine, tail: int) -> None:
    assert violation(engine.check_log_limits, tail) == Rule.LOGS_UNBOUNDED


def test_unbounded_byte_request_rejected(engine: PolicyEngine) -> None:
    assert violation(engine.check_log_limits, 10, 0) == Rule.LOGS_UNBOUNDED


def test_truncate_log_bytes_keeps_tail() -> None:
    text = "aaaa\nbbbb\ncccc\n"
    out, truncated = PolicyEngine.truncate_log_bytes(text, 8)
    assert truncated and out == "bbb\ncccc\n"[-8:]
    assert PolicyEngine.truncate_log_bytes(text, 100) == (text, False)


def test_truncate_log_bytes_respects_utf8_boundaries() -> None:
    text = "é" * 10  # 20 bytes
    out, truncated = PolicyEngine.truncate_log_bytes(text, 5)
    assert truncated
    assert len(out.encode()) <= 5
    assert out == "éé"


# --- PromQL ------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,seconds",
    [("30s", 30), ("5m", 300), ("6h", 21600), ("1h30m", 5400), ("1d", 86400), ("500ms", 0.5)],
)
def test_parse_duration(value: str, seconds: float) -> None:
    assert parse_duration(value) == seconds


@pytest.mark.parametrize(
    "pattern", [".*", ".+", "", "^(?:.*)$", "(.*)", "foo|.*", r"[\s\S]*", "^$"]
)
def test_unbounded_regex_detected(pattern: str) -> None:
    assert is_unbounded_regex(pattern)


@pytest.mark.parametrize(
    "pattern", ["checkout-.*", "payments|checkout", "api-.+", "(a)|(b)", ".*foo"]
)
def test_bounded_regex_allowed(pattern: str) -> None:
    assert not is_unbounded_regex(pattern)


@pytest.mark.parametrize(
    "query",
    ['up{job=~".*"}', '{__name__=~".+"}', 'up{namespace=~"payments|.*"}', "up{job=~`.*`}"],
)
def test_promql_unbounded_regex_rejected(engine: PolicyEngine, query: str) -> None:
    assert violation(engine.check_promql, query) == Rule.PROMQL_UNBOUNDED_REGEX


@pytest.mark.parametrize(
    "query",
    [
        "max_over_time(container_memory_usage_bytes[7d])",
        "rate(http_requests_total[5m] offset 1d)",
        "sum(rate(x[5h])) offset 2h",
        "avg_over_time(x[1d:1h])",
    ],
)
def test_promql_excessive_lookback_rejected(engine: PolicyEngine, query: str) -> None:
    assert violation(engine.check_promql, query) == Rule.PROMQL_LOOKBACK_EXCEEDED


def test_promql_at_modifier_lookback(engine: PolicyEngine) -> None:
    now = 1_000_000.0
    engine.check_promql("up @ 999000", now=now)
    assert violation(engine.check_promql, "up @ 900000", now=now) == Rule.PROMQL_LOOKBACK_EXCEEDED
    assert (
        violation(engine.check_promql, "up", now=now, evaluation_time=now - 86400)
        == Rule.PROMQL_LOOKBACK_EXCEEDED
    )


def test_promql_lookback_within_limit(engine: PolicyEngine) -> None:
    engine.check_promql(
        "sum by (pod) (increase("
        'kube_pod_container_status_restarts_total{namespace="payments"}[30m]))'
    )
    engine.check_promql('up{job=~"checkout-.*"}[6h]')


def test_promql_duration_inside_string_ignored(engine: PolicyEngine) -> None:
    engine.check_promql('logs_total{msg="window [30d] exceeded"}')


@pytest.mark.parametrize(
    "query",
    ["http://prometheus:9090/-/reload", "/api/v1/admin/tsdb/snapshot", "delete_series"],
)
def test_promql_admin_endpoints_rejected(engine: PolicyEngine, query: str) -> None:
    assert violation(engine.check_promql, query) == Rule.PROMQL_ADMIN_ENDPOINT


def test_promql_empty_and_too_long(engine: PolicyEngine) -> None:
    assert violation(engine.check_promql, "  ") == Rule.PROMQL_EMPTY
    assert violation(engine.check_promql, "up" + " " * 2000) == Rule.PROMQL_TOO_LONG


def test_promql_invalid_range(engine: PolicyEngine) -> None:
    assert violation(engine.check_promql, "rate(x[abc])") == Rule.PROMQL_INVALID_RANGE


def test_policy_yaml_rejects_unknown_keys(tmp_path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text("namespaces:\n  deny: [x]\n")
    with pytest.raises(ValidationError):
        PolicyConfig.from_yaml(path)
