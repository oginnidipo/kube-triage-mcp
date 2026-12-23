from __future__ import annotations

import json

import pytest
from mcp import Client

from conftest import FIXED_NOW, make_tools
from kube_triage_mcp.backends import BackendError, FixtureBackend
from kube_triage_mcp.policy import PolicyConfig, PolicyEngine
from kube_triage_mcp.server import build_server
from kube_triage_mcp.tools import TriageTools

CRASH_POD = "checkout-api-7c9f5d8b6-q4x2m"
TARGET = {"namespace": "payments", "pod": CRASH_POD}
RUNBOOKS = ["triage_crashloop", "triage_oom"]


class Broken:
    """A backend with chosen methods failing or returning something else."""

    def __init__(self, inner: FixtureBackend, **overrides) -> None:
        self.inner = inner
        self.overrides = overrides

    def __getattr__(self, name):
        return self.overrides.get(name, getattr(self.inner, name))


def unreachable(*args, **kwargs):
    raise BackendError("unreachable", "no route to backend")


def broken_tools(backend: FixtureBackend, **overrides) -> TriageTools:
    wrapped = Broken(backend, **overrides)
    return TriageTools(PolicyEngine(PolicyConfig()), wrapped, wrapped, clock=lambda: FIXED_NOW)


def data_of(tools: TriageTools, runbook: str, **extra):
    result = tools.call(runbook, {**TARGET, **extra})
    assert result.ok, result
    return result.data


@pytest.mark.parametrize(
    "runbook,steps",
    [
        ("triage_crashloop", ["pod_state", "events", "logs", "rollout"]),
        ("triage_oom", ["pod_state", "memory_usage", "events", "logs", "rollout"]),
    ],
)
def test_complete_run_collects_evidence_in_order(tools, spy, runbook, steps) -> None:
    data = data_of(tools, runbook)
    assert data["status"] == "complete"
    assert "escalation" not in data and data["missing_evidence"] == []
    assert [e["step"] for e in data["evidence"]] == steps
    assert data["limits"]["steps_used"] == data["limits"]["tool_calls_used"] == len(steps)
    assert "OOMKilled" in data["findings"][0]
    assert set(spy.calls) <= {
        "list_pods", "get_pod", "list_events", "get_pod_logs", "get_deployment",
        "list_replicasets", "query_instant",
    }


@pytest.mark.parametrize("runbook", RUNBOOKS)
def test_runs_are_deterministic(tools, runbook) -> None:
    assert data_of(tools, runbook) == data_of(tools, runbook)


def test_oom_reports_limit_and_usage(tools) -> None:
    findings = data_of(tools, "triage_oom")["findings"]
    assert "memory limit: 128Mi" in findings[0]
    assert findings[1] == "Working set at last sample: 127Mi."


@pytest.mark.parametrize("cap", ["max_steps", "max_tool_calls"])
def test_caps_bound_the_run_and_escalate(tools, spy, cap) -> None:
    data = data_of(tools, "triage_crashloop", **{cap: 2})
    assert [e["step"] for e in data["evidence"]] == ["pod_state", "events"]
    assert data["limits"]["steps_used"] == data["limits"]["tool_calls_used"] == 2
    assert "get_pod_logs" not in spy.calls and "get_deployment" not in spy.calls
    assert data["escalation"]["reason"] == "budget_exhausted"
    assert [m["step"] for m in data["escalation"]["missing"]] == ["logs"]


def test_logs_fall_back_to_the_current_instance(backend) -> None:
    def logs(namespace, name, container, tail_lines, previous):
        return "" if previous else "still starting"

    data = data_of(broken_tools(backend, get_pod_logs=logs), "triage_crashloop")
    assert data["status"] == "complete"
    assert data["limits"]["tool_calls_used"] == data["limits"]["steps_used"] + 1
    step = next(e for e in data["evidence"] if e["step"] == "logs")
    assert step["data"] == {"previous": False, "lines": ["still starting"]}


def test_tool_call_cap_stops_the_log_fallback(backend) -> None:
    tools = broken_tools(backend, get_pod_logs=lambda *a: "")
    data = data_of(tools, "triage_crashloop", max_tool_calls=3)
    assert data["limits"]["tool_calls_used"] == 3
    assert data["escalation"]["reason"] == "budget_exhausted"


@pytest.mark.parametrize(
    "runbook,override,step,reason",
    [
        ("triage_crashloop", {"list_events": lambda *a, **k: []}, "events", "no_data"),
        ("triage_crashloop", {"get_pod_logs": unreachable}, "logs", "backend_error"),
        ("triage_oom", {"query_instant": unreachable}, "memory_usage", "backend_error"),
        (
            "triage_oom",
            {"query_instant": lambda *a: {"resultType": "vector", "result": []}},
            "memory_usage",
            "no_data",
        ),
    ],
)
def test_missing_evidence_escalates(backend, runbook, override, step, reason) -> None:
    data = data_of(broken_tools(backend, **override), runbook)
    assert data["status"] == "escalate"
    escalation = data["escalation"]
    assert escalation["reason"] == "evidence_missing"
    assert escalation["target"] == TARGET
    assert [(m["step"], m["reason"]) for m in escalation["missing"]] == [(step, reason)]
    assert "pod_state" in escalation["collected"] and escalation["next_actions"]


def test_optional_evidence_does_not_escalate(backend) -> None:
    data = data_of(broken_tools(backend, get_deployment=unreachable), "triage_crashloop")
    assert data["status"] == "complete"
    assert data["missing_evidence"][0]["step"] == "rollout"


def test_policy_denied_evidence_is_named(backend) -> None:
    tools = make_tools(backend, resources={"allowed": ["pods", "events"]})
    data = data_of(tools, "triage_crashloop")
    denied = data["escalation"]["missing"][0]
    assert (denied["step"], denied["reason"]) == ("logs", "policy_denied")
    assert denied["rule"] == "resource.not_allowed"


@pytest.mark.parametrize("runbook", RUNBOOKS)
def test_denied_namespace_never_reaches_a_backend(tools, spy, runbook) -> None:
    result = tools.call(runbook, {"namespace": "kube-system", "pod": "coredns-5d78c9869d-abcde"})
    assert not result.ok
    assert result.violation.rule.value == "namespace.denied"
    assert spy.calls == []


@pytest.mark.parametrize("runbook", RUNBOOKS)
def test_unknown_pod_stops_after_one_call(tools, spy, runbook) -> None:
    data = tools.call(runbook, {"namespace": "payments", "pod": "gone-123"}).data
    assert data["escalation"]["reason"] == "target_unavailable"
    assert spy.calls == ["list_pods"]


@pytest.mark.parametrize("runbook", RUNBOOKS)
def test_healthy_pod_is_not_diagnosed(tools, spy, runbook) -> None:
    args = {"namespace": "payments", "pod": "ledger-5f7d9c8b4-2mnlp"}
    data = tools.call(runbook, args).data
    assert data["escalation"]["reason"] == "condition_not_observed"
    assert spy.calls == ["list_pods"]


@pytest.mark.parametrize("extra", [{"max_steps": 6}, {"max_tool_calls": 9}, {"max_steps": 0}])
def test_caps_have_hard_ceilings(tools, spy, extra) -> None:
    result = tools.call("triage_crashloop", {**TARGET, **extra})
    assert result.error.code == "invalid_arguments"
    assert spy.calls == []


async def test_runbook_over_mcp(tools) -> None:
    async with Client(build_server(tools)) as client:
        result = await client.call_tool("triage_oom", TARGET)
    assert result.is_error is False
    payload = json.loads(result.content[0].text)
    assert payload["data"]["status"] == "complete"
