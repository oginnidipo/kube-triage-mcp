from __future__ import annotations

import json
import subprocess
import sys

import pytest
from mcp import Client, StdioServerParameters

from conftest import FIXTURE, POLICY
from kube_triage_mcp import cli
from kube_triage_mcp.backends import FixtureBackend
from kube_triage_mcp.policy import PolicyConfig, PolicyEngine
from kube_triage_mcp.server import build_server
from kube_triage_mcp.tools import TOOLS, TriageTools

CRASH_POD = "checkout-api-7c9f5d8b6-q4x2m"


@pytest.fixture
def server(backend: FixtureBackend):
    policy = PolicyEngine(PolicyConfig.from_yaml(POLICY))
    return build_server(TriageTools(policy, backend, backend))


async def test_in_process_initialize_and_list_tools(server) -> None:
    async with Client(server) as client:
        assert client.server_info.name == "kube-triage-mcp"
        listed = await client.list_tools()
        names = [t.name for t in listed.tools]
        assert names == list(TOOLS)
        for tool in listed.tools:
            assert tool.annotations is not None and tool.annotations.read_only_hint is True
            assert tool.input_schema["type"] == "object"
        logs = next(t for t in listed.tools if t.name == "get_pod_logs")
        assert set(logs.input_schema["required"]) == {"namespace", "pod"}
        assert "tail_lines" in logs.input_schema["properties"]


async def test_in_process_tool_invocation(server) -> None:
    async with Client(server) as client:
        result = await client.call_tool("list_pods", {"namespace": "payments"})
        assert result.is_error is False
        payload = result.structured_content
        assert payload["ok"] is True
        crash = next(p for p in payload["data"]["pods"] if p["name"] == CRASH_POD)
        assert crash["reason"] == "CrashLoopBackOff"
        assert json.loads(result.content[0].text) == payload


async def test_in_process_policy_denial_is_structured(server) -> None:
    async with Client(server) as client:
        result = await client.call_tool(
            "get_pod_logs", {"namespace": "kube-system", "pod": "coredns-5d78c9869d-abcde"}
        )
        assert result.is_error is True
        assert result.structured_content["ok"] is False
        assert result.structured_content["violation"]["rule"] == "namespace.denied"


async def test_in_process_promql_guard(server) -> None:
    async with Client(server) as client:
        result = await client.call_tool("query_prometheus_instant", {"query": 'up{job=~".*"}'})
        assert result.structured_content["violation"]["rule"] == "promql.unbounded_regex"


def _stdio_params() -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "kube_triage_mcp", "serve", "--fixture", str(FIXTURE), "--policy", str(POLICY)],
    )


async def test_stdio_subprocess_end_to_end() -> None:
    async with Client(_stdio_params()) as client:
        assert client.server_info.name == "kube-triage-mcp"
        listed = await client.list_tools()
        assert {t.name for t in listed.tools} == set(TOOLS)

        events = await client.call_tool(
            "get_pod_events", {"namespace": "payments", "pod": CRASH_POD}
        )
        assert [e["reason"] for e in events.structured_content["data"]["events"]] == [
            "Pulled",
            "Started",
            "BackOff",
        ]

        logs = await client.call_tool(
            "get_pod_logs",
            {"namespace": "payments", "pod": CRASH_POD, "previous": True, "tail_lines": 100000},
        )
        data = logs.structured_content["data"]
        assert data["tail_lines"] == 500
        assert data["clamped"] == ["tail_lines 100000 -> 500"]
        assert "128Mi limit" in data["log"]

        alerts = await client.call_tool("list_firing_alerts", {})
        assert alerts.structured_content["data"]["count"] == 2

        denied = await client.call_tool(
            "query_prometheus_instant", {"query": "max_over_time(container_memory_usage_bytes[7d])"}
        )
        assert denied.is_error is True
        assert denied.structured_content["violation"]["rule"] == "promql.lookback_exceeded"


# --- CLI ---------------------------------------------------------------------


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kube_triage_mcp", *args], capture_output=True, text=True, timeout=30
    )


def test_cli_call_fixture() -> None:
    proc = _run(
        "call",
        "--fixture",
        str(FIXTURE),
        "--policy",
        str(POLICY),
        "describe_deployment",
        "--args",
        '{"namespace": "payments", "deployment": "checkout-api"}',
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["data"]["replicas"]["available"] == 0


def test_cli_call_denied_exit_code() -> None:
    proc = _run(
        "call", "--fixture", str(FIXTURE), "list_pods", "--args", '{"namespace": "kube-system"}'
    )
    assert proc.returncode == 1
    assert json.loads(proc.stdout)["violation"]["rule"] == "namespace.denied"


def test_cli_requires_source() -> None:
    proc = _run("call", "list_pods")
    assert proc.returncode == 2
    assert "no data source" in proc.stderr


def test_cli_config_file(tmp_path) -> None:
    cfg = tmp_path / "server.yaml"
    cfg.write_text(f"fixture: {FIXTURE}\npolicy: {POLICY}\n")
    proc = _run("call", "--config", str(cfg), "list_firing_alerts")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["data"]["count"] == 2


def test_cli_rejects_secrets_in_policy(tmp_path) -> None:
    pol = tmp_path / "policy.yaml"
    pol.write_text("resources:\n  allowed: [pods, secrets]\n")
    proc = _run("call", "--fixture", str(FIXTURE), "--policy", str(pol), "list_pods")
    assert proc.returncode == 2
    assert "never be allowed" in proc.stderr


def test_load_runtime_http_config(tmp_path, monkeypatch) -> None:
    cfg = tmp_path / "server.yaml"
    cfg.write_text(
        "kubernetes:\n  url: https://kube.test\n  token_env: TEST_K8S_TOKEN\n"
        "prometheus:\n  url: https://prom.test\n"
    )
    monkeypatch.setenv("TEST_K8S_TOKEN", "abc")
    tools = cli.load_runtime(fixture=None, policy=None, config=str(cfg))
    assert type(tools.cluster).__name__ == "KubernetesHttpBackend"
    assert type(tools.metrics).__name__ == "PrometheusHttpBackend"
    assert tools.cluster._client.headers["authorization"] == "Bearer abc"
