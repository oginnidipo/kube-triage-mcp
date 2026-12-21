from __future__ import annotations

import httpx
import pytest

from conftest import SpyCluster, make_tools
from kube_triage_mcp.backends import (
    BackendError,
    FixtureBackend,
    KubernetesHttpBackend,
    PrometheusHttpBackend,
)
from kube_triage_mcp.tools import TriageTools

CRASH_POD = "checkout-api-7c9f5d8b6-q4x2m"


def rule_of(result) -> str:
    assert not result.ok, result
    assert result.violation is not None, result
    return result.violation.rule.value


# --- fixture evidence --------------------------------------------------------


def test_list_pods_returns_crashloop_and_oom_evidence(tools: TriageTools) -> None:
    result = tools.call("list_pods", {"namespace": "payments"})
    assert result.ok
    pods = {p["name"]: p for p in result.data["pods"]}
    assert set(pods) == {
        CRASH_POD,
        "checkout-api-7c9f5d8b6-v8tkr",
        "payments-worker-5d6b8c9f4-hn7wz",
        "ledger-5f7d9c8b4-2mnlp",
    }
    crash = pods[CRASH_POD]
    assert crash["reason"] == "CrashLoopBackOff"
    assert crash["containers"][0]["restart_count"] == 9
    assert crash["containers"][0]["last_terminated"]["reason"] == "OOMKilled"
    assert crash["containers"][0]["last_terminated"]["exit_code"] == 137
    assert crash["limits"]["api"]["memory"] == "128Mi"
    assert pods["payments-worker-5d6b8c9f4-hn7wz"]["reason"] == "ImagePullBackOff"


def test_list_pods_label_selector(tools: TriageTools) -> None:
    result = tools.call(
        "list_pods", {"namespace": "payments", "label_selector": "app=checkout-api"}
    )
    assert result.data["count"] == 2
    result = tools.call(
        "list_pods", {"namespace": "payments", "label_selector": "app!=checkout-api"}
    )
    assert result.data["count"] == 2


def test_list_pods_bad_selector(tools: TriageTools, spy: SpyCluster) -> None:
    result = tools.call("list_pods", {"namespace": "payments", "label_selector": "app in (a)"})
    assert rule_of(result) == "input.invalid_name"
    assert spy.calls == []


def test_get_pod_events(tools: TriageTools) -> None:
    result = tools.call("get_pod_events", {"namespace": "payments", "pod": CRASH_POD})
    assert result.ok
    reasons = [e["reason"] for e in result.data["events"]]
    assert reasons == ["Pulled", "Started", "BackOff"]
    assert result.data["events"][-1]["count"] == 87


def test_get_pod_events_missing_pod(tools: TriageTools) -> None:
    result = tools.call("get_pod_events", {"namespace": "payments", "pod": "nope"})
    assert not result.ok and result.error.code == "not_found"


def test_get_pod_logs_previous_shows_oom_precursors(tools: TriageTools) -> None:
    result = tools.call(
        "get_pod_logs", {"namespace": "payments", "pod": CRASH_POD, "previous": True}
    )
    assert result.ok
    assert "heap usage 127Mi of 128Mi limit" in result.data["log"]
    tail = tools.call(
        "get_pod_logs",
        {"namespace": "payments", "pod": CRASH_POD, "previous": True, "tail_lines": 2},
    )
    assert tail.data["lines"] == 2 and tail.data["truncated"] is True
    assert result.data["tail_lines"] == 100
    assert result.data["truncated"] is False


def test_describe_deployment_shows_memory_regression(tools: TriageTools) -> None:
    result = tools.call(
        "describe_deployment", {"namespace": "payments", "deployment": "checkout-api"}
    )
    assert result.ok
    data = result.data
    assert data["replicas"]["available"] == 0
    assert data["containers"][0]["resources"]["limits"]["memory"] == "128Mi"
    history = data["rollout_history"]
    assert [h["revision"] for h in history] == [42, 43]
    assert history[0]["images"] == ["registry.example.com/checkout-api:1.42.0"]


def test_query_prometheus_instant(tools: TriageTools) -> None:
    result = tools.call(
        "query_prometheus_instant",
        {
            "query": "kube_pod_container_status_last_terminated_reason"
            '{namespace="payments", reason="OOMKilled"}'
        },
    )
    assert result.ok
    assert result.data["count"] == 2
    assert result.data["result"][0]["metric"]["reason"] == "OOMKilled"


def test_query_prometheus_unknown_query_returns_empty_vector(tools: TriageTools) -> None:
    result = tools.call("query_prometheus_instant", {"query": "up"})
    assert result.ok and result.data["result"] == []


def test_list_firing_alerts_hides_denied_namespaces(tools: TriageTools) -> None:
    result = tools.call("list_firing_alerts", {})
    assert result.ok
    names = [a["name"] for a in result.data["alerts"]]
    assert names == ["KubeDeploymentReplicasMismatch", "KubePodCrashLooping"]
    assert result.data["hidden_by_policy"] == 1


def test_list_firing_alerts_denied_namespace_filter(tools: TriageTools) -> None:
    assert (
        rule_of(tools.call("list_firing_alerts", {"namespace": "kube-system"}))
        == "namespace.denied"
    )


# --- policy at the tool boundary --------------------------------------------


@pytest.mark.parametrize(
    "tool,args,rule",
    [
        ("list_pods", {"namespace": "kube-system"}, "namespace.denied"),
        ("list_pods", {"namespace": "secrets"}, "namespace.denied"),
        ("list_pods", {}, "namespace.all_namespaces_not_allowed"),
        (
            "get_pod_events",
            {"namespace": "kube-system", "pod": "coredns-5d78c9869d-abcde"},
            "namespace.denied",
        ),
        (
            "get_pod_logs",
            {"namespace": "kube-system", "pod": "coredns-5d78c9869d-abcde"},
            "namespace.denied",
        ),
        (
            "describe_deployment",
            {"namespace": "kube-system", "deployment": "coredns"},
            "namespace.denied",
        ),
        (
            "get_pod_logs",
            {"namespace": "payments", "pod": CRASH_POD, "tail_lines": 0},
            "logs.unbounded_request",
        ),
        (
            "get_pod_logs",
            {"namespace": "payments", "pod": CRASH_POD, "limit_bytes": -5},
            "logs.unbounded_request",
        ),
        (
            "get_pod_logs",
            {"namespace": "payments", "pod": "../../etc/passwd"},
            "input.invalid_name",
        ),
        ("query_prometheus_instant", {"query": 'up{job=~".*"}'}, "promql.unbounded_regex"),
        (
            "query_prometheus_instant",
            {"query": "max_over_time(x[30d])"},
            "promql.lookback_exceeded",
        ),
        ("query_prometheus_instant", {"query": "/-/reload"}, "promql.admin_endpoint"),
    ],
)
def test_denied_calls_never_reach_backend(
    tools: TriageTools, spy: SpyCluster, tool: str, args: dict, rule: str
) -> None:
    assert rule_of(tools.call(tool, args)) == rule
    assert spy.calls == []


def test_logs_clamped_by_policy(backend: FixtureBackend) -> None:
    key = f"payments/{CRASH_POD}/api"
    backend.fixture.logs[key] = "".join(f"line {i} {'x' * 40}\n" for i in range(2000))
    t = make_tools(backend, logs={"max_lines": 500, "max_bytes": 4096})
    result = t.call("get_pod_logs", {"namespace": "payments", "pod": CRASH_POD, "tail_lines": 5000})
    assert result.ok
    assert result.data["tail_lines"] == 500
    assert result.data["lines"] < 500  # byte cap trims further
    assert result.data["clamped"] == ["tail_lines 5000 -> 500"]
    assert result.data["truncated"] is True

    result = t.call(
        "get_pod_logs",
        {"namespace": "payments", "pod": CRASH_POD, "tail_lines": 500, "limit_bytes": 10**6},
    )
    assert result.data["limit_bytes"] == 4096
    assert result.data["bytes"] <= 4096
    assert result.data["log"].endswith("line 1999 " + "x" * 40)


def test_logs_over_limit_denied_when_configured(backend: FixtureBackend) -> None:
    t = make_tools(backend, logs={"on_exceed": "deny", "max_lines": 50, "default_lines": 50})
    result = t.call("get_pod_logs", {"namespace": "payments", "pod": CRASH_POD, "tail_lines": 51})
    assert rule_of(result) == "logs.line_limit_exceeded"


def test_all_namespace_listing_filters_denied(backend: FixtureBackend) -> None:
    t = make_tools(backend, namespaces={"allow_all_namespaces": True})
    result = t.call("list_pods", {})
    assert result.ok
    assert result.data["hidden_by_policy"] == 1
    assert all(p["namespace"] != "kube-system" for p in result.data["pods"])


def test_explicitly_permitted_namespace(backend: FixtureBackend) -> None:
    t = make_tools(backend, namespaces={"allowed": ["kube-system", "payments"]})
    result = t.call("list_pods", {"namespace": "kube-system"})
    assert result.ok and result.data["count"] == 1


def test_invalid_arguments(tools: TriageTools, spy: SpyCluster) -> None:
    result = tools.call("get_pod_events", {"namespace": "payments"})
    assert not result.ok and result.error.code == "invalid_arguments"
    result = tools.call("list_pods", {"namespace": "payments", "delete": True})
    assert not result.ok and result.error.code == "invalid_arguments"
    result = tools.call(
        "get_pod_logs", {"namespace": "payments", "pod": CRASH_POD, "tail_lines": "all"}
    )
    assert not result.ok and result.error.code == "invalid_arguments"
    assert spy.calls == []


def test_unknown_tool(tools: TriageTools) -> None:
    result = tools.call("delete_pod", {"namespace": "payments"})
    assert not result.ok and result.error.code == "unknown_tool"


def test_result_payload_shape(tools: TriageTools) -> None:
    payload = tools.call("list_pods", {"namespace": "kube-system"}).to_payload()
    assert payload["ok"] is False
    assert payload["violation"]["rule"] == "namespace.denied"
    assert "data" not in payload


# --- HTTP backends (mocked transport) ---------------------------------------


def test_kubernetes_http_backend_issues_only_gets(backend: FixtureBackend) -> None:
    seen: list[httpx.Request] = []
    pods = backend.fixture.pods

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if path == "/api/v1/namespaces/payments/pods":
            return httpx.Response(
                200, json={"items": [p for p in pods if p["metadata"]["namespace"] == "payments"]}
            )
        if path == f"/api/v1/namespaces/payments/pods/{CRASH_POD}":
            return httpx.Response(
                200, json=next(p for p in pods if p["metadata"]["name"] == CRASH_POD)
            )
        if path.endswith("/log"):
            assert request.url.params["tailLines"] == "21"  # requested + 1 to detect truncation
            assert request.url.params["previous"] == "true"
            return httpx.Response(200, text="boom\n")
        if path == "/api/v1/namespaces/payments/events":
            assert request.url.params["fieldSelector"] == f"involvedObject.name={CRASH_POD}"
            return httpx.Response(200, json={"items": backend.fixture.events[:3]})
        if path == "/apis/apps/v1/namespaces/payments/deployments/checkout-api":
            return httpx.Response(200, json=backend.fixture.deployments[0])
        if path == "/apis/apps/v1/namespaces/payments/replicasets":
            return httpx.Response(200, json={"items": backend.fixture.replicasets})
        return httpx.Response(404, json={})

    client = httpx.Client(
        base_url="https://kube.test",
        transport=httpx.MockTransport(handler),
        headers={"Authorization": "Bearer t"},
    )
    kube = KubernetesHttpBackend("https://kube.test", client=client)
    t = TriageTools(make_tools(backend).policy, kube, backend)

    assert t.call("list_pods", {"namespace": "payments"}).data["count"] == 4
    logs = t.call(
        "get_pod_logs",
        {"namespace": "payments", "pod": CRASH_POD, "tail_lines": 20, "previous": True},
    )
    assert logs.data["log"] == "boom"
    assert t.call("get_pod_events", {"namespace": "payments", "pod": CRASH_POD}).data["count"] == 3
    dep = t.call("describe_deployment", {"namespace": "payments", "deployment": "checkout-api"})
    assert [h["revision"] for h in dep.data["rollout_history"]] == [42, 43]
    missing = t.call("describe_deployment", {"namespace": "payments", "deployment": "ghost"})
    assert missing.error.code == "not_found"

    # Policy still applies in front of the HTTP backend.
    before = len(seen)
    assert rule_of(t.call("list_pods", {"namespace": "kube-system"})) == "namespace.denied"
    assert len(seen) == before
    assert {r.method for r in seen} == {"GET"}
    assert all(r.headers["authorization"] == "Bearer t" for r in seen)


def test_prometheus_http_backend() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        if request.url.path == "/api/v1/query":
            if request.url.params["query"] == "bad(":
                return httpx.Response(400, json={"status": "error", "error": "parse error"})
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"resultType": "vector", "result": [{"metric": {}, "value": [1, "1"]}]},
                },
            )
        if request.url.path == "/api/v1/alerts":
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "alerts": [
                            {
                                "labels": {"alertname": "X", "namespace": "payments"},
                                "state": "firing",
                            }
                        ]
                    },
                },
            )
        return httpx.Response(404)

    prom = PrometheusHttpBackend(
        "https://prom.test",
        client=httpx.Client(base_url="https://prom.test", transport=httpx.MockTransport(handler)),
    )
    assert prom.query_instant("up")["result"][0]["value"] == [1, "1"]
    assert prom.list_alerts()[0]["labels"]["alertname"] == "X"
    with pytest.raises(BackendError) as exc:
        prom.query_instant("bad(")
    assert exc.value.code == "query_error"


def test_fixture_backend_is_deterministic(backend: FixtureBackend) -> None:
    from conftest import FIXTURE

    again = FixtureBackend.from_file(FIXTURE)
    assert backend.list_pods(None) == again.list_pods(None)
    assert backend.list_alerts() == again.list_alerts()
