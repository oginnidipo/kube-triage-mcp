from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import Client, StdioServerParameters

from conftest import FIXED_NOW, FIXTURE, POLICY, SpyCluster
from kube_triage_mcp.audit import AuditLogger
from kube_triage_mcp.backends import BackendError, FixtureBackend
from kube_triage_mcp.policy import PolicyConfig, PolicyEngine
from kube_triage_mcp.redaction import REDACTED
from kube_triage_mcp.tools import TriageTools

CRASH_POD = "checkout-api-7c9f5d8b6-q4x2m"
SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
SAMPLE_GH_TOKEN = "ghp_1234567890abcdefghij1234567890abcd"


def _parse_lines(buf: io.StringIO) -> list[dict[str, Any]]:
    raw_lines = [line for line in buf.getvalue().splitlines() if line.strip()]
    return [json.loads(line) for line in raw_lines]


def _make_audited_tools(
    backend: FixtureBackend,
    *,
    stream: io.StringIO | None = None,
    audit: AuditLogger | None = None,
    cluster: Any = None,
    metrics: Any = None,
) -> tuple[TriageTools, io.StringIO]:
    buf = stream if stream is not None else io.StringIO()
    logger = audit if audit is not None else AuditLogger(stream=buf)
    policy = PolicyEngine(PolicyConfig.from_yaml(POLICY))
    ticks = iter([100.0, 100.0125, 200.0, 200.005, 300.0, 300.008])
    tools = TriageTools(
        policy,
        cluster if cluster is not None else backend,
        metrics if metrics is not None else backend,
        clock=lambda: FIXED_NOW,
        monotonic=lambda: next(ticks, 400.0),
        audit=logger,
    )
    return tools, buf


def test_audit_allowed_call_records_required_fields(backend: FixtureBackend) -> None:
    tools, buf = _make_audited_tools(backend)

    result = tools.call("list_pods", {"namespace": "payments"})
    assert result.ok

    records = _parse_lines(buf)
    assert len(records) == 1
    rec = records[0]
    assert rec["timestamp"].endswith("Z")
    assert rec["tool"] == "list_pods"
    assert rec["args"] == {"label_selector": None, "namespace": "payments"}
    assert rec["policy_decision"] == "allow"
    assert rec["policy_rule"] == "policy.allowed"
    assert rec["latency_ms"] == pytest.approx(12.5)
    assert rec["backend_status"] == "ok"
    assert "error_code" not in rec
    assert "error_message" not in rec


def test_audit_policy_denied_call_records_rule_and_skips_backend(
    backend: FixtureBackend,
) -> None:
    spy = SpyCluster(backend)
    tools, buf = _make_audited_tools(backend, cluster=spy, metrics=spy)

    result = tools.call("list_pods", {"namespace": "kube-system"})
    assert not result.ok
    assert spy.calls == []

    records = _parse_lines(buf)
    assert len(records) == 1
    rec = records[0]
    assert rec["tool"] == "list_pods"
    assert rec["args"] == {"label_selector": None, "namespace": "kube-system"}
    assert rec["policy_decision"] == "deny"
    assert rec["policy_rule"] == "namespace.denied"
    assert rec["latency_ms"] >= 0
    assert rec["backend_status"] == "skipped"


def test_audit_backend_error_records_status_and_redacts_error_message(
    backend: FixtureBackend,
) -> None:
    class FailingCluster:
        def list_pods(self, namespace: str | None) -> list[dict[str, Any]]:
            raise BackendError(
                "auth_failed",
                f"k8s rejected Authorization: Bearer {SAMPLE_GH_TOKEN}",
            )

    tools, buf = _make_audited_tools(backend, cluster=FailingCluster())
    result = tools.call("list_pods", {"namespace": "payments"})

    assert not result.ok
    assert result.error is not None
    assert SAMPLE_GH_TOKEN not in result.error.message
    assert REDACTED in result.error.message

    records = _parse_lines(buf)
    assert len(records) == 1
    rec = records[0]
    assert rec["policy_decision"] == "allow"
    assert rec["policy_rule"] == "policy.allowed"
    assert rec["backend_status"] == "error"
    assert rec["error_code"] == "auth_failed"
    assert rec["error_type"] == "BackendError"
    assert SAMPLE_GH_TOKEN not in rec["error_message"]
    assert REDACTED in rec["error_message"]


def test_audit_redacts_sensitive_arguments_on_denied_and_invalid_calls(
    backend: FixtureBackend,
) -> None:
    tools, buf = _make_audited_tools(backend)

    # Denied PromQL query containing a JWT and API key in a matcher string.
    r1 = tools.call(
        "query_prometheus_instant",
        {"query": f'up{{job=~".*", token="{SAMPLE_JWT}", secret="topsecret"}}'},
    )
    assert not r1.ok
    assert r1.violation is not None
    assert SAMPLE_JWT not in json.dumps(r1.to_payload())

    # Invalid extra argument carrying a sensitive dict key and bearer token.
    r2 = tools.call(
        "list_pods",
        {
            "namespace": "payments",
            "api_key": "super-secret-api-key",
            "Authorization": f"Bearer {SAMPLE_GH_TOKEN}",
        },
    )
    assert not r2.ok

    # Unknown tool with sensitive arg.
    r3 = tools.call("delete_pod", {"password": "hunter2"})
    assert not r3.ok

    raw_output = buf.getvalue()
    assert SAMPLE_JWT not in raw_output
    assert SAMPLE_GH_TOKEN not in raw_output
    assert "super-secret-api-key" not in raw_output
    assert "hunter2" not in raw_output

    records = _parse_lines(buf)
    assert len(records) == 3
    assert records[0]["policy_rule"] == "promql.unbounded_regex"
    assert records[1]["policy_rule"] == "input.invalid_arguments"
    assert records[1]["args"]["api_key"] == REDACTED
    assert records[1]["args"]["Authorization"] == REDACTED
    assert records[2]["policy_rule"] == "input.unknown_tool"
    assert records[2]["args"]["password"] == REDACTED


def test_tool_output_redacts_secrets_in_pod_logs_and_events(backend: FixtureBackend) -> None:
    class SecretLogCluster:
        def get_pod_logs(
            self,
            namespace: str,
            name: str,
            container: str | None,
            tail_lines: int,
            previous: bool,
        ) -> str:
            return "\n".join(
                [
                    f"2026-12-18T14:33:00Z INFO Authorization: Bearer {SAMPLE_GH_TOKEN}",
                    f"2026-12-18T14:33:01Z WARN jwt={SAMPLE_JWT}",
                    "2026-12-18T14:33:02Z ERROR DB_PASSWORD=my-db-secret host=db.internal",
                ]
            )

        def get_pod(self, namespace: str, name: str) -> dict[str, Any]:
            return {"metadata": {"name": name, "namespace": namespace}}

        def list_events(
            self, namespace: str, involved_name: str | None = None
        ) -> list[dict[str, Any]]:
            return [
                {
                    "type": "Warning",
                    "reason": "Failed",
                    "message": (
                        "webhook failed with Authorization: Basic dXNlcjpwYXNz "
                        f"and {SAMPLE_GH_TOKEN}"
                    ),
                    "count": 1,
                    "lastTimestamp": "2026-12-18T14:33:05Z",
                    "involvedObject": {"kind": "Pod", "name": involved_name},
                }
            ]

    tools, _ = _make_audited_tools(backend, cluster=SecretLogCluster())

    logs = tools.call("get_pod_logs", {"namespace": "payments", "pod": CRASH_POD})
    assert logs.ok
    log_text = logs.data["log"]
    assert SAMPLE_GH_TOKEN not in log_text
    assert SAMPLE_JWT not in log_text
    assert "my-db-secret" not in log_text
    assert log_text.count(REDACTED) == 3
    assert logs.data["bytes"] == len(log_text.encode("utf-8"))

    events = tools.call("get_pod_events", {"namespace": "payments", "pod": CRASH_POD})
    assert events.ok
    msg = events.data["events"][0]["message"]
    assert "dXNlcjpwYXNz" not in msg
    assert SAMPLE_GH_TOKEN not in msg
    assert REDACTED in msg


def test_audit_logger_file_and_python_logger_sinks(
    backend: FixtureBackend, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    log_file = tmp_path / "audit" / "events.jsonl"
    tools_file, _ = _make_audited_tools(backend, audit=AuditLogger(path=log_file))
    assert tools_file.call("list_pods", {"namespace": "payments"}).ok

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["tool"] == "list_pods"

    py_logger = logging.getLogger("kube_triage_mcp.test_audit")
    tools_log, _ = _make_audited_tools(backend, audit=AuditLogger(logger=py_logger))
    with caplog.at_level(logging.INFO, logger=py_logger.name):
        assert tools_log.call("list_firing_alerts", {}).ok
    assert len(caplog.records) == 1
    assert json.loads(caplog.records[0].getMessage())["tool"] == "list_firing_alerts"

    with pytest.raises(ValueError, match="at most one"):
        AuditLogger(stream=io.StringIO(), path=log_file)


def test_default_audit_writes_to_stderr_never_stdout(
    backend: FixtureBackend, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = PolicyEngine(PolicyConfig.from_yaml(POLICY))
    tools = TriageTools(policy, backend, backend, clock=lambda: FIXED_NOW)

    result = tools.call("list_pods", {"namespace": "payments"})
    assert result.ok

    captured = capsys.readouterr()
    assert captured.out == ""
    lines = captured.err.splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["tool"] == "list_pods"
    assert rec["backend_status"] == "ok"


def test_cli_call_emits_audit_to_stderr_and_file_without_polluting_stdout(
    tmp_path: Path,
) -> None:
    # Default: audit goes to stderr, stdout is pure tool result JSON.
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "kube_triage_mcp",
            "call",
            "--fixture",
            str(FIXTURE),
            "--policy",
            str(POLICY),
            "list_pods",
            "--args",
            '{"namespace": "payments"}',
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["ok"] is True
    stderr_lines = [line for line in proc.stderr.splitlines() if line.strip()]
    assert len(stderr_lines) == 1
    assert json.loads(stderr_lines[0])["policy_decision"] == "allow"

    # Explicit --audit-log writes JSON lines to the file and keeps stdout pure.
    audit_file = tmp_path / "cli-audit.jsonl"
    proc_file = subprocess.run(
        [
            sys.executable,
            "-m",
            "kube_triage_mcp",
            "call",
            "--fixture",
            str(FIXTURE),
            "--policy",
            str(POLICY),
            "--audit-log",
            str(audit_file),
            "list_pods",
            "--args",
            '{"namespace": "kube-system"}',
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_file.returncode == 1
    assert json.loads(proc_file.stdout)["violation"]["rule"] == "namespace.denied"
    file_records = [
        json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]
    assert len(file_records) == 1
    assert file_records[0]["policy_decision"] == "deny"
    assert file_records[0]["policy_rule"] == "namespace.denied"
    assert file_records[0]["backend_status"] == "skipped"


async def test_stdio_mcp_server_audits_calls_without_polluting_protocol(
    tmp_path: Path,
) -> None:
    audit_file = tmp_path / "mcp-audit.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "kube_triage_mcp",
            "serve",
            "--fixture",
            str(FIXTURE),
            "--policy",
            str(POLICY),
            "--audit-log",
            str(audit_file),
        ],
    )
    async with Client(params) as client:
        ok_res = await client.call_tool("list_pods", {"namespace": "payments"})
        assert ok_res.is_error is False
        denied_res = await client.call_tool("list_pods", {"namespace": "kube-system"})
        assert denied_res.is_error is True

    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 2
    assert records[0]["policy_decision"] == "allow"
    assert records[0]["backend_status"] == "ok"
    assert records[1]["policy_decision"] == "deny"
    assert records[1]["policy_rule"] == "namespace.denied"
    assert records[1]["backend_status"] == "skipped"
