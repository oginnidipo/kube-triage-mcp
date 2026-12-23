"""Read-only triage tools.

Each tool follows the same path: validate input with Pydantic, enforce policy,
then call the backend. A denied or invalid call never reaches a backend, and the
result names the rule that refused it.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .audit import AuditLogger
from .backends import (
    BackendError,
    ClusterBackend,
    MetricsBackend,
    summarize_alert,
    summarize_deployment,
    summarize_event,
    summarize_pod,
)
from .policy import PolicyDenied, PolicyEngine, PolicyViolation, Rule
from .redaction import redact_text, redact_value
from .runbooks import RunbookInput, triage_crashloop, triage_oom


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ListPodsInput(_Input):
    namespace: str | None = Field(
        default=None,
        description="Namespace to list. Omit only if the policy allows all namespaces.",
    )
    label_selector: str | None = Field(
        default=None,
        description="Comma-separated equality selectors, e.g. 'app=checkout,tier=api'.",
    )


class PodEventsInput(_Input):
    namespace: str
    pod: str = Field(description="Pod name.")


class PodLogsInput(_Input):
    namespace: str
    pod: str
    container: str | None = Field(
        default=None, description="Container name. Required for multi-container pods."
    )
    tail_lines: int | None = Field(
        default=None, description="Lines from the end of the log. Defaults to the policy default."
    )
    limit_bytes: int | None = Field(
        default=None, description="Maximum bytes returned. Capped by policy."
    )
    previous: bool = Field(
        default=False, description="Read the previous (crashed) container instance."
    )


class DescribeDeploymentInput(_Input):
    namespace: str
    deployment: str


class PrometheusInstantInput(_Input):
    query: str = Field(description="PromQL instant query.")
    time: str | None = Field(
        default=None, description="Evaluation time as RFC 3339 or Unix seconds. Defaults to now."
    )


class FiringAlertsInput(_Input):
    namespace: str | None = Field(
        default=None, description="Only alerts with this namespace label."
    )
    severity: str | None = Field(default=None, description="Only alerts with this severity label.")


class ToolError(BaseModel):
    code: str
    message: str
    details: list[dict[str, Any]] = Field(default_factory=list)


class ToolResult(BaseModel):
    ok: bool
    tool: str
    data: dict[str, Any] | None = None
    violation: PolicyViolation | None = None
    error: ToolError | None = None

    def to_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)


_SELECTOR_TERM = re.compile(
    r"^\s*([A-Za-z0-9]([A-Za-z0-9_.\-/]*[A-Za-z0-9])?)\s*(==|=|!=)\s*([A-Za-z0-9_.\-]*)\s*$"
)


def _parse_selector(selector: str | None) -> list[tuple[str, str, str]] | None:
    if selector is None or selector.strip() == "":
        return []
    terms = []
    for part in selector.split(","):
        match = _SELECTOR_TERM.match(part)
        if not match:
            return None
        terms.append((match.group(1), match.group(3), match.group(4)))
    return terms


def _matches(labels: dict[str, str], terms: list[tuple[str, str, str]]) -> bool:
    for key, op, value in terms:
        if op in ("=", "=="):
            if labels.get(key) != value:
                return False
        elif labels.get(key) == value:
            return False
    return True


def _parse_time(value: str) -> float:
    try:
        return float(value)
    except ValueError:
        pass
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


class TriageTools:
    def __init__(
        self,
        policy: PolicyEngine,
        cluster: ClusterBackend,
        metrics: MetricsBackend,
        *,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.perf_counter,
        audit: AuditLogger | None = None,
    ) -> None:
        self.policy = policy
        self.cluster = cluster
        self.metrics = metrics
        self.clock = clock
        self.monotonic = monotonic
        self.audit = audit if audit is not None else AuditLogger()

    # -- dispatch -------------------------------------------------------------

    def call(self, name: str, arguments: dict[str, Any] | None) -> ToolResult:
        started = self.monotonic()
        timestamp = self.clock()
        raw_args = arguments if isinstance(arguments, dict) else {}

        spec = TOOLS.get(name)
        if spec is None:
            message = redact_text(f"unknown tool {name!r}")
            self.audit.log_call(
                timestamp=timestamp,
                tool=name,
                args=raw_args,
                policy_decision="deny",
                policy_rule="input.unknown_tool",
                latency_ms=(self.monotonic() - started) * 1000.0,
                backend_status="skipped",
                error_code="unknown_tool",
                error_message=message,
            )
            return ToolResult(
                ok=False,
                tool=name,
                error=ToolError(code="unknown_tool", message=message),
            )

        model, handler = spec
        try:
            args = model.model_validate(arguments or {})
        except ValidationError as exc:
            details = redact_value(
                [
                    {"loc": ".".join(str(p) for p in e["loc"]), "msg": e["msg"]}
                    for e in exc.errors()
                ]
            )
            self.audit.log_call(
                timestamp=timestamp,
                tool=name,
                args=raw_args,
                policy_decision="deny",
                policy_rule="input.invalid_arguments",
                latency_ms=(self.monotonic() - started) * 1000.0,
                backend_status="skipped",
                error_code="invalid_arguments",
                error_type="ValidationError",
                error_message="arguments failed validation",
            )
            return ToolResult(
                ok=False,
                tool=name,
                error=ToolError(
                    code="invalid_arguments",
                    message="arguments failed validation",
                    details=details,
                ),
            )

        normalized_args = args.model_dump(mode="json")
        try:
            data = handler(self, args)
        except PolicyDenied as denied:
            violation = PolicyViolation(
                rule=denied.violation.rule,
                message=redact_text(denied.violation.message),
                detail=redact_value(denied.violation.detail),
            )
            self.audit.log_call(
                timestamp=timestamp,
                tool=name,
                args=normalized_args,
                policy_decision="deny",
                policy_rule=violation.rule.value,
                latency_ms=(self.monotonic() - started) * 1000.0,
                backend_status="skipped",
            )
            return ToolResult(ok=False, tool=name, violation=violation)
        except BackendError as exc:
            safe_code = redact_text(exc.code)
            safe_message = redact_text(exc.message)
            self.audit.log_call(
                timestamp=timestamp,
                tool=name,
                args=normalized_args,
                policy_decision="allow",
                policy_rule="policy.allowed",
                latency_ms=(self.monotonic() - started) * 1000.0,
                backend_status="error",
                error_code=safe_code,
                error_type=type(exc).__name__,
                error_message=safe_message,
            )
            return ToolResult(
                ok=False, tool=name, error=ToolError(code=safe_code, message=safe_message)
            )

        redacted_data = redact_value(data)
        if name == "get_pod_logs" and isinstance(redacted_data.get("log"), str):
            redacted_data["bytes"] = len(redacted_data["log"].encode("utf-8"))
            redacted_data["lines"] = len(redacted_data["log"].splitlines())

        self.audit.log_call(
            timestamp=timestamp,
            tool=name,
            args=normalized_args,
            policy_decision="allow",
            policy_rule="policy.allowed",
            latency_ms=(self.monotonic() - started) * 1000.0,
            backend_status="ok",
        )
        return ToolResult(ok=True, tool=name, data=redacted_data)

    # -- runbooks -------------------------------------------------------------

    def triage_crashloop(self, args: RunbookInput) -> dict[str, Any]:
        self._check_runbook_target(args)
        return triage_crashloop(self, args)

    def triage_oom(self, args: RunbookInput) -> dict[str, Any]:
        self._check_runbook_target(args)
        return triage_oom(self, args)

    def _check_runbook_target(self, args: RunbookInput) -> None:
        """Refuse a denied namespace or bad pod name before any step runs."""
        self.policy.check_kube_read(verb="list", resource="pods", namespace=args.namespace)
        self.policy.check_name("pod", args.pod)

    # -- tools ----------------------------------------------------------------

    def list_pods(self, args: ListPodsInput) -> dict[str, Any]:
        namespace = self.policy.check_kube_read(
            verb="list",
            resource="pods",
            namespace=args.namespace,
            allow_all_namespaces=True,
        )
        terms = _parse_selector(args.label_selector)
        if terms is None:
            raise PolicyDenied(
                PolicyViolation(
                    rule=Rule.INPUT_INVALID_NAME,
                    message="label_selector must be comma-separated key=value or key!=value terms",
                    detail={"label_selector": args.label_selector},
                )
            )
        pods = self.cluster.list_pods(namespace)
        filtered_by_policy = 0
        result = []
        for pod in pods:
            if namespace is None and not self.policy.namespace_visible(
                pod.get("metadata", {}).get("namespace")
            ):
                filtered_by_policy += 1
                continue
            if not _matches(pod.get("metadata", {}).get("labels", {}) or {}, terms):
                continue
            result.append(summarize_pod(pod))
        result.sort(key=lambda p: (p["namespace"] or "", p["name"] or ""))
        data: dict[str, Any] = {"namespace": namespace, "count": len(result), "pods": result}
        if namespace is None:
            data["hidden_by_policy"] = filtered_by_policy
        return data

    def get_pod_events(self, args: PodEventsInput) -> dict[str, Any]:
        namespace = self.policy.check_kube_read(
            verb="list", resource="events", namespace=args.namespace
        )
        pod = self.policy.check_name("pod", args.pod)
        assert namespace is not None
        self.cluster.get_pod(namespace, pod)
        events = [summarize_event(e) for e in self.cluster.list_events(namespace, pod)]
        events.sort(key=lambda e: e["last_seen"] or "")
        return {"namespace": namespace, "pod": pod, "count": len(events), "events": events}

    def get_pod_logs(self, args: PodLogsInput) -> dict[str, Any]:
        namespace = self.policy.check_kube_read(
            verb="get", resource="pods/log", namespace=args.namespace
        )
        pod = self.policy.check_name("pod", args.pod)
        if args.container is not None:
            self.policy.check_name("container", args.container)
        limit = self.policy.check_log_limits(args.tail_lines, args.limit_bytes)
        assert namespace is not None
        # Ask for one extra line so truncation is detectable even when the backend
        # applies tailLines itself. The extra line is dropped before returning.
        raw = self.cluster.get_pod_logs(
            namespace, pod, args.container, limit.tail_lines + 1, args.previous
        )
        lines = raw.splitlines()
        line_truncated = len(lines) > limit.tail_lines
        text = "\n".join(lines[-limit.tail_lines :])
        text, byte_truncated = self.policy.truncate_log_bytes(text, limit.limit_bytes)
        return {
            "namespace": namespace,
            "pod": pod,
            "container": args.container,
            "previous": args.previous,
            "tail_lines": limit.tail_lines,
            "limit_bytes": limit.limit_bytes,
            "clamped": limit.clamped,
            "truncated": line_truncated or byte_truncated,
            "bytes": len(text.encode("utf-8")),
            "lines": len(text.splitlines()),
            "log": text,
        }

    def describe_deployment(self, args: DescribeDeploymentInput) -> dict[str, Any]:
        namespace = self.policy.check_kube_read(
            verb="get", resource="deployments", namespace=args.namespace
        )
        name = self.policy.check_name("deployment", args.deployment)
        assert namespace is not None
        dep = self.cluster.get_deployment(namespace, name)
        replicasets: list[dict[str, Any]] = []
        if "replicasets" in self.policy.config.resources.allowed:
            replicasets = self.cluster.list_replicasets(namespace)
        return summarize_deployment(dep, replicasets)

    def query_prometheus_instant(self, args: PrometheusInstantInput) -> dict[str, Any]:
        now = self.clock()
        evaluation_time: float | None = None
        if args.time is not None:
            try:
                evaluation_time = _parse_time(args.time)
            except ValueError as exc:
                raise PolicyDenied(
                    PolicyViolation(
                        rule=Rule.INPUT_INVALID_NAME,
                        message=f"time {args.time!r} is not RFC 3339 or Unix seconds",
                        detail={"time": args.time},
                    )
                ) from exc
        self.policy.check_promql(args.query, now=now, evaluation_time=evaluation_time)
        data = self.metrics.query_instant(args.query, evaluation_time)
        result = data.get("result", [])
        return {
            "query": args.query,
            "time": evaluation_time,
            "result_type": data.get("resultType"),
            "count": len(result) if isinstance(result, list) else 1,
            "result": result,
        }

    def list_firing_alerts(self, args: FiringAlertsInput) -> dict[str, Any]:
        if args.namespace is not None:
            self.policy.check_namespace(args.namespace)
        alerts = []
        hidden = 0
        for alert in self.metrics.list_alerts():
            if alert.get("state") != "firing":
                continue
            summary = summarize_alert(alert)
            ns = summary["namespace"]
            if args.namespace is not None:
                if ns != args.namespace:
                    continue
            elif not self.policy.namespace_visible(ns):
                hidden += 1
                continue
            if args.severity is not None and summary["severity"] != args.severity:
                continue
            alerts.append(summary)
        alerts.sort(key=lambda a: (a["namespace"] or "", a["name"] or ""))
        return {
            "namespace": args.namespace,
            "count": len(alerts),
            "alerts": alerts,
            "hidden_by_policy": hidden,
        }


TOOLS: dict[str, tuple[type[BaseModel], Callable[[TriageTools, Any], dict[str, Any]]]] = {
    "list_pods": (ListPodsInput, TriageTools.list_pods),
    "get_pod_events": (PodEventsInput, TriageTools.get_pod_events),
    "get_pod_logs": (PodLogsInput, TriageTools.get_pod_logs),
    "describe_deployment": (DescribeDeploymentInput, TriageTools.describe_deployment),
    "query_prometheus_instant": (PrometheusInstantInput, TriageTools.query_prometheus_instant),
    "list_firing_alerts": (FiringAlertsInput, TriageTools.list_firing_alerts),
    "triage_crashloop": (RunbookInput, TriageTools.triage_crashloop),
    "triage_oom": (RunbookInput, TriageTools.triage_oom),
}

TOOL_DESCRIPTIONS: dict[str, str] = {
    "list_pods": (
        "List pods in a namespace with phase, waiting/terminated reason, restart counts and "
        "last termination state. Read-only; subject to the namespace policy."
    ),
    "get_pod_events": "List Kubernetes events for one pod, oldest first. Read-only.",
    "get_pod_logs": (
        "Read the tail of a pod's container logs. Line and byte limits are enforced by policy. "
        "Set previous=true for the crashed instance of a restarting container."
    ),
    "describe_deployment": (
        "Show a deployment's replica status, conditions, container images, resource settings "
        "and ReplicaSet rollout history. Read-only."
    ),
    "query_prometheus_instant": (
        "Run a PromQL instant query. Unbounded regex matchers, long lookbacks and admin "
        "endpoints are refused by policy."
    ),
    "list_firing_alerts": (
        "List firing Prometheus alerts, optionally filtered by namespace or severity."
    ),
    "triage_crashloop": (
        "Runbook for a CrashLoopBackOff pod: pod state, events, crashed-instance logs and "
        "rollout history, with step and tool-call caps. Returns status 'escalate' and a "
        "structured payload when required evidence is missing. Read-only."
    ),
    "triage_oom": (
        "Runbook for an OOMKilled pod: pod state and limits, memory usage, events, logs and "
        "rollout history, with step and tool-call caps. Returns status 'escalate' and a "
        "structured payload when required evidence is missing. Read-only."
    ),
}

__all__ = [
    "TOOLS",
    "TOOL_DESCRIPTIONS",
    "ToolResult",
    "TriageTools",
]
