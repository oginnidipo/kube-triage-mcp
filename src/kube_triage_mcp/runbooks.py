"""Bounded runbooks that compose the read-only tools into one evidence bundle.

A runbook never touches a backend itself. Every read goes through
``TriageTools.call``, so it gets the same policy check, redaction and audit line
as a direct call. The sequence is fixed, each run is capped by steps and by tool
calls, and when required evidence cannot be collected the result carries a
structured escalation instead of a guess.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

MAX_STEPS = 5
MAX_TOOL_CALLS = 8
LOG_TAIL_LINES = 40
LOG_EXCERPT_LINES = 20
EVENT_LIMIT = 10


class RunbookInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: str
    pod: str = Field(description="Pod name.")
    max_steps: int = Field(
        default=MAX_STEPS, ge=1, le=MAX_STEPS, description="Cap on runbook steps."
    )
    max_tool_calls: int = Field(
        default=6, ge=1, le=MAX_TOOL_CALLS, description="Cap on underlying tool calls."
    )


class _Run:
    """Budget, evidence and escalation bookkeeping for one runbook execution."""

    def __init__(self, tools: Any, runbook: str, args: RunbookInput) -> None:
        self.tools = tools
        self.runbook = runbook
        self.args = args
        self.steps_used = 0
        self.calls_used = 0
        self.evidence: list[dict[str, Any]] = []
        self.missing: list[dict[str, Any]] = []
        self.findings: list[str] = []

    def step(
        self,
        name: str,
        attempts: list[tuple[str, dict[str, Any]]],
        extract: Callable[[dict[str, Any]], Any],
        *,
        required: bool,
    ) -> Any:
        """Run one step: try each call in turn until ``extract`` finds evidence.

        Returns the extracted evidence, or None after recording why it is missing.
        """
        if self.steps_used >= self.args.max_steps:
            return self.miss(name, attempts[0][0], required, "step_cap")
        if self.calls_used >= self.args.max_tool_calls:
            return self.miss(name, attempts[0][0], required, "tool_call_cap")
        self.steps_used += 1

        tool, problem = attempts[0][0], {}
        for tool, arguments in attempts:
            if self.calls_used >= self.args.max_tool_calls:
                problem = {"reason": "tool_call_cap"}
                break
            self.calls_used += 1
            result = self.tools.call(tool, arguments)
            if result.violation is not None:
                problem = {"reason": "policy_denied", "rule": result.violation.rule.value}
            elif result.error is not None:
                problem = {"reason": "backend_error", "code": result.error.code}
            else:
                found = extract(result.data)
                if found:
                    self.evidence.append(
                        {"step": name, "tool": tool, "arguments": arguments, "data": found}
                    )
                    return found
                problem = {"reason": "no_data"}
        return self.miss(name, tool, required, **problem)

    def miss(self, step: str, tool: str, required: bool, reason: str, **detail: str) -> None:
        self.missing.append(
            {"step": step, "tool": tool, "required": required, "reason": reason, **detail}
        )

    def result(self, *, stopped: str | None = None) -> dict[str, Any]:
        required = [m for m in self.missing if m["required"]]
        reason = stopped
        if reason is None and required:
            capped = all(m["reason"].endswith("_cap") for m in required)
            reason = "budget_exhausted" if capped else "evidence_missing"
        data: dict[str, Any] = {
            "runbook": self.runbook,
            "namespace": self.args.namespace,
            "pod": self.args.pod,
            "status": "complete" if reason is None else "escalate",
            "findings": self.findings,
            "evidence": self.evidence,
            "missing_evidence": self.missing,
            "limits": {
                "max_steps": self.args.max_steps,
                "steps_used": self.steps_used,
                "max_tool_calls": self.args.max_tool_calls,
                "tool_calls_used": self.calls_used,
            },
        }
        if reason is not None:
            data["escalation"] = {
                "reason": reason,
                "runbook": self.runbook,
                "target": {"namespace": self.args.namespace, "pod": self.args.pod},
                "missing": required,
                "collected": [e["step"] for e in self.evidence],
                "next_actions": _next_actions(reason, required),
            }
        return data


def _next_actions(reason: str, missing: list[dict[str, Any]]) -> list[str]:
    if reason == "target_unavailable":
        return ["Confirm the pod name and namespace; the pod may have been replaced."]
    if reason == "condition_not_observed":
        return ["Re-check the alert and the pod state, or choose a different runbook."]
    actions = []
    reasons = {m["reason"] for m in missing}
    if reasons & {"step_cap", "tool_call_cap"}:
        actions.append("Re-run with a higher max_steps or max_tool_calls.")
    if "policy_denied" in reasons:
        actions.append("Ask an operator with access to read the denied evidence.")
    if reasons & {"no_data", "backend_error"}:
        actions.append("Collect the missing evidence from the logging or metrics system of record.")
    return actions


def _pod_state(run: _Run) -> dict[str, Any] | None:
    name = run.args.pod
    return run.step(
        "pod_state",
        [("list_pods", {"namespace": run.args.namespace})],
        lambda data: next((p for p in data["pods"] if p["name"] == name), None),
        required=True,
    )


def _events(run: _Run, *, required: bool) -> None:
    target = {"namespace": run.args.namespace, "pod": run.args.pod}
    events = run.step(
        "events",
        [("get_pod_events", target)],
        lambda data: data["events"][-EVENT_LIMIT:],
        required=required,
    )
    if events:
        warnings = sorted({e["reason"] for e in events if e.get("type") == "Warning"})
        if warnings:
            run.findings.append(f"Warning events: {', '.join(warnings)}")


def _logs(run: _Run, container: str, *, required: bool) -> None:
    """Prefer the crashed instance's log, fall back to the current one."""
    lines = min(LOG_TAIL_LINES, run.tools.policy.config.logs.max_lines)
    base = {
        "namespace": run.args.namespace,
        "pod": run.args.pod,
        "container": container,
        "tail_lines": lines,
    }

    def extract(data: dict[str, Any]) -> dict[str, Any] | None:
        excerpt = data["log"].strip().splitlines()[-LOG_EXCERPT_LINES:]
        return {"previous": data["previous"], "lines": excerpt} if excerpt else None

    run.step(
        "logs",
        [("get_pod_logs", {**base, "previous": previous}) for previous in (True, False)],
        extract,
        required=required,
    )


def _rollout(run: _Run, pod: dict[str, Any]) -> None:
    template_hash = pod["labels"].get("pod-template-hash")
    owner = next((o["name"] for o in pod["owners"] if o["kind"] == "ReplicaSet"), None)
    if not template_hash or not owner or not owner.endswith(f"-{template_hash}"):
        run.miss("rollout", "describe_deployment", False, "not_applicable")
        return
    target = {"namespace": run.args.namespace, "deployment": owner[: -len(template_hash) - 1]}
    run.step("rollout", [("describe_deployment", target)], lambda data: data, required=False)


def triage_crashloop(tools: Any, args: RunbookInput) -> dict[str, Any]:
    run = _Run(tools, "triage_crashloop", args)
    pod = _pod_state(run)
    if pod is None:
        return run.result(stopped=_unavailable(run))
    container = next(
        (c for c in pod["containers"] if c.get("reason") == "CrashLoopBackOff"), None
    )
    if container is None:
        run.findings.append("No container is in CrashLoopBackOff.")
        return run.result(stopped="condition_not_observed")

    last = container.get("last_terminated") or {}
    run.findings.append(
        f"Container {container['name']} is in CrashLoopBackOff after "
        f"{container['restart_count']} restarts; last exit: {last.get('reason', 'unknown')} "
        f"(code {last.get('exit_code', 'unknown')})."
    )
    _events(run, required=True)
    _logs(run, container["name"], required=True)
    _rollout(run, pod)
    return run.result()


def triage_oom(tools: Any, args: RunbookInput) -> dict[str, Any]:
    run = _Run(tools, "triage_oom", args)
    pod = _pod_state(run)
    if pod is None:
        return run.result(stopped=_unavailable(run))
    container = next((c for c in pod["containers"] if _oom_killed(c)), None)
    if container is None:
        run.findings.append("No container shows an OOMKilled state.")
        return run.result(stopped="condition_not_observed")

    name = container["name"]
    limit = pod["limits"].get(name, {}).get("memory")
    run.findings.append(
        f"Container {name} was OOMKilled ({container['restart_count']} restarts); "
        f"memory limit: {limit or 'not set'}."
    )

    # Namespace and container are Kubernetes names, so they cannot break out of the matcher.
    tools.policy.check_name("container", name)
    query = (
        "max by (pod) (container_memory_working_set_bytes"
        f'{{namespace="{args.namespace}", container="{name}"}})'
    )
    usage = run.step(
        "memory_usage",
        [("query_prometheus_instant", {"query": query})],
        lambda data: [s for s in data["result"] if s["metric"].get("pod") == args.pod],
        required=True,
    )
    if usage:
        mebibytes = float(usage[0]["value"][1]) / 1024**2
        run.findings.append(f"Working set at last sample: {mebibytes:.0f}Mi.")
    _events(run, required=False)
    _logs(run, name, required=False)
    _rollout(run, pod)
    return run.result()


def _oom_killed(container: dict[str, Any]) -> bool:
    last = container.get("last_terminated") or {}
    return "OOMKilled" in (container.get("reason"), last.get("reason"))


def _unavailable(run: _Run) -> str:
    reason = run.missing[-1]["reason"]
    if reason.endswith("_cap"):
        return "budget_exhausted"
    return "target_unavailable" if reason == "no_data" else "evidence_missing"
