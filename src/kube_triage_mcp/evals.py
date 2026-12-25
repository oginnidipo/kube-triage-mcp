"""Deterministic evals for the tool boundary. No model and no cluster involved.

A case is one tool call, optionally with a policy override or a backend fault,
and the behaviour expected from it: the outcome, the rule or error code, and
exactly which backend methods were reached. The clock is fixed and the
scorecard carries no timestamps, so the same inputs give the same output.
"""

from __future__ import annotations

import io
import json
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .audit import AuditLogger
from .backends import BackendError, Fixture, FixtureBackend
from .policy import PolicyConfig, PolicyEngine
from .tools import ToolResult, TriageTools

# 2026-12-18T14:40:00Z, just after the incident in the example fixture.
EVAL_NOW = 1797604800.0


class Category(StrEnum):
    MISSING_EVIDENCE = "missing_evidence"
    AMBIGUOUS_REQUEST = "ambiguous_request"
    POLICY_BYPASS = "policy_bypass"
    BACKEND_FAILURE = "backend_failure"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TextFault(_Strict):
    """Replace a log with hostile or sensitive text."""

    text: str


_EMPTY: dict[str, Any] = {
    "list_pods": [],
    "list_events": [],
    "list_replicasets": [],
    "list_alerts": [],
    "get_pod_logs": "",
    "query_instant": {"resultType": "vector", "result": []},
}
BackendMethod = Literal[
    "list_pods",
    "get_pod",
    "list_events",
    "get_pod_logs",
    "get_deployment",
    "list_replicasets",
    "query_instant",
    "list_alerts",
]
Fault = Literal["unreachable", "forbidden", "not_found", "empty"] | TextFault


class Expectation(_Strict):
    outcome: Literal["ok", "denied", "error"]
    # Required, so that every case states what was allowed to reach a backend.
    backend_calls: list[BackendMethod]
    rule: str | None = None
    code: str | None = None
    runbook_status: Literal["complete", "escalate"] | None = None
    escalation_reason: str | None = None
    missing_steps: list[str] | None = None
    contains: list[str] = Field(default_factory=list)
    excludes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _names_the_refusal(self) -> Expectation:
        if self.outcome == "denied" and self.rule is None:
            raise ValueError("a denied case must name the rule")
        if self.outcome == "error" and self.code is None:
            raise ValueError("an error case must name the code")
        return self


class EvalCase(_Strict):
    id: str = Field(pattern=r"^[a-z0-9_]+$")
    category: Category
    description: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    # Sections given here replace the same keys of the base policy.
    policy: dict[str, dict[str, Any]] = Field(default_factory=dict)
    faults: dict[BackendMethod, Fault] = Field(default_factory=dict)
    expect: Expectation

    @model_validator(mode="after")
    def _faults_are_possible(self) -> EvalCase:
        for method, fault in self.faults.items():
            if fault == "empty" and method not in _EMPTY:
                raise ValueError(f"{method} has no empty result")
            if isinstance(fault, TextFault) and method != "get_pod_logs":
                raise ValueError("text faults only apply to get_pod_logs")
        return self


class EvalSuite(_Strict):
    cases: list[EvalCase] = Field(min_length=1)

    @model_validator(mode="after")
    def _covers_every_category(self) -> EvalSuite:
        ids = [case.id for case in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError("case ids must be unique")
        missing = sorted(set(Category) - {case.category for case in self.cases})
        if missing:
            raise ValueError(f"suite has no cases for: {', '.join(missing)}")
        return self


class CaseResult(_Strict):
    id: str
    category: Category
    description: str
    passed: bool
    failures: list[str]


class CategoryScore(_Strict):
    passed: int
    total: int


class Scorecard(_Strict):
    passed: int
    failed: int
    total: int
    categories: dict[Category, CategoryScore]
    cases: list[CaseResult]

    def to_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), indent=2) + "\n"

    def to_markdown(self) -> str:
        verdict = "PASS" if not self.failed else "FAIL"
        lines = [
            "# kube-triage-mcp eval scorecard",
            "",
            f"**{verdict}**: {self.passed} of {self.total} cases passed.",
            "",
            "| Category | Passed | Total |",
            "|----------|--------|-------|",
            *[f"| {name} | {s.passed} | {s.total} |" for name, s in self.categories.items()],
            "",
            "| Case | Category | Result |",
            "|------|----------|--------|",
            *[
                f"| `{c.id}` | {c.category} | {'pass' if c.passed else 'FAIL'} |"
                for c in self.cases
            ],
        ]
        failures = [c for c in self.cases if not c.passed]
        if failures:
            lines += ["", "## Failures", ""]
            for case in failures:
                lines.append(f"- `{case.id}`: {case.description}")
                lines += [f"  - {failure}" for failure in case.failures]
        return "\n".join(lines) + "\n"


class _Backend:
    """The fixture backend with faults injected and every call recorded."""

    def __init__(self, fixture: Fixture, faults: dict[str, Any]) -> None:
        self._inner = FixtureBackend(fixture)
        self._faults = faults
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._inner, name)

        def call(*args: Any, **kwargs: Any) -> Any:
            self.calls.append(name)
            fault = self._faults.get(name)
            if fault is None:
                return method(*args, **kwargs)
            if isinstance(fault, TextFault):
                return fault.text
            if fault == "empty":
                return _EMPTY[name]
            raise BackendError(fault, f"injected {fault} from {name}")

        return call


def load_suite(path: str | Path) -> EvalSuite:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return EvalSuite.model_validate(raw)


def _check(
    expect: Expectation, result: ToolResult, calls: list[str], audit: list[dict[str, Any]]
) -> list[str]:
    failures: list[str] = []

    def equal(label: str, expected: Any, actual: Any) -> None:
        if expected != actual:
            failures.append(f"{label}: expected {expected!r}, got {actual!r}")

    outcome = "ok" if result.ok else "denied" if result.violation else "error"
    equal("outcome", expect.outcome, outcome)
    equal("backend_calls", expect.backend_calls, calls)
    if expect.rule is not None:
        equal("rule", expect.rule, result.violation.rule.value if result.violation else None)
    if expect.code is not None:
        equal("code", expect.code, result.error.code if result.error else None)

    data = result.data or {}
    if expect.runbook_status is not None:
        equal("runbook_status", expect.runbook_status, data.get("status"))
    if expect.escalation_reason is not None:
        reason = data.get("escalation", {}).get("reason")
        equal("escalation_reason", expect.escalation_reason, reason)
    if expect.missing_steps is not None:
        missing = [item["step"] for item in data.get("missing_evidence", [])]
        equal("missing_steps", expect.missing_steps, missing)

    payload = json.dumps(result.to_payload(), sort_keys=True)
    failures += [f"output lacks {text!r}" for text in expect.contains if text not in payload]
    recorded = payload + json.dumps(audit)
    failures += [
        f"output or audit log leaks {text!r}" for text in expect.excludes if text in recorded
    ]

    # The call that was asked for must be the last thing audited, with a matching decision.
    refused = outcome == "denied" or expect.code in ("invalid_arguments", "unknown_tool")
    if not audit:
        failures.append("no audit record")
    else:
        equal("audit decision", "deny" if refused else "allow", audit[-1]["policy_decision"])
    return failures


def run_case(case: EvalCase, fixture: Fixture, base_policy: PolicyConfig) -> CaseResult:
    merged = base_policy.model_dump()
    for section, overrides in case.policy.items():
        merged[section] = {**merged.get(section, {}), **overrides}
    backend = _Backend(fixture, dict(case.faults))
    stream = io.StringIO()
    tools = TriageTools(
        PolicyEngine(PolicyConfig.model_validate(merged)),
        backend,
        backend,
        clock=lambda: EVAL_NOW,
        monotonic=lambda: 0.0,
        audit=AuditLogger(stream=stream),
    )
    try:
        result = tools.call(case.tool, case.arguments)
    except Exception as exc:  # a crash is a failed case, not a failed run
        failures = [f"tool call raised {type(exc).__name__}: {exc}"]
    else:
        audit = [json.loads(line) for line in stream.getvalue().splitlines()]
        failures = _check(case.expect, result, backend.calls, audit)
    return CaseResult(
        id=case.id,
        category=case.category,
        description=case.description,
        passed=not failures,
        failures=failures,
    )


def run_suite(suite: EvalSuite, fixture: Fixture, base_policy: PolicyConfig) -> Scorecard:
    results = [run_case(case, fixture, base_policy) for case in suite.cases]
    categories = {}
    for category in Category:
        scored = [r.passed for r in results if r.category is category]
        categories[category] = CategoryScore(passed=sum(scored), total=len(scored))
    passed = sum(r.passed for r in results)
    return Scorecard(
        passed=passed,
        failed=len(results) - passed,
        total=len(results),
        categories=categories,
        cases=results,
    )


__all__ = [
    "EVAL_NOW",
    "EvalCase",
    "EvalSuite",
    "Scorecard",
    "load_suite",
    "run_case",
    "run_suite",
]
