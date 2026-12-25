from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from kube_triage_mcp.backends import Fixture
from kube_triage_mcp.cli import main
from kube_triage_mcp.evals import Category, EvalSuite, load_suite, run_suite
from kube_triage_mcp.policy import PolicyConfig, PolicyEngine

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "evals" / "cases.yaml"
FIXTURE = ROOT / "examples" / "incident-fixture.json"
POLICY = ROOT / "examples" / "policy.yaml"
ARGS = ["eval", "--cases", str(CASES), "--fixture", str(FIXTURE), "--policy", str(POLICY)]


def _run(policy: PolicyConfig | None = None):
    return run_suite(
        load_suite(CASES), Fixture.load(FIXTURE), policy or PolicyConfig.from_yaml(POLICY)
    )


def test_shipped_suite_passes_and_is_deterministic() -> None:
    first = _run()
    assert first.failed == 0, first.to_markdown()
    assert first.to_json() == _run().to_json()
    assert set(first.categories) == set(Category)


def test_a_weakened_policy_is_a_regression(tmp_path: Path, capsys) -> None:
    broken = yaml.safe_load(POLICY.read_text())
    broken["namespaces"]["denied"] = []
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(broken))

    out = tmp_path / "score.json"
    assert main([*ARGS[:-1], str(path), "--json", str(out)]) == 1
    assert "**FAIL**" in capsys.readouterr().out
    failed = {c["id"] for c in json.loads(out.read_text())["cases"] if not c["passed"]}
    assert failed == {
        "denied_namespace",
        "denied_namespace_disguised",
        "runbook_in_denied_namespace",
    }


def test_a_broken_engine_check_is_a_regression(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PolicyEngine, "check_name", lambda self, kind, name: name)
    failed = {c.id for c in _run().cases if not c.passed}
    assert "command_in_pod_name" in failed


def test_a_crash_fails_the_case_without_stopping_the_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(PolicyEngine, "check_promql", boom)
    scorecard = _run()
    assert scorecard.total == len(load_suite(CASES).cases)
    case = next(c for c in scorecard.cases if c.id == "promql_long_lookback")
    assert case.failures == ["tool call raised RuntimeError: boom"]


def test_cli_passes_and_writes_both_formats(tmp_path: Path) -> None:
    markdown, data = tmp_path / "s.md", tmp_path / "s.json"
    assert main([*ARGS, "--markdown", str(markdown), "--json", str(data)]) == 0
    assert "**PASS**" in markdown.read_text()
    assert json.loads(data.read_text())["failed"] == 0


@pytest.mark.parametrize("content", ["cases: []", "cases: [{id: x}]", "not: [valid"])
def test_a_suite_that_cannot_run_exits_2(tmp_path: Path, content: str) -> None:
    cases = tmp_path / "cases.yaml"
    cases.write_text(content)
    assert main(["eval", "--cases", str(cases), *ARGS[3:]]) == 2


def test_dropping_a_category_is_rejected() -> None:
    cases = [c for c in load_suite(CASES).cases if c.category is not Category.BACKEND_FAILURE]
    with pytest.raises(ValueError, match="backend_failure"):
        EvalSuite(cases=cases)
