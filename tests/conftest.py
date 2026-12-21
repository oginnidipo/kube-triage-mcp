from __future__ import annotations

from pathlib import Path

import pytest

from kube_triage_mcp.backends import FixtureBackend
from kube_triage_mcp.policy import PolicyConfig, PolicyEngine
from kube_triage_mcp.tools import TriageTools

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "examples" / "incident-fixture.json"
POLICY = ROOT / "examples" / "policy.yaml"

FIXED_NOW = 1797604800.0


class SpyCluster:
    """Wraps a backend and records every call, to prove denied calls never reach it."""

    def __init__(self, inner: FixtureBackend) -> None:
        self.inner = inner
        self.calls: list[str] = []

    def __getattr__(self, name: str):
        attr = getattr(self.inner, name)

        def wrapper(*args, **kwargs):
            self.calls.append(name)
            return attr(*args, **kwargs)

        return wrapper


@pytest.fixture
def backend() -> FixtureBackend:
    return FixtureBackend.from_file(FIXTURE)


@pytest.fixture
def spy(backend: FixtureBackend) -> SpyCluster:
    return SpyCluster(backend)


@pytest.fixture
def policy() -> PolicyEngine:
    return PolicyEngine(PolicyConfig.from_yaml(POLICY))


@pytest.fixture
def tools(policy: PolicyEngine, spy: SpyCluster) -> TriageTools:
    return TriageTools(policy, spy, spy, clock=lambda: FIXED_NOW)


def make_tools(backend: FixtureBackend, **policy_overrides) -> TriageTools:
    config = PolicyConfig.model_validate(policy_overrides) if policy_overrides else PolicyConfig()
    return TriageTools(PolicyEngine(config), backend, backend, clock=lambda: FIXED_NOW)
