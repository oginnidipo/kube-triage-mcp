"""Data sources for triage tools.

Tools depend on two narrow protocols, :class:`ClusterBackend` and
:class:`MetricsBackend`. :class:`FixtureBackend` replays a recorded incident from
JSON so the server runs without a cluster. :class:`KubernetesHttpBackend` and
:class:`PrometheusHttpBackend` talk to real endpoints using GET requests only.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx
from pydantic import BaseModel, ConfigDict, Field


class BackendError(Exception):
    """A backend could not satisfy a request (not found, unreachable, auth failure)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@runtime_checkable
class ClusterBackend(Protocol):
    def list_pods(self, namespace: str | None) -> list[dict[str, Any]]: ...

    def get_pod(self, namespace: str, name: str) -> dict[str, Any]: ...

    def list_events(
        self, namespace: str, involved_name: str | None = None
    ) -> list[dict[str, Any]]: ...

    def get_pod_logs(
        self, namespace: str, name: str, container: str | None, tail_lines: int, previous: bool
    ) -> str: ...

    def get_deployment(self, namespace: str, name: str) -> dict[str, Any]: ...

    def list_replicasets(self, namespace: str) -> list[dict[str, Any]]: ...


@runtime_checkable
class MetricsBackend(Protocol):
    def query_instant(self, query: str, time: float | None = None) -> dict[str, Any]: ...

    def list_alerts(self) -> list[dict[str, Any]]: ...


# --- normalization -----------------------------------------------------------


def summarize_pod(pod: dict[str, Any]) -> dict[str, Any]:
    """Reduce a Pod object to the fields an on-call engineer triages on."""
    meta = pod.get("metadata", {})
    spec = pod.get("spec", {})
    status = pod.get("status", {})
    containers = []
    for cs in status.get("containerStatuses", []) or []:
        state = cs.get("state", {}) or {}
        last = cs.get("lastState", {}) or {}
        entry: dict[str, Any] = {
            "name": cs.get("name"),
            "ready": cs.get("ready", False),
            "restart_count": cs.get("restartCount", 0),
            "state": next(iter(state), "unknown"),
        }
        for key in ("waiting", "terminated"):
            if key in state:
                entry["reason"] = state[key].get("reason")
                if state[key].get("exitCode") is not None:
                    entry["exit_code"] = state[key]["exitCode"]
        if "terminated" in last:
            entry["last_terminated"] = {
                "reason": last["terminated"].get("reason"),
                "exit_code": last["terminated"].get("exitCode"),
                "finished_at": last["terminated"].get("finishedAt"),
            }
        containers.append(entry)

    reason = status.get("reason")
    for c in containers:
        if c.get("state") == "waiting" and c.get("reason"):
            reason = c["reason"]
            break
    limits = {
        c["name"]: c.get("resources", {}).get("limits", {})
        for c in spec.get("containers", []) or []
        if c.get("resources", {}).get("limits")
    }
    return {
        "namespace": meta.get("namespace"),
        "name": meta.get("name"),
        "phase": status.get("phase"),
        "reason": reason,
        "node": spec.get("nodeName"),
        "created_at": meta.get("creationTimestamp"),
        "labels": meta.get("labels", {}),
        "owners": [
            {"kind": o.get("kind"), "name": o.get("name")} for o in meta.get("ownerReferences", [])
        ],
        "containers": containers,
        "limits": limits,
        "conditions": [
            {"type": c.get("type"), "status": c.get("status"), "reason": c.get("reason")}
            for c in status.get("conditions", []) or []
            if c.get("status") != "True"
        ],
    }


def summarize_event(event: dict[str, Any]) -> dict[str, Any]:
    involved = event.get("involvedObject", {})
    return {
        "type": event.get("type"),
        "reason": event.get("reason"),
        "message": event.get("message"),
        "count": event.get("count", 1),
        "first_seen": event.get("firstTimestamp") or event.get("eventTime"),
        "last_seen": event.get("lastTimestamp")
        or (event.get("series") or {}).get("lastObservedTime")
        or event.get("eventTime"),
        "source": (event.get("source") or {}).get("component"),
        "object": f"{involved.get('kind', '')}/{involved.get('name', '')}".strip("/"),
    }


def summarize_deployment(dep: dict[str, Any], replicasets: list[dict[str, Any]]) -> dict[str, Any]:
    meta = dep.get("metadata", {})
    spec = dep.get("spec", {})
    status = dep.get("status", {})
    uid = meta.get("uid")
    owned = (
        [
            rs
            for rs in replicasets
            if any(o.get("uid") == uid for o in rs.get("metadata", {}).get("ownerReferences", []))
        ]
        if uid
        else []
    )
    owned.sort(
        key=lambda rs: int(
            rs.get("metadata", {})
            .get("annotations", {})
            .get("deployment.kubernetes.io/revision", 0)
        )
    )
    template = spec.get("template", {}).get("spec", {})
    return {
        "namespace": meta.get("namespace"),
        "name": meta.get("name"),
        "generation": meta.get("generation"),
        "observed_generation": status.get("observedGeneration"),
        "replicas": {
            "desired": spec.get("replicas"),
            "current": status.get("replicas", 0),
            "updated": status.get("updatedReplicas", 0),
            "ready": status.get("readyReplicas", 0),
            "available": status.get("availableReplicas", 0),
            "unavailable": status.get("unavailableReplicas", 0),
        },
        "strategy": spec.get("strategy", {}).get("type"),
        "selector": spec.get("selector", {}).get("matchLabels", {}),
        "containers": [
            {
                "name": c.get("name"),
                "image": c.get("image"),
                "resources": c.get("resources", {}),
                "env_from": [
                    next(iter(src)) for src in c.get("envFrom", []) or [] if isinstance(src, dict)
                ],
            }
            for c in template.get("containers", []) or []
        ],
        "conditions": [
            {
                "type": c.get("type"),
                "status": c.get("status"),
                "reason": c.get("reason"),
                "message": c.get("message"),
                "last_update": c.get("lastUpdateTime"),
            }
            for c in status.get("conditions", []) or []
        ],
        "rollout_history": [
            {
                "replicaset": rs.get("metadata", {}).get("name"),
                "revision": int(
                    rs.get("metadata", {})
                    .get("annotations", {})
                    .get("deployment.kubernetes.io/revision", 0)
                ),
                "replicas": rs.get("status", {}).get("replicas", 0),
                "images": [
                    c.get("image")
                    for c in rs.get("spec", {})
                    .get("template", {})
                    .get("spec", {})
                    .get("containers", [])
                ],
                "created_at": rs.get("metadata", {}).get("creationTimestamp"),
            }
            for rs in owned
        ],
    }


def summarize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    labels = alert.get("labels", {})
    return {
        "name": labels.get("alertname"),
        "state": alert.get("state"),
        "severity": labels.get("severity"),
        "namespace": labels.get("namespace"),
        "labels": labels,
        "annotations": alert.get("annotations", {}),
        "active_at": alert.get("activeAt"),
        "value": alert.get("value"),
    }


# --- fixture backend ---------------------------------------------------------


class Fixture(BaseModel):
    """Recorded incident data. Objects use native Kubernetes / Prometheus API shapes."""

    model_config = ConfigDict(extra="forbid")

    scenario: str = ""
    description: str = ""
    pods: list[dict[str, Any]] = Field(default_factory=list)
    events: list[dict[str, Any]] = Field(default_factory=list)
    deployments: list[dict[str, Any]] = Field(default_factory=list)
    replicasets: list[dict[str, Any]] = Field(default_factory=list)
    logs: dict[str, str] = Field(default_factory=dict)
    alerts: list[dict[str, Any]] = Field(default_factory=list)
    prometheus_queries: dict[str, dict[str, Any]] = Field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> Fixture:
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))


def _ns(obj: dict[str, Any]) -> str | None:
    return obj.get("metadata", {}).get("namespace")


def _name(obj: dict[str, Any]) -> str | None:
    return obj.get("metadata", {}).get("name")


class FixtureBackend:
    """Deterministic in-memory backend over a :class:`Fixture`."""

    def __init__(self, fixture: Fixture) -> None:
        self.fixture = fixture

    @classmethod
    def from_file(cls, path: str | Path) -> FixtureBackend:
        return cls(Fixture.load(path))

    def list_pods(self, namespace: str | None) -> list[dict[str, Any]]:
        return [p for p in self.fixture.pods if namespace is None or _ns(p) == namespace]

    def get_pod(self, namespace: str, name: str) -> dict[str, Any]:
        for pod in self.fixture.pods:
            if _ns(pod) == namespace and _name(pod) == name:
                return pod
        raise BackendError("not_found", f"pod {namespace}/{name} not found")

    def list_events(self, namespace: str, involved_name: str | None = None) -> list[dict[str, Any]]:
        return [
            e
            for e in self.fixture.events
            if _ns(e) == namespace
            and (involved_name is None or e.get("involvedObject", {}).get("name") == involved_name)
        ]

    def get_pod_logs(
        self, namespace: str, name: str, container: str | None, tail_lines: int, previous: bool
    ) -> str:
        pod = self.get_pod(namespace, name)
        containers = [c.get("name") for c in pod.get("spec", {}).get("containers", [])]
        if container is None:
            if len(containers) > 1:
                raise BackendError(
                    "container_required",
                    f"pod {namespace}/{name} has containers {containers}; specify one",
                )
            container = containers[0] if containers else None
        elif container not in containers:
            raise BackendError(
                "not_found", f"container {container!r} not found in pod {namespace}/{name}"
            )
        key = f"{namespace}/{name}/{container}" + ("/previous" if previous else "")
        if key not in self.fixture.logs:
            if previous:
                raise BackendError(
                    "not_found", f"no previous logs for {namespace}/{name}/{container}"
                )
            return ""
        lines = self.fixture.logs[key].splitlines()
        return "\n".join(lines[-tail_lines:]) + ("\n" if lines else "")

    def get_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        for dep in self.fixture.deployments:
            if _ns(dep) == namespace and _name(dep) == name:
                return dep
        raise BackendError("not_found", f"deployment {namespace}/{name} not found")

    def list_replicasets(self, namespace: str) -> list[dict[str, Any]]:
        return [rs for rs in self.fixture.replicasets if _ns(rs) == namespace]

    def query_instant(self, query: str, time: float | None = None) -> dict[str, Any]:
        normalized = " ".join(query.split())
        for stored, result in self.fixture.prometheus_queries.items():
            if " ".join(stored.split()) == normalized:
                return result
        return {"resultType": "vector", "result": []}

    def list_alerts(self) -> list[dict[str, Any]]:
        return list(self.fixture.alerts)


# --- HTTP backends -----------------------------------------------------------


def _raise_for_status(response: httpx.Response, what: str) -> None:
    if response.status_code == 404:
        raise BackendError("not_found", f"{what} not found")
    if response.status_code in (401, 403):
        raise BackendError("forbidden", f"{what}: backend returned {response.status_code}")
    if response.status_code >= 400:
        raise BackendError("backend_error", f"{what}: backend returned {response.status_code}")


class KubernetesHttpBackend:
    """Read-only Kubernetes API client. Issues GET requests only."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        verify: bool | str = True,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = client or httpx.Client(
            base_url=base_url.rstrip("/"), headers=headers, verify=verify, timeout=timeout
        )

    @classmethod
    def in_cluster(cls) -> KubernetesHttpBackend:
        sa = Path("/var/run/secrets/kubernetes.io/serviceaccount")
        host = os.environ["KUBERNETES_SERVICE_HOST"]
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        return cls(
            f"https://{host}:{port}",
            (sa / "token").read_text().strip(),
            verify=str(sa / "ca.crt"),
        )

    def _get(self, path: str, what: str, params: dict[str, Any] | None = None) -> httpx.Response:
        try:
            response = self._client.get(path, params=params)
        except httpx.HTTPError as exc:
            raise BackendError("unreachable", f"{what}: {exc.__class__.__name__}") from exc
        _raise_for_status(response, what)
        return response

    def list_pods(self, namespace: str | None) -> list[dict[str, Any]]:
        path = f"/api/v1/namespaces/{namespace}/pods" if namespace else "/api/v1/pods"
        return self._get(path, "pods").json().get("items", [])

    def get_pod(self, namespace: str, name: str) -> dict[str, Any]:
        return self._get(
            f"/api/v1/namespaces/{namespace}/pods/{name}", f"pod {namespace}/{name}"
        ).json()

    def list_events(self, namespace: str, involved_name: str | None = None) -> list[dict[str, Any]]:
        params = (
            {"fieldSelector": f"involvedObject.name={involved_name}"} if involved_name else None
        )
        return (
            self._get(f"/api/v1/namespaces/{namespace}/events", f"events in {namespace}", params)
            .json()
            .get("items", [])
        )

    def get_pod_logs(
        self, namespace: str, name: str, container: str | None, tail_lines: int, previous: bool
    ) -> str:
        params: dict[str, Any] = {"tailLines": tail_lines, "previous": str(previous).lower()}
        if container:
            params["container"] = container
        return self._get(
            f"/api/v1/namespaces/{namespace}/pods/{name}/log",
            f"logs for {namespace}/{name}",
            params,
        ).text

    def get_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        return self._get(
            f"/apis/apps/v1/namespaces/{namespace}/deployments/{name}",
            f"deployment {namespace}/{name}",
        ).json()

    def list_replicasets(self, namespace: str) -> list[dict[str, Any]]:
        return (
            self._get(
                f"/apis/apps/v1/namespaces/{namespace}/replicasets", f"replicasets in {namespace}"
            )
            .json()
            .get("items", [])
        )


class PrometheusHttpBackend:
    """Read-only Prometheus HTTP API client. Only query and alerts endpoints are used."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = client or httpx.Client(
            base_url=base_url.rstrip("/"), headers=headers, timeout=timeout
        )

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            response = self._client.get(path, params=params)
        except httpx.HTTPError as exc:
            raise BackendError("unreachable", f"prometheus: {exc.__class__.__name__}") from exc
        if response.status_code >= 400 and response.status_code != 400:
            _raise_for_status(response, "prometheus")
        try:
            body = response.json()
        except ValueError as exc:
            raise BackendError("backend_error", "prometheus returned non-JSON") from exc
        if body.get("status") != "success":
            raise BackendError("query_error", body.get("error", "prometheus query failed"))
        return body.get("data", {})

    def query_instant(self, query: str, time: float | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"query": query}
        if time is not None:
            params["time"] = time
        return self._get("/api/v1/query", params)

    def list_alerts(self) -> list[dict[str, Any]]:
        return self._get("/api/v1/alerts").get("alerts", [])
