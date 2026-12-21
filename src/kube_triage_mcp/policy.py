"""Read-only policy engine for triage tool calls.

Every tool call passes through :class:`PolicyEngine` before it reaches a backend.
The engine runs in the server process, outside the model and outside any prompt,
so a prompt-injected or confused model cannot widen its own access.

Rules run in a fixed order and the first failure wins. Every denial is a
:class:`PolicyViolation` naming the exact rule that fired, so the caller (and,
later, the audit log) can tell why a call was refused.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

READ_VERBS: frozenset[str] = frozenset({"get", "list", "watch"})

MUTATING_VERBS: frozenset[str] = frozenset(
    {
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
        "apply",
        "replace",
        "edit",
        "exec",
        "attach",
        "portforward",
        "proxy",
        "scale",
        "rollout",
        "restart",
        "cordon",
        "uncordon",
        "drain",
        "taint",
        "evict",
        "cp",
        "debug",
        "bind",
        "escalate",
        "impersonate",
        "approve",
    }
)

# Never readable, whatever the configuration says.
HARD_DENIED_RESOURCES: frozenset[str] = frozenset(
    {
        "secrets",
        "serviceaccounts/token",
        "tokenreviews",
        "certificatesigningrequests",
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/proxy",
        "nodes/proxy",
        "services/proxy",
    }
)

# The widest set a configuration may allow. ConfigMaps are opt-in and key-checked.
CONFIGURABLE_RESOURCES: frozenset[str] = frozenset(
    {"pods", "pods/log", "events", "deployments", "replicasets", "services", "nodes", "configmaps"}
)

DEFAULT_RESOURCES: tuple[str, ...] = (
    "pods",
    "pods/log",
    "events",
    "deployments",
    "replicasets",
    "services",
    "nodes",
)

_RESOURCE_ALIASES: dict[str, str] = {
    "pod": "pods",
    "po": "pods",
    "pods/logs": "pods/log",
    "log": "pods/log",
    "logs": "pods/log",
    "event": "events",
    "ev": "events",
    "deployment": "deployments",
    "deploy": "deployments",
    "replicaset": "replicasets",
    "rs": "replicasets",
    "service": "services",
    "svc": "services",
    "node": "nodes",
    "no": "nodes",
    "secret": "secrets",
    "configmap": "configmaps",
    "cm": "configmaps",
}

_SENSITIVE_CONFIGMAP_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)", re.IGNORECASE
)

_DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_DNS_SUBDOMAIN = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")


class Rule(StrEnum):
    INPUT_INVALID_NAME = "input.invalid_name"
    VERB_MUTATING = "verb.mutating_denied"
    VERB_UNKNOWN = "verb.unknown_denied"
    RESOURCE_HARD_DENIED = "resource.hard_denied"
    RESOURCE_NOT_ALLOWED = "resource.not_allowed"
    CONFIGMAP_SENSITIVE_KEY = "configmap.sensitive_key"
    NAMESPACE_REQUIRED = "namespace.required"
    NAMESPACE_DENIED = "namespace.denied"
    NAMESPACE_NOT_ALLOWED = "namespace.not_allowed"
    NAMESPACE_ALL_NOT_ALLOWED = "namespace.all_namespaces_not_allowed"
    LOGS_UNBOUNDED = "logs.unbounded_request"
    LOGS_LINES_EXCEEDED = "logs.line_limit_exceeded"
    LOGS_BYTES_EXCEEDED = "logs.byte_limit_exceeded"
    PROMQL_EMPTY = "promql.empty"
    PROMQL_TOO_LONG = "promql.too_long"
    PROMQL_ADMIN_ENDPOINT = "promql.admin_endpoint"
    PROMQL_UNBOUNDED_REGEX = "promql.unbounded_regex"
    PROMQL_LOOKBACK_EXCEEDED = "promql.lookback_exceeded"
    PROMQL_INVALID_RANGE = "promql.invalid_range"


class PolicyViolation(BaseModel):
    """Structured denial returned to the MCP client instead of data."""

    model_config = ConfigDict(frozen=True)

    rule: Rule
    message: str
    detail: dict[str, Any] = Field(default_factory=dict)


class PolicyDenied(Exception):
    def __init__(self, violation: PolicyViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


def _deny(rule: Rule, message: str, **detail: Any) -> PolicyDenied:
    return PolicyDenied(PolicyViolation(rule=rule, message=message, detail=detail))


def normalize_resource(resource: str) -> str:
    value = resource.strip().lower()
    return _RESOURCE_ALIASES.get(value, value)


def normalize_verb(verb: str) -> str:
    return verb.strip().lower().replace("-", "").replace("_", "")


_DURATION_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
_DURATION_PART = r"\d+(?:\.\d+)?(?:ms|s|m|h|d|w|y)"
_DURATION_FULL_RE = re.compile(rf"^(?:{_DURATION_PART})+$")
_DURATION_SPLIT_RE = re.compile(r"(\d+(?:\.\d+)?)(ms|s|m|h|d|w|y)")


def parse_duration(value: str) -> float:
    """Parse a Prometheus duration such as `B6h` or `B1h30m` into seconds."""
    text = value.strip()
    if not _DURATION_FULL_RE.match(text):
        raise ValueError(f"invalid duration: {value!r}")
    return sum(float(n) * _DURATION_UNITS[u] for n, u in _DURATION_SPLIT_RE.findall(text))


class NamespacePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: list[str] = Field(default_factory=lambda: ["*"])
    denied: list[str] = Field(default_factory=lambda: ["kube-system", "kube-public", "secrets"])
    allow_all_namespaces: bool = False

    @field_validator("allowed", "denied")
    @classmethod
    def _normalize(cls, values: list[str]) -> list[str]:
        return [v.strip().lower() for v in values]


class ResourcePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: list[str] = Field(default_factory=lambda: list(DEFAULT_RESOURCES))

    @field_validator("allowed")
    @classmethod
    def _check_allowed(cls, values: list[str]) -> list[str]:
        normalized = [normalize_resource(v) for v in values]
        hard = sorted(set(normalized) & HARD_DENIED_RESOURCES)
        if hard:
            raise ValueError(f"resources can never be allowed: {', '.join(hard)}")
        unknown = sorted(set(normalized) - CONFIGURABLE_RESOURCES)
        if unknown:
            raise ValueError(f"unsupported resources in allowlist: {', '.join(unknown)}")
        return normalized


class LogPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_lines: int = Field(default=100, ge=1)
    max_lines: int = Field(default=500, ge=1)
    max_bytes: int = Field(default=65536, ge=256)
    on_exceed: Literal["clamp", "deny"] = "clamp"

    @model_validator(mode="after")
    def _default_within_max(self) -> LogPolicy:
        if self.default_lines > self.max_lines:
            raise ValueError("logs.default_lines must be <= logs.max_lines")
        return self


class PromQLPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_lookback: str = "6h"
    max_query_length: int = Field(default=1024, ge=16)

    @field_validator("max_lookback")
    @classmethod
    def _valid_duration(cls, value: str) -> str:
        if parse_duration(value) <= 0:
            raise ValueError("promql.max_lookback must be positive")
        return value

    @property
    def max_lookback_seconds(self) -> float:
        return parse_duration(self.max_lookback)


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespaces: NamespacePolicy = Field(default_factory=NamespacePolicy)
    resources: ResourcePolicy = Field(default_factory=ResourcePolicy)
    logs: LogPolicy = Field(default_factory=LogPolicy)
    promql: PromQLPolicy = Field(default_factory=PromQLPolicy)

    @classmethod
    def from_yaml(cls, path: str | Path) -> PolicyConfig:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"policy file {path} must contain a YAML mapping")
        return cls.model_validate(raw)


class LogLimit(BaseModel):
    model_config = ConfigDict(frozen=True)

    tail_lines: int
    limit_bytes: int
    clamped: list[str] = Field(default_factory=list)


# --- PromQL scanning ---------------------------------------------------------

_ADMIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/-/(reload|quit)\b"),
    re.compile(r"/api/v1/admin\b"),
    re.compile(r"\b(snapshot|delete_series|clean_tombstones)\b"),
    re.compile(r"^\s*(https?|file)://", re.IGNORECASE),
)

_STRING = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
_STRING_RE = re.compile(_STRING + r"|`[^`]*`")
_RANGE_RE = re.compile(r"\[\s*([^\[\]:]*?)\s*(?::\s*([^\[\]:]*?)\s*)?\]")
_OFFSET_RE = re.compile(rf"\boffset\s+(-?)\s*((?:{_DURATION_PART})+)")
_AT_RE = re.compile(r"@\s*(-?\d+(?:\.\d+)?)")
_REGEX_MATCHER_RE = re.compile(rf"([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~)\s*({_STRING}|`[^`]*`)")


def _unquote(literal: str) -> str:
    body = literal[1:-1]
    if literal[0] == "`":
        return body
    return re.sub(r"\\(.)", r"\1", body)


def _split_top_level_alternatives(pattern: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_class = False
    current: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            current.append(pattern[i : i + 2])
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return parts


def _group_wraps_all(branch: str, open_len: int) -> bool:
    """True if the group opened at the start of ``branch`` closes at its end."""
    depth = 0
    i = 0
    while i < len(branch):
        c = branch[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i == len(branch) - 1
        i += 1
    return False


def _unwrap(branch: str) -> str:
    """Strip anchors and redundant outer groups: `B^(?:.*)$` -> `B.*`."""
    changed = True
    while changed and branch:
        changed = False
        if branch.startswith("^"):
            branch, changed = branch[1:], True
        if branch.endswith("$") and not branch.endswith("\\$"):
            branch, changed = branch[:-1], True
        for open_ in ("(?:", "("):
            if (
                branch.startswith(open_)
                and branch.endswith(")")
                and _group_wraps_all(branch, len(open_))
            ):
                branch, changed = branch[len(open_) : -1], True
                break
    return branch


_MATCH_ALL_BRANCHES = frozenset(
    {
        "",
        ".*",
        ".+",
        ".{0,}",
        r"[\s\S]*",
        r"[\S\s]*",
        "[^]*",
        r"[\d\D]*",
        r"[\w\W]*",
        "(?s:.*)",
        "(?s).*",
    }
)


def is_unbounded_regex(pattern: str) -> bool:
    """True when a label regex matches every value. Prometheus anchors label matchers."""
    return any(
        _unwrap(branch.strip()) in _MATCH_ALL_BRANCHES
        for branch in _split_top_level_alternatives(pattern)
    )


class PolicyEngine:
    """Enforces the read-only triage policy at the tool boundary."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()

    # -- Kubernetes -----------------------------------------------------------

    def check_verb(self, verb: str) -> str:
        normalized = normalize_verb(verb)
        if normalized in MUTATING_VERBS:
            raise _deny(
                Rule.VERB_MUTATING,
                f"verb {normalized!r} mutates cluster state; this server is read-only",
                verb=normalized,
            )
        if normalized not in READ_VERBS:
            raise _deny(
                Rule.VERB_UNKNOWN,
                f"verb {normalized!r} is not a recognized read verb",
                verb=normalized,
                allowed=sorted(READ_VERBS),
            )
        return normalized

    def check_resource(
        self, resource: str, verb: str = "get", *, configmap_keys: Iterable[str] | None = None
    ) -> str:
        self.check_verb(verb)
        normalized = normalize_resource(resource)
        if normalized in HARD_DENIED_RESOURCES:
            raise _deny(
                Rule.RESOURCE_HARD_DENIED,
                f"resource {normalized!r} is never readable through this server",
                resource=normalized,
            )
        if normalized not in self.config.resources.allowed:
            raise _deny(
                Rule.RESOURCE_NOT_ALLOWED,
                f"resource {normalized!r} is not in the resource allowlist",
                resource=normalized,
                allowed=list(self.config.resources.allowed),
            )
        if normalized == "configmaps":
            keys = list(configmap_keys) if configmap_keys is not None else None
            if keys is None:
                raise _deny(
                    Rule.CONFIGMAP_SENSITIVE_KEY,
                    "configmaps are only readable by named key, and no keys were given",
                    resource=normalized,
                )
            sensitive = sorted(k for k in keys if _SENSITIVE_CONFIGMAP_KEY.search(k))
            if sensitive:
                raise _deny(
                    Rule.CONFIGMAP_SENSITIVE_KEY,
                    f"configmap keys look sensitive: {', '.join(sensitive)}",
                    resource=normalized,
                    keys=sensitive,
                )
        return normalized

    def check_namespace(self, namespace: str | None, *, allow_all: bool = False) -> str | None:
        ns_policy = self.config.namespaces
        if namespace is None or namespace.strip() == "":
            if allow_all and ns_policy.allow_all_namespaces:
                return None
            if allow_all:
                raise _deny(
                    Rule.NAMESPACE_ALL_NOT_ALLOWED,
                    "listing across all namespaces is disabled; pass a namespace",
                )
            raise _deny(Rule.NAMESPACE_REQUIRED, "namespace is required")
        ns = namespace.strip().lower()
        if len(ns) > 63 or not _DNS_LABEL.match(ns):
            raise _deny(
                Rule.INPUT_INVALID_NAME,
                f"namespace {namespace!r} is not a valid Kubernetes namespace name",
                namespace=namespace,
            )
        explicitly_allowed = ns in ns_policy.allowed
        if ns in ns_policy.denied and not explicitly_allowed:
            raise _deny(
                Rule.NAMESPACE_DENIED,
                f"namespace {ns!r} is on the namespace denylist",
                namespace=ns,
                denied=list(ns_policy.denied),
            )
        if "*" not in ns_policy.allowed and not explicitly_allowed:
            raise _deny(
                Rule.NAMESPACE_NOT_ALLOWED,
                f"namespace {ns!r} is not in the namespace allowlist",
                namespace=ns,
                allowed=list(ns_policy.allowed),
            )
        return ns

    def namespace_visible(self, namespace: str | None) -> bool:
        """Whether results from ``namespace`` may appear in a cross-namespace listing."""
        if not namespace:
            return True
        try:
            self.check_namespace(namespace)
        except PolicyDenied:
            return False
        return True

    def check_name(self, kind: str, name: str) -> str:
        value = name.strip()
        if len(value) > 253 or not _DNS_SUBDOMAIN.match(value):
            raise _deny(
                Rule.INPUT_INVALID_NAME,
                f"{kind} name {name!r} is not a valid Kubernetes name",
                kind=kind,
                name=name,
            )
        return value

    def check_kube_read(
        self,
        *,
        verb: str,
        resource: str,
        namespace: str | None,
        namespaced: bool = True,
        allow_all_namespaces: bool = False,
    ) -> str | None:
        self.check_resource(resource, verb)
        if not namespaced:
            return None
        return self.check_namespace(namespace, allow_all=allow_all_namespaces)

    # -- logs -----------------------------------------------------------------

    def check_log_limits(self, tail_lines: int | None, limit_bytes: int | None = None) -> LogLimit:
        logs = self.config.logs
        clamped: list[str] = []
        if tail_lines is None:
            lines = logs.default_lines
        elif tail_lines <= 0:
            raise _deny(
                Rule.LOGS_UNBOUNDED,
                "tail_lines must be positive; unbounded log reads are not allowed",
                tail_lines=tail_lines,
            )
        elif tail_lines > logs.max_lines:
            if logs.on_exceed == "deny":
                raise _deny(
                    Rule.LOGS_LINES_EXCEEDED,
                    f"tail_lines={tail_lines} exceeds the maximum of {logs.max_lines}",
                    tail_lines=tail_lines,
                    max_lines=logs.max_lines,
                )
            lines = logs.max_lines
            clamped.append(f"tail_lines {tail_lines} -> {logs.max_lines}")
        else:
            lines = tail_lines

        if limit_bytes is None:
            byte_limit = logs.max_bytes
        elif limit_bytes <= 0:
            raise _deny(
                Rule.LOGS_UNBOUNDED,
                "limit_bytes must be positive; unbounded log reads are not allowed",
                limit_bytes=limit_bytes,
            )
        elif limit_bytes > logs.max_bytes:
            if logs.on_exceed == "deny":
                raise _deny(
                    Rule.LOGS_BYTES_EXCEEDED,
                    f"limit_bytes={limit_bytes} exceeds the maximum of {logs.max_bytes}",
                    limit_bytes=limit_bytes,
                    max_bytes=logs.max_bytes,
                )
            byte_limit = logs.max_bytes
            clamped.append(f"limit_bytes {limit_bytes} -> {logs.max_bytes}")
        else:
            byte_limit = limit_bytes
        return LogLimit(tail_lines=lines, limit_bytes=byte_limit, clamped=clamped)

    @staticmethod
    def truncate_log_bytes(text: str, limit_bytes: int) -> tuple[str, bool]:
        """Keep the tail of ``text`` within ``limit_bytes`` UTF-8 bytes."""
        encoded = text.encode("utf-8")
        if len(encoded) <= limit_bytes:
            return text, False
        tail = encoded[-limit_bytes:]
        start = 0
        while start < len(tail) and (tail[start] & 0xC0) == 0x80:
            start += 1
        return tail[start:].decode("utf-8", errors="ignore"), True

    # -- PromQL ---------------------------------------------------------------

    def check_promql(
        self, query: str, *, now: float | None = None, evaluation_time: float | None = None
    ) -> None:
        """Raise :class:`PolicyDenied` if an instant query is unsafe or too expensive."""
        promql = self.config.promql
        if not query or not query.strip():
            raise _deny(Rule.PROMQL_EMPTY, "query is empty")
        if len(query) > promql.max_query_length:
            raise _deny(
                Rule.PROMQL_TOO_LONG,
                f"query length {len(query)} exceeds the maximum of {promql.max_query_length}",
                length=len(query),
                max_query_length=promql.max_query_length,
            )
        for pattern in _ADMIN_PATTERNS:
            match = pattern.search(query)
            if match:
                raise _deny(
                    Rule.PROMQL_ADMIN_ENDPOINT,
                    "query references a Prometheus admin endpoint or operation: "
                    f"{match.group(0)!r}",
                    match=match.group(0),
                )

        for match in _REGEX_MATCHER_RE.finditer(query):
            label, op, literal = match.groups()
            regex = _unquote(literal)
            if is_unbounded_regex(regex):
                raise _deny(
                    Rule.PROMQL_UNBOUNDED_REGEX,
                    f"matcher {label}{op}{literal} matches every value; bound the regex",
                    label=label,
                    pattern=regex,
                )

        stripped = _strip_strings(query)
        window_total = 0.0
        offset_total = 0.0
        for match in _RANGE_RE.finditer(stripped):
            window = match.group(1)
            if not window:
                raise _deny(
                    Rule.PROMQL_INVALID_RANGE,
                    f"range {match.group(0)!r} has no fixed window",
                    range=match.group(0),
                )
            try:
                window_total = max(window_total, parse_duration(window))
            except ValueError as exc:
                raise _deny(
                    Rule.PROMQL_INVALID_RANGE,
                    f"range {match.group(0)!r} is not a valid fixed duration",
                    range=match.group(0),
                ) from exc
        for match in _OFFSET_RE.finditer(stripped):
            sign, duration = match.groups()
            if not sign:
                offset_total = max(offset_total, parse_duration(duration))

        at_lookback = 0.0
        reference = evaluation_time if evaluation_time is not None else now
        if now is not None and evaluation_time is not None and evaluation_time < now:
            at_lookback = now - evaluation_time
        if reference is not None:
            for match in _AT_RE.finditer(stripped):
                at = float(match.group(1))
                if at < reference:
                    at_lookback = max(at_lookback, reference - at)

        lookback = window_total + offset_total + at_lookback
        max_lookback = promql.max_lookback_seconds
        if lookback > max_lookback:
            raise _deny(
                Rule.PROMQL_LOOKBACK_EXCEEDED,
                f"query looks back {lookback:.0f}s, exceeding the maximum of "
                f"{promql.max_lookback} ({max_lookback:.0f}s)",
                lookback_seconds=lookback,
                max_lookback_seconds=max_lookback,
            )


def _strip_strings(query: str) -> str:
    return _STRING_RE.sub('""', query)
