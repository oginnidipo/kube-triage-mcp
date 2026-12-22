"""Sensitive-field redaction for tool arguments, outputs, and audit logs.

Redaction runs recursively across dicts, lists, tuples, and strings without
mutating caller-owned objects. Safe metadata references such as Kubernetes
``valueFrom.secretKeyRef`` name/key pairs are preserved while actual secret
values, tokens, bearer headers, JWTs, API keys, and secret-like environment
values are replaced with :data:`REDACTED`.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)",
    re.IGNORECASE,
)

# Container keys that hold references to secrets (names/keys), not secret values.
_SAFE_REF_KEYS: frozenset[str] = frozenset(
    {
        "valueFrom",
        "value_from",
        "secretKeyRef",
        "secret_key_ref",
        "configMapKeyRef",
        "config_map_key_ref",
        "fieldRef",
        "resourceFieldRef",
    }
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*)(bearer|basic)\s+(\S+)"
)

_BEARER_TOKEN_RE = re.compile(
    r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})(?=$|[\s,;\"'\]\)\}])"
)

_BASIC_CRED_RE = re.compile(
    r"\b(Basic)\s+"
    r"((?=[A-Za-z0-9+/=]{8,}(?:$|[\s,;\"'\]\)\}]))"
    r"(?:[A-Za-z0-9+/]+={1,2}"
    r"|(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]+"
    r"|(?=[A-Za-z0-9+/]*(?:[a-z][A-Z]|[A-Z]{2}))[A-Za-z0-9+/]+))"
    r"(?=$|[\s,;\"'\]\)\}])"
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"
)

_KNOWN_TOKENS_RE = re.compile(
    r"(?:"
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"
    r"|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"
    r")"
)

_KV_SECRET_RE = re.compile(
    r"""(?i)(["']?)(\b[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)[A-Za-z0-9_.-]*)\1(\s*[=:]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|(\[REDACTED\]|[^\s,;'"\)\]\}>]+))"""
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a dict key or env var name looks like it holds a secret."""
    return bool(_SENSITIVE_KEY_RE.search(key))


def _replace_auth_header(match: re.Match[str]) -> str:
    prefix, scheme, credential = match.groups()
    if credential == REDACTED:
        return match.group(0)
    return f"{prefix}{scheme} {REDACTED}"


def _replace_kv(match: re.Match[str]) -> str:
    key_quote, key, sep, dq_val, sq_val, bare_val = match.groups()
    if dq_val is not None:
        if dq_val == REDACTED:
            return match.group(0)
        return f'{key_quote}{key}{key_quote}{sep}"{REDACTED}"'
    if sq_val is not None:
        if sq_val == REDACTED:
            return match.group(0)
        return f"{key_quote}{key}{key_quote}{sep}'{REDACTED}'"
    assert bare_val is not None
    if bare_val == REDACTED:
        return match.group(0)
    if key.lower() == "authorization" and bare_val.lower() in {"bearer", "basic"}:
        return match.group(0)
    return f"{key_quote}{key}{key_quote}{sep}{REDACTED}"


def redact_text(text: str) -> str:
    """Redact sensitive tokens, headers, JWTs, API keys, and secret assignments in text."""
    result = _PEM_PRIVATE_KEY_RE.sub(REDACTED, text)
    result = _AUTH_HEADER_RE.sub(_replace_auth_header, result)
    result = _BEARER_TOKEN_RE.sub(rf"\1 {REDACTED}", result)
    result = _BASIC_CRED_RE.sub(rf"\1 {REDACTED}", result)
    result = _JWT_RE.sub(REDACTED, result)
    result = _KNOWN_TOKENS_RE.sub(REDACTED, result)
    result = _KV_SECRET_RE.sub(_replace_kv, result)
    return result


def _redact_safe_ref(value: Any) -> Any:
    """Recursively copy a Kubernetes valueFrom/secretKeyRef metadata dict without hiding refs."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: _redact_safe_ref(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_safe_ref(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_safe_ref(item) for item in value)
    return value


def _is_sensitive_k8s_env(mapping: dict[Any, Any]) -> bool:
    name = mapping.get("name")
    return isinstance(name, str) and "value" in mapping and is_sensitive_key(name)


def redact_value(value: Any) -> Any:
    """Recursively redact sensitive fields and patterns without mutating ``value``."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        sensitive_env = _is_sensitive_k8s_env(value)
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if sensitive_env and k == "value":
                out[k] = None if v is None else REDACTED
                continue
            if isinstance(k, str):
                if k in _SAFE_REF_KEYS:
                    out[k] = _redact_safe_ref(v)
                    continue
                if is_sensitive_key(k):
                    out[k] = None if v is None else REDACTED
                    continue
            out[k] = redact_value(v)
        return out
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


__all__ = [
    "REDACTED",
    "is_sensitive_key",
    "redact_text",
    "redact_value",
]
