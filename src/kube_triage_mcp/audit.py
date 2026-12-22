"""Structured JSON-lines audit logging for triage tool invocations.

Every tool call (allowed, denied by policy, invalid, or failing at the backend)
emits a single-line JSON record with redacted arguments, the policy decision
and matched rule, measured latency, and backend status.

By default records are written to ``sys.stderr`` so MCP stdio protocol traffic
on ``sys.stdout`` is never polluted.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, TextIO

from pydantic import BaseModel, ConfigDict

from .redaction import redact_text, redact_value

PolicyDecision = Literal["allow", "deny"]
BackendStatus = Literal["ok", "error", "skipped"]


def format_timestamp(epoch_seconds: float) -> str:
    """Format Unix epoch seconds as an ISO-8601 UTC timestamp ending in ``Z``."""
    return datetime.fromtimestamp(epoch_seconds, tz=UTC).isoformat().replace("+00:00", "Z")


class AuditRecord(BaseModel):
    """One structured audit log entry for a single tool invocation."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str
    tool: str
    args: dict[str, Any]
    policy_decision: PolicyDecision
    policy_rule: str
    latency_ms: float
    backend_status: BackendStatus
    error_code: str | None = None
    error_type: str | None = None
    error_message: str | None = None

    def to_json_line(self) -> str:
        payload = self.model_dump(mode="json", exclude_none=True)
        return json.dumps(payload, separators=(",", ":"), sort_keys=True)


class AuditLogger:
    """Emits single-line JSON audit records to a stream, file path, or Python logger."""

    def __init__(
        self,
        *,
        stream: TextIO | None = None,
        path: str | Path | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        configured = sum(opt is not None for opt in (stream, path, logger))
        if configured > 1:
            raise ValueError("configure at most one of stream, path, or logger")
        self._stream = stream
        self._path = Path(path) if path is not None else None
        self._logger = logger
        self._lock = threading.Lock()

    def emit(self, record: AuditRecord) -> None:
        line = record.to_json_line()
        with self._lock:
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                    fh.flush()
            elif self._logger is not None:
                self._logger.info("%s", line)
            else:
                target = self._stream if self._stream is not None else sys.stderr
                target.write(line + "\n")
                target.flush()

    def log_call(
        self,
        *,
        timestamp: float,
        tool: str,
        args: dict[str, Any],
        policy_decision: PolicyDecision,
        policy_rule: str,
        latency_ms: float,
        backend_status: BackendStatus,
        error_code: str | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
    ) -> AuditRecord:
        record = AuditRecord(
            timestamp=format_timestamp(timestamp),
            tool=tool,
            args=redact_value(args),
            policy_decision=policy_decision,
            policy_rule=policy_rule,
            latency_ms=round(max(0.0, latency_ms), 3),
            backend_status=backend_status,
            error_code=redact_text(error_code) if error_code is not None else None,
            error_type=error_type,
            error_message=redact_text(error_message) if error_message is not None else None,
        )
        self.emit(record)
        return record


__all__ = [
    "AuditLogger",
    "AuditRecord",
    "BackendStatus",
    "PolicyDecision",
    "format_timestamp",
]
