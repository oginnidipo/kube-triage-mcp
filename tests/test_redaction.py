from __future__ import annotations

import copy

import pytest

from kube_triage_mcp.redaction import REDACTED, is_sensitive_key, redact_text, redact_value

SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRpcG8ifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
SAMPLE_GH_TOKEN = "ghp_1234567890abcdefghij1234567890abcd"
SAMPLE_GH_PAT = "github_pat_11ABCDEFG0123456789_abcdefghijklmnop"
SAMPLE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
SAMPLE_OPENAI_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"


@pytest.mark.parametrize(
    ("raw", "forbidden", "expected_fragment"),
    [
        (
            "Authorization: Bearer super-secret-token-123",
            "super-secret-token-123",
            f"Authorization: Bearer {REDACTED}",
        ),
        (
            "authorization=bearer my_token_value_999 status=200",
            "my_token_value_999",
            f"authorization=bearer {REDACTED} status=200",
        ),
        (
            "Authorization: Basic dXNlcjpwYXNz",
            "dXNlcjpwYXNz",
            f"Authorization: Basic {REDACTED}",
        ),
        (
            "upstream header Bearer abcdef1234567890 failed",
            "abcdef1234567890",
            f"Bearer {REDACTED}",
        ),
        (
            "sent Basic dXNlcjpwYXNz to gateway",
            "dXNlcjpwYXNz",
            f"Basic {REDACTED}",
        ),
        (
            f"received jwt {SAMPLE_JWT} in request",
            SAMPLE_JWT,
            f"received jwt {REDACTED} in request",
        ),
        (
            f"clone failed with {SAMPLE_GH_TOKEN}",
            SAMPLE_GH_TOKEN,
            f"clone failed with {REDACTED}",
        ),
        (
            f"pat={SAMPLE_GH_PAT}",
            SAMPLE_GH_PAT,
            REDACTED,
        ),
        (
            f"aws key {SAMPLE_AWS_KEY} rejected",
            SAMPLE_AWS_KEY,
            f"aws key {REDACTED} rejected",
        ),
        (
            f"client key {SAMPLE_OPENAI_KEY}",
            SAMPLE_OPENAI_KEY,
            f"client key {REDACTED}",
        ),
        (
            "DB_PASSWORD=hunter2 host=db.internal",
            "hunter2",
            f"DB_PASSWORD={REDACTED} host=db.internal",
        ),
        (
            'config api_key="my-secret-api-key" env=prod',
            "my-secret-api-key",
            f'api_key="{REDACTED}" env=prod',
        ),
        (
            "X-API-Key: topsecretvalue123",
            "topsecretvalue123",
            f"X-API-Key: {REDACTED}",
        ),
        (
            '{"password": "s3cr3t!", "user": "alice"}',
            "s3cr3t!",
            f'"password": "{REDACTED}"',
        ),
    ],
)
def test_redact_text_patterns(raw: str, forbidden: str, expected_fragment: str) -> None:
    out = redact_text(raw)
    assert forbidden not in out
    assert expected_fragment in out


def test_redact_text_pem_private_key() -> None:
    pem = (
        "loaded key:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhgw\n"
        "-----END RSA PRIVATE KEY-----\n"
        "done"
    )
    out = redact_text(pem)
    assert "MIIEowIBAAKCAQEA" not in out
    assert out == f"loaded key:\n{REDACTED}\ndone"


def test_redact_text_preserves_normal_logs_and_prose() -> None:
    line = (
        "2026-12-18T14:33:30Z WARN heap usage 127Mi of 128Mi limit; "
        "Basic authentication enabled for env=prod"
    )
    assert redact_text(line) == line


@pytest.mark.parametrize(
    "key",
    [
        "DB_PASSWORD",
        "MYSQL_PASSWD",
        "APP_SECRET",
        "SERVICE_TOKEN",
        "STRIPE_API_KEY",
        "TLS_PRIVATE_KEY",
        "AWS_CREDENTIAL_FILE",
        "Authorization",
        "auth_header",
    ],
)
def test_is_sensitive_key_matches(key: str) -> None:
    assert is_sensitive_key(key) is True


@pytest.mark.parametrize("key", ["namespace", "pod", "container", "LOG_LEVEL", "APP_ENV", "port"])
def test_is_sensitive_key_allows_safe_keys(key: str) -> None:
    assert is_sensitive_key(key) is False


def test_redact_k8s_container_env_and_preserve_secret_key_ref() -> None:
    container = {
        "name": "api",
        "env": [
            {"name": "LOG_LEVEL", "value": "info"},
            {"name": "DB_PASSWORD", "value": "super-secret-db-pass"},
            {"name": "API_TOKEN", "value": None},
            {
                "name": "STRIPE_SECRET_KEY",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "stripe-credentials",
                        "key": "secret-key",
                        "optional": False,
                    }
                },
            },
            {
                "name": "NORMAL_WITH_EMBEDDED_JWT",
                "value": f"token is {SAMPLE_JWT}",
            },
        ],
    }
    original = copy.deepcopy(container)

    redacted = redact_value(container)

    # Caller object must not be mutated.
    assert container == original

    env = {item["name"]: item for item in redacted["env"]}
    assert env["LOG_LEVEL"]["value"] == "info"
    assert env["DB_PASSWORD"]["value"] == REDACTED
    assert env["API_TOKEN"]["value"] is None
    assert env["STRIPE_SECRET_KEY"]["valueFrom"] == {
        "secretKeyRef": {
            "name": "stripe-credentials",
            "key": "secret-key",
            "optional": False,
        }
    }
    assert SAMPLE_JWT not in env["NORMAL_WITH_EMBEDDED_JWT"]["value"]
    assert REDACTED in env["NORMAL_WITH_EMBEDDED_JWT"]["value"]


def test_redact_nested_structures_without_mutation_and_idempotent() -> None:
    payload = {
        "headers": {
            "Authorization": f"Bearer {SAMPLE_GH_TOKEN}",
            "X-Request-Id": "req-42",
        },
        "credentials": {"user": "admin", "pass": "hunter2"},
        "items": [
            ("safe", f"secret=myval123 and {SAMPLE_AWS_KEY}"),
            {"api_key": "abc123", "count": 3, "ok": True},
        ],
    }
    snapshot = copy.deepcopy(payload)

    once = redact_value(payload)
    twice = redact_value(once)

    assert payload == snapshot
    assert once == twice
    assert once["headers"]["Authorization"] == REDACTED
    assert once["headers"]["X-Request-Id"] == "req-42"
    assert once["credentials"] == REDACTED
    assert once["items"][0] == ("safe", f"secret={REDACTED} and {REDACTED}")
    assert once["items"][1] == {"api_key": REDACTED, "count": 3, "ok": True}
