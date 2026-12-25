"""Command-line entrypoint: ``kube-triage-mcp serve``, ``call``, ``eval`` and ``tools``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from . import __version__
from .audit import AuditLogger
from .backends import (
    ClusterBackend,
    Fixture,
    FixtureBackend,
    KubernetesHttpBackend,
    MetricsBackend,
    PrometheusHttpBackend,
)
from .policy import PolicyConfig, PolicyEngine
from .tools import TOOLS, TriageTools


class KubernetesSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    token_env: str = "KUBE_TRIAGE_K8S_TOKEN"
    ca_file: str | None = None


class PrometheusSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    token_env: str = "KUBE_TRIAGE_PROM_TOKEN"


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str | None = None
    policy: str | None = None
    audit_log: str | None = None
    kubernetes: KubernetesSettings | None = None
    prometheus: PrometheusSettings | None = None


class ConfigError(Exception):
    pass


def _resolve(base: Path, value: str | None) -> Path | None:
    if value is None:
        return None
    path = Path(value)
    return path if path.is_absolute() else base / path


def load_runtime(
    *,
    fixture: str | None,
    policy: str | None,
    config: str | None,
    audit_log: str | None = None,
) -> TriageTools:
    cfg = ServerConfig()
    base = Path.cwd()
    if config:
        config_path = Path(config)
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        try:
            cfg = ServerConfig.model_validate(raw)
        except ValidationError as exc:
            raise ConfigError(f"invalid config {config}: {exc}") from exc
        base = config_path.resolve().parent

    fixture_path = Path(fixture) if fixture else _resolve(base, cfg.fixture)
    policy_path = Path(policy) if policy else _resolve(base, cfg.policy)
    if audit_log == "-":
        audit_path = None
    elif audit_log:
        audit_path = Path(audit_log)
    elif cfg.audit_log and cfg.audit_log != "-":
        audit_path = _resolve(base, cfg.audit_log)
    else:
        audit_path = None
    audit = AuditLogger(path=audit_path) if audit_path is not None else AuditLogger()

    try:
        policy_config = PolicyConfig.from_yaml(policy_path) if policy_path else PolicyConfig()
    except (ValidationError, ValueError, OSError) as exc:
        raise ConfigError(f"invalid policy: {exc}") from exc
    engine = PolicyEngine(policy_config)

    if fixture_path:
        if cfg.kubernetes or cfg.prometheus:
            raise ConfigError("fixture cannot be combined with kubernetes/prometheus settings")
        try:
            backend = FixtureBackend.from_file(fixture_path)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"invalid fixture {fixture_path}: {exc}") from exc
        return TriageTools(engine, backend, backend, audit=audit)

    if not cfg.kubernetes or not cfg.prometheus:
        raise ConfigError(
            "no data source: pass --fixture, or --config with both kubernetes and prometheus"
        )
    cluster: ClusterBackend = KubernetesHttpBackend(
        cfg.kubernetes.url,
        os.environ.get(cfg.kubernetes.token_env),
        verify=cfg.kubernetes.ca_file or True,
    )
    metrics: MetricsBackend = PrometheusHttpBackend(
        cfg.prometheus.url, os.environ.get(cfg.prometheus.token_env)
    )
    return TriageTools(engine, cluster, metrics, audit=audit)


def _add_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--fixture", help="incident fixture JSON (offline mode)")
    parser.add_argument("--policy", help="policy YAML (defaults to built-in read-only policy)")
    parser.add_argument("--config", help="server config YAML")
    parser.add_argument(
        "--audit-log",
        help="path for JSON-lines audit log (defaults to stderr; pass '-' for stderr)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kube-triage-mcp",
        description="Read-only SRE triage MCP server for Kubernetes and Prometheus.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the MCP server over stdio")
    _add_source_args(serve)

    call = sub.add_parser("call", help="invoke one tool locally and print the JSON result")
    _add_source_args(call)
    call.add_argument("tool", choices=sorted(TOOLS))
    call.add_argument(
        "--args",
        default="{}",
        help='tool arguments as a JSON object, e.g. \'{"namespace": "payments"}\'',
    )

    evaluate = sub.add_parser("eval", help="run the deterministic eval suite")
    evaluate.add_argument("--cases", default="evals/cases.yaml", help="eval suite YAML")
    evaluate.add_argument(
        "--fixture", default="examples/incident-fixture.json", help="incident fixture JSON"
    )
    evaluate.add_argument("--policy", default="examples/policy.yaml", help="policy under test")
    evaluate.add_argument("--json", metavar="PATH", help="also write the scorecard as JSON")
    evaluate.add_argument("--markdown", metavar="PATH", help="also write it as Markdown")

    sub.add_parser("tools", help="list available tools")
    return parser


def _run_evals(args: argparse.Namespace) -> int:
    """Exit 0 when every case passes, 1 on a regression, 2 when the suite cannot run."""
    from .evals import load_suite, run_suite

    try:
        scorecard = run_suite(
            load_suite(args.cases),
            Fixture.load(args.fixture),
            PolicyConfig.from_yaml(args.policy),
        )
        for path, text in ((args.json, scorecard.to_json), (args.markdown, scorecard.to_markdown)):
            if path:
                Path(path).write_text(text(), encoding="utf-8")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"kube-triage-mcp: eval could not run: {exc}", file=sys.stderr)
        return 2
    print(scorecard.to_markdown(), end="")
    return 1 if scorecard.failed else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "tools":
        for name in TOOLS:
            print(name)
        return 0

    if args.command == "eval":
        return _run_evals(args)

    try:
        tools = load_runtime(
            fixture=args.fixture,
            policy=args.policy,
            config=args.config,
            audit_log=args.audit_log,
        )
    except ConfigError as exc:
        print(f"kube-triage-mcp: {exc}", file=sys.stderr)
        return 2

    if args.command == "call":
        try:
            arguments = json.loads(args.args)
        except json.JSONDecodeError as exc:
            print(f"kube-triage-mcp: --args is not valid JSON: {exc}", file=sys.stderr)
            return 2
        result = tools.call(args.tool, arguments)
        print(json.dumps(result.to_payload(), indent=2, sort_keys=True))
        return 0 if result.ok else 1

    # stdout carries the MCP protocol; logs go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    from .server import build_server

    build_server(tools).run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
