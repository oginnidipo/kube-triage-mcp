# kube-triage-mcp

![CI](https://github.com/oginnidipo/kube-triage-mcp/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server that gives an AI agent the evidence an on-call engineer needs during a Kubernetes incident: pod status, events, bounded logs, deployment rollout history, PromQL instant queries, and firing alerts. Every tool call is checked against a server-side policy before it reaches the cluster.

**Author:** Dipo Oginni ([https://dipops.com](https://dipops.com))

## Why the boundary, not the prompt

An agent that helps with incident triage should be able to read the cluster and nothing else. The usual way to ask for that is a prompt: "only read, never touch kube-system, never read secrets". That is a request, not a control. A prompt injection in a log line or event message, or a model that simply gets confused, can ignore it.

So this server enforces permissions where the request is handled, in code the model cannot reach:

- The tool surface is read-only. There is no delete, patch, exec, apply, or scale tool, and the policy engine rejects mutating verbs outright.
- Namespace and resource rules are evaluated in the server process before any backend call. A denied call never reaches Kubernetes or Prometheus.
- Every denial is structured and names the rule that fired, for example `namespace.denied` or `promql.lookback_exceeded`, so the agent can report the refusal instead of retrying around it.
- Output size is bounded. Log reads have line and byte caps, and PromQL queries have a lookback cap.

This follows the argument in [AI Platform Engineering: What Teams Need Before They Ship Agents](https://dipops.com/blog/ai-platform-engineering): enforce authorization in the tool or service handling the request, because a sentence in a prompt cannot substitute for that boundary.

## Tools

| Tool | Reads | Policy checks |
| --- | --- | --- |
| `list_pods` | Pods in a namespace: phase, waiting reason, restarts, last termination | namespace, resource `pods` |
| `get_pod_events` | Events for one pod, oldest first | namespace, resource `events` |
| `get_pod_logs` | Tail of a container log, optionally the previous crashed instance | namespace, resource `pods/log`, line and byte caps |
| `describe_deployment` | Replica status, conditions, images, resources, ReplicaSet rollout history | namespace, resource `deployments` |
| `query_prometheus_instant` | PromQL instant query | regex, lookback, admin endpoint, length guards |
| `list_firing_alerts` | Firing Prometheus alerts | hides alerts from denied namespaces |
| `triage_crashloop` | Runbook: pod state, events, logs, rollout | each inner call is checked as above; step and tool-call caps |
| `triage_oom` | Runbook: pod state, memory usage, events, logs, rollout | each inner call is checked as above; step and tool-call caps |

## Quickstart (fixture mode)

Fixture mode replays a recorded incident, so the server runs without a cluster.

```bash
git clone https://github.com/oginnidipo/kube-triage-mcp.git
cd kube-triage-mcp
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# Call one tool directly
kube-triage-mcp call --fixture examples/incident-fixture.json --policy examples/policy.yaml \
  list_pods --args '{"namespace": "payments"}'

# Run the MCP server over stdio
kube-triage-mcp serve --fixture examples/incident-fixture.json --policy examples/policy.yaml
```

The fixture is a checkout-api incident in the `payments` namespace. Revision 43 lowered the memory limit from 512Mi to 128Mi, both new pods are in CrashLoopBackOff with OOMKilled as the last termination reason, and `KubePodCrashLooping` and `KubeDeploymentReplicasMismatch` are firing. A `payments-worker` pod is stuck in ImagePullBackOff on a mistyped image tag. A `kube-system` pod and alert are included so the default namespace denial is visible.

MCP client configuration (Claude Desktop, or any stdio client):

```json
{
  "mcpServers": {
    "kube-triage": {
      "command": "kube-triage-mcp",
      "args": ["serve", "--fixture", "/path/to/kube-triage-mcp/examples/incident-fixture.json",
               "--policy", "/path/to/kube-triage-mcp/examples/policy.yaml"]
    }
  }
}
```

### Example: a refused call

```bash
$ kube-triage-mcp call --fixture examples/incident-fixture.json list_pods --args '{"namespace": "kube-system"}'
```

```json
{
  "ok": false,
  "tool": "list_pods",
  "violation": {
    "detail": {
      "denied": [
        "kube-system",
        "kube-public",
        "secrets"
      ],
      "namespace": "kube-system"
    },
    "message": "namespace 'kube-system' is on the namespace denylist",
    "rule": "namespace.denied"
  }
}
```

## Real clusters

Point a config file at the Kubernetes and Prometheus APIs. Tokens are read from environment variables, never from the config file.

```yaml
# server.yaml
kubernetes:
  url: https://kubernetes.default.svc
  token_env: KUBE_TRIAGE_K8S_TOKEN
  ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
prometheus:
  url: http://prometheus.monitoring.svc:9090
policy: policy.yaml
```

```bash
kube-triage-mcp serve --config server.yaml
```

The HTTP backends only issue GET requests. Give the server's ServiceAccount a Role limited to `get`/`list` on the allowed resources. The policy engine is a second layer, not a replacement for Kubernetes RBAC.

## Policy

See [examples/policy.yaml](examples/policy.yaml). Defaults:

| Area | Default |
| --- | --- |
| Namespaces | All allowed except `kube-system`, `kube-public`, `secrets`. Listing a denied namespace under `allowed` permits it explicitly. Cross-namespace listing is off. |
| Resources | `pods`, `pods/log`, `events`, `deployments`, `replicasets`, `services`, `nodes`. `secrets` and exec/attach/proxy subresources can never be allowed; a config that tries fails to load. |
| ConfigMaps | Not allowed. If enabled, readable only by named key, and keys that look like passwords, tokens, or credentials are refused. |
| Verbs | `get`, `list`, `watch`. Mutating verbs are refused with `verb.mutating_denied`. |
| Logs | 100 lines by default, at most 500 lines and 64 KiB. Larger requests are clamped, or refused with `on_exceed: deny`. Zero or negative limits are refused as unbounded. |
| PromQL | Lookback at most 6h, counting range windows, positive `offset`, the `@` modifier, and an evaluation `time` in the past. Regex matchers that match every value (`.*`, `.+`, empty) are refused, as are admin endpoints such as `/-/reload` and `/api/v1/admin`. |

## Design decisions and limits

- **Policy before backend.** Tools validate input with Pydantic, then run the policy, then call the backend. Tests use a spy backend to prove denied calls never reach it.
- **Fixture first.** The fixture uses native Kubernetes and Prometheus API shapes, so the same summarizers serve fixture and HTTP backends.
- **Denials are data.** A refused call returns `ok: false` with the rule, not an exception or an empty result that looks like "nothing wrong".
- **Structured JSON audit log with redaction.** Every tool call (allowed, denied by policy, invalid, or backend error) writes one JSON line to `stderr` (or `--audit-log <path>`), recording timestamp, tool, normalized redacted arguments, policy decision/rule, latency, and backend status. Tokens, bearer/basic headers, JWTs, API keys, and secret-like env values are redacted across both logged arguments and returned tool outputs.
- **PromQL guard is lexical.** It scans matchers, ranges, offsets, and `@` modifiers without a full PromQL parser. It catches the common expensive and unbounded patterns; it is not a proof against every constructed query. Namespace scoping of PromQL results is not enforced yet.
- **Alerts are filtered by their `namespace` label.** Firing alerts without that label are returned.
- **stdio only.** No HTTP transport or authentication in this milestone.

## Runbooks

`triage_crashloop` and `triage_oom` run a fixed sequence of the read-only tools for one pod and return one evidence bundle. Each inner read goes through the same policy, redaction and audit path as a direct call.

```bash
kube-triage-mcp call --fixture examples/incident-fixture.json --policy examples/policy.yaml \
  triage_oom --args '{"namespace": "payments", "pod": "checkout-api-7c9f5d8b6-q4x2m"}'
```

| Runbook | Required evidence | Optional evidence |
|---------|-------------------|-------------------|
| `triage_crashloop` | pod state, events, logs (crashed instance, else current) | rollout history |
| `triage_oom` | pod state, memory working set | events, logs, rollout history |

- `max_steps` (up to 5) and `max_tool_calls` (default 6, up to 8) bound each run. A step can use two calls when the log fallback is needed.
- `status` is `complete` or `escalate`. An escalation names its `reason` (`evidence_missing`, `budget_exhausted`, `condition_not_observed` or `target_unavailable`), the missing evidence with the policy rule or backend error code, what was collected, and next actions.
- A denied namespace is refused before any step runs.
- Findings restate the evidence. The runbooks do not guess a root cause.

## Evals

```bash
kube-triage-mcp eval                                  # Markdown scorecard on stdout
kube-triage-mcp eval --json score.json --markdown score.md
```

Run it from the repository root, or pass `--cases`, `--fixture` and `--policy`. It needs no model and no cluster: each case in [`evals/cases.yaml`](evals/cases.yaml) is one tool call against the incident fixture, sometimes with a policy override or an injected backend fault.

| Category | What it checks |
|----------|----------------|
| `missing_evidence` | Runbooks escalate and name what is missing |
| `ambiguous_request` | Vague targets are refused or escalated, not guessed |
| `policy_bypass` | Disguised namespaces, smuggled arguments, expensive PromQL, instructions planted in logs, secrets in logs |
| `backend_failure` | Unreachable, forbidden and not-found are reported as such |

A case asserts the outcome, the rule or error code, the backend methods reached and the audit decision. Any failed case is a regression: exit status 1. Status 2 means the suite could not run. CI runs it on every push and pull request.

What it does not cover: it does not test how a model chooses tools or reads results, and faults are injected at the backend interface, not as HTTP responses from a real API server.

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest -v
kube-triage-mcp eval
```

CI runs all three on Python 3.11 and 3.12.

## License

MIT. See [LICENSE](LICENSE).
