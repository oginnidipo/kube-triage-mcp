"""MCP server exposing the triage tools over stdio."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from . import __version__
from .tools import TOOL_DESCRIPTIONS, TOOLS, TriageTools

SERVER_NAME = "kube-triage-mcp"

INSTRUCTIONS = (
    "Read-only Kubernetes and Prometheus triage tools. Every call is checked against a "
    "server-side policy before it reaches the cluster. A refused call returns ok=false with "
    "a violation naming the rule; do not retry it with different phrasing, report the refusal."
)

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)


def build_server(tools: TriageTools) -> MCPServer:
    server = MCPServer(
        name=SERVER_NAME,
        version=__version__,
        instructions=INSTRUCTIONS,
    )

    def register(name: str) -> None:
        model = TOOLS[name][0]

        async def handler(**kwargs: Any) -> CallToolResult:
            result = tools.call(name, kwargs)
            payload = result.to_payload()
            return CallToolResult(
                content=[TextContent(type="text", text=_dumps(payload))],
                structuredContent=payload,
                isError=not result.ok,
            )

        # Give the SDK a typed signature so tools/list carries the Pydantic input schema.
        handler.__name__ = name
        handler.__doc__ = TOOL_DESCRIPTIONS[name]
        handler.__signature__ = _signature_for(model)  # type: ignore[attr-defined]
        handler.__annotations__ = {
            **{field: info.annotation for field, info in model.model_fields.items()},
            "return": CallToolResult,
        }
        server.add_tool(
            handler,
            name=name,
            description=TOOL_DESCRIPTIONS[name],
            annotations=READ_ONLY,
            structured_output=False,
        )

    for name in TOOLS:
        register(name)
    return server


def _signature_for(model: type) -> Any:
    import inspect

    params = []
    for field, info in model.model_fields.items():  # type: ignore[attr-defined]
        default = (
            inspect.Parameter.empty
            if info.is_required()
            else info.get_default(call_default_factory=True)
        )
        params.append(
            inspect.Parameter(
                field,
                inspect.Parameter.KEYWORD_ONLY,
                default=default,
                annotation=info.annotation,
            )
        )
    return inspect.Signature(params, return_annotation=CallToolResult)


def _dumps(payload: dict[str, Any]) -> str:
    import json

    return json.dumps(payload, indent=2, sort_keys=True)
