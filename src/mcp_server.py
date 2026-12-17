"""Minimal JSON-RPC 2.0 stdio Model Context Protocol (MCP) server."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable

from src.tools import (
    build_alert_payload,
    parse_markdown_tables,
    triage_error_logs,
    validate_config_schema,
)


PROTOCOL_VERSION = "2024-11-05"

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "parse_markdown_tables",
        "description": "Extract Markdown tables into structured JSON rows.",
        "inputSchema": {
            "type": "object",
            "properties": {"markdown": {"type": "string"}},
            "required": ["markdown"],
        },
    },
    {
        "name": "triage_error_logs",
        "description": "Group log lines by level and failing service with sample error extraction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_text": {"type": "string"},
                "max_samples": {"type": "integer", "default": 5},
            },
            "required": ["log_text"],
        },
    },
    {
        "name": "validate_config_schema",
        "description": "Verify JSON config required keys and scan for hardcoded credentials.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_json": {"type": "string"},
                "required_keys": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["config_json", "required_keys"],
        },
    },
    {
        "name": "build_alert_payload",
        "description": "Build a signed JSON ops alert payload for downstream webhook dispatch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "severity": {"type": "string", "enum": ["INFO", "WARN", "CRITICAL"]},
                "summary": {"type": "string"},
                "signing_secret": {"type": "string"},
            },
            "required": ["title", "severity", "summary"],
        },
    },
]

TOOL_HANDLERS: dict[str, Callable[..., Any]] = {
    "parse_markdown_tables": parse_markdown_tables,
    "triage_error_logs": triage_error_logs,
    "validate_config_schema": validate_config_schema,
    "build_alert_payload": build_alert_payload,
}


def handle_rpc_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "jw-mcp-ops-toolkit", "version": "1.0.0"},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": TOOL_SPECS},
        }

    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        handler = TOOL_HANDLERS.get(name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        try:
            result = handler(**arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": str(exc)}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Run line-delimited JSON-RPC loop over stdin/stdout."""
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req = json.loads(raw)
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
