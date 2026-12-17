# jw-mcp-ops-toolkit

Production-ready Model Context Protocol (MCP) stdio server toolkit for internal enterprise operations: structured document parsing, config secret auditing, log triage, and signed alert payload generation.

[![CI](https://github.com/jerrywongace/jw-mcp-ops-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/jerrywongace/jw-mcp-ops-toolkit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

---

## Architecture

```mermaid
sequenceDiagram
    participant Client as MCP Client (Claude / Cursor / Antigravity)
    participant Server as jw-mcp-ops-toolkit (stdio JSON-RPC 2.0)
    participant Tools as Ops Tool Handlers

    Client->>Server: initialize (protocolVersion 2024-11-05)
    Server-->>Client: capabilities + serverInfo
    Client->>Server: tools/list
    Server-->>Client: 4 typed JSON Schema tool specs
    Client->>Server: tools/call (triage_error_logs / validate_config_schema)
    Server->>Tools: Execute deterministic tool logic
    Tools-->>Server: Structured JSON result
    Server-->>Client: MCP content block
```

## Included Tools

| Tool Name | Purpose |
| :--- | :--- |
| `parse_markdown_tables` | Extracts Markdown tables from SOPs or PRDs into structured JSON objects. |
| `triage_error_logs` | Aggregates log severity counts, top failing services, and grouped error samples. |
| `validate_config_schema` | Checks JSON configurations for missing keys and hardcoded API secret patterns. |
| `build_alert_payload` | Generates standardized `jw.ops.alert.v1` webhook payloads with optional HMAC-SHA256 signatures. |

## Quick Start

Start the stdio server:

```bash
python -m src.mcp_server
```

Example client configuration (`configs/claude_desktop_config.example.json`):

```json
{
  "mcpServers": {
    "jw-ops-toolkit": {
      "command": "python",
      "args": ["-m", "src.mcp_server"],
      "cwd": "/path/to/jw-mcp-ops-toolkit"
    }
  }
}
```

Run unit tests:

```bash
python -m unittest discover -s tests -v
```

## License

MIT © 2026 Jerry Wong
