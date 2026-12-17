import json
import unittest

from src.mcp_server import handle_rpc_request
from src.tools import build_alert_payload, parse_markdown_tables, triage_error_logs, validate_config_schema


class TestMcpOpsToolkit(unittest.TestCase):
    def test_initialize_and_list_tools(self) -> None:
        init_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "jw-mcp-ops-toolkit")

        list_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("triage_error_logs", names)
        self.assertIn("parse_markdown_tables", names)

    def test_parse_markdown_tables(self) -> None:
        md = "| Service | Owner |\n| :--- | :--- |\n| api-gw | ops |\n| rag-worker | ai |\n"
        tables = parse_markdown_tables(md)
        self.assertEqual(len(tables), 1)
        self.assertEqual(tables[0]["rows"][1]["Service"], "rag-worker")

    def test_triage_error_logs(self) -> None:
        logs = (
            "2026-12-16T10:00:01Z INFO auth-api: token refreshed\n"
            "2026-12-16T10:00:05Z ERROR billing-worker: timeout calling ERP\n"
            "2026-12-16T10:00:08Z CRITICAL billing-worker: retry budget exhausted\n"
        )
        res = triage_error_logs(logs)
        self.assertEqual(res["failing_services"]["billing-worker"], 2)
        self.assertEqual(len(res["error_samples"]), 2)

    def test_validate_config_schema_blocks_secrets(self) -> None:
        bad = json.dumps({"env": "prod", "api_key": "sk-1234567890abcdef1234"})
        res = validate_config_schema(bad, ["env", "api_key"])
        self.assertFalse(res["valid"])
        self.assertIn("possible_hardcoded_secret_detected", res["warnings"])

    def test_mcp_tool_call_alert_payload(self) -> None:
        resp = handle_rpc_request(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "build_alert_payload",
                    "arguments": {"title": "Queue Lag", "severity": "WARN", "summary": "Depth > 500"},
                },
            }
        )
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["schema"], "jw.ops.alert.v1")
        _ = build_alert_payload("ok", "INFO", "ping", signing_secret="demo")


if __name__ == "__main__":
    unittest.main()
