"""Core operational tools exposed via the MCP server."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections import Counter
from typing import Any


LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>INFO|WARN|WARNING|ERROR|CRITICAL)\s+"
    r"(?P<service>[a-zA-Z0-9._-]+)\s*[:\-]\s*(?P<msg>.+)$"
)


def parse_markdown_tables(markdown: str) -> list[dict[str, Any]]:
    """Extract Markdown tables into a list of structured row-dict objects."""
    lines = [line.rstrip() for line in markdown.splitlines()]
    tables: list[dict[str, Any]] = []
    idx = 0

    while idx < len(lines):
        line = lines[idx].strip()
        if line.startswith("|") and idx + 1 < len(lines):
            sep = lines[idx + 1].strip()
            if sep.startswith("|") and set(sep.replace("|", "").replace(":", "").replace("-", "").strip()) == set():
                headers = [cell.strip() for cell in line.strip("|").split("|")]
                rows: list[dict[str, str]] = []
                idx += 2
                while idx < len(lines) and lines[idx].strip().startswith("|"):
                    cells = [cell.strip() for cell in lines[idx].strip().strip("|").split("|")]
                    if len(cells) == len(headers):
                        rows.append(dict(zip(headers, cells)))
                    idx += 1
                tables.append({"headers": headers, "rows": rows})
                continue
        idx += 1

    return tables


def triage_error_logs(log_text: str, max_samples: int = 5) -> dict[str, Any]:
    """Summarize log levels, top failing services, and grouped error signatures."""
    level_counts: Counter[str] = Counter()
    service_errors: Counter[str] = Counter()
    error_samples: list[dict[str, str]] = []

    for raw in log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = LOG_LINE_RE.match(line)
        if not match:
            continue
        level = match.group("level")
        if level == "WARNING":
            level = "WARN"
        level_counts[level] += 1
        if level in ("ERROR", "CRITICAL"):
            service = match.group("service")
            service_errors[service] += 1
            if len(error_samples) < max_samples:
                error_samples.append(
                    {
                        "timestamp": match.group("ts"),
                        "level": level,
                        "service": service,
                        "message": match.group("msg"),
                    }
                )

    return {
        "levels": dict(level_counts),
        "failing_services": dict(service_errors.most_common()),
        "error_samples": error_samples,
    }


def validate_config_schema(config_json: str, required_keys: list[str]) -> dict[str, Any]:
    """Validate a JSON config payload against required keys and check for raw secret patterns."""
    try:
        parsed = json.loads(config_json)
    except json.JSONDecodeError as exc:
        return {"valid": False, "error": f"invalid_json: {exc.msg}", "missing_keys": required_keys, "warnings": []}

    if not isinstance(parsed, dict):
        return {"valid": False, "error": "root_must_be_object", "missing_keys": required_keys, "warnings": []}

    missing = [k for k in required_keys if k not in parsed or parsed[k] in (None, "")]
    warnings: list[str] = []
    serialized = json.dumps(parsed)
    if re.search(r"sk-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}", serialized):
        warnings.append("possible_hardcoded_secret_detected")

    return {
        "valid": len(missing) == 0 and len(warnings) == 0,
        "missing_keys": missing,
        "warnings": warnings,
    }


def build_alert_payload(
    title: str,
    severity: str,
    summary: str,
    signing_secret: str = "",
    timestamp: str = "1700000000",
) -> dict[str, Any]:
    """Build a standardized webhook alert payload with optional HMAC-SHA256 signature."""
    sev = severity.upper()
    if sev not in {"INFO", "WARN", "CRITICAL"}:
        raise ValueError(f"Unsupported severity: {severity}")

    payload: dict[str, Any] = {
        "schema": "jw.ops.alert.v1",
        "severity": sev,
        "title": title.strip(),
        "summary": summary.strip(),
        "timestamp": timestamp,
    }
    if signing_secret:
        string_to_sign = f"{timestamp}\n{signing_secret}"
        digest = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).hexdigest()
        payload["signature"] = digest
    return payload
