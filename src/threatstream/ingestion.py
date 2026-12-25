"""Read CloudTrail JSON and default-format VPC Flow Log records.

This module performs source detection and parsing only. It does not map records
to OCSF or claim that source records are schema-valid OCSF events.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

VPC_FLOW_DEFAULT_FIELDS = (
    "version",
    "account_id",
    "interface_id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log_status",
)

VPC_ACTIONS = {"ACCEPT", "REJECT"}
VPC_LOG_STATUSES = {"OK", "NODATA", "SKIPDATA"}


class VpcFlowParseError(ValueError):
    """Raised when one VPC Flow line cannot be parsed as default format."""


def _is_cloudtrail_json(payload: Any) -> bool:
    """Return True for common CloudTrail JSON event or Records structures."""
    if isinstance(payload, dict):
        records = payload.get("Records")
        if isinstance(records, list):
            return not records or all(isinstance(item, dict) for item in records)
        return "eventSource" in payload and "eventName" in payload

    if isinstance(payload, list):
        return bool(payload) and all(
            isinstance(item, dict)
            and "eventSource" in item
            and "eventName" in item
            for item in payload
        )

    return False


def _is_vpc_flow_line(line: str) -> bool:
    """Check the shape of one AWS default-format VPC Flow Log line."""
    fields = line.split()
    if len(fields) != len(VPC_FLOW_DEFAULT_FIELDS):
        return False

    try:
        version = int(fields[0])
    except ValueError:
        return False

    return (
        version >= 2
        and fields[12] in VPC_ACTIONS
        and fields[13] in VPC_LOG_STATUSES
    )


def detect_source(text: str) -> str:
    """Detect CloudTrail JSON or default-format VPC Flow Log text."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Input file is empty")

    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        payload = None

    if payload is not None and _is_cloudtrail_json(payload):
        return "cloudtrail"

    non_empty_lines = [line for line in text.splitlines() if line.strip()]
    if non_empty_lines and any(_is_vpc_flow_line(line) for line in non_empty_lines):
        # Mixed valid/malformed VPC files are still identifiable; individual
        # malformed rows are handled by the tolerant streaming parser.
        return "vpc_flow"

    raise ValueError(
        "Could not identify input. Expected CloudTrail JSON with event records "
        "or AWS default-format VPC Flow Log lines."
    )


def detect_source_file(path: Path) -> str:
    """Detect source without loading a large VPC Flow file into memory.

    CloudTrail's supported JSON document is loaded as one JSON value. For text
    logs, the file is scanned line-by-line until a recognizable default-format
    VPC row is found. Explicit ``--source vpc_flow`` remains available when a
    file contains no recognizable valid row at all.
    """
    source_path = path.expanduser().resolve()
    if not source_path.is_file():
        raise ValueError(f"Input file does not exist: {source_path}")
    with source_path.open("r", encoding="utf-8") as input_file:
        for line in input_file:
            stripped = line.lstrip()
            if not stripped:
                continue
            if stripped[0] in "[{":
                text = source_path.read_text(encoding="utf-8")
                return detect_source(text)
            break

    with source_path.open("r", encoding="utf-8") as input_file:
        for line in input_file:
            if line.strip() and _is_vpc_flow_line(line):
                return "vpc_flow"
    raise ValueError(
        "Could not identify input. Expected CloudTrail JSON with event records "
        "or AWS default-format VPC Flow Log lines. Pass --source vpc_flow "
        "to process an all-malformed VPC file with per-line errors."
    )


def parse_vpc_flow_line(line: str, *, line_number: int | None = None) -> dict[str, Any]:
    """Parse one VPC Flow line; caller decides how to retain parse failures."""
    values = line.split()
    label = f"VPC Flow Log line {line_number}" if line_number is not None else "VPC Flow Log line"
    if len(values) != len(VPC_FLOW_DEFAULT_FIELDS):
        raise VpcFlowParseError(
            f"{label} has {len(values)} fields; expected {len(VPC_FLOW_DEFAULT_FIELDS)} default-format fields"
        )
    return dict(zip(VPC_FLOW_DEFAULT_FIELDS, values))


def parse_records(text: str, source: str) -> list[dict[str, Any]]:
    """Parse source records while preserving source field names and values.

    This compatibility API is list-returning. Scale-sensitive VPC OCSF processing
    should use ``parse_vpc_flow_line`` and iterate the file instead.
    """
    if source == "cloudtrail":
        payload = json.loads(text)
        if isinstance(payload, dict) and isinstance(payload.get("Records"), list):
            records = payload["Records"]
        elif isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict) and "eventSource" in payload:
            records = [payload]
        else:
            raise ValueError("CloudTrail JSON must contain Records or an event object")

        if not all(isinstance(record, dict) for record in records):
            raise ValueError("Every CloudTrail record must be a JSON object")
        return records

    if source == "vpc_flow":
        records: list[dict[str, Any]] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            records.append(parse_vpc_flow_line(line, line_number=line_number))
        return records

    raise ValueError(f"Unsupported source: {source}")
