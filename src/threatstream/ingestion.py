"""Read small CloudTrail JSON and default-format VPC Flow Log batches.

This module performs ingestion and format detection only. It does not map
records to OCSF or claim that source records are schema-valid OCSF events.
"""

from __future__ import annotations

import json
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
    if non_empty_lines and all(_is_vpc_flow_line(line) for line in non_empty_lines):
        return "vpc_flow"

    raise ValueError(
        "Could not identify input. Expected CloudTrail JSON with event records "
        "or AWS default-format VPC Flow Log lines."
    )


def parse_records(text: str, source: str) -> list[dict[str, Any]]:
    """Parse source records while preserving source field names and values."""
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
            values = line.split()
            if len(values) != len(VPC_FLOW_DEFAULT_FIELDS):
                raise ValueError(
                    f"VPC Flow Log line {line_number} has {len(values)} fields; "
                    f"expected {len(VPC_FLOW_DEFAULT_FIELDS)} default-format fields"
                )
            records.append(dict(zip(VPC_FLOW_DEFAULT_FIELDS, values)))
        return records

    raise ValueError(f"Unsupported source: {source}")
