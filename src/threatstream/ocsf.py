"""Source-aware transformations and focused validation for OCSF 1.10.0.

The checked-in contract is a deliberately small snapshot for the three event
classes this project currently emits. It is not the complete OCSF schema.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONTRACT_PATH = Path(__file__).with_name("ocsf_1_10_0_contract.json")
with CONTRACT_PATH.open(encoding="utf-8") as _contract_file:
    CONTRACT: dict[str, Any] = json.load(_contract_file)

OCSF_VERSION = CONTRACT["schema_version"]


class OcsfTransformError(ValueError):
    """Raised when a source record cannot be transformed without guessing."""


def _nested(record: dict[str, Any], path: str) -> Any:
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _string(record: dict[str, Any], path: str) -> str | None:
    value = _nested(record, path)
    return value if isinstance(value, str) and value.strip() else None


def _required_string(record: dict[str, Any], path: str) -> str:
    value = _string(record, path)
    if value is None:
        raise OcsfTransformError(f"Required source value '{path}' is missing or empty")
    return value


def _epoch_milliseconds(value: Any, path: str) -> int:
    if isinstance(value, str):
        try:
            numeric = int(value)
        except ValueError:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as error:
                raise OcsfTransformError(f"Invalid timestamp at '{path}': {value!r}") from error
            if parsed.tzinfo is None:
                raise OcsfTransformError(
                    f"Timestamp at '{path}' must include a timezone"
                )
            utc_time = parsed.astimezone(timezone.utc)
            elapsed = utc_time - datetime(1970, 1, 1, tzinfo=timezone.utc)
            return (
                elapsed.days * 86_400_000
                + elapsed.seconds * 1000
                + elapsed.microseconds // 1000
            )
    elif isinstance(value, int) and not isinstance(value, bool):
        numeric = value
    elif isinstance(value, float) and value.is_integer():
        numeric = int(value)
    else:
        raise OcsfTransformError(f"Invalid timestamp at '{path}': {value!r}")

    # CloudTrail's eventTime is ISO text; VPC Flow's start/end values are seconds.
    if numeric < 0:
        raise OcsfTransformError(f"Timestamp at '{path}' must not be negative")
    return numeric * 1000


def _integer(value: Any, path: str, *, allow_dash: bool = False) -> int | None:
    if allow_dash and value == "-":
        return None
    if isinstance(value, bool) or (
        isinstance(value, float) and not value.is_integer()
    ):
        raise OcsfTransformError(f"Invalid integer at '{path}': {value!r}")
    try:
        number = int(value)
    except (TypeError, ValueError) as error:
        raise OcsfTransformError(f"Invalid integer at '{path}': {value!r}") from error
    return number


def _cloudtrail_user(record: dict[str, Any]) -> dict[str, str]:
    identity = record.get("userIdentity")
    if not isinstance(identity, dict):
        return {}
    user: dict[str, str] = {}
    name = identity.get("userName")
    uid = identity.get("arn") or identity.get("principalId")
    if isinstance(name, str) and name.strip():
        user["name"] = name
    if isinstance(uid, str) and uid.strip():
        user["uid"] = uid
    return user


def _api_activity_id(operation: str) -> int:
    """Map common CloudTrail API verb prefixes to OCSF API Activity IDs."""
    if operation.startswith("List"):
        return 5
    if operation.startswith(("Get", "Describe", "Lookup", "Search")):
        return 2
    if operation.startswith(("Create", "Run", "Start", "Put")):
        return 1 if operation.startswith(("Create", "Run", "Start")) else 3
    if operation.startswith(("Update", "Modify", "Set", "Tag", "Untag")):
        return 3
    if operation.startswith(("Delete", "Terminate", "Stop")):
        return 4
    return 0


def _base_event(class_name: str, activity_id: int, time_ms: int, product_name: str) -> dict[str, Any]:
    class_spec = CONTRACT["classes"][class_name]
    class_uid = class_spec["class_uid"]
    return {
        "activity_id": activity_id,
        "category_uid": class_spec["category_uid"],
        "class_uid": class_uid,
        "metadata": {
            "product": {"name": product_name},
            "version": OCSF_VERSION,
        },
        "severity_id": 1,
        "time": time_ms,
        "type_uid": class_uid * 100 + activity_id,
    }


def _transform_cloudtrail(record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    event_name = _required_string(record, "eventName")
    event_source = _required_string(record, "eventSource")
    event_time = _epoch_milliseconds(record.get("eventTime"), "eventTime")
    user = _cloudtrail_user(record)

    if event_name == "ConsoleLogin":
        event = _base_event("authentication", 1, event_time, "AWS CloudTrail")
        event["user"] = user
        event["service"] = {"name": event_source}
        response = _nested(record, "responseElements.ConsoleLogin")
        error_code = record.get("errorCode")
        if response == "Success" and not error_code:
            event["status_id"] = 1
            event["status"] = "Success"
        elif response == "Failure" or error_code:
            event["status_id"] = 2
            event["status"] = "Failure"
        else:
            event["status_id"] = 0
            event["status"] = "Unknown"
        if isinstance(error_code, str) and error_code:
            event["status_detail"] = error_code
        return "authentication", event

    event_type = record.get("eventType")
    if event_type is not None and event_type != "AwsApiCall":
        raise OcsfTransformError(
            f"CloudTrail eventType {event_type!r} is outside this API Activity mapping slice"
        )

    event = _base_event(
        "api_activity", _api_activity_id(event_name), event_time, "AWS CloudTrail"
    )
    event["api"] = {"operation": event_name}
    if isinstance(record.get("eventVersion"), str):
        event["api"]["version"] = record["eventVersion"]
    event["actor"] = {"user": user}
    source_ip = record.get("sourceIPAddress")
    if isinstance(source_ip, str) and source_ip.strip():
        event["src_endpoint"] = {"ip": source_ip}
    return "api_activity", event


def _transform_vpc_flow(record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    start_seconds = _integer(record.get("start"), "start")
    end_seconds = _integer(record.get("end"), "end")
    if start_seconds is None or end_seconds is None:
        raise OcsfTransformError("VPC Flow start and end times are required")
    if end_seconds < start_seconds:
        raise OcsfTransformError("VPC Flow end time precedes start time")

    activity_id = 6  # Network Activity: Traffic
    event = _base_event(
        "network_activity", activity_id, start_seconds * 1000, "AWS VPC Flow Logs"
    )
    src_ip = _required_string(record, "srcaddr")
    dst_ip = _required_string(record, "dstaddr")
    src_port = _integer(record.get("srcport"), "srcport", allow_dash=True)
    dst_port = _integer(record.get("dstport"), "dstport", allow_dash=True)
    protocol = _integer(record.get("protocol"), "protocol")
    byte_count = _integer(record.get("bytes"), "bytes")
    packet_count = _integer(record.get("packets"), "packets")
    action = _required_string(record, "action")
    if action not in ("ACCEPT", "REJECT"):
        raise OcsfTransformError(f"Unsupported VPC Flow action: {action!r}")

    src_endpoint: dict[str, Any] = {"ip": src_ip}
    dst_endpoint: dict[str, Any] = {"ip": dst_ip}
    if src_port is not None:
        src_endpoint["port"] = src_port
    if dst_port is not None:
        dst_endpoint["port"] = dst_port

    event["src_endpoint"] = src_endpoint
    event["dst_endpoint"] = dst_endpoint
    event["traffic"] = {"bytes": byte_count, "packets": packet_count}
    # Direction is deliberately Unknown: a flow record alone does not establish
    # which endpoint initiated the conversation.
    event["connection_info"] = {"direction_id": 0, "protocol_num": protocol}
    event["start_time"] = start_seconds * 1000
    event["end_time"] = end_seconds * 1000
    event["action_id"] = 1 if action == "ACCEPT" else 2
    event["action"] = "Allowed" if action == "ACCEPT" else "Denied"
    return "network_activity", event


def transform_record(source: str, record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Transform one supported source record to one OCSF 1.10.0 event."""
    if not isinstance(record, dict):
        raise OcsfTransformError("Source record must be an object")
    if source == "cloudtrail":
        return _transform_cloudtrail(record)
    if source == "vpc_flow":
        return _transform_vpc_flow(record)
    raise OcsfTransformError(f"Unsupported source: {source}")


def _constraint_errors(
    value: dict[str, Any], constraints: dict[str, Any] | None, path: str
) -> list[str]:
    if not constraints:
        return []
    errors: list[str] = []
    at_least_one = constraints.get("at_least_one", [])
    if at_least_one and not any(key in value and value[key] is not None for key in at_least_one):
        errors.append(f"{path} must contain at least one of: {', '.join(at_least_one)}")
    return errors


def _validate_object(name: str, value: Any, path: str) -> list[str]:
    spec = CONTRACT["objects"][name]
    if not isinstance(value, dict):
        return [f"{path} must be an object"]
    errors: list[str] = []
    for required in spec.get("required", []):
        if required not in value or value[required] is None:
            errors.append(f"{path}.{required} is required")

    properties = spec.get("properties", {})
    for field, item in value.items():
        if field not in properties:
            continue  # Unknown attributes are left to the full OCSF schema validator.
        kind = properties[field]
        item_path = f"{path}.{field}"
        if kind in CONTRACT["objects"]:
            errors.extend(_validate_object(kind, item, item_path))
        elif kind == "string":
            if not isinstance(item, str):
                errors.append(f"{item_path} must be a string")
        elif kind == "ip":
            if not isinstance(item, str):
                errors.append(f"{item_path} must be an IP address string")
            else:
                try:
                    ipaddress.ip_address(item)
                except ValueError:
                    errors.append(f"{item_path} must be a valid IPv4 or IPv6 address")
        elif kind == "port":
            if not isinstance(item, int) or isinstance(item, bool) or not 0 <= item <= 65535:
                errors.append(f"{item_path} must be an integer from 0 through 65535")
        elif kind == "nonnegative_integer":
            if not isinstance(item, int) or isinstance(item, bool) or item < 0:
                errors.append(f"{item_path} must be a nonnegative integer")
        elif kind == "network_direction_id":
            if item not in CONTRACT["enums"]["network_direction_id"]:
                errors.append(f"{item_path} is not a valid OCSF Network Direction ID")

    errors.extend(_constraint_errors(value, spec.get("constraints"), path))
    return errors


def validate_event(event: Any, class_name: str) -> list[str]:
    """Validate supported OCSF 1.10.0 requirements, enums, and constraints.

    This is intentionally a focused local contract check, not a substitute for
    validating arbitrary OCSF events against the complete compiled schema.
    """
    if class_name not in CONTRACT["classes"]:
        return [f"Unsupported OCSF class: {class_name}"]
    if not isinstance(event, dict):
        return ["event must be a JSON object"]

    class_spec = CONTRACT["classes"][class_name]
    errors: list[str] = []
    required_fields = list(dict.fromkeys(CONTRACT["base_required"] + class_spec["required"]))
    for field in required_fields:
        if field not in event or event[field] is None:
            errors.append(f"{field} is required for OCSF {class_name}")

    expected_ids = {
        "class_uid": class_spec["class_uid"],
        "category_uid": class_spec["category_uid"],
    }
    for field, expected in expected_ids.items():
        if field in event and event[field] != expected:
            errors.append(f"{field} must be {expected} for OCSF {class_name}")

    for field in ("class_uid", "category_uid", "activity_id", "severity_id", "type_uid"):
        if field in event and (not isinstance(event[field], int) or isinstance(event[field], bool)):
            errors.append(f"{field} must be an integer")
    if "severity_id" in event and event["severity_id"] not in CONTRACT["enums"]["severity_id"]:
        errors.append("severity_id is not a valid OCSF Severity ID")
    if "activity_id" in event and event["activity_id"] not in class_spec["activity_ids"]:
        errors.append(f"activity_id is not valid for OCSF {class_name}")
    if "type_uid" in event and "class_uid" in event and "activity_id" in event:
        if event["type_uid"] != event["class_uid"] * 100 + event["activity_id"]:
            errors.append("type_uid must equal class_uid * 100 + activity_id")

    if "time" in event and (
        not isinstance(event["time"], int) or isinstance(event["time"], bool) or event["time"] < 0
    ):
        errors.append("time must be a nonnegative UTC epoch timestamp in milliseconds")
    if "metadata" in event:
        errors.extend(_validate_object("metadata", event["metadata"], "metadata"))
        if isinstance(event["metadata"], dict):
            if event["metadata"].get("version") != OCSF_VERSION:
                errors.append(f"metadata.version must be {OCSF_VERSION!r}")

    object_fields = {
        "actor": "actor",
        "user": "user",
        "api": "api",
        "src_endpoint": "network_endpoint",
        "dst_endpoint": "network_endpoint",
        "service": "service",
        "traffic": "network_traffic",
        "connection_info": "network_connection_info",
    }
    for field, object_name in object_fields.items():
        if field in event:
            errors.extend(_validate_object(object_name, event[field], field))

    for field, enum_name, caption in (
        ("status_id", "status_id", "Status"),
        ("action_id", "action_id", "Action"),
    ):
        if field in event:
            if not isinstance(event[field], int) or isinstance(event[field], bool):
                errors.append(f"{field} must be an integer")
            elif event[field] not in CONTRACT["enums"][enum_name]:
                errors.append(f"{field} is not a valid OCSF {caption} ID")
    if class_spec.get("constraints"):
        errors.extend(_constraint_errors(event, class_spec["constraints"], class_name))
    return errors
