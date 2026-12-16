"""Deterministic fingerprints and batch-local routing for OCSF review JSONL."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from .ocsf import validate_event


@dataclass(frozen=True)
class DedupeSummary:
    """Counts written by one deduplication run."""

    accepted: int = 0
    duplicates: int = 0
    quarantined: int = 0


def event_fingerprint(event: dict[str, Any]) -> str:
    """Hash canonical event JSON so key ordering and whitespace do not matter."""
    canonical = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _write_jsonl(output: TextIO, record: dict[str, Any]) -> None:
    output.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")


def _quarantine_record(
    record: Any,
    *,
    input_name: str,
    line_number: int,
    reasons: list[str],
    raw_line: str | None = None,
) -> dict[str, Any]:
    if isinstance(record, dict):
        output = dict(record)
    else:
        output = {"input_record": record}
    output["dedupe_status"] = "quarantined"
    output["quarantine_reasons"] = reasons
    output["dedupe_input_file"] = input_name
    output["dedupe_input_line_number"] = line_number
    if raw_line is not None:
        output["raw_line"] = raw_line
    return output


def deduplicate_file(
    input_path: Path,
    accepted_path: Path,
    duplicates_path: Path,
    quarantine_path: Path,
    *,
    overwrite: bool = False,
) -> DedupeSummary:
    """Validate review rows, then write accepted, duplicate, and quarantine JSONL.

    Duplicate detection is batch-local to this input file. Each accepted event's
    fingerprint is SHA-256 over its canonical OCSF event object; run metadata in
    the surrounding review envelope does not affect the fingerprint.
    """
    source = input_path.expanduser().resolve()
    outputs = [
        accepted_path.expanduser().resolve(),
        duplicates_path.expanduser().resolve(),
        quarantine_path.expanduser().resolve(),
    ]
    if not source.is_file():
        raise ValueError(f"Input review file does not exist: {source}")
    if len(set(outputs)) != 3:
        raise ValueError("Accepted, duplicates, and quarantine paths must be different")
    if source in outputs:
        raise ValueError("Input and output paths must be different")
    if not overwrite:
        existing = [str(path) for path in outputs if path.exists()]
        if existing:
            raise ValueError(
                "Output already exists: " + ", ".join(existing) + ". Use --overwrite to replace it."
            )

    for path in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)

    seen: dict[str, dict[str, Any]] = {}
    accepted_count = 0
    duplicate_count = 0
    quarantined_count = 0

    with source.open("r", encoding="utf-8") as input_file, outputs[0].open(
        "w", encoding="utf-8", newline="\n"
    ) as accepted_file, outputs[1].open("w", encoding="utf-8", newline="\n") as duplicates_file, outputs[
        2
    ].open("w", encoding="utf-8", newline="\n") as quarantine_file:
        for line_number, raw_line in enumerate(input_file, start=1):
            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError as error:
                quarantined = _quarantine_record(
                    None,
                    input_name=source.name,
                    line_number=line_number,
                    reasons=[f"Invalid JSON on input line {line_number}: {error.msg}"],
                    raw_line=raw_line.rstrip("\r\n"),
                )
                _write_jsonl(quarantine_file, quarantined)
                quarantined_count += 1
                continue

            if not isinstance(record, dict):
                quarantined = _quarantine_record(
                    record,
                    input_name=source.name,
                    line_number=line_number,
                    reasons=["Review JSONL row must be a JSON object"],
                )
                _write_jsonl(quarantine_file, quarantined)
                quarantined_count += 1
                continue

            reasons: list[str] = []
            if record.get("status") != "valid":
                reasons.append(
                    f"Upstream status is {record.get('status')!r}; expected 'valid'"
                )
            class_name = record.get("class_name")
            event = record.get("event")
            if not isinstance(class_name, str):
                reasons.append("class_name is missing or is not a string")
            if not isinstance(event, dict):
                reasons.append("event is missing or is not an object")
            if not reasons:
                reasons.extend(validate_event(event, class_name))

            if reasons:
                _write_jsonl(
                    quarantine_file,
                    _quarantine_record(
                        record,
                        input_name=source.name,
                        line_number=line_number,
                        reasons=reasons,
                    ),
                )
                quarantined_count += 1
                continue

            try:
                fingerprint = event_fingerprint(event)
            except (TypeError, ValueError) as error:
                _write_jsonl(
                    quarantine_file,
                    _quarantine_record(
                        record,
                        input_name=source.name,
                        line_number=line_number,
                        reasons=[f"Could not fingerprint event: {error}"],
                    ),
                )
                quarantined_count += 1
                continue

            identity = {
                "input_file": source.name,
                "input_line_number": line_number,
                "source": record.get("source"),
                "source_file": record.get("source_file"),
                "record_number": record.get("record_number"),
                "run_id": record.get("run_id"),
            }
            if fingerprint in seen:
                duplicate = dict(record)
                duplicate["dedupe_status"] = "duplicate"
                duplicate["event_fingerprint"] = fingerprint
                duplicate["duplicate_of"] = seen[fingerprint]
                _write_jsonl(duplicates_file, duplicate)
                duplicate_count += 1
            else:
                accepted = dict(record)
                accepted["dedupe_status"] = "accepted"
                accepted["event_fingerprint"] = fingerprint
                _write_jsonl(accepted_file, accepted)
                seen[fingerprint] = identity
                accepted_count += 1

    return DedupeSummary(
        accepted=accepted_count,
        duplicates=duplicate_count,
        quarantined=quarantined_count,
    )
