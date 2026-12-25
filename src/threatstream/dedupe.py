"""Disk-backed fingerprints and batch-local routing for OCSF review JSONL."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import ExitStack, closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from .ocsf import validate_event


INDEX_BATCH_SIZE = 500  # stays below SQLite's historical 999 bind-parameter limit


@dataclass(frozen=True)
class DedupeSummary:
    """Counts written by one deduplication run."""

    accepted: int = 0
    duplicates: int = 0
    quarantined: int = 0


@dataclass(frozen=True)
class _PendingEvent:
    """One validated row held until the fixed-size SQLite batch is routed."""

    record: dict[str, Any]
    fingerprint: str
    identity: dict[str, Any]
    identity_json: str
    line_number: int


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


def _flush_index_batch(
    index: sqlite3.Connection,
    pending: list[_PendingEvent],
    accepted_file: TextIO,
    duplicates_file: TextIO,
) -> DedupeSummary:
    """Check a bounded group of rows against SQLite and route them in order."""
    if not pending:
        return DedupeSummary()

    first_in_batch: dict[str, _PendingEvent] = {}
    for row in pending:
        first_in_batch.setdefault(row.fingerprint, row)

    fingerprints = list(first_in_batch)
    placeholders = ", ".join("?" for _ in fingerprints)
    existing_rows = index.execute(
        "SELECT fingerprint, identity_json FROM seen_fingerprints "
        f"WHERE fingerprint IN ({placeholders})",
        tuple(fingerprints),
    ).fetchall()
    existing = {
        fingerprint: json.loads(identity_json)
        for fingerprint, identity_json in existing_rows
    }

    new_firsts = [
        (fingerprint, first_row.identity_json)
        for fingerprint, first_row in first_in_batch.items()
        if fingerprint not in existing
    ]
    if new_firsts:
        index.executemany(
            "INSERT INTO seen_fingerprints (fingerprint, identity_json) VALUES (?, ?)",
            new_firsts,
        )

    accepted_count = 0
    duplicate_count = 0
    for row in pending:
        original = existing.get(row.fingerprint)
        if original is None:
            first_row = first_in_batch[row.fingerprint]
            if row.line_number == first_row.line_number:
                accepted = dict(row.record)
                accepted["dedupe_status"] = "accepted"
                accepted["event_fingerprint"] = row.fingerprint
                _write_jsonl(accepted_file, accepted)
                accepted_count += 1
                continue
            original = first_row.identity

        duplicate = dict(row.record)
        duplicate["dedupe_status"] = "duplicate"
        duplicate["event_fingerprint"] = row.fingerprint
        duplicate["duplicate_of"] = original
        _write_jsonl(duplicates_file, duplicate)
        duplicate_count += 1

    pending.clear()
    return DedupeSummary(accepted_count, duplicate_count, 0)


def _route_review_rows(
    source: Path,
    index: sqlite3.Connection,
    accepted_file: TextIO,
    duplicates_file: TextIO,
    quarantine_file: TextIO,
) -> DedupeSummary:
    """Stream JSONL; hold no more than one fixed-size group of valid rows."""
    accepted_count = 0
    duplicate_count = 0
    quarantined_count = 0
    pending: list[_PendingEvent] = []

    with source.open("r", encoding="utf-8") as input_file:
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
            pending.append(
                _PendingEvent(
                    record=record,
                    fingerprint=fingerprint,
                    identity=identity,
                    identity_json=json.dumps(
                        identity,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ),
                    line_number=line_number,
                )
            )
            if len(pending) >= INDEX_BATCH_SIZE:
                routed = _flush_index_batch(
                    index, pending, accepted_file, duplicates_file
                )
                accepted_count += routed.accepted
                duplicate_count += routed.duplicates

    routed = _flush_index_batch(index, pending, accepted_file, duplicates_file)
    accepted_count += routed.accepted
    duplicate_count += routed.duplicates
    return DedupeSummary(accepted_count, duplicate_count, quarantined_count)


def _temporary_output(path: Path) -> tuple[int, Path]:
    descriptor, name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    return descriptor, Path(name)


def deduplicate_file(
    input_path: Path,
    accepted_path: Path,
    duplicates_path: Path,
    quarantine_path: Path,
    *,
    overwrite: bool = False,
    temp_dir: Path | None = None,
) -> DedupeSummary:
    """Validate review rows and route them using a temporary SQLite index.

    Fingerprints are batch-local to this input file. SQLite stores each unique
    fingerprint and its first-record identity on disk, so memory use does not
    grow with the number of unique events. Pending validated rows are grouped
    into fixed-size batches to reduce SQLite round trips. The scratch index is
    deleted after the run. By default it is created beside the accepted output;
    ``temp_dir`` can point it to another disk with sufficient free space.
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
    index_parent = temp_dir.expanduser().resolve() if temp_dir is not None else outputs[0].parent
    index_parent.mkdir(parents=True, exist_ok=True)

    staged_outputs: list[Path] = []
    open_descriptors: list[int] = []
    summary = DedupeSummary()
    try:
        for output_path in outputs:
            descriptor, temporary_path = _temporary_output(output_path)
            open_descriptors.append(descriptor)
            staged_outputs.append(temporary_path)

        with ExitStack() as stack:
            staged_handles: list[TextIO] = []
            for index, descriptor in enumerate(open_descriptors):
                handle = stack.enter_context(
                    os.fdopen(descriptor, "w", encoding="utf-8", newline="\n")
                )
                open_descriptors[index] = -1
                staged_handles.append(handle)
            accepted_file, duplicates_file, quarantine_file = staged_handles

            try:
                with tempfile.TemporaryDirectory(
                    prefix=".threatstream-dedupe-", dir=index_parent
                ) as scratch_directory:
                    index_path = Path(scratch_directory) / "fingerprints.sqlite3"
                    with closing(sqlite3.connect(index_path)) as index:
                        # Bound SQLite's page cache and avoid memory-mapped reads;
                        # the fingerprint table itself remains disk-backed.
                        index.execute("PRAGMA journal_mode=OFF")
                        index.execute("PRAGMA synchronous=OFF")
                        index.execute("PRAGMA temp_store=FILE")
                        index.execute("PRAGMA cache_size=-32768")
                        index.execute("PRAGMA mmap_size=0")
                        index.execute(
                            "CREATE TABLE seen_fingerprints ("
                            "fingerprint TEXT PRIMARY KEY, identity_json TEXT NOT NULL"
                            ") WITHOUT ROWID"
                        )
                        with index:
                            summary = _route_review_rows(
                                source,
                                index,
                                accepted_file,
                                duplicates_file,
                                quarantine_file,
                            )
            except sqlite3.Error as error:
                raise ValueError(f"Temporary disk-backed dedupe index failed: {error}") from error

        # All output streams and the scratch index are closed before publishing.
        # Each output is replaced from a sibling temporary file on its own disk.
        for temporary_path, output_path in zip(staged_outputs, outputs):
            os.replace(temporary_path, output_path)
        staged_outputs.clear()
    finally:
        for descriptor in open_descriptors:
            if descriptor >= 0:
                os.close(descriptor)
        for temporary_path in staged_outputs:
            temporary_path.unlink(missing_ok=True)

    return summary
