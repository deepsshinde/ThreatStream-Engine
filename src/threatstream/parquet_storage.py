"""Validated, atomic Parquet export for Stage 3 accepted OCSF JSONL."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .dedupe import event_fingerprint
from .ocsf import CONTRACT, OCSF_VERSION, validate_event


BATCH_SIZE = 10_000


class ParquetStorageError(ValueError):
    """Raised when an accepted JSONL batch cannot be safely exported."""


@dataclass(frozen=True)
class ParquetSummary:
    """Counts and destination from one complete Parquet write."""

    rows_written: int
    output_path: Path


def _load_pyarrow() -> tuple[Any, Any]:
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as error:
        raise ParquetStorageError(
            "Parquet support is not installed. Install requirements.txt, "
            "including the pinned PyArrow dependency."
        ) from error
    return pa, pq


def _parquet_schema(pa: Any) -> Any:
    return pa.schema(
        [
            pa.field("event_fingerprint", pa.string(), nullable=False),
            pa.field("class_name", pa.string(), nullable=False),
            pa.field("class_uid", pa.int32(), nullable=False),
            pa.field("category_uid", pa.int32(), nullable=False),
            pa.field("activity_id", pa.int32(), nullable=False),
            pa.field("type_uid", pa.int64(), nullable=False),
            pa.field("time_ms", pa.int64(), nullable=False),
            pa.field("metadata_version", pa.string(), nullable=False),
            pa.field("source", pa.string(), nullable=True),
            pa.field("source_file", pa.string(), nullable=True),
            pa.field("record_number", pa.int64(), nullable=True),
            pa.field("run_id", pa.string(), nullable=True),
            pa.field(
                "event_json",
                pa.string(),
                nullable=False,
                metadata={
                    b"description": b"Canonical JSON serialization of the complete OCSF event"
                },
            ),
        ],
        metadata={
            b"ocsf.schema_version": OCSF_VERSION.encode("ascii"),
            b"threatstream.format_version": b"1",
            b"threatstream.event_payload": b"event_json is canonical UTF-8 JSON",
        },
    )


def _row_from_envelope(envelope: Any, line_number: int) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise ParquetStorageError(f"Input line {line_number}: row must be a JSON object")
    if envelope.get("dedupe_status") != "accepted":
        raise ParquetStorageError(
            f"Input line {line_number}: dedupe_status must be 'accepted'"
        )

    class_name = envelope.get("class_name")
    event = envelope.get("event")
    fingerprint = envelope.get("event_fingerprint")
    if not isinstance(class_name, str) or class_name not in CONTRACT["classes"]:
        raise ParquetStorageError(f"Input line {line_number}: missing or unsupported class_name")
    if not isinstance(event, dict):
        raise ParquetStorageError(f"Input line {line_number}: event must be an object")
    if not isinstance(fingerprint, str) or len(fingerprint) != 64:
        raise ParquetStorageError(f"Input line {line_number}: invalid event_fingerprint")

    errors = validate_event(event, class_name)
    if errors:
        raise ParquetStorageError(
            f"Input line {line_number}: event failed OCSF checks: " + "; ".join(errors)
        )
    try:
        computed_fingerprint = event_fingerprint(event)
    except (TypeError, ValueError) as error:
        raise ParquetStorageError(
            f"Input line {line_number}: event cannot be fingerprinted: {error}"
        ) from error
    if fingerprint != computed_fingerprint:
        raise ParquetStorageError(
            f"Input line {line_number}: event_fingerprint does not match event content"
        )

    for field in ("source", "source_file", "run_id"):
        value = envelope.get(field)
        if value is not None and not isinstance(value, str):
            raise ParquetStorageError(
                f"Input line {line_number}: {field} must be a string or null"
            )
    record_number = envelope.get("record_number")
    if record_number is not None and (
        not isinstance(record_number, int) or isinstance(record_number, bool)
    ):
        raise ParquetStorageError(
            f"Input line {line_number}: record_number must be an integer or null"
        )

    metadata = event["metadata"]
    try:
        event_json = json.dumps(
            event,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise ParquetStorageError(
            f"Input line {line_number}: event cannot be serialized as JSON: {error}"
        ) from error

    return {
        "event_fingerprint": fingerprint,
        "class_name": class_name,
        "class_uid": event["class_uid"],
        "category_uid": event["category_uid"],
        "activity_id": event["activity_id"],
        "type_uid": event["type_uid"],
        "time_ms": event["time"],
        "metadata_version": metadata["version"],
        "source": envelope.get("source"),
        "source_file": envelope.get("source_file"),
        "record_number": record_number,
        "run_id": envelope.get("run_id"),
        "event_json": event_json,
    }


def write_accepted_parquet(
    input_path: Path,
    output_path: Path,
    *,
    overwrite: bool = False,
    batch_size: int = BATCH_SIZE,
) -> ParquetSummary:
    """Validate accepted review rows and atomically write one compressed Parquet file.

    Common filter/sort fields are typed columns. The complete nested OCSF event is
    also preserved in canonical JSON in ``event_json`` to avoid dropping optional
    event fields as the mapping grows. The file is written in bounded row batches
    to a temporary sibling and moved into place only after the whole input passes.
    """
    source = input_path.expanduser().resolve()
    target = output_path.expanduser().resolve()
    if not source.is_file():
        raise ParquetStorageError(f"Accepted JSONL file does not exist: {source}")
    if source == target:
        raise ParquetStorageError("Input and output paths must be different")
    if target.exists() and not overwrite:
        raise ParquetStorageError(
            f"Output already exists: {target}. Use --overwrite to replace it."
        )
    if batch_size < 1:
        raise ParquetStorageError("batch_size must be a positive integer")

    pa, pq = _load_pyarrow()
    schema = _parquet_schema(pa)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    writer = None
    rows_written = 0
    batch: list[dict[str, Any]] = []

    def flush_batch() -> None:
        nonlocal batch, rows_written
        if not batch:
            return
        table = pa.Table.from_pylist(batch, schema=schema)
        writer.write_table(table, row_group_size=len(batch))
        rows_written += len(batch)
        batch = []

    try:
        writer = pq.ParquetWriter(
            str(temporary_path),
            schema,
            compression="zstd",
            use_dictionary=["class_name", "source", "source_file"],
            write_statistics=True,
            version="2.6",
        )
        with source.open("r", encoding="utf-8") as input_file:
            for line_number, raw_line in enumerate(input_file, start=1):
                if not raw_line.strip():
                    continue
                try:
                    envelope = json.loads(raw_line)
                except json.JSONDecodeError as error:
                    raise ParquetStorageError(
                        f"Input line {line_number}: malformed JSON ({error.msg})"
                    ) from error
                batch.append(_row_from_envelope(envelope, line_number))
                if len(batch) >= batch_size:
                    flush_batch()
        flush_batch()
        writer.close()
        writer = None
        os.replace(temporary_path, target)
    except Exception:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
        temporary_path.unlink(missing_ok=True)
        raise

    return ParquetSummary(rows_written=rows_written, output_path=target)
