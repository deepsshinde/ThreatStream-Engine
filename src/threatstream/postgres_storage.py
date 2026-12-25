"""Idempotent PostgreSQL persistence for Stage 3 accepted OCSF JSONL."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .dedupe import event_fingerprint
from .ocsf import CONTRACT, OCSF_VERSION, validate_event


CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS threatstream_events (
    event_fingerprint CHAR(64) PRIMARY KEY
        CHECK (event_fingerprint ~ '^[0-9a-f]{64}$'),
    class_name TEXT NOT NULL,
    class_uid INTEGER NOT NULL,
    event_time_ms BIGINT NOT NULL CHECK (event_time_ms >= 0),
    source TEXT,
    source_file TEXT,
    record_number INTEGER,
    run_id TEXT,
    event JSONB NOT NULL,
    stored_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
)
"""

CREATE_CLASS_TIME_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_threatstream_events_class_time
ON threatstream_events (class_uid, event_time_ms)
"""

INSERT_EVENT_PREFIX = """
INSERT INTO threatstream_events (
    event_fingerprint, class_name, class_uid, event_time_ms,
    source, source_file, record_number, run_id, event
) VALUES {values}
ON CONFLICT (event_fingerprint) DO NOTHING
RETURNING event_fingerprint
"""
INSERT_PARAMETER_COUNT = 9
BATCH_SIZE = 1_000


def _insert_batch_sql(row_count: int) -> str:
    """Build a parameterized multi-row INSERT with a bounded placeholder list."""
    row_placeholder = "(" + ", ".join(["%s"] * INSERT_PARAMETER_COUNT) + ")"
    values = ",\n".join([row_placeholder] * row_count)
    return INSERT_EVENT_PREFIX.format(values=values)


class PostgresStorageError(ValueError):
    """Raised for configuration, input, or database persistence errors."""


@dataclass(frozen=True)
class PostgresSummary:
    """Results of one atomic accepted-events load."""

    input_records: int
    inserted: int
    already_present: int


def connection_parameters(environ: dict[str, str] | None = None) -> dict[str, Any]:
    """Read PostgreSQL connection settings without accepting credentials in CLI args."""
    values = os.environ if environ is None else environ
    required = {
        "host": "THREATSTREAM_DB_HOST",
        "dbname": "THREATSTREAM_DB_NAME",
        "user": "THREATSTREAM_DB_USER",
        "password": "THREATSTREAM_DB_PASSWORD",
    }
    missing = [env_name for env_name in required.values() if not values.get(env_name)]
    if missing:
        raise PostgresStorageError(
            "Missing PostgreSQL environment variable(s): " + ", ".join(missing)
        )
    raw_port = values.get("THREATSTREAM_DB_PORT", "5432")
    try:
        port = int(raw_port)
    except ValueError as error:
        raise PostgresStorageError("THREATSTREAM_DB_PORT must be an integer") from error
    if not 1 <= port <= 65535:
        raise PostgresStorageError("THREATSTREAM_DB_PORT must be between 1 and 65535")
    return {
        "host": values["THREATSTREAM_DB_HOST"],
        "port": port,
        "dbname": values["THREATSTREAM_DB_NAME"],
        "user": values["THREATSTREAM_DB_USER"],
        "password": values["THREATSTREAM_DB_PASSWORD"],
        "connect_timeout": 5,
        "application_name": "threatstream-engine",
    }


def _validate_accepted_row(record: Any, line_number: int) -> tuple[str, dict[str, Any], str]:
    if not isinstance(record, dict):
        raise PostgresStorageError(f"Input line {line_number}: row must be a JSON object")
    if record.get("dedupe_status") != "accepted":
        raise PostgresStorageError(
            f"Input line {line_number}: dedupe_status must be 'accepted'"
        )
    class_name = record.get("class_name")
    event = record.get("event")
    fingerprint = record.get("event_fingerprint")
    if not isinstance(class_name, str) or class_name not in CONTRACT["classes"]:
        raise PostgresStorageError(f"Input line {line_number}: unsupported or missing class_name")
    if not isinstance(event, dict):
        raise PostgresStorageError(f"Input line {line_number}: event must be an object")
    if not isinstance(fingerprint, str) or len(fingerprint) != 64:
        raise PostgresStorageError(f"Input line {line_number}: invalid event_fingerprint")

    errors = validate_event(event, class_name)
    if errors:
        raise PostgresStorageError(
            f"Input line {line_number}: event failed OCSF checks: " + "; ".join(errors)
        )
    computed = event_fingerprint(event)
    if fingerprint != computed:
        raise PostgresStorageError(
            f"Input line {line_number}: event_fingerprint does not match event content"
        )
    return class_name, event, fingerprint


def store_accepted_file(
    input_path: Path,
    *,
    environ: dict[str, str] | None = None,
    connect_factory: Callable[..., Any] | None = None,
    jsonb_factory: Callable[[Any], Any] | None = None,
    batch_size: int = BATCH_SIZE,
) -> PostgresSummary:
    """Persist accepted JSONL atomically; DB uniqueness makes reruns idempotent.

    The database schema is created idempotently. Validated parameter tuples are
    accumulated into bounded multi-row INSERT statements, but all statements and
    rows remain in one transaction: a malformed or invalid row rolls the whole
    load back, and the accepted JSONL remains available for correction and retry.
    """
    path = input_path.expanduser().resolve()
    if not path.is_file():
        raise PostgresStorageError(f"Accepted JSONL file does not exist: {path}")
    if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size < 1:
        raise PostgresStorageError("batch_size must be a positive integer")
    if batch_size * INSERT_PARAMETER_COUNT > 65_535:
        raise PostgresStorageError("batch_size exceeds PostgreSQL's parameter limit")
    params = connection_parameters(environ)

    if connect_factory is None or jsonb_factory is None:
        try:
            import psycopg
            from psycopg.types.json import Jsonb
        except ImportError as error:
            raise PostgresStorageError(
                "PostgreSQL support is not installed. Install requirements.txt, "
                "including the pinned psycopg binary extra."
            ) from error
        if connect_factory is None:
            connect_factory = psycopg.connect
        if jsonb_factory is None:
            jsonb_factory = Jsonb
        driver_error: type[BaseException] | tuple[type[BaseException], ...] = psycopg.Error
    else:
        driver_error = ()

    input_count = 0
    inserted_count = 0
    present_count = 0
    batch: list[tuple[Any, ...]] = []

    def flush_batch(connection: Any) -> None:
        nonlocal input_count, inserted_count, present_count
        if not batch:
            return
        row_count = len(batch)
        parameters = tuple(value for row in batch for value in row)
        cursor = connection.execute(_insert_batch_sql(row_count), parameters)
        inserted_rows = cursor.fetchall()
        input_count += row_count
        inserted_count += len(inserted_rows)
        present_count += row_count - len(inserted_rows)
        batch.clear()

    try:
        with connect_factory(**params) as connection:
            connection.execute(CREATE_TABLE_SQL)
            connection.execute(CREATE_CLASS_TIME_INDEX_SQL)
            with path.open("r", encoding="utf-8") as input_file:
                for line_number, raw_line in enumerate(input_file, start=1):
                    if not raw_line.strip():
                        continue
                    try:
                        record = json.loads(raw_line)
                    except json.JSONDecodeError as error:
                        raise PostgresStorageError(
                            f"Input line {line_number}: malformed JSON ({error.msg})"
                        ) from error
                    class_name, event, fingerprint = _validate_accepted_row(record, line_number)
                    source = record.get("source")
                    source_file = record.get("source_file")
                    record_number = record.get("record_number")
                    run_id = record.get("run_id")
                    if record_number is not None and (
                        not isinstance(record_number, int) or isinstance(record_number, bool)
                    ):
                        raise PostgresStorageError(
                            f"Input line {line_number}: record_number must be an integer or null"
                        )

                    batch.append(
                        (
                            fingerprint,
                            class_name,
                            event["class_uid"],
                            event["time"],
                            source,
                            source_file,
                            record_number,
                            run_id,
                            jsonb_factory(event),
                        )
                    )
                    if len(batch) >= batch_size:
                        flush_batch(connection)
            flush_batch(connection)
    except PostgresStorageError:
        raise
    except driver_error as error:
        # Do not leak or log the connection password if the driver formats one.
        message = str(error).replace(params["password"], "[redacted]")
        raise PostgresStorageError(f"PostgreSQL operation failed: {message}") from error

    return PostgresSummary(
        input_records=input_count,
        inserted=inserted_count,
        already_present=present_count,
    )
