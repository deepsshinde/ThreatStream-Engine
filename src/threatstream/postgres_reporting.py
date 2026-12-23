"""Read-only PostgreSQL summaries for persisted ThreatStream OCSF events."""

from __future__ import annotations

import csv
import json
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .postgres_storage import PostgresStorageError, connection_parameters


SUMMARY_SQL = """
SELECT COUNT(*) AS event_count,
       MIN(event_time_ms) AS minimum_time_ms,
       MAX(event_time_ms) AS maximum_time_ms
FROM threatstream_events
"""

CLASS_COUNTS_SQL = """
SELECT class_name, COUNT(*) AS event_count
FROM threatstream_events
GROUP BY class_name
ORDER BY event_count DESC, class_name ASC
"""

SOURCE_COUNTS_SQL = """
SELECT COALESCE(source, 'unknown') AS source, COUNT(*) AS event_count
FROM threatstream_events
GROUP BY COALESCE(source, 'unknown')
ORDER BY event_count DESC, source ASC
"""

DAILY_COUNTS_SQL = """
SELECT ((to_timestamp(event_time_ms / 1000.0) AT TIME ZONE 'UTC')::date)::text
           AS event_date_utc,
       COUNT(*) AS event_count
FROM threatstream_events
GROUP BY (to_timestamp(event_time_ms / 1000.0) AT TIME ZONE 'UTC')::date
ORDER BY event_date_utc ASC
"""


class PostgresReportError(ValueError):
    """Raised when the read-only database report cannot be generated."""


@dataclass(frozen=True)
class PostgresReportSummary:
    """Small result summary from a PostgreSQL reporting run."""

    event_count: int
    output_dir: Path


def _write_csv(path: Path, header: list[str], rows: list[tuple[Any, ...]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.writer(output_file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def _iso_utc(epoch_ms: int | None) -> str | None:
    if epoch_ms is None:
        return None
    return (
        datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _publish_directory(staging: Path, target: Path, *, overwrite: bool) -> None:
    if not target.exists():
        os.replace(staging, target)
        return
    if not overwrite:
        raise PostgresReportError(
            f"Report output already exists: {target}. Use --overwrite to replace it."
        )
    if not target.is_dir():
        raise PostgresReportError(f"Report output exists and is not a directory: {target}")
    backup = target.parent / f".{target.name}.{uuid.uuid4().hex}.bak"
    os.replace(target, backup)
    try:
        os.replace(staging, target)
    except Exception:
        os.replace(backup, target)
        raise
    shutil.rmtree(backup, ignore_errors=True)


def generate_postgres_reports(
    output_dir: Path,
    *,
    overwrite: bool = False,
    environ: dict[str, str] | None = None,
    connect_factory: Callable[..., Any] | None = None,
) -> PostgresReportSummary:
    """Create class/source/UTC-day CSV reports using read-only SQL queries.

    The database transaction is explicitly read-only. Report files are prepared
    in a temporary sibling directory and published together only after all four
    queries and output writes complete successfully.
    """
    target = output_dir.expanduser().resolve()
    if target.exists() and not target.is_dir():
        raise PostgresReportError(f"Report output exists and is not a directory: {target}")
    if target.exists() and not overwrite:
        raise PostgresReportError(
            f"Report output already exists: {target}. Use --overwrite to replace it."
        )

    try:
        params = connection_parameters(environ)
    except PostgresStorageError as error:
        raise PostgresReportError(str(error)) from error
    driver_error: type[BaseException] | tuple[type[BaseException], ...] = ()
    if connect_factory is None:
        try:
            import psycopg
        except ImportError as error:
            raise PostgresReportError(
                "PostgreSQL reporting needs the project requirements; "
                "install requirements.txt first."
            ) from error
        connect_factory = psycopg.connect
        driver_error = psycopg.Error

    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    )
    try:
        try:
            with connect_factory(**params) as connection:
                connection.execute("SET TRANSACTION READ ONLY")
                summary_row = connection.execute(SUMMARY_SQL).fetchone()
                class_rows = connection.execute(CLASS_COUNTS_SQL).fetchall()
                source_rows = connection.execute(SOURCE_COUNTS_SQL).fetchall()
                daily_rows = connection.execute(DAILY_COUNTS_SQL).fetchall()
        except driver_error as error:
            message = str(error).replace(params["password"], "[redacted]")
            raise PostgresReportError(f"PostgreSQL reporting failed: {message}") from error

        event_count = int(summary_row[0])
        minimum_time_ms = summary_row[1]
        maximum_time_ms = summary_row[2]
        _write_csv(
            staging / "event_counts_by_class.csv",
            ["class_name", "event_count"],
            class_rows,
        )
        _write_csv(
            staging / "event_counts_by_source.csv",
            ["source", "event_count"],
            source_rows,
        )
        _write_csv(
            staging / "daily_event_counts_utc.csv",
            ["event_date_utc", "event_count"],
            daily_rows,
        )
        summary = {
            "sink": "postgresql",
            "event_count": event_count,
            "event_time_min_utc": _iso_utc(minimum_time_ms),
            "event_time_max_utc": _iso_utc(maximum_time_ms),
            "reports": [
                "event_counts_by_class.csv",
                "event_counts_by_source.csv",
                "daily_event_counts_utc.csv",
            ],
        }
        (staging / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        _publish_directory(staging, target, overwrite=overwrite)
    except PostgresReportError:
        raise
    except Exception as error:
        raise PostgresReportError(f"Could not write PostgreSQL reports: {error}") from error
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return PostgresReportSummary(event_count=event_count, output_dir=target)
