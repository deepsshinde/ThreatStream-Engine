"""PySpark analytics over Stage 5 OCSF Parquet exports."""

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
from typing import Any


class ReportError(ValueError):
    """Raised when analytics input or report output cannot be handled safely."""


@dataclass(frozen=True)
class ReportSummary:
    """Summary of a completed local Spark report run."""

    event_count: int
    output_dir: Path


def _spark_path(path: Path) -> str:
    """Use a file URI so local paths, including Windows drive paths, are clear to Hadoop."""
    return path.resolve().as_uri()


def _required_columns(dataframe: Any) -> None:
    fields = {field.name: field.dataType for field in dataframe.schema.fields}
    missing = {"class_name", "source", "time_ms"} - set(fields)
    if missing:
        raise ReportError(
            "Input Parquet is missing required Stage 5 columns: "
            + ", ".join(sorted(missing))
        )

    from pyspark.sql.types import LongType, StringType

    if not isinstance(fields["class_name"], StringType):
        raise ReportError("Parquet column 'class_name' must be a string")
    if not isinstance(fields["source"], StringType):
        raise ReportError("Parquet column 'source' must be a string")
    if not isinstance(fields["time_ms"], LongType):
        raise ReportError("Parquet column 'time_ms' must be a 64-bit integer")


def _write_single_csv(dataframe: Any, destination: Path) -> None:
    """Write the small aggregated Spark result with Python's local CSV writer.

    Avoid Spark's Hadoop CSV output committer here: on Windows that path requires
    Hadoop's optional ``winutils.exe`` just to set local file permissions. Spark
    still performs the Parquet read and aggregations; only the compact report
    result is collected and serialized by Python.
    """
    columns = list(dataframe.columns)
    with destination.open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.writer(output_file, lineterminator="\n")
        writer.writerow(columns)
        for row in dataframe.collect():
            writer.writerow([row[column] for column in columns])


def _commit_directory(staging: Path, target: Path, *, overwrite: bool) -> None:
    """Publish a complete report directory, restoring an old one if replacement fails."""
    if not target.exists():
        os.replace(staging, target)
        return
    if not overwrite:
        raise ReportError(f"Report output already exists: {target}. Use --overwrite to replace it.")
    if not target.is_dir():
        raise ReportError(f"Report output exists and is not a directory: {target}")

    backup = target.parent / f".{target.name}.{uuid.uuid4().hex}.bak"
    os.replace(target, backup)
    try:
        os.replace(staging, target)
    except Exception:
        os.replace(backup, target)
        raise
    shutil.rmtree(backup, ignore_errors=True)


def _iso_utc(epoch_ms: int | None) -> str | None:
    if epoch_ms is None:
        return None
    return (
        datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def generate_reports(
    input_path: Path,
    output_dir: Path,
    *,
    overwrite: bool = False,
) -> ReportSummary:
    """Generate Spark aggregations by OCSF class, source, and UTC calendar day.

    Spark writes all CSVs into a temporary sibling directory. The final report
    directory is published only after every aggregation and the JSON summary have
    completed. Existing output is protected unless ``overwrite`` is enabled.
    """
    source = input_path.expanduser().resolve()
    target = output_dir.expanduser().resolve()
    if not source.is_file():
        raise ReportError(f"Parquet input file does not exist: {source}")
    if source == target or source.is_relative_to(target):
        raise ReportError("Report output must not be the input file or a directory containing it")
    if target.exists() and not overwrite:
        raise ReportError(f"Report output already exists: {target}. Use --overwrite to replace it.")
    if target.exists() and not target.is_dir():
        raise ReportError(f"Report output exists and is not a directory: {target}")

    try:
        from pyspark.sql import SparkSession, functions as F
    except ImportError as error:
        raise ReportError(
            "PySpark reporting is optional. Install it with "
            "'.\\.venv\\Scripts\\python.exe -m pip install -r requirements-spark.txt'."
        ) from error

    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    )
    spark = None
    event_count = 0
    try:
        spark = (
            SparkSession.builder.master("local[2]")
            .appName("ThreatStream-Engine-Reports")
            .config("spark.ui.enabled", "false")
            .config("spark.sql.session.timeZone", "UTC")
            .config("spark.sql.shuffle.partitions", "4")
            .getOrCreate()
        )
        spark.sparkContext.setLogLevel("ERROR")
        events = spark.read.parquet(_spark_path(source))
        _required_columns(events)

        invalid_time_rows = events.filter(F.col("time_ms").isNull()).limit(1).count()
        invalid_class_rows = events.filter(F.col("class_name").isNull()).limit(1).count()
        if invalid_time_rows:
            raise ReportError("Parquet contains a null time_ms; cannot create UTC daily reports")
        if invalid_class_rows:
            raise ReportError("Parquet contains a null class_name; cannot group events by class")

        bounds = events.agg(
            F.count(F.lit(1)).alias("event_count"),
            F.min("time_ms").alias("minimum_time_ms"),
            F.max("time_ms").alias("maximum_time_ms"),
        ).first()
        event_count = int(bounds["event_count"])

        by_class = (
            events.groupBy("class_name")
            .agg(F.count(F.lit(1)).alias("event_count"))
            .orderBy(F.desc("event_count"), F.asc("class_name"))
        )
        by_source = (
            events.select(F.coalesce(F.col("source"), F.lit("unknown")).alias("source"))
            .groupBy("source")
            .agg(F.count(F.lit(1)).alias("event_count"))
            .orderBy(F.desc("event_count"), F.asc("source"))
        )
        by_day = (
            events.select(
                F.to_date(F.timestamp_millis(F.col("time_ms")))
                .alias("event_date_utc")
            )
            .groupBy("event_date_utc")
            .agg(F.count(F.lit(1)).alias("event_count"))
            .orderBy(F.asc("event_date_utc"))
        )

        _write_single_csv(by_class, staging / "event_counts_by_class.csv")
        _write_single_csv(by_source, staging / "event_counts_by_source.csv")
        _write_single_csv(by_day, staging / "daily_event_counts_utc.csv")

        summary = {
            "input_file": source.name,
            "event_count": event_count,
            "event_time_min_utc": _iso_utc(bounds["minimum_time_ms"]),
            "event_time_max_utc": _iso_utc(bounds["maximum_time_ms"]),
            "ocsf_schema_version": "1.10.0",
            "reports": [
                "event_counts_by_class.csv",
                "event_counts_by_source.csv",
                "daily_event_counts_utc.csv",
            ],
        }
        (staging / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        spark.stop()
        spark = None
        _commit_directory(staging, target, overwrite=overwrite)
    except ReportError:
        raise
    except Exception as error:
        raise ReportError(f"Spark report generation failed: {error}") from error
    finally:
        if spark is not None:
            try:
                spark.stop()
            except Exception:
                pass
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return ReportSummary(event_count=event_count, output_dir=target)
