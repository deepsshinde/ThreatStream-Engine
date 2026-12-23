"""Tests for read-only PostgreSQL event reports."""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from unittest.mock import patch

from threatstream.cli import main
from threatstream.postgres_reporting import (
    DAILY_COUNTS_SQL,
    SUMMARY_SQL,
    PostgresReportError,
    PostgresReportSummary,
    generate_postgres_reports,
)

DB_ENV = {
    "THREATSTREAM_DB_HOST": "127.0.0.1",
    "THREATSTREAM_DB_PORT": "55432",
    "THREATSTREAM_DB_NAME": "threatstream",
    "THREATSTREAM_DB_USER": "threatstream",
    "THREATSTREAM_DB_PASSWORD": "unit-test-secret",
}


class FakeCursor:
    def __init__(self, one: tuple[Any, ...] | None = None,
                 many: list[tuple[Any, ...]] | None = None) -> None:
        self.one = one
        self.many = many or []

    def fetchone(self) -> tuple[Any, ...] | None:
        return self.one

    def fetchall(self) -> list[tuple[Any, ...]]:
        return self.many


class FakeReportingConnection:
    def __init__(self) -> None:
        self.queries: list[str] = []
        self.read_only = False

    def __enter__(self) -> "FakeReportingConnection":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        return False

    def execute(self, query: str, params: Any = None) -> FakeCursor:
        self.queries.append(query)
        if query == "SET TRANSACTION READ ONLY":
            self.read_only = True
            return FakeCursor()
        if query == SUMMARY_SQL:
            return FakeCursor((3, 1767225600000, 1767312000000))
        if query.strip().startswith("SELECT class_name"):
            return FakeCursor(many=[("api_activity", 2), ("network_activity", 1)])
        if query.strip().startswith("SELECT COALESCE(source"):
            return FakeCursor(many=[("cloudtrail", 2), ("vpc_flow", 1)])
        if query == DAILY_COUNTS_SQL:
            return FakeCursor(many=[("2026-01-01", 2), ("2026-01-02", 1)])
        raise AssertionError(f"Unexpected SQL: {query}")


class FakeReportingDatabase:
    def __init__(self) -> None:
        self.connection = FakeReportingConnection()
        self.params: dict[str, Any] | None = None

    def connect(self, **kwargs: Any) -> FakeReportingConnection:
        self.params = kwargs
        return self.connection


class PostgresReportingTests(unittest.TestCase):
    def test_generates_class_source_day_and_summary_files_read_only(self) -> None:
        database = FakeReportingDatabase()
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory) / "postgres-report"
            summary = generate_postgres_reports(
                output_dir,
                environ=DB_ENV,
                connect_factory=database.connect,
            )

            self.assertEqual(summary.event_count, 3)
            self.assertEqual(summary.output_dir, output_dir.resolve())
            self.assertTrue(database.connection.read_only)
            self.assertEqual(database.params["password"], DB_ENV["THREATSTREAM_DB_PASSWORD"])
            self.assertFalse(any("INSERT" in query.upper() for query in database.connection.queries))

            with (output_dir / "event_counts_by_class.csv").open(
                encoding="utf-8", newline=""
            ) as report_file:
                self.assertEqual(
                    list(csv.DictReader(report_file)),
                    [
                        {"class_name": "api_activity", "event_count": "2"},
                        {"class_name": "network_activity", "event_count": "1"},
                    ],
                )
            with (output_dir / "event_counts_by_source.csv").open(
                encoding="utf-8", newline=""
            ) as report_file:
                self.assertEqual(
                    list(csv.DictReader(report_file)),
                    [
                        {"source": "cloudtrail", "event_count": "2"},
                        {"source": "vpc_flow", "event_count": "1"},
                    ],
                )
            with (output_dir / "daily_event_counts_utc.csv").open(
                encoding="utf-8", newline=""
            ) as report_file:
                self.assertEqual(
                    list(csv.DictReader(report_file)),
                    [
                        {"event_date_utc": "2026-01-01", "event_count": "2"},
                        {"event_date_utc": "2026-01-02", "event_count": "1"},
                    ],
                )
            json_summary = json.loads(
                (output_dir / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(json_summary["sink"], "postgresql")
            self.assertEqual(json_summary["event_count"], 3)
            self.assertEqual(json_summary["event_time_min_utc"], "2026-01-01T00:00:00.000Z")
            self.assertEqual(json_summary["event_time_max_utc"], "2026-01-02T00:00:00.000Z")
            self.assertEqual(len(list(output_dir.iterdir())), 4)

    def test_existing_output_is_protected_without_overwrite(self) -> None:
        database = FakeReportingDatabase()
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory) / "existing"
            output_dir.mkdir()
            old_file = output_dir / "keep.txt"
            old_file.write_text("keep", encoding="utf-8")
            with self.assertRaisesRegex(PostgresReportError, "Use --overwrite"):
                generate_postgres_reports(
                    output_dir,
                    environ=DB_ENV,
                    connect_factory=database.connect,
                )
            self.assertEqual(old_file.read_text(encoding="utf-8"), "keep")
            self.assertIsNone(database.params)

    def test_cli_routes_postgres_report_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory) / "reports"
            expected = PostgresReportSummary(event_count=2, output_dir=output_dir.resolve())
            with (
                patch.dict(
                    "sys.modules",
                    {"dotenv": SimpleNamespace(load_dotenv=lambda **kwargs: None)},
                ),
                patch("threatstream.cli.generate_postgres_reports", return_value=expected) as report,
            ):
                exit_code = main(["postgres-report", "--output", str(output_dir)])

        self.assertEqual(exit_code, 0)
        report.assert_called_once()

    def test_requires_database_environment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            with self.assertRaisesRegex(PostgresReportError, "Missing PostgreSQL"):
                generate_postgres_reports(
                    Path(temporary_directory) / "reports",
                    environ={},
                    connect_factory=lambda **kwargs: self.fail("database must not be called"),
                )

    def test_fails_without_publishing_if_query_raises(self) -> None:
        class FailingConnection(FakeReportingConnection):
            def execute(self, query: str, params: Any = None) -> FakeCursor:
                if query == DAILY_COUNTS_SQL:
                    raise RuntimeError("query failed")
                return super().execute(query, params)

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            output_dir = root / "reports"
            with self.assertRaisesRegex(PostgresReportError, "Could not write"):
                generate_postgres_reports(
                    output_dir,
                    environ=DB_ENV,
                    connect_factory=lambda **kwargs: FailingConnection(),
                )
            self.assertFalse(output_dir.exists())
            self.assertEqual(list(root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
