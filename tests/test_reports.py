"""Tests for optional PySpark reporting over Stage 5 Parquet output."""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from threatstream.cli import main
from threatstream.reports import ReportError, generate_reports

HAS_PYSPARK = importlib.util.find_spec("pyspark") is not None


class SparkReportTests(unittest.TestCase):
    """Exercise real local Spark when the optional dependency is installed."""

    @unittest.skipUnless(HAS_PYSPARK, "install requirements-spark.txt for Spark integration test")
    def test_cli_writes_class_source_and_utc_day_reports(self) -> None:
        rows = [
            {"class_name": "api_activity", "source": "cloudtrail", "time_ms": 1767225600000},
            {"class_name": "api_activity", "source": "cloudtrail", "time_ms": 1767229200000},
            {"class_name": "network_activity", "source": "vpc_flow", "time_ms": 1767312000000},
        ]
        table = pa.Table.from_pylist(
            rows,
            schema=pa.schema(
                [
                    pa.field("class_name", pa.string(), nullable=False),
                    pa.field("source", pa.string(), nullable=True),
                    pa.field("time_ms", pa.int64(), nullable=False),
                ]
            ),
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "events.parquet"
            output_dir = root / "reports"
            pq.write_table(table, input_path)

            self.assertEqual(
                main(["report", "--input", str(input_path), "--output", str(output_dir)]),
                0,
            )
            summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["event_count"], 3)
            self.assertEqual(summary["event_time_min_utc"], "2026-01-01T00:00:00.000Z")
            self.assertEqual(summary["event_time_max_utc"], "2026-01-02T00:00:00.000Z")

            with (output_dir / "event_counts_by_class.csv").open(
                encoding="utf-8", newline=""
            ) as report_file:
                class_counts = list(csv.DictReader(report_file))
            with (output_dir / "event_counts_by_source.csv").open(
                encoding="utf-8", newline=""
            ) as report_file:
                source_counts = list(csv.DictReader(report_file))
            with (output_dir / "daily_event_counts_utc.csv").open(
                encoding="utf-8", newline=""
            ) as report_file:
                daily_counts = list(csv.DictReader(report_file))

            self.assertEqual(
                class_counts,
                [
                    {"class_name": "api_activity", "event_count": "2"},
                    {"class_name": "network_activity", "event_count": "1"},
                ],
            )
            self.assertEqual(
                source_counts,
                [
                    {"source": "cloudtrail", "event_count": "2"},
                    {"source": "vpc_flow", "event_count": "1"},
                ],
            )
            self.assertEqual(
                daily_counts,
                [
                    {"event_date_utc": "2026-01-01", "event_count": "2"},
                    {"event_date_utc": "2026-01-02", "event_count": "1"},
                ],
            )
            self.assertEqual(sorted(path.name for path in output_dir.iterdir()), [
                "daily_event_counts_utc.csv",
                "event_counts_by_class.csv",
                "event_counts_by_source.csv",
                "summary.json",
            ])

            with self.assertRaisesRegex(ReportError, "Use --overwrite"):
                generate_reports(input_path, output_dir)
            self.assertEqual(
                json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))["event_count"],
                3,
            )

    def test_missing_input_is_rejected_before_starting_spark(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            with self.assertRaisesRegex(ReportError, "does not exist"):
                generate_reports(root / "missing.parquet", root / "reports")

    def test_output_cannot_contain_input_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "input.parquet"
            input_path.touch()
            with self.assertRaisesRegex(ReportError, "directory containing it"):
                generate_reports(input_path, root)


if __name__ == "__main__":
    unittest.main()
