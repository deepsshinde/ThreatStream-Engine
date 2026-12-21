"""Tests for validated, atomic Apache Parquet export."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from threatstream.cli import main
from threatstream.dedupe import event_fingerprint
from threatstream.ingestion import parse_records
from threatstream.ocsf import transform_record
from threatstream.parquet_storage import (
    ParquetStorageError,
    write_accepted_parquet,
)

SAMPLES = PROJECT_ROOT / "data" / "samples"


def accepted_record(record_number: int = 1) -> dict[str, object]:
    raw = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
    source_record = parse_records(raw, "cloudtrail")[0]
    class_name, event = transform_record("cloudtrail", source_record)
    return {
        "run_id": "parquet-test-run",
        "source": "cloudtrail",
        "source_file": "cloudtrail_synthetic.json",
        "record_number": record_number,
        "status": "valid",
        "class_name": class_name,
        "event": event,
        "event_fingerprint": event_fingerprint(event),
        "dedupe_status": "accepted",
    }


def write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )


class ParquetStorageTests(unittest.TestCase):
    """Verify schema, payload round-trip, bounded row groups, and safe writes."""

    def test_writes_typed_columns_and_preserves_complete_event_json(self) -> None:
        row = accepted_record()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "accepted.parquet"
            write_jsonl(input_path, [row])

            summary = write_accepted_parquet(input_path, output_path)
            table = pq.read_table(output_path)
            result = table.to_pylist()[0]
            parquet_file = pq.ParquetFile(output_path)
            try:
                parquet_rows = parquet_file.metadata.num_rows
                compression = parquet_file.metadata.row_group(0).column(0).compression
            finally:
                # Explicitly close the Windows file handle before TemporaryDirectory cleanup.
                parquet_file.close()

        self.assertEqual(summary.rows_written, 1)
        self.assertEqual(result["class_name"], "api_activity")
        self.assertEqual(result["class_uid"], 6003)
        self.assertEqual(result["category_uid"], 6)
        self.assertEqual(result["activity_id"], 5)
        self.assertEqual(result["type_uid"], 600305)
        self.assertEqual(result["time_ms"], 1797156930000)
        self.assertEqual(result["metadata_version"], "1.10.0")
        self.assertEqual(result["source"], "cloudtrail")
        self.assertEqual(result["source_file"], "cloudtrail_synthetic.json")
        self.assertEqual(result["record_number"], 1)
        self.assertEqual(result["run_id"], "parquet-test-run")
        self.assertEqual(result["event_fingerprint"], row["event_fingerprint"])
        self.assertEqual(json.loads(result["event_json"]), row["event"])
        self.assertEqual(
            table.schema.metadata[b"ocsf.schema_version"], b"1.10.0"
        )
        self.assertEqual(parquet_rows, 1)
        self.assertEqual(compression, "ZSTD")

    def test_batches_are_written_as_bounded_row_groups(self) -> None:
        first = accepted_record(1)
        second = accepted_record(2)
        second["event"] = dict(second["event"], time=second["event"]["time"] + 1000)
        second["event_fingerprint"] = event_fingerprint(second["event"])

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "batch.parquet"
            write_jsonl(input_path, [first, second])
            summary = write_accepted_parquet(input_path, output_path, batch_size=1)
            metadata = pq.ParquetFile(output_path).metadata

        self.assertEqual(summary.rows_written, 2)
        self.assertEqual(metadata.num_rows, 2)
        self.assertEqual(metadata.num_row_groups, 2)

    def test_rejects_tampered_fingerprint_without_leaving_partial_output(self) -> None:
        row = accepted_record()
        row["event_fingerprint"] = "0" * 64
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "bad.parquet"
            write_jsonl(input_path, [row])

            with self.assertRaisesRegex(ParquetStorageError, "does not match"):
                write_accepted_parquet(input_path, output_path)

            self.assertFalse(output_path.exists())
            self.assertEqual(list(root.glob(".*.tmp")), [])

    def test_invalid_row_keeps_existing_output_when_overwrite_requested(self) -> None:
        row = accepted_record()
        row["dedupe_status"] = "quarantined"
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "existing.parquet"
            write_jsonl(input_path, [row])
            output_path.write_bytes(b"preserve-old-file")

            with self.assertRaisesRegex(ParquetStorageError, "must be 'accepted'"):
                write_accepted_parquet(input_path, output_path, overwrite=True)

            self.assertEqual(output_path.read_bytes(), b"preserve-old-file")

    def test_malformed_jsonl_reports_line_and_leaves_no_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "malformed.parquet"
            write_jsonl(input_path, [accepted_record()])
            with input_path.open("a", encoding="utf-8") as output_file:
                output_file.write("not-json\n")

            with self.assertRaisesRegex(ParquetStorageError, "line 2: malformed JSON"):
                write_accepted_parquet(input_path, output_path, batch_size=1)

            self.assertFalse(output_path.exists())
            self.assertEqual(list(root.glob(".*.tmp")), [])

    def test_existing_output_is_protected_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "existing.parquet"
            write_jsonl(input_path, [accepted_record()])
            output_path.write_bytes(b"keep")

            with self.assertRaisesRegex(ParquetStorageError, "Use --overwrite"):
                write_accepted_parquet(input_path, output_path)

            self.assertEqual(output_path.read_bytes(), b"keep")

    def test_empty_accepted_file_writes_empty_parquet_with_stable_schema(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "empty.jsonl"
            output_path = root / "empty.parquet"
            input_path.write_text("", encoding="utf-8")

            summary = write_accepted_parquet(input_path, output_path)
            table = pq.read_table(output_path)

        self.assertEqual(summary.rows_written, 0)
        self.assertEqual(table.num_rows, 0)
        self.assertIn("event_json", table.schema.names)
        self.assertEqual(table.schema.metadata[b"ocsf.schema_version"], b"1.10.0")

    def test_cli_parquet_command_exports_accepted_sample(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "accepted.jsonl"
            output_path = root / "accepted.parquet"
            write_jsonl(input_path, [accepted_record()])
            exit_code = main([
                "parquet", "--input", str(input_path), "--output", str(output_path)
            ])

            self.assertEqual(exit_code, 0)
            self.assertEqual(pq.read_table(output_path).num_rows, 1)


if __name__ == "__main__":
    unittest.main()
