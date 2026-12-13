"""Unit and smoke tests for the Stage 0 ingestion preview."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from threatstream.cli import main
from threatstream.ingestion import detect_source, parse_records

SAMPLES = PROJECT_ROOT / "data" / "samples"


class IngestionTests(unittest.TestCase):
    """Check source detection, parsing, and safe JSONL output behavior."""

    def test_detects_cloudtrail_fixture(self) -> None:
        text = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
        self.assertEqual(detect_source(text), "cloudtrail")

    def test_parses_cloudtrail_records(self) -> None:
        text = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
        records = parse_records(text, "cloudtrail")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["eventName"], "ListBuckets")

    def test_detects_vpc_flow_fixture(self) -> None:
        text = (SAMPLES / "vpc_flow_synthetic.log").read_text(encoding="utf-8")
        self.assertEqual(detect_source(text), "vpc_flow")

    def test_parses_vpc_fields_without_type_conversion(self) -> None:
        text = (SAMPLES / "vpc_flow_synthetic.log").read_text(encoding="utf-8")
        records = parse_records(text, "vpc_flow")
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["protocol"], "6")
        self.assertEqual(records[0]["action"], "ACCEPT")

    def test_rejects_wrong_vpc_field_count(self) -> None:
        with self.assertRaisesRegex(ValueError, "expected 14"):
            parse_records("2 111122223333 eni-1 short", "vpc_flow")

    def test_cli_writes_jsonl_and_refuses_overwrite_by_default(self) -> None:
        input_path = SAMPLES / "cloudtrail_synthetic.json"
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "preview.jsonl"
            stdout = io.StringIO()
            stderr = io.StringIO()
            arguments = [
                "ingest",
                "--input",
                str(input_path),
                "--output",
                str(output_path),
            ]

            with contextlib.redirect_stdout(stdout):
                self.assertEqual(main(arguments), 0)
            output_record = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(output_record["source"], "cloudtrail")
            self.assertEqual(output_record["record"]["eventName"], "ListBuckets")

            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(arguments), 2)
            self.assertIn("already exists", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
