"""Stage 9 tests for disk-backed batch-local deduplication."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from threatstream.cli import main
from threatstream.dedupe import deduplicate_file
from threatstream.ingestion import parse_records
from threatstream.ocsf import transform_record

SAMPLES = PROJECT_ROOT / "data" / "samples"


def valid_envelope() -> dict[str, object]:
    raw = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
    source_record = parse_records(raw, "cloudtrail")[0]
    class_name, event = transform_record("cloudtrail", source_record)
    return {
        "run_id": "stage9-run",
        "source": "cloudtrail",
        "source_file": "cloudtrail_synthetic.json",
        "record_number": 1,
        "status": "valid",
        "class_name": class_name,
        "event": event,
    }


class DiskBackedDedupeTests(unittest.TestCase):
    """Exercise SQLite scratch placement, cleanup, ordering, and safe failure."""

    def test_many_duplicates_keep_first_identity_and_remove_scratch_index(self) -> None:
        first = valid_envelope()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            index_directory = root / "scratch-index"
            input_path = root / "review.jsonl"
            with input_path.open("w", encoding="utf-8", newline="\n") as input_file:
                for record_number in range(1, 1501):
                    row = copy.deepcopy(first)
                    row["record_number"] = record_number
                    input_file.write(json.dumps(row) + "\n")

            accepted_path = root / "accepted.jsonl"
            duplicates_path = root / "duplicates.jsonl"
            quarantine_path = root / "quarantine.jsonl"
            summary = deduplicate_file(
                input_path,
                accepted_path,
                duplicates_path,
                quarantine_path,
                temp_dir=index_directory,
            )
            duplicate_rows = [
                json.loads(line)
                for line in duplicates_path.read_text(encoding="utf-8").splitlines()
            ]

            self.assertEqual(
                (summary.accepted, summary.duplicates, summary.quarantined),
                (1, 1499, 0),
            )
            self.assertEqual(len(accepted_path.read_text(encoding="utf-8").splitlines()), 1)
            self.assertEqual(len(duplicate_rows), 1499)
            self.assertTrue(
                all(row["duplicate_of"]["record_number"] == 1 for row in duplicate_rows)
            )
            self.assertEqual(list(index_directory.iterdir()), [])

    def test_many_unique_rows_across_batches_use_explicit_temp_dir_through_cli(self) -> None:
        first = valid_envelope()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "unique-review.jsonl"
            with input_path.open("w", encoding="utf-8", newline="\n") as input_file:
                for record_number in range(1, 1201):
                    row = copy.deepcopy(first)
                    row["record_number"] = record_number
                    row["event"]["time"] += record_number * 1000
                    input_file.write(json.dumps(row) + "\n")

            index_directory = root / "scratch-on-selected-disk"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main([
                    "dedupe",
                    "--input", str(input_path),
                    "--accepted", str(root / "accepted.jsonl"),
                    "--duplicates", str(root / "duplicates.jsonl"),
                    "--quarantine", str(root / "quarantine.jsonl"),
                    "--temp-dir", str(index_directory),
                ])

            self.assertEqual(exit_code, 0)
            self.assertEqual(len((root / "accepted.jsonl").read_text(encoding="utf-8").splitlines()), 1200)
            self.assertEqual((root / "duplicates.jsonl").read_text(encoding="utf-8"), "")
            self.assertEqual(list(index_directory.iterdir()), [])
            self.assertIn("temporary SQLite database", stdout.getvalue())

    def test_temp_index_creation_failure_preserves_previous_output(self) -> None:
        row = valid_envelope()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "review.jsonl"
            input_path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            accepted_path = root / "accepted.jsonl"
            accepted_path.write_text("keep existing output\n", encoding="utf-8")
            blocked_temp_path = root / "not-a-directory"
            blocked_temp_path.write_text("block", encoding="utf-8")

            with self.assertRaises(OSError):
                deduplicate_file(
                    input_path,
                    accepted_path,
                    root / "duplicates.jsonl",
                    root / "quarantine.jsonl",
                    overwrite=True,
                    temp_dir=blocked_temp_path,
                )

            self.assertEqual(accepted_path.read_text(encoding="utf-8"), "keep existing output\n")
            self.assertFalse((root / "duplicates.jsonl").exists())
            self.assertFalse((root / "quarantine.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
