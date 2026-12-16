"""Tests for deterministic event fingerprints and explicit dedupe routing."""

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
from threatstream.dedupe import deduplicate_file, event_fingerprint
from threatstream.ingestion import parse_records
from threatstream.ocsf import transform_record

SAMPLES = PROJECT_ROOT / "data" / "samples"


def valid_envelope() -> dict[str, object]:
    raw = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
    record = parse_records(raw, "cloudtrail")[0]
    class_name, event = transform_record("cloudtrail", record)
    return {
        "run_id": "run-001",
        "source": "cloudtrail",
        "source_file": "cloudtrail_synthetic.json",
        "record_number": 1,
        "status": "valid",
        "class_name": class_name,
        "event": event,
    }


def read_jsonl(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class DedupeTests(unittest.TestCase):
    """Verify stable hashing, dedupe semantics, quarantine, and CLI behavior."""

    def test_fingerprint_is_stable_across_key_order_and_whitespace(self) -> None:
        left = {"class_uid": 6003, "api": {"operation": "ListBuckets"}}
        right = {"api": {"operation": "ListBuckets"}, "class_uid": 6003}
        self.assertEqual(event_fingerprint(left), event_fingerprint(right))
        self.assertNotEqual(event_fingerprint(left), event_fingerprint({**left, "time": 1}))

    def test_dedupe_splits_unique_duplicate_and_invalid_jsonl_rows(self) -> None:
        valid = valid_envelope()
        duplicate = copy.deepcopy(valid)
        duplicate["run_id"] = "run-002"
        duplicate["record_number"] = 9
        invalid = copy.deepcopy(valid)
        invalid["status"] = "invalid"
        invalid["errors"] = [{"stage": "validation", "message": "test rejection"}]

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "review.jsonl"
            input_path.write_text(
                "\n".join(
                    [
                        json.dumps(valid),
                        json.dumps(duplicate),
                        json.dumps(invalid),
                        "{not valid JSON",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            accepted_path = root / "accepted.jsonl"
            duplicate_path = root / "duplicates.jsonl"
            quarantine_path = root / "quarantine.jsonl"

            summary = deduplicate_file(
                input_path, accepted_path, duplicate_path, quarantine_path
            )
            accepted = read_jsonl(accepted_path)
            duplicates = read_jsonl(duplicate_path)
            quarantined = read_jsonl(quarantine_path)

        self.assertEqual((summary.accepted, summary.duplicates, summary.quarantined), (1, 1, 2))
        self.assertEqual(accepted[0]["dedupe_status"], "accepted")
        self.assertEqual(len(accepted[0]["event_fingerprint"]), 64)
        self.assertEqual(duplicates[0]["dedupe_status"], "duplicate")
        self.assertEqual(duplicates[0]["duplicate_of"]["record_number"], 1)
        self.assertEqual(quarantined[0]["dedupe_status"], "quarantined")
        self.assertTrue(any("expected 'valid'" in reason for reason in quarantined[0]["quarantine_reasons"]))
        self.assertIn("raw_line", quarantined[1])
        self.assertTrue(any("Invalid JSON" in reason for reason in quarantined[1]["quarantine_reasons"]))

    def test_valid_status_does_not_bypass_ocsf_validation(self) -> None:
        forged = valid_envelope()
        forged_event = copy.deepcopy(forged["event"])
        forged_event["type_uid"] = 1
        forged["event"] = forged_event

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "review.jsonl"
            input_path.write_text(json.dumps(forged) + "\n", encoding="utf-8")
            summary = deduplicate_file(
                input_path,
                root / "accepted.jsonl",
                root / "duplicates.jsonl",
                root / "quarantine.jsonl",
            )
            quarantined = read_jsonl(root / "quarantine.jsonl")

        self.assertEqual(summary.accepted, 0)
        self.assertEqual(summary.quarantined, 1)
        self.assertTrue(any("type_uid must equal" in reason for reason in quarantined[0]["quarantine_reasons"]))

    def test_cli_returns_one_when_quarantine_contains_rows(self) -> None:
        valid = valid_envelope()
        bad = {"status": "invalid", "source": "cloudtrail", "record_number": 2}

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "review.jsonl"
            input_path.write_text(
                json.dumps(valid) + "\n" + json.dumps(bad) + "\n", encoding="utf-8"
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main([
                    "dedupe",
                    "--input", str(input_path),
                    "--accepted", str(root / "accepted.jsonl"),
                    "--duplicates", str(root / "duplicates.jsonl"),
                    "--quarantine", str(root / "quarantine.jsonl"),
                ])

            self.assertEqual(exit_code, 1)
            self.assertIn("Accepted unique events: 1", stdout.getvalue())
            self.assertIn("Quarantined records: 1", stdout.getvalue())

    def test_existing_outputs_are_protected_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "review.jsonl"
            input_path.write_text("", encoding="utf-8")
            accepted_path = root / "accepted.jsonl"
            accepted_path.write_text("keep this", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "Output already exists"):
                deduplicate_file(
                    input_path,
                    accepted_path,
                    root / "duplicates.jsonl",
                    root / "quarantine.jsonl",
                )
            self.assertEqual(accepted_path.read_text(encoding="utf-8"), "keep this")

    def test_outputs_must_be_distinct_and_separate_from_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "review.jsonl"
            input_path.write_text("", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "must be different"):
                deduplicate_file(
                    input_path,
                    input_path,
                    root / "duplicates.jsonl",
                    root / "quarantine.jsonl",
                )


if __name__ == "__main__":
    unittest.main()
