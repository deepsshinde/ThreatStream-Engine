"""Tests for deterministic, bounded-memory VPC benchmark data generation."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from threatstream.ingestion import VPC_FLOW_DEFAULT_FIELDS
from threatstream.ocsf import transform_record, validate_event
from threatstream.synthetic import generate_vpc_flow_file


class SyntheticGeneratorTests(unittest.TestCase):
    def test_generates_exact_category_counts_and_later_duplicate_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "mixed.log"
            summary = generate_vpc_flow_file(
                output_path,
                rows=20,
                seed=1234,
                duplicate_percent=20,
                malformed_percent=10,
                ocsf_invalid_percent=10,
            )
            lines = output_path.read_text(encoding="utf-8").splitlines()

        self.assertEqual(summary.total_rows, 20)
        self.assertEqual(summary.unique_valid_rows, 12)
        self.assertEqual(summary.duplicate_rows, 4)
        self.assertEqual(summary.malformed_rows, 2)
        self.assertEqual(summary.ocsf_invalid_rows, 2)
        self.assertEqual(len(lines), 20)
        self.assertTrue(all(len(line.split()) != 14 for line in lines[:2]))

        valid_start = summary.malformed_rows
        valid_end = valid_start + summary.unique_valid_rows
        unique_lines = lines[valid_start:valid_end]
        duplicate_lines = lines[valid_end:valid_end + summary.duplicate_rows]
        self.assertTrue(all(line in set(unique_lines) for line in duplicate_lines))

        invalid_lines = lines[-summary.ocsf_invalid_rows:]
        for line in unique_lines:
            record = dict(zip(VPC_FLOW_DEFAULT_FIELDS, line.split()))
            class_name, event = transform_record("vpc_flow", record)
            self.assertEqual(validate_event(event, class_name), [])
        for line in invalid_lines:
            record = dict(zip(VPC_FLOW_DEFAULT_FIELDS, line.split()))
            class_name, event = transform_record("vpc_flow", record)
            self.assertTrue(validate_event(event, class_name))

    def test_same_seed_and_parameters_produce_identical_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            first = root / "first.log"
            second = root / "second.log"
            for target in (first, second):
                generate_vpc_flow_file(
                    target,
                    rows=100,
                    seed=77,
                    duplicate_percent=10,
                    malformed_percent=2,
                    ocsf_invalid_percent=3,
                )
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_output_is_protected_unless_overwrite_is_requested(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "existing.log"
            output_path.write_text("keep\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Use --overwrite"):
                generate_vpc_flow_file(output_path, rows=10)
            self.assertEqual(output_path.read_text(encoding="utf-8"), "keep\n")

    def test_rejects_percentages_over_one_hundred_or_without_unique_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "bad.log"
            with self.assertRaisesRegex(ValueError, "sum to 100 or less"):
                generate_vpc_flow_file(
                    output_path,
                    rows=100,
                    duplicate_percent=40,
                    malformed_percent=40,
                    ocsf_invalid_percent=30,
                )
            with self.assertRaisesRegex(ValueError, "at least one"):
                generate_vpc_flow_file(output_path, rows=10, duplicate_percent=100)

    def test_cli_generate_vpc_reports_mix(self) -> None:
        from threatstream.cli import main

        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "generated.log"
            exit_code = main([
                "generate-vpc",
                "--output", str(output_path),
                "--rows", "10",
                "--seed", "42",
                "--duplicate-percent", "20",
                "--malformed-percent", "10",
                "--ocsf-invalid-percent", "10",
            ])
            self.assertEqual(exit_code, 0)
            self.assertEqual(len(output_path.read_text(encoding="utf-8").splitlines()), 10)


if __name__ == "__main__":
    unittest.main()
