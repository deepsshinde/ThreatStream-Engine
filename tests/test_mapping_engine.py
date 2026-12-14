"""Tests for safe YAML mapping configuration and record transformation."""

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
from threatstream.ingestion import parse_records
from threatstream.mapping_engine import (
    MappingConfigurationError,
    MappingExecutionError,
    apply_mapping,
    load_mapping,
)

MAPPINGS = PROJECT_ROOT / "mappings"
SAMPLES = PROJECT_ROOT / "data" / "samples"


class MappingEngineTests(unittest.TestCase):
    """Verify safe loading, nested lookup, defaults, conversions, and CLI use."""

    def test_cloudtrail_mapping_extracts_nested_fields_and_boolean(self) -> None:
        mapping = load_mapping(MAPPINGS / "cloudtrail_preview.yaml", "cloudtrail")
        input_text = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
        source_record = parse_records(input_text, "cloudtrail")[0]
        mapped = apply_mapping(source_record, mapping)

        self.assertEqual(mapped["event"]["name"], "ListBuckets")
        self.assertEqual(mapped["actor"]["user"]["name"], "alex-example")
        self.assertIs(mapped["event"]["read_only"], True)

    def test_vpc_mapping_converts_numeric_strings_to_integers(self) -> None:
        mapping = load_mapping(MAPPINGS / "vpc_flow_preview.yaml", "vpc_flow")
        input_text = (SAMPLES / "vpc_flow_synthetic.log").read_text(encoding="utf-8")
        source_record = parse_records(input_text, "vpc_flow")[0]
        mapped = apply_mapping(source_record, mapping)

        self.assertEqual(mapped["network"]["source_port"], 54321)
        self.assertEqual(mapped["network"]["protocol_number"], 6)
        self.assertIsInstance(mapped["network"]["bytes"], int)

    def test_optional_missing_path_uses_default_and_omits_optional_path(self) -> None:
        mapping = load_mapping(MAPPINGS / "cloudtrail_preview.yaml", "cloudtrail")
        record = {
            "eventName": "ListBuckets",
            "eventSource": "s3.amazonaws.com",
            "eventTime": "2026-12-13T10:15:30Z",
        }

        mapped = apply_mapping(record, mapping)
        self.assertEqual(mapped["actor"]["user"]["name"], "unknown")
        self.assertNotIn("cloud", mapped)
        self.assertNotIn("read_only", mapped["event"])

    def test_mapping_source_must_match_input_source(self) -> None:
        with self.assertRaisesRegex(MappingConfigurationError, "does not match"):
            load_mapping(MAPPINGS / "cloudtrail_preview.yaml", "vpc_flow")

    def test_unsafe_python_yaml_tag_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            mapping_path = Path(temporary_directory) / "unsafe.yaml"
            mapping_path.write_text(
                "!!python/object/apply:os.system ['echo unsafe']\n",
                encoding="utf-8",
            )
            with self.assertRaises(MappingConfigurationError):
                load_mapping(mapping_path)

    def test_duplicate_yaml_keys_are_rejected(self) -> None:
        duplicate_mapping = """\
mapping_version: 1
source: cloudtrail
fields:
  event.name:
    path: eventName
  event.name:
    path: anotherName
"""
        with tempfile.TemporaryDirectory() as temporary_directory:
            mapping_path = Path(temporary_directory) / "duplicate.yaml"
            mapping_path.write_text(duplicate_mapping, encoding="utf-8")
            with self.assertRaisesRegex(MappingConfigurationError, "duplicate key"):
                load_mapping(mapping_path)

    def test_invalid_integer_conversion_has_clear_error(self) -> None:
        mapping = {
            "mapping_version": 1,
            "source": "vpc_flow",
            "fields": {
                "network.bytes": {
                    "path": "bytes",
                    "required": True,
                    "type": "integer",
                }
            },
        }
        with self.assertRaisesRegex(MappingExecutionError, "Cannot convert"):
            apply_mapping({"bytes": "many"}, mapping)

    def test_required_missing_field_fails_instead_of_silently_dropping(self) -> None:
        mapping = load_mapping(MAPPINGS / "cloudtrail_preview.yaml", "cloudtrail")
        with self.assertRaisesRegex(MappingExecutionError, "Required source path"):
            apply_mapping({"eventSource": "s3.amazonaws.com"}, mapping)

    def test_cli_maps_sample_to_jsonl(self) -> None:
        input_path = SAMPLES / "cloudtrail_synthetic.json"
        mapping_path = MAPPINGS / "cloudtrail_preview.yaml"
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "mapped.jsonl"
            stdout = io.StringIO()
            arguments = [
                "map",
                "--input",
                str(input_path),
                "--mapping",
                str(mapping_path),
                "--output",
                str(output_path),
            ]
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(main(arguments), 0)

            output_record = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(output_record["source"], "cloudtrail")
            self.assertEqual(
                output_record["mapped_record"]["event"]["name"], "ListBuckets"
            )
            self.assertIn("not a validated OCSF", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
