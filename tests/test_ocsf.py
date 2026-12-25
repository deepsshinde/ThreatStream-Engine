"""Tests for the supported OCSF 1.10.0 transformations and local contract checks."""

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
from threatstream.ingestion import parse_records
from threatstream.ocsf import OCSF_VERSION, transform_record, validate_event

SAMPLES = PROJECT_ROOT / "data" / "samples"


def source_records(filename: str, source: str) -> list[dict[str, object]]:
    return parse_records((SAMPLES / filename).read_text(encoding="utf-8"), source)


class OcsfTransformationTests(unittest.TestCase):
    """Exercise a valid sample per class and meaningful schema failures."""

    def test_cloudtrail_list_buckets_maps_to_api_activity(self) -> None:
        record = source_records("cloudtrail_synthetic.json", "cloudtrail")[0]
        class_name, event = transform_record("cloudtrail", record)

        self.assertEqual(class_name, "api_activity")
        self.assertEqual(event["class_uid"], 6003)
        self.assertEqual(event["category_uid"], 6)
        self.assertEqual(event["activity_id"], 5)
        self.assertEqual(event["type_uid"], 600305)
        self.assertEqual(event["time"], 1797156930000)
        self.assertEqual(event["api"]["operation"], "ListBuckets")
        self.assertEqual(event["actor"]["user"]["name"], "alex-example")
        self.assertEqual(event["src_endpoint"]["ip"], "198.51.100.24")
        self.assertEqual(validate_event(event, class_name), [])

    def test_console_login_maps_to_authentication_logon(self) -> None:
        record = source_records("cloudtrail_console_login_synthetic.json", "cloudtrail")[0]
        class_name, event = transform_record("cloudtrail", record)

        self.assertEqual(class_name, "authentication")
        self.assertEqual(event["class_uid"], 3002)
        self.assertEqual(event["activity_id"], 1)
        self.assertEqual(event["type_uid"], 300201)
        self.assertEqual(event["user"]["uid"], "arn:aws:iam::111122223333:user/alex-example")
        self.assertEqual(event["service"]["name"], "signin.amazonaws.com")
        self.assertEqual(event["status_id"], 1)
        self.assertEqual(validate_event(event, class_name), [])

    def test_vpc_flow_maps_endpoints_traffic_and_action(self) -> None:
        records = source_records("vpc_flow_synthetic.log", "vpc_flow")
        class_name, event = transform_record("vpc_flow", records[0])

        self.assertEqual(class_name, "network_activity")
        self.assertEqual(event["class_uid"], 4001)
        self.assertEqual(event["activity_id"], 6)
        self.assertEqual(event["type_uid"], 400106)
        self.assertEqual(event["time"], 1797156930000)
        self.assertEqual(event["src_endpoint"]["port"], 54321)
        self.assertEqual(event["dst_endpoint"]["port"], 443)
        self.assertEqual(event["traffic"], {"bytes": 3456, "packets": 12})
        self.assertEqual(event["connection_info"]["protocol_num"], 6)
        self.assertEqual(event["action_id"], 1)
        self.assertEqual(validate_event(event, class_name), [])

    def test_wrong_type_uid_and_invalid_nested_ip_are_reported(self) -> None:
        record = source_records("cloudtrail_synthetic.json", "cloudtrail")[0]
        class_name, event = transform_record("cloudtrail", record)
        invalid = copy.deepcopy(event)
        invalid["type_uid"] = 600399
        invalid["src_endpoint"]["ip"] = "not-an-ip"

        errors = validate_event(invalid, class_name)
        self.assertTrue(any("type_uid must equal" in error for error in errors))
        self.assertTrue(any("valid IPv4 or IPv6" in error for error in errors))

    def test_authentication_class_at_least_one_constraint_is_enforced(self) -> None:
        record = source_records("cloudtrail_console_login_synthetic.json", "cloudtrail")[0]
        class_name, event = transform_record("cloudtrail", record)
        invalid = copy.deepcopy(event)
        invalid.pop("service")
        invalid.pop("user")

        errors = validate_event(invalid, class_name)
        self.assertTrue(any("user is required" in error for error in errors))
        self.assertTrue(any("at least one of: service, dst_endpoint" in error for error in errors))

    def test_contract_is_pinned_to_ocsf_110(self) -> None:
        self.assertEqual(OCSF_VERSION, "1.10.0")

    def test_cli_retains_invalid_record_with_source_and_run_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "incomplete_cloudtrail.json"
            output_path = root / "review.jsonl"
            input_path.write_text(
                json.dumps({"Records": [{"eventName": "ListBuckets", "eventSource": "s3.amazonaws.com"}]}),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = main([
                    "ocsf", "--input", str(input_path), "--output", str(output_path)
                ])

            self.assertEqual(result, 1)
            envelope = json.loads(output_path.read_text(encoding="utf-8").strip())
            self.assertEqual(envelope["status"], "invalid")
            self.assertEqual(envelope["source"], "cloudtrail")
            self.assertEqual(envelope["source_file"], input_path.name)
            self.assertEqual(envelope["record_number"], 1)
            self.assertTrue(envelope["run_id"])
            self.assertEqual(envelope["errors"][0]["stage"], "transformation")
            self.assertIn("eventTime", envelope["errors"][0]["message"])
            self.assertIn("Invalid records retained", stdout.getvalue())

    def test_vpc_cli_streams_malformed_and_invalid_rows_then_continues(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "mixed_vpc.log"
            output_path = root / "review.jsonl"
            valid_lines = (SAMPLES / "vpc_flow_synthetic.log").read_text(encoding="utf-8").splitlines()
            invalid_semantic = "2 111122223333 eni-abc 10.0.0.1 10.0.0.2 1234 443 6 1 10 not-a-time 100 ACCEPT OK"
            malformed = "this is not a default-format VPC row"
            input_path.write_text(
                "\n".join([valid_lines[0], malformed, invalid_semantic, valid_lines[1]]) + "\n",
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = main([
                    "ocsf", "--source", "vpc_flow", "--input", str(input_path),
                    "--output", str(output_path),
                ])
            envelopes = [json.loads(line) for line in output_path.read_text(encoding="utf-8").splitlines()]

        self.assertEqual(result, 1)
        self.assertEqual([item["record_number"] for item in envelopes], [1, 2, 3, 4])
        self.assertEqual([item["status"] for item in envelopes], ["valid", "invalid", "invalid", "valid"])
        self.assertEqual(envelopes[1]["errors"][0]["stage"], "parsing")
        self.assertEqual(envelopes[1]["raw_line"], malformed)
        self.assertEqual(envelopes[2]["errors"][0]["stage"], "transformation")
        self.assertEqual(envelopes[0]["source_file"], input_path.name)
        self.assertEqual(len({item["run_id"] for item in envelopes}), 1)
        self.assertIn("Invalid records retained in review output: 2", stdout.getvalue())

    def test_cli_writes_every_vpc_record_and_returns_success(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "review.jsonl"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = main([
                    "ocsf",
                    "--input", str(SAMPLES / "vpc_flow_synthetic.log"),
                    "--output", str(output_path),
                ])
            lines = output_path.read_text(encoding="utf-8").splitlines()

        self.assertEqual(result, 0)
        self.assertEqual(len(lines), 2)
        envelopes = [json.loads(line) for line in lines]
        self.assertTrue(all(item["status"] == "valid" for item in envelopes))
        self.assertEqual(envelopes[0]["run_id"], envelopes[1]["run_id"])
        self.assertEqual(envelopes[1]["record_number"], 2)


if __name__ == "__main__":
    unittest.main()
