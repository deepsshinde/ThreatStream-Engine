"""Command-line entry point for the ThreatStream batch pipeline."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .dedupe import deduplicate_file
from .ingestion import detect_source, parse_records
from .mapping_engine import apply_mapping, load_mapping
from .ocsf import OCSF_VERSION, OcsfTransformError, transform_record, validate_event
from .postgres_storage import store_accepted_file
from .parquet_storage import write_accepted_parquet
from .reports import generate_reports
from .postgres_reporting import generate_postgres_reports


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser and its supported arguments."""
    parser = argparse.ArgumentParser(
        prog="threatstream",
        description="ThreatStream Engine: ingestion, focused OCSF 1.10.0 validation, deduplication, storage, and optional Spark reports",
    )
    parser.add_argument("--version", action="version", version=f"ThreatStream Engine {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="read a source file and write a JSONL preview")
    ingest.add_argument("--input", required=True, type=Path, help="input log file")
    ingest.add_argument("--output", required=True, type=Path, help="output JSONL file")
    ingest.add_argument(
        "--source",
        choices=("auto", "cloudtrail", "vpc_flow"),
        default="auto",
        help="source format; auto-detect by default",
    )
    ingest.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the output file if it already exists",
    )

    map_command = commands.add_parser(
        "map", help="apply a safe YAML mapping and write a mapped preview"
    )
    map_command.add_argument("--input", required=True, type=Path, help="input log file")
    map_command.add_argument("--mapping", required=True, type=Path, help="YAML mapping file")
    map_command.add_argument("--output", required=True, type=Path, help="output JSONL file")
    map_command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the output file if it already exists",
    )

    ocsf_command = commands.add_parser(
        "ocsf", help="transform supported records and validate focused OCSF 1.10.0 rules"
    )
    ocsf_command.add_argument("--input", required=True, type=Path, help="input log file")
    ocsf_command.add_argument("--output", required=True, type=Path, help="review JSONL output")
    ocsf_command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the output file if it already exists",
    )

    dedupe_command = commands.add_parser(
        "dedupe", help="fingerprint OCSF review rows and route accepted, duplicate, and invalid records"
    )
    dedupe_command.add_argument("--input", required=True, type=Path, help="Stage 2 review JSONL")
    dedupe_command.add_argument("--accepted", required=True, type=Path, help="accepted output JSONL")
    dedupe_command.add_argument("--duplicates", required=True, type=Path, help="duplicate output JSONL")
    dedupe_command.add_argument("--quarantine", required=True, type=Path, help="quarantine output JSONL")
    dedupe_command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace output files if they already exist",
    )

    postgres_command = commands.add_parser(
        "postgres", help="store Stage 3 accepted OCSF events in PostgreSQL"
    )
    postgres_command.add_argument(
        "--input", required=True, type=Path, help="Stage 3 accepted JSONL file"
    )

    parquet_command = commands.add_parser(
        "parquet", help="validate accepted OCSF JSONL and write compressed Parquet"
    )
    parquet_command.add_argument(
        "--input", required=True, type=Path, help="Stage 3 accepted JSONL file"
    )
    parquet_command.add_argument(
        "--output", required=True, type=Path, help="Parquet output file"
    )
    parquet_command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the Parquet output file if it already exists",
    )

    report_command = commands.add_parser(
        "report", help="run PySpark analytics on a Stage 5 Parquet file"
    )
    report_command.add_argument(
        "--input", required=True, type=Path, help="Stage 5 OCSF Parquet file"
    )
    report_command.add_argument(
        "--output", required=True, type=Path, help="directory for CSV reports and summary JSON"
    )
    report_command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the complete report directory if it already exists",
    )

    postgres_report_command = commands.add_parser(
        "postgres-report", help="write read-only reports from PostgreSQL events"
    )
    postgres_report_command.add_argument(
        "--output", required=True, type=Path, help="directory for CSV reports and summary JSON"
    )
    postgres_report_command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the complete report directory if it already exists",
    )
    return parser


def write_preview(
    records: list[dict[str, Any]], source: str, input_path: Path, output_path: Path
) -> None:
    """Write one source-preserving record envelope per JSONL line."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as output_file:
        for record_number, record in enumerate(records, start=1):
            envelope = {
                "source": source,
                "source_file": input_path.name,
                "record_number": record_number,
                "record": record,
            }
            output_file.write(json.dumps(envelope, sort_keys=True) + "\n")


def run_ingest(args: argparse.Namespace) -> int:
    """Validate paths, parse the input, and write a JSONL ingestion preview."""
    input_path = args.input.expanduser().resolve()
    output_path = args.output.expanduser().resolve()

    if not input_path.is_file():
        raise ValueError(f"Input file does not exist: {input_path}")
    if input_path == output_path:
        raise ValueError("Input and output paths must be different")
    if output_path.exists() and not args.overwrite:
        raise ValueError(
            f"Output already exists: {output_path}. Use --overwrite to replace it."
        )

    text = input_path.read_text(encoding="utf-8")
    source = detect_source(text) if args.source == "auto" else args.source
    records = parse_records(text, source)
    write_preview(records, source, input_path, output_path)

    print(f"Source: {source}")
    print(f"Records read: {len(records)}")
    print(f"Preview written: {output_path}")
    print("Note: this is source-shaped ingestion output, not validated OCSF data.")
    return 0


def run_map(args: argparse.Namespace) -> int:
    """Apply a validated YAML mapping to input records and write JSONL."""
    input_path = args.input.expanduser().resolve()
    mapping_path = args.mapping.expanduser().resolve()
    output_path = args.output.expanduser().resolve()

    if not input_path.is_file():
        raise ValueError(f"Input file does not exist: {input_path}")
    if not mapping_path.is_file():
        raise ValueError(f"Mapping file does not exist: {mapping_path}")
    if input_path == output_path or mapping_path == output_path:
        raise ValueError("Output path must be different from input and mapping paths")
    if output_path.exists() and not args.overwrite:
        raise ValueError(
            f"Output already exists: {output_path}. Use --overwrite to replace it."
        )

    text = input_path.read_text(encoding="utf-8")
    source = detect_source(text)
    mapping = load_mapping(mapping_path, expected_source=source)
    source_records = parse_records(text, source)
    mapped_records = [apply_mapping(record, mapping) for record in source_records]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as output_file:
        for record_number, mapped_record in enumerate(mapped_records, start=1):
            envelope = {
                "source": source,
                "source_file": input_path.name,
                "mapping_file": mapping_path.name,
                "record_number": record_number,
                "mapped_record": mapped_record,
            }
            output_file.write(json.dumps(envelope, sort_keys=True) + "\n")

    print(f"Source: {source}")
    print(f"Records mapped: {len(mapped_records)}")
    print(f"Mapped preview written: {output_path}")
    print("Note: this is a generic mapped preview, not a validated OCSF event.")
    return 0


def run_ocsf(args: argparse.Namespace) -> int:
    """Transform and validate each input record, preserving failures in JSONL."""
    input_path = args.input.expanduser().resolve()
    output_path = args.output.expanduser().resolve()

    if not input_path.is_file():
        raise ValueError(f"Input file does not exist: {input_path}")
    if input_path == output_path:
        raise ValueError("Input and output paths must be different")
    if output_path.exists() and not args.overwrite:
        raise ValueError(
            f"Output already exists: {output_path}. Use --overwrite to replace it."
        )

    text = input_path.read_text(encoding="utf-8")
    source = detect_source(text)
    source_records = parse_records(text, source)
    run_id = uuid.uuid4().hex
    results: list[dict[str, Any]] = []
    valid_count = 0

    for record_number, source_record in enumerate(source_records, start=1):
        result: dict[str, Any] = {
            "run_id": run_id,
            "source": source,
            "source_file": input_path.name,
            "record_number": record_number,
        }
        try:
            class_name, event = transform_record(source, source_record)
            errors = validate_event(event, class_name)
            result["class_name"] = class_name
            result["event"] = event
            if errors:
                result["status"] = "invalid"
                result["errors"] = [
                    {"stage": "validation", "message": message} for message in errors
                ]
            else:
                result["status"] = "valid"
                valid_count += 1
        except OcsfTransformError as error:
            result["status"] = "invalid"
            result["errors"] = [{"stage": "transformation", "message": str(error)}]
        results.append(result)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as output_file:
        for result in results:
            output_file.write(json.dumps(result, sort_keys=True) + "\n")

    invalid_count = len(results) - valid_count
    print(f"Source: {source}")
    print(f"OCSF schema version: {OCSF_VERSION}")
    print(f"Run ID: {run_id}")
    print(f"Records processed: {len(results)}")
    print(f"Valid events: {valid_count}")
    print(f"Invalid records retained in review output: {invalid_count}")
    print(f"Review JSONL written: {output_path}")
    print("Note: local checks cover the supported OCSF subset, not the complete compiled schema.")
    return 1 if invalid_count else 0


def run_dedupe(args: argparse.Namespace) -> int:
    """Fingerprint OCSF events and route duplicates and invalid rows explicitly."""
    summary = deduplicate_file(
        args.input,
        args.accepted,
        args.duplicates,
        args.quarantine,
        overwrite=args.overwrite,
    )
    print(f"Accepted unique events: {summary.accepted}")
    print(f"Duplicate events: {summary.duplicates}")
    print(f"Quarantined records: {summary.quarantined}")
    print(f"Accepted JSONL: {args.accepted.expanduser().resolve()}")
    print(f"Duplicates JSONL: {args.duplicates.expanduser().resolve()}")
    print(f"Quarantine JSONL: {args.quarantine.expanduser().resolve()}")
    print("Note: deduplication is batch-local to this input file.")
    return 1 if summary.quarantined else 0


def run_postgres(args: argparse.Namespace) -> int:
    """Persist accepted events into the idempotent PostgreSQL event table."""
    try:
        from dotenv import load_dotenv
    except ImportError as error:
        raise ValueError(
            "PostgreSQL support needs installed project requirements; "
            "run pip install -r requirements.txt"
        ) from error
    load_dotenv(override=False)
    summary = store_accepted_file(args.input)
    print(f"Accepted-file rows processed: {summary.input_records}")
    print(f"New database events inserted: {summary.inserted}")
    print(f"Already present (idempotent no-op): {summary.already_present}")
    print("PostgreSQL table: threatstream_events")
    return 0


def run_parquet(args: argparse.Namespace) -> int:
    """Write accepted and revalidated OCSF events to a compressed Parquet file."""
    summary = write_accepted_parquet(
        args.input,
        args.output,
        overwrite=args.overwrite,
    )
    print(f"Parquet rows written: {summary.rows_written}")
    print(f"Parquet file: {summary.output_path}")
    print("Compression: Zstandard (zstd)")
    print("Schema: OCSF 1.10.0 typed columns plus full event_json payload")
    return 0


def run_postgres_report(args: argparse.Namespace) -> int:
    """Generate read-only aggregation reports from PostgreSQL."""
    try:
        from dotenv import load_dotenv
    except ImportError as error:
        raise ValueError(
            "PostgreSQL reporting needs installed project requirements; "
            "run pip install -r requirements.txt"
        ) from error
    load_dotenv(override=False)
    summary = generate_postgres_reports(
        args.output,
        overwrite=args.overwrite,
    )
    print(f"Events analyzed: {summary.event_count}")
    print(f"Reports written to: {summary.output_dir}")
    print("Reports: counts by OCSF class, counts by source, and daily UTC counts")
    return 0


def run_report(args: argparse.Namespace) -> int:
    """Generate local PySpark summary reports from a Stage 5 Parquet file."""
    summary = generate_reports(
        args.input,
        args.output,
        overwrite=args.overwrite,
    )
    print(f"Events analyzed: {summary.event_count}")
    print(f"Reports written to: {summary.output_dir}")
    print("Reports: counts by OCSF class, counts by source, and daily UTC counts")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the requested command and turn expected input errors into a message."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "ingest":
            return run_ingest(args)
        if args.command == "map":
            return run_map(args)
        if args.command == "ocsf":
            return run_ocsf(args)
        if args.command == "dedupe":
            return run_dedupe(args)
        if args.command == "postgres":
            return run_postgres(args)
        if args.command == "parquet":
            return run_parquet(args)
        if args.command == "report":
            return run_report(args)
        if args.command == "postgres-report":
            return run_postgres_report(args)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    parser.error("No command was selected")
    return 2
