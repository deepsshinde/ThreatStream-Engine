"""Command-line entry point for the ThreatStream batch pipeline."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .dedupe import deduplicate_file
from .ingestion import (
    VpcFlowParseError,
    detect_source,
    detect_source_file,
    parse_records,
    parse_vpc_flow_line,
)
from .mapping_engine import apply_mapping, load_mapping
from .ocsf import OCSF_VERSION, OcsfTransformError, transform_record, validate_event
from .postgres_storage import store_accepted_file
from .parquet_storage import write_accepted_parquet
from .reports import generate_reports
from .postgres_reporting import generate_postgres_reports
from .synthetic import generate_vpc_flow_file


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser and its supported arguments."""
    parser = argparse.ArgumentParser(
        prog="threatstream",
        description="ThreatStream Engine: batch security telemetry ETL, focused OCSF validation, storage, reports, and scale benchmarks",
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
        "--source",
        choices=("auto", "cloudtrail", "vpc_flow"),
        default="auto",
        help="source format; auto-detect by default, or force VPC parsing for malformed-only files",
    )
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
    dedupe_command.add_argument(
        "--temp-dir",
        type=Path,
        help="directory for the temporary on-disk fingerprint index (default: accepted output folder)",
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

    generate_vpc_command = commands.add_parser(
        "generate-vpc", help="write deterministic synthetic default-format VPC Flow rows"
    )
    generate_vpc_command.add_argument("--output", required=True, type=Path, help="generated VPC log file")
    generate_vpc_command.add_argument("--rows", required=True, type=int, help="total physical input rows")
    generate_vpc_command.add_argument("--seed", type=int, default=20261213, help="fixed random seed")
    generate_vpc_command.add_argument("--duplicate-percent", type=float, default=0.0)
    generate_vpc_command.add_argument("--malformed-percent", type=float, default=0.0)
    generate_vpc_command.add_argument("--ocsf-invalid-percent", type=float, default=0.0)
    generate_vpc_command.add_argument("--overwrite", action="store_true")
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


def _atomic_review_output(output_path: Path) -> tuple[int, Path]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output_path.name}.", suffix=".tmp", dir=output_path.parent
    )
    return descriptor, Path(temporary_name)


def _write_review_row(output_file: Any, row: dict[str, Any]) -> None:
    output_file.write(json.dumps(row, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n")


def _transform_review_row(
    source_record: dict[str, Any],
    *,
    source: str,
    source_file: str,
    record_number: int,
    run_id: str,
) -> tuple[dict[str, Any], bool]:
    row: dict[str, Any] = {
        "run_id": run_id,
        "source": source,
        "source_file": source_file,
        "record_number": record_number,
    }
    try:
        class_name, event = transform_record(source, source_record)
        row["class_name"] = class_name
        row["event"] = event
        errors = validate_event(event, class_name)
        if errors:
            row["status"] = "invalid"
            row["errors"] = [
                {"stage": "validation", "message": message} for message in errors
            ]
            return row, False
        row["status"] = "valid"
        return row, True
    except OcsfTransformError as error:
        row["status"] = "invalid"
        row["errors"] = [{"stage": "transformation", "message": str(error)}]
        return row, False


def _print_ocsf_summary(
    source: str, run_id: str, processed: int, valid: int, output_path: Path
) -> int:
    invalid = processed - valid
    print(f"Source: {source}")
    print(f"OCSF schema version: {OCSF_VERSION}")
    print(f"Run ID: {run_id}")
    print(f"Records processed: {processed}")
    print(f"Valid events: {valid}")
    print(f"Invalid records retained in review output: {invalid}")
    print(f"Review JSONL written: {output_path}")
    print("Note: local checks cover the supported OCSF subset, not the complete compiled schema.")
    return 1 if invalid else 0


def run_ocsf(args: argparse.Namespace) -> int:
    """Transform to OCSF, streaming VPC rows and retaining per-row failures."""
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

    source = detect_source_file(input_path) if args.source == "auto" else args.source
    run_id = uuid.uuid4().hex
    descriptor, temporary_path = _atomic_review_output(output_path)
    processed = 0
    valid_count = 0
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output_file:
            if source == "vpc_flow":
                # Keep one raw line and one review envelope in memory at a time.
                with input_path.open("r", encoding="utf-8") as input_file:
                    for record_number, raw_line in enumerate(input_file, start=1):
                        if not raw_line.strip():
                            continue
                        processed += 1
                        try:
                            source_record = parse_vpc_flow_line(
                                raw_line, line_number=record_number
                            )
                        except VpcFlowParseError as error:
                            row = {
                                "run_id": run_id,
                                "source": source,
                                "source_file": input_path.name,
                                "record_number": record_number,
                                "status": "invalid",
                                "errors": [{"stage": "parsing", "message": str(error)}],
                                "raw_line": raw_line.rstrip("\r\n"),
                            }
                            _write_review_row(output_file, row)
                            continue
                        row, is_valid = _transform_review_row(
                            source_record,
                            source=source,
                            source_file=input_path.name,
                            record_number=record_number,
                            run_id=run_id,
                        )
                        _write_review_row(output_file, row)
                        valid_count += int(is_valid)
            else:
                # CloudTrail's supported JSON document is still parsed as one
                # JSON value; its source parser returns a list of records.
                text = input_path.read_text(encoding="utf-8")
                source_records = parse_records(text, source)
                for record_number, source_record in enumerate(source_records, start=1):
                    processed += 1
                    row, is_valid = _transform_review_row(
                        source_record,
                        source=source,
                        source_file=input_path.name,
                        record_number=record_number,
                        run_id=run_id,
                    )
                    _write_review_row(output_file, row)
                    valid_count += int(is_valid)
        os.replace(temporary_path, output_path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    return _print_ocsf_summary(source, run_id, processed, valid_count, output_path)


def run_dedupe(args: argparse.Namespace) -> int:
    """Fingerprint OCSF events and route duplicates and invalid rows explicitly."""
    summary = deduplicate_file(
        args.input,
        args.accepted,
        args.duplicates,
        args.quarantine,
        overwrite=args.overwrite,
        temp_dir=args.temp_dir,
    )
    print(f"Accepted unique events: {summary.accepted}")
    print(f"Duplicate events: {summary.duplicates}")
    print(f"Quarantined records: {summary.quarantined}")
    print(f"Accepted JSONL: {args.accepted.expanduser().resolve()}")
    print(f"Duplicates JSONL: {args.duplicates.expanduser().resolve()}")
    print(f"Quarantine JSONL: {args.quarantine.expanduser().resolve()}")
    print("Fingerprint index: temporary SQLite database, removed after the run")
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


def run_generate_vpc(args: argparse.Namespace) -> int:
    """Generate a deterministic VPC Flow Log benchmark input file."""
    summary = generate_vpc_flow_file(
        args.output,
        rows=args.rows,
        seed=args.seed,
        duplicate_percent=args.duplicate_percent,
        malformed_percent=args.malformed_percent,
        ocsf_invalid_percent=args.ocsf_invalid_percent,
        overwrite=args.overwrite,
    )
    print(f"Rows written: {summary.total_rows}")
    print(f"Unique valid rows: {summary.unique_valid_rows}")
    print(f"Exact duplicate rows: {summary.duplicate_rows}")
    print(f"Malformed rows: {summary.malformed_rows}")
    print(f"OCSF-invalid rows: {summary.ocsf_invalid_rows}")
    print(f"Seed: {summary.seed}")
    print(f"Output: {summary.output_path}")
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
        if args.command == "generate-vpc":
            return run_generate_vpc(args)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    parser.error("No command was selected")
    return 2
