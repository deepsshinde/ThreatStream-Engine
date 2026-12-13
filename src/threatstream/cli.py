"""Command-line entry point for the Stage 0 ingestion preview."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .ingestion import detect_source, parse_records


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser and its supported arguments."""
    parser = argparse.ArgumentParser(
        prog="threatstream",
        description="ThreatStream Engine: batch log ingestion preview (Stage 0)",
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


def main(argv: list[str] | None = None) -> int:
    """Run the requested command and turn expected input errors into a message."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "ingest":
            return run_ingest(args)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    parser.error("No command was selected")
    return 2
