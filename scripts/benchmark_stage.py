"""Measure one ThreatStream pipeline stage, including descendant-process RSS."""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

try:
    import psutil
except ImportError as error:  # pragma: no cover - exercised by user installation
    raise SystemExit(
        "Benchmark memory sampling needs optional psutil. "
        "Install it with: python -m pip install -r requirements-benchmark.txt"
    ) from error

REPO_ROOT = Path(__file__).resolve().parents[1]
COUNT_PATTERNS = {
    "records_processed": r"Records processed:\s*(\d+)",
    "valid_events": r"Valid events:\s*(\d+)",
    "invalid_records": r"Invalid records retained in review output:\s*(\d+)",
    "accepted": r"Accepted unique events:\s*(\d+)",
    "duplicates": r"Duplicate events:\s*(\d+)",
    "quarantined": r"Quarantined records:\s*(\d+)",
    "postgres_input_rows": r"Accepted-file rows processed:\s*(\d+)",
    "postgres_inserted": r"New database events inserted:\s*(\d+)",
    "postgres_already_present": r"Already present \(idempotent no-op\):\s*(\d+)",
    "parquet_rows": r"Parquet rows written:\s*(\d+)",
    "events_analyzed": r"Events analyzed:\s*(\d+)",
}
CSV_FIELDS = [
    "stage",
    "dataset_label",
    "input_file",
    "output_dir",
    "input_bytes",
    "elapsed_seconds",
    "peak_process_tree_rss_bytes",
    "records_per_second",
    "exit_code",
    "counts_json",
    "python_version",
    "platform",
    "memory_sample_interval_ms",
]


def _process_tree_rss(root_pid: int) -> int:
    try:
        root = psutil.Process(root_pid)
        processes = [root, *root.children(recursive=True)]
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0
    rss = 0
    for process in processes:
        try:
            rss += process.memory_info().rss
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return rss


def _make_command(stage: str, input_path: Path, output_dir: Path) -> list[str]:
    module = [sys.executable, "-m", "threatstream"]
    if stage == "ocsf":
        return module + [
            "ocsf", "--source", "vpc_flow", "--input", str(input_path), "--output", str(output_dir / "review.jsonl")
        ]
    if stage == "dedupe":
        return module + [
            "dedupe",
            "--input", str(input_path),
            "--accepted", str(output_dir / "accepted.jsonl"),
            "--duplicates", str(output_dir / "duplicates.jsonl"),
            "--quarantine", str(output_dir / "quarantine.jsonl"),
        ]
    if stage == "postgres":
        return module + ["postgres", "--input", str(input_path)]
    if stage == "parquet":
        return module + [
            "parquet", "--input", str(input_path), "--output", str(output_dir / "events.parquet")
        ]
    if stage == "spark-report":
        return module + [
            "report", "--input", str(input_path), "--output", str(output_dir / "reports")
        ]
    raise ValueError(f"Unsupported stage: {stage}")


def _parse_counts(stdout: str, stage: str) -> tuple[dict[str, int], int | None]:
    counts: dict[str, int] = {}
    for name, pattern in COUNT_PATTERNS.items():
        match = re.search(pattern, stdout)
        if match:
            counts[name] = int(match.group(1))
    if "records_processed" in counts:
        processed = counts["records_processed"]
    elif "postgres_input_rows" in counts:
        processed = counts["postgres_input_rows"]
    elif "parquet_rows" in counts:
        processed = counts["parquet_rows"]
    elif "events_analyzed" in counts:
        processed = counts["events_analyzed"]
    elif stage == "dedupe" and all(key in counts for key in ("accepted", "duplicates", "quarantined")):
        processed = counts["accepted"] + counts["duplicates"] + counts["quarantined"]
    else:
        processed = None
    return counts, processed


def _append_result(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    needs_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=CSV_FIELDS, lineterminator="\n")
        if needs_header:
            writer.writeheader()
        writer.writerow(row)


def run_benchmark(args: argparse.Namespace) -> int:
    input_path = args.input.expanduser().resolve()
    output_dir = args.output_dir.expanduser().resolve()
    results_path = args.results_csv.expanduser().resolve()
    if not input_path.is_file():
        raise ValueError(f"Input file does not exist: {input_path}")
    if input_path == output_dir or input_path.is_relative_to(output_dir):
        raise ValueError("Benchmark output directory must not contain the input file")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError(f"Benchmark output directory must be empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    command = _make_command(args.stage, input_path, output_dir)
    environment = os.environ.copy()
    if args.env_file is not None:
        env_file = args.env_file.expanduser().resolve()
        if not env_file.is_file():
            raise ValueError(f"Benchmark environment file does not exist: {env_file}")
        try:
            from dotenv import dotenv_values
        except ImportError as error:
            raise ValueError("--env-file needs python-dotenv from requirements.txt") from error
        for key, value in dotenv_values(env_file).items():
            if value is not None:
                environment.setdefault(key, value)
    source_root = str(REPO_ROOT / "src")
    old_pythonpath = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = source_root if not old_pythonpath else source_root + os.pathsep + old_pythonpath
    stdout_path = output_dir / "stdout.txt"
    stderr_path = output_dir / "stderr.txt"

    started = time.perf_counter()
    peak_rss = 0
    with stdout_path.open("w", encoding="utf-8") as stdout_file, stderr_path.open(
        "w", encoding="utf-8"
    ) as stderr_file:
        process = subprocess.Popen(
            command,
            cwd=REPO_ROOT,
            env=environment,
            stdout=stdout_file,
            stderr=stderr_file,
        )
        while process.poll() is None:
            peak_rss = max(peak_rss, _process_tree_rss(process.pid))
            time.sleep(args.sample_interval_ms / 1000.0)
        peak_rss = max(peak_rss, _process_tree_rss(process.pid))
        exit_code = process.returncode
    elapsed = time.perf_counter() - started

    stdout = stdout_path.read_text(encoding="utf-8", errors="replace")
    counts, processed = _parse_counts(stdout, args.stage)
    throughput = processed / elapsed if processed is not None and elapsed > 0 else None
    row = {
        "stage": args.stage,
        "dataset_label": args.dataset_label or input_path.stem,
        "input_file": str(input_path),
        "output_dir": str(output_dir),
        "input_bytes": input_path.stat().st_size,
        "elapsed_seconds": f"{elapsed:.6f}",
        "peak_process_tree_rss_bytes": peak_rss,
        "records_per_second": "" if throughput is None else f"{throughput:.3f}",
        "exit_code": exit_code,
        "counts_json": json.dumps(counts, sort_keys=True),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "memory_sample_interval_ms": args.sample_interval_ms,
    }
    _append_result(results_path, row)
    (output_dir / "benchmark.json").write_text(
        json.dumps(row, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    print(f"Stage: {args.stage}")
    print(f"Elapsed seconds: {elapsed:.6f}")
    print(f"Peak process-tree RSS (sampled): {peak_rss} bytes")
    print(f"Records per second: {row['records_per_second'] or 'not reported'}")
    print(f"Exit code: {exit_code}")
    print(f"Counts: {json.dumps(counts, sort_keys=True)}")
    print(f"Benchmark row: {results_path}")
    print(f"Stage logs: {output_dir}")

    # The CLI uses status 1 to report quarantined/invalid rows after writing its
    # review artifacts. That is an expected completed bad-row test; status 2+
    # indicates an input/environment/operational failure.
    if args.stage in {"ocsf", "dedupe"} and exit_code in (0, 1):
        return 0
    return 0 if exit_code == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--stage", required=True,
        choices=("ocsf", "dedupe", "postgres", "parquet", "spark-report"),
    )
    parser.add_argument("--input", required=True, type=Path, help="input for the selected stage")
    parser.add_argument("--output-dir", required=True, type=Path, help="fresh artifact/log directory")
    parser.add_argument("--results-csv", type=Path, default=Path("data/benchmarks/results.csv"))
    parser.add_argument("--env-file", type=Path, help="optional dotenv file for isolated PostgreSQL benchmarks")
    parser.add_argument("--dataset-label", help="e.g. 10k-valid or 100k-mixed")
    parser.add_argument("--sample-interval-ms", type=int, default=100)
    return parser


if __name__ == "__main__":
    parser = build_parser()
    parsed = parser.parse_args()
    if parsed.sample_interval_ms < 10:
        parser.error("--sample-interval-ms must be at least 10")
    try:
        raise SystemExit(run_benchmark(parsed))
    except (OSError, ValueError) as error:
        parser.error(str(error))
