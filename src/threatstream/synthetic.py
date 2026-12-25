"""Streaming deterministic synthetic VPC Flow Log generation for Stage 8."""

from __future__ import annotations

import os
import random
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class VpcGenerationSummary:
    """Exact row mix written by one generator run."""

    total_rows: int
    unique_valid_rows: int
    duplicate_rows: int
    malformed_rows: int
    ocsf_invalid_rows: int
    output_path: Path
    seed: int


def _count_for_percent(total: int, percent: float) -> int:
    """Round down so category totals are deterministic and never exceed total."""
    return int(total * percent / 100.0)


def _valid_vpc_line(index: int, seed: int) -> str:
    """Build one valid default-format VPC Flow row without shared mutable state."""
    rng = random.Random(seed ^ (index * 0x9E3779B97F4A7C15))
    source_host = 1 + (index % 253)
    destination_host = 1 + ((index * 17 + 11) % 253)
    protocol = rng.choice((6, 17))
    start = 1_800_000_000 + index
    end = start + rng.randint(1, 60)
    source_port = rng.randint(1024, 65535)
    destination_port = rng.choice((53, 80, 443, 5432))
    packets = rng.randint(1, 200)
    byte_count = packets * rng.randint(40, 1500)
    action = "ACCEPT" if rng.random() < 0.8 else "REJECT"
    return " ".join(
        (
            "2",
            "111122223333",
            f"eni-{index % 1_000_000:06x}",
            f"198.51.100.{source_host}",
            f"10.{(index // 65_536) % 250}.{(index // 256) % 256}.{destination_host}",
            str(source_port),
            str(destination_port),
            str(protocol),
            str(packets),
            str(byte_count),
            str(start),
            str(end),
            action,
            "OK",
        )
    )


def _invalid_vpc_line(index: int, seed: int) -> str:
    """Build a parseable 14-field line whose source IP fails OCSF IP validation."""
    fields = _valid_vpc_line(index, seed).split()
    fields[3] = "999.999.999.999"
    return " ".join(fields)


def generate_vpc_flow_file(
    output_path: Path,
    *,
    rows: int,
    seed: int = 20261213,
    duplicate_percent: float = 0.0,
    malformed_percent: float = 0.0,
    ocsf_invalid_percent: float = 0.0,
    overwrite: bool = False,
) -> VpcGenerationSummary:
    """Write a deterministic synthetic file incrementally and atomically.

    ``rows`` counts physical non-empty input rows. Percentages are calculated
    against that total and rounded down independently; all remaining rows are
    unique valid events. Duplicate rows are exact copies of earlier unique rows.
    Malformed rows have the wrong field count. OCSF-invalid rows have 14 parseable
    fields but an invalid source IP. The generator retains no dataset-sized list.
    """
    if rows < 1:
        raise ValueError("rows must be a positive integer")
    for name, percent in (
        ("duplicate_percent", duplicate_percent),
        ("malformed_percent", malformed_percent),
        ("ocsf_invalid_percent", ocsf_invalid_percent),
    ):
        if not 0.0 <= percent <= 100.0:
            raise ValueError(f"{name} must be between 0 and 100")

    if duplicate_percent + malformed_percent + ocsf_invalid_percent > 100.0:
        raise ValueError("duplicate, malformed, and OCSF-invalid percentages must sum to 100 or less")

    duplicates = _count_for_percent(rows, duplicate_percent)
    malformed = _count_for_percent(rows, malformed_percent)
    ocsf_invalid = _count_for_percent(rows, ocsf_invalid_percent)
    unique_valid = rows - duplicates - malformed - ocsf_invalid
    if unique_valid < 1:
        raise ValueError(
            "percentages leave no unique valid rows; at least one is required "
            "to provide duplicate source records"
        )

    target = output_path.expanduser().resolve()
    if target.exists() and not overwrite:
        raise ValueError(f"Output already exists: {target}. Use --overwrite to replace it.")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    try:
        rng = random.Random(seed)
        with temporary_path.open("w", encoding="utf-8", newline="\n") as output_file:
            # Put malformed rows first so the resilient streaming test can verify
            # that later valid rows are still processed after parse failures.
            for row_index in range(malformed):
                output_file.write(f"malformed row seed={seed} index={row_index}\n")

            # Generate unique records directly into the destination stream.
            for row_index in range(unique_valid):
                output_file.write(_valid_vpc_line(row_index, seed) + "\n")

            # Duplicate references always point to a preceding unique record.
            for duplicate_index in range(duplicates):
                original_index = rng.randrange(unique_valid)
                output_file.write(_valid_vpc_line(original_index, seed) + "\n")

            # Semantic/OCSF-invalid rows are syntactically valid 14-field records.
            for invalid_index in range(ocsf_invalid):
                source_index = unique_valid + invalid_index
                output_file.write(_invalid_vpc_line(source_index, seed) + "\n")
        os.replace(temporary_path, target)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    return VpcGenerationSummary(
        total_rows=rows,
        unique_valid_rows=unique_valid,
        duplicate_rows=duplicates,
        malformed_rows=malformed,
        ocsf_invalid_rows=ocsf_invalid,
        output_path=target,
        seed=seed,
    )
