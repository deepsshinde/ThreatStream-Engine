"""Unit tests for transactional/idempotent PostgreSQL event persistence."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from threatstream.dedupe import event_fingerprint
from threatstream.ingestion import parse_records
from threatstream.ocsf import transform_record
from threatstream.postgres_storage import (
    PostgresStorageError,
    connection_parameters,
    store_accepted_file,
)

SAMPLES = PROJECT_ROOT / "data" / "samples"
DB_ENV = {
    "THREATSTREAM_DB_HOST": "127.0.0.1",
    "THREATSTREAM_DB_PORT": "55432",
    "THREATSTREAM_DB_NAME": "threatstream",
    "THREATSTREAM_DB_USER": "threatstream",
    "THREATSTREAM_DB_PASSWORD": "unit-test-secret",
}


class FakeCursor:
    def __init__(self, rows: list[tuple[Any, ...]] | None = None) -> None:
        self.rows = rows or []

    def fetchone(self) -> tuple[Any, ...] | None:
        return self.rows[0] if self.rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return self.rows


class FakeDatabase:
    """Tiny transactional stand-in to test SQL parameters without a server."""

    def __init__(self) -> None:
        self.fingerprints: set[str] = set()
        self.inserted_rows: list[tuple[Any, ...]] = []
        self.committed = 0
        self.rolled_back = 0
        self.connection_params: dict[str, Any] | None = None
        self.insert_batch_sizes: list[int] = []

    def connect(self, **kwargs: Any) -> "FakeConnection":
        self.connection_params = kwargs
        return FakeConnection(self)


class FakeConnection:
    def __init__(self, database: FakeDatabase) -> None:
        self.database = database
        self.before: set[str] = set()
        self.before_rows = 0

    def __enter__(self) -> "FakeConnection":
        self.before = set(self.database.fingerprints)
        self.before_rows = len(self.database.inserted_rows)
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        if exc_type is None:
            self.database.committed += 1
        else:
            self.database.rolled_back += 1
            self.database.fingerprints = self.before
            del self.database.inserted_rows[self.before_rows :]
        return False

    def execute(self, query: str, params: tuple[Any, ...] | None = None) -> FakeCursor:
        if query.lstrip().startswith("INSERT INTO threatstream_events"):
            assert params is not None
            placeholders = query.split("VALUES", 1)[1].split("ON CONFLICT", 1)[0].count("%s")
            row_count = placeholders // 9
            self.database.insert_batch_sizes.append(row_count)
            inserted: list[tuple[Any, ...]] = []
            for offset in range(row_count):
                row = params[offset * 9 : (offset + 1) * 9]
                fingerprint = row[0]
                if fingerprint in self.database.fingerprints:
                    continue
                self.database.fingerprints.add(fingerprint)
                self.database.inserted_rows.append(row)
                inserted.append((fingerprint,))
            return FakeCursor(inserted)
        return FakeCursor()


def accepted_record() -> dict[str, Any]:
    raw = (SAMPLES / "cloudtrail_synthetic.json").read_text(encoding="utf-8")
    source_record = parse_records(raw, "cloudtrail")[0]
    class_name, event = transform_record("cloudtrail", source_record)
    return {
        "run_id": "test-run",
        "source": "cloudtrail",
        "source_file": "cloudtrail_synthetic.json",
        "record_number": 1,
        "status": "valid",
        "class_name": class_name,
        "event": event,
        "event_fingerprint": event_fingerprint(event),
        "dedupe_status": "accepted",
    }


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )


class PostgresStorageTests(unittest.TestCase):
    """Check configuration, persistence semantics, validation, and rollback."""

    def test_connection_parameters_require_password_and_parse_port(self) -> None:
        params = connection_parameters(DB_ENV)
        self.assertEqual(params["host"], "127.0.0.1")
        self.assertEqual(params["port"], 55432)
        self.assertEqual(params["dbname"], "threatstream")
        self.assertEqual(params["password"], "unit-test-secret")
        self.assertEqual(params["connect_timeout"], 5)

        missing = dict(DB_ENV)
        del missing["THREATSTREAM_DB_PASSWORD"]
        with self.assertRaisesRegex(PostgresStorageError, "THREATSTREAM_DB_PASSWORD"):
            connection_parameters(missing)

    def test_invalid_port_is_clear(self) -> None:
        env = dict(DB_ENV, THREATSTREAM_DB_PORT="bad")
        with self.assertRaisesRegex(PostgresStorageError, "must be an integer"):
            connection_parameters(env)

    def test_valid_event_inserts_then_rerun_is_database_duplicate(self) -> None:
        record = accepted_record()
        database = FakeDatabase()
        wrapper = lambda value: {"jsonb": value}

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "accepted.jsonl"
            write_jsonl(path, [record])
            first = store_accepted_file(
                path,
                environ=DB_ENV,
                connect_factory=database.connect,
                jsonb_factory=wrapper,
            )
            second = store_accepted_file(
                path,
                environ=DB_ENV,
                connect_factory=database.connect,
                jsonb_factory=wrapper,
            )

        self.assertEqual((first.input_records, first.inserted, first.already_present), (1, 1, 0))
        self.assertEqual((second.input_records, second.inserted, second.already_present), (1, 0, 1))
        self.assertEqual(len(database.fingerprints), 1)
        self.assertEqual(database.committed, 2)
        self.assertEqual(database.connection_params["password"], DB_ENV["THREATSTREAM_DB_PASSWORD"])
        params = database.inserted_rows[0]
        self.assertEqual(params[2], 6003)
        self.assertEqual(params[3], 1797156930000)
        self.assertEqual(params[8]["jsonb"]["class_uid"], 6003)

    def test_multi_row_insert_batches_preserve_duplicate_counts(self) -> None:
        first = accepted_record()
        second = copy.deepcopy(first)
        second["event"]["time"] += 1_000
        second["event_fingerprint"] = event_fingerprint(second["event"])
        third = copy.deepcopy(first)
        third["event"]["time"] += 2_000
        third["event_fingerprint"] = event_fingerprint(third["event"])
        database = FakeDatabase()

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "accepted.jsonl"
            write_jsonl(path, [first, second, first, third])
            summary = store_accepted_file(
                path,
                environ=DB_ENV,
                connect_factory=database.connect,
                jsonb_factory=lambda value: value,
                batch_size=2,
            )

        self.assertEqual(
            (summary.input_records, summary.inserted, summary.already_present),
            (4, 3, 1),
        )
        self.assertEqual(database.insert_batch_sizes, [2, 2])
        self.assertEqual(len(database.fingerprints), 3)
        self.assertEqual(database.committed, 1)

    def test_tampered_fingerprint_is_rejected(self) -> None:
        record = accepted_record()
        record["event_fingerprint"] = "0" * 64
        database = FakeDatabase()

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "accepted.jsonl"
            write_jsonl(path, [record])
            with self.assertRaisesRegex(PostgresStorageError, "does not match"):
                store_accepted_file(
                    path,
                    environ=DB_ENV,
                    connect_factory=database.connect,
                    jsonb_factory=lambda value: value,
                )

        self.assertEqual(database.rolled_back, 1)
        self.assertEqual(database.committed, 0)
        self.assertEqual(database.fingerprints, set())

    def test_any_bad_row_rolls_back_whole_batch(self) -> None:
        good = accepted_record()
        bad = copy.deepcopy(good)
        bad["dedupe_status"] = "duplicate"
        database = FakeDatabase()

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "accepted.jsonl"
            write_jsonl(path, [good, bad])
            with self.assertRaisesRegex(PostgresStorageError, "dedupe_status must be 'accepted'"):
                store_accepted_file(
                    path,
                    environ=DB_ENV,
                    connect_factory=database.connect,
                    jsonb_factory=lambda value: value,
                )

        self.assertEqual(database.rolled_back, 1)
        self.assertEqual(database.committed, 0)
        self.assertEqual(database.fingerprints, set())
        self.assertEqual(database.inserted_rows, [])

    def test_malformed_line_fails_with_line_number(self) -> None:
        database = FakeDatabase()
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "accepted.jsonl"
            write_jsonl(path, [accepted_record()])
            with path.open("a", encoding="utf-8") as output_file:
                output_file.write("not json\n")
            with self.assertRaisesRegex(PostgresStorageError, "line 2: malformed JSON"):
                store_accepted_file(
                    path,
                    environ=DB_ENV,
                    connect_factory=database.connect,
                    jsonb_factory=lambda value: value,
                )
        self.assertEqual(database.rolled_back, 1)


if __name__ == "__main__":
    unittest.main()
