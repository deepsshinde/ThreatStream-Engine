# 🛡️ ThreatStream Engine

**Turns raw AWS security logs into clean, deduplicated, query-ready data.**

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)
![Parquet](https://img.shields.io/badge/Apache-Parquet-50ABF1)
![PySpark](https://img.shields.io/badge/PySpark-reports-E25A1C?logo=apachespark&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

CloudTrail and VPC Flow Logs describe activity in very different shapes. ThreatStream Engine maps supported events to one common format, [OCSF](https://schema.ocsf.io/) 1.10.0, so they can be stored and analysed together.

## 🔄 How it works

```mermaid
flowchart LR
    A[CloudTrail JSON<br>VPC Flow Logs] --> B[Transform to OCSF<br>and validate]
    B --> C[Fingerprint<br>and deduplicate]
    C -->|accepted| D[(PostgreSQL)]
    C -->|accepted| E[Parquet]
    C -->|repeats| F[Duplicates file]
    C -->|bad rows| G[Quarantine file]
    D --> H[SQL reports]
    E --> I[PySpark reports]
```

## ✨ Highlights

- **Bad data is kept, not lost.** Invalid rows go to quarantine with the reason.
- **Safe to reload.** Loading the same events into PostgreSQL again adds no rows.
- **All or nothing.** One bad row rolls back the whole database load.
- **Built with scale in mind.** VPC logs are transformed line by line, database inserts are batched, and deduplication keeps its fingerprint index on disk (temporary SQLite) instead of in memory.
- **Repeatable testing.** A seeded generator creates synthetic VPC logs, including duplicate and bad rows.

## 📊 Measured results

| Test (Windows laptop) | Before | After |
|---|---|---|
| Memory to transform 100K VPC rows | 386 MB | **25 MB** (about 93% less) |
| Time to transform 100K VPC rows | **6.7 s** | 8.8 s (the cost of saving memory) |
| Fresh PostgreSQL load, 10K rows | 22.2 s | **5.3 s** (single run, preliminary) |

A mixed 10K-row run gave 9,000 accepted, 500 duplicates and 500 quarantined. Runs at 1 million rows are still to be done. The disk-based deduplication index is meant for large inputs; at 10K rows it was slightly slower, so no speed gain is claimed. Full notes: [Stage 8 results](docs/stage8-results.md) and [Stage 9 index design](docs/stage9-dedupe-index.md).

## 🧩 Supported events

| Input | OCSF class |
|---|---|
| CloudTrail API calls | API Activity (6003) |
| CloudTrail `ConsoleLogin` | Authentication (3002) |
| VPC Flow Logs (default 14 fields) | Network Activity (4001) |

## 🚀 Quick start (Windows PowerShell)

You need Python 3.11+ and Docker Desktop. Run these from the project folder.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PYTHONPATH = Join-Path $PWD "src"
$py = ".\.venv\Scripts\python.exe"

# 1. Transform and deduplicate
& $py -m threatstream ocsf --input data\samples\vpc_flow_synthetic.log --output data\staging\review.jsonl
& $py -m threatstream dedupe --input data\staging\review.jsonl --accepted data\staging\accepted.jsonl --duplicates data\staging\duplicates.jsonl --quarantine data\staging\quarantine.jsonl

# 2. Set both database passwords in .env, save, then continue
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

```powershell
# 3. Store
docker compose up -d --wait
& $py -m threatstream postgres --input data\staging\accepted.jsonl
& $py -m threatstream parquet --input data\staging\accepted.jsonl --output data\staging\accepted.parquet

# 4. Report
& $py -m threatstream postgres-report --output data\reports\postgres
```

**Spark reports (optional, needs Java 17+):**

```powershell
& $py -m pip install -r requirements-spark.txt
& $py -m threatstream report --input data\staging\accepted.parquet --output data\reports\spark
```

**Generate test data:**

```powershell
& $py -m threatstream generate-vpc --output data\raw\vpc_10k.log --rows 10000 --seed 811
```

Both report types give counts by event class, source and day (UTC). Existing outputs are protected; add `--overwrite` to replace them.

## ✅ Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The suite has 61 tests. Spark tests need the optional Spark setup.

## 📁 Project layout

| Path | Contents |
|---|---|
| `src/threatstream/` | Pipeline code |
| `tests/` | Tests |
| `scripts/` | Benchmark and helper scripts |
| `mappings/` | YAML field mappings for the `map` preview command (not used by the OCSF transforms) |
| `data/samples/` | Small synthetic logs |

## ⚠️ Limitations

- Batch processing only, not real time.
- No threat detection rules yet.
- Covers a subset of OCSF, not the full schema.
- Deduplication works within one file; PostgreSQL also blocks repeats across runs.
- A learning project on synthetic data, not a production system.

## 🗺️ Next

Airflow scheduling, SQL models for security questions, and larger scale tests.