# ThreatStream Engine

**Stage 0 — runnable ingestion preview (synthetic inputs only)**

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps them to a pinned OCSF version, validates and deduplicates events, stores them in PostgreSQL and Parquet, then produces PySpark reports.

## What works in this Stage 0 starter

- A runnable Python command-line application.
- Source detection for the sample formats below.
- CloudTrail JSON `Records` parsing.
- AWS VPC Flow Logs in the standard 14-column default text format.
- JSONL ingestion-preview output, with one record envelope per input event.
- A guard that refuses to overwrite an existing output unless `--overwrite` is supplied.
- Small synthetic fixtures and standard-library unit tests.

## What is intentionally not implemented yet

This is an ingestion preview, **not an OCSF-normalized dataset**. It does not yet include YAML mappings, OCSF class selection, authoritative OCSF schema validation, quarantine, fingerprints, PostgreSQL writes, Parquet writes, retry tracking, or PySpark analytics. The raw source record is preserved in the preview output; it is not claimed to be a valid OCSF event.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

## Requirements

- Windows PowerShell and Python 3.11 or later.
- No third-party Python packages are required in Stage 0.
- Java and Docker are not required to run this ingestion preview. We will verify them in later setup steps for Spark and PostgreSQL.

## Install on F: (PowerShell)

Save/extract the project under `F:\Projects\ThreatStream-Engine`. Avoid `C:\Windows\System32` and avoid extracting the archive on the nearly-full C: drive.

```powershell
Set-Location F:\Projects\ThreatStream-Engine
py -3.11 -m venv .venv
```

The virtual environment lives on F:. Python itself may remain installed on C:; that is normal. Stage 0 has no external dependencies, so do not run `pip install` yet.

## Run the application

The PowerShell launcher sets `PYTHONPATH` to this repository's `src` directory and runs the package with the project virtual environment when available. An optional environment diagnostic is included too:

```powershell
.\.venv\Scripts\python.exe scripts\verify_environment.py
.\scripts\run.ps1 --help
.\scripts\run.ps1 ingest --input .\data\samples\cloudtrail_synthetic.json --output .\data\staging\cloudtrail_preview.jsonl
.\scripts\run.ps1 ingest --input .\data\samples\vpc_flow_synthetic.log --output .\data\staging\vpc_flow_preview.jsonl
```

To repeat a command with the same output path, explicitly allow replacement:

```powershell
.\scripts\run.ps1 ingest --input .\data\samples\cloudtrail_synthetic.json --output .\data\staging\cloudtrail_preview.jsonl --overwrite
```

On the first run, the program creates the staging output directory. Each output line is a JSON object containing `source`, `source_file`, `record_number`, and `record`. The `record` remains source-shaped; later phases will add transformations and validation.

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests use Python's built-in `unittest`; no test framework installation is needed.

## Example preview record

The CloudTrail fixture is synthetic and uses documentation-only IP space. Its first output line has this general structure:

```json
{"record":{"awsRegion":"us-east-1","eventName":"ListBuckets","eventSource":"s3.amazonaws.com"},"record_number":1,"source":"cloudtrail","source_file":"cloudtrail_synthetic.json"}
```

The real preview also preserves the rest of the source record. The VPC fixture uses the standard 14 default fields and retains their values as strings. Custom VPC Flow Log formats are not supported by this first slice.

## Git: first commit

From the repository root:

```powershell
git init
git status --short
git add .
git commit -m "feat: add Stage 0 log ingestion preview"
git branch -M main
```

Create an empty repository on GitHub, then add the URL GitHub provides:

```powershell
$repoUrl = Read-Host "Paste your GitHub repository HTTPS URL"
git remote add origin $repoUrl
git push -u origin main
```

`.gitignore` excludes `.env`, virtual environments, and local raw/staging/processed/quarantine/report data. The small synthetic source fixtures are intentionally committed under `data/samples/`.

## Next incremental steps

1. Review the input and preview output together; run the tests.
2. Agree on the supported raw formats and add fixtures only when understood.
3. Pin an OCSF schema release and verify class/field details against authoritative documentation.
4. Implement YAML mapping and validation only after that verification.
5. Add PostgreSQL and Parquet outputs with separately tracked statuses and idempotent retry behavior.
6. Add PySpark analytics after normalized Parquet output exists.

This is a local learning project in progress—not a production-ready security platform.
