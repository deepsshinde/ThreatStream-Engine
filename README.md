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
hreatStream Engine
Stage 2 — source-aware transformations and focused OCSF 1.10.0 validation

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps events to a pinned OCSF version, validates and deduplicates events, stores approved events in PostgreSQL and Parquet, then produces PySpark reports.

Current implementation status
Implemented
Stage 0: synthetic fixtures, batch file reading, source detection, JSONL ingestion preview, and tests.
Stage 1: safe, configuration-driven generic YAML mapping preview.
Stage 2 (this increment): source-aware transformations for CloudTrail API events, CloudTrail ConsoleLogin, and default-format VPC Flow records; focused local checks against a pinned OCSF 1.10.0 contract; and a review JSONL output that retains every record, including transformation and validation failures.
OCSF class choices: API Activity (class_uid=6003), Authentication (3002), and Network Activity (4001).
Tests cover valid events for all three classes, invalid events, CLI output, and record/run attribution.
Not implemented
The checked-in contract is a focused subset, not the full compiled OCSF schema or a general-purpose validator for arbitrary OCSF events. OCSF metadata.profiles are not selected in this slice. Full schema validation, broad CloudTrail operation coverage, custom VPC Flow layouts, quarantine storage, event fingerprinting/deduplication, PostgreSQL, Parquet, retries, and PySpark analytics remain future work. A record marked valid means it passed the local supported-subset contract checks; do not interpret it as a certification against every OCSF rule.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

Requirements
Windows PowerShell and Python 3.11 or later.
Java and Docker are not needed for the Stage 0–2 Python previews.
PyYAML==6.0.4 is the only third-party runtime dependency; Stage 2 uses the Python standard library.
OCSF 1.10.0 is pinned locally in 
ocsf_1_10_0_contract.json
; Stage 2 does not call a live schema service at run time.
Install on F: (PowerShell)
The user's working copy is under F:\ThreatStream-Engine. Keep the virtual environment, package install, pip cache, and temporary files on F: given the low space on C:.

PowerShell

Set-Location F:\ThreatStream-Engine
py -3.11 -m venv .venv

New-Item -ItemType Directory -Force .\.pip-cache | Out-Null
New-Item -ItemType Directory -Force .\.tmp | Out-Null
$env:PIP_CACHE_DIR = Join-Path $PWD ".pip-cache"
$env:TEMP = Join-Path $PWD ".tmp"
$env:TMP = $env:TEMP

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
The Python installation itself may remain on C:. Do not install until you have checked that the commands can run safely; move Docker's data image to F: separately in Docker Desktop settings if/when Docker is needed.

Run the app
The launcher uses the project's virtual environment when present:

PowerShell

.\scripts\run.ps1 --help
.\scripts\run.ps1 --version
Stage 0: inspect raw ingestion previews
PowerShell

.\scripts\run.ps1 ingest --input .\data\samples\cloudtrail_synthetic.json --output .\data\staging\cloudtrail_ingested.jsonl
.\scripts\run.ps1 ingest --input .\data\samples\vpc_flow_synthetic.log --output .\data\staging\vpc_ingested.jsonl
Stage 1: generic YAML mapping preview
PowerShell

.\scripts\run.ps1 map --input .\data\samples\cloudtrail_synthetic.json --mapping .\mappings\cloudtrail_preview.yaml --output .\data\staging\cloudtrail_mapped.jsonl
.\scripts\run.ps1 map --input .\data\samples\vpc_flow_synthetic.log --mapping .\mappings\vpc_flow_preview.yaml --output .\data\staging\vpc_mapped.jsonl
Those are still generic previews and are not OCSF events.

Stage 2: transform and validate supported OCSF events
PowerShell

.\scripts\run.ps1 ocsf --input .\data\samples\cloudtrail_synthetic.json --output .\data\staging\cloudtrail_ocsf_review.jsonl
.\scripts\run.ps1 ocsf --input .\data\samples\cloudtrail_console_login_synthetic.json --output .\data\staging\console_login_ocsf_review.jsonl
.\scripts\run.ps1 ocsf --input .\data\samples\vpc_flow_synthetic.log --output .\data\staging\vpc_ocsf_review.jsonl
The first run should report one valid API Activity; the ConsoleLogin run, one valid Authentication event; and the VPC Flow run, two valid Network Activity events. Output paths are protected: if a file already exists, the command stops. Add --overwrite only when intentionally replacing it.

The Stage 2 command writes one review envelope per input record. Each envelope has run_id, source, source_file, record_number, and status. Valid records include event; failed records include errors and retain a candidate event when transformation completed. A run with any invalid record exits with code 1 after writing the review file; successful runs exit 0. Input/parse errors exit 2. Review the JSONL output and do not silently discard invalid records.

What Stage 2 maps
CloudTrail ConsoleLogin maps to Authentication. Other records with eventType=AwsApiCall map to API Activity; known operation prefixes map to their corresponding activity IDs and unrecognized names use Unknown (0). Other explicit CloudTrail event types are rejected by this mapping slice rather than mislabeled.
ConsoleLogin maps to Authentication Logon (activity_id=1) and maps its success/failure result into status_id.
Default-format VPC Flow records map to Network Activity Traffic (activity_id=6), with endpoint IP/ports, byte/packet counts, protocol number, and ACCEPT/REJECT action.
The mapper calculates type_uid = class_uid * 100 + activity_id, converts source time values into epoch milliseconds, and sets metadata.version to 1.10.0.
Source-aware transformations live in 
ocsf.py
, because event class selection, timestamps, and source-specific semantics need explicit logic. The focused class/object contract and source references are in 
ocsf_1_10_0_contract.json
. In particular, Authentication requires user and at least one of service or dst_endpoint; Network Activity applies an at-least-one endpoint constraint, so the validator does not incorrectly require both endpoints for every possible event.

Run tests
PowerShell

.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Expected: 23 tests pass in the current workspace. The tests use Python's built-in unittest; PyYAML is the only third-party dependency.

File guide

cli.py
 — ingest, generic map, and Stage 2 ocsf commands; each Stage 2 review row receives a run ID and source record number.

ocsf.py
 — source-aware CloudTrail/VPC transformations and focused local contract validation.

ocsf_1_10_0_contract.json
 — pinned 1.10.0 supported-class/object rules and official schema API source links.

cloudtrail_console_login_synthetic.json
 — separate authentication sample so the original Stage 1 CloudTrail fixture remains unchanged.

test_ocsf.py
 — valid/invalid transformation and CLI attribution tests.

mapping_engine.py
 and mappings/*_preview.yaml — Stage 1 generic mapper (kept separate from Stage 2 OCSF mapping).
The VPC parser still supports AWS's default 14-field format only. The current dotted path reader in the generic Stage 1 mapper walks dictionaries only; it does not index arrays.

Interview practice: Stage 2 Python files
Why have a separate ocsf.py instead of adding these rules to the YAML mapper?
Class selection, timestamp normalization, derived IDs, and source semantics require conditional logic. Keeping Stage 1's generic mapper separate avoids hiding those decisions in a less transparent configuration format.
What does type_uid represent, and how is it derived?
It uniquely identifies the class/activity combination. This implementation computes it as class_uid * 100 + activity_id and validates that equation.
Why is the validator described as focused rather than complete?
It checks the pinned base requirements, selected classes, nested objects, data types, enums, and constraints used by this increment. It does not carry the entire compiled OCSF schema, profile handling, every optional field rule, or every class.
Why does the Authentication validator accept either service or dst_endpoint?
OCSF 1.10.0 declares an at-least-one constraint for those fields. Requiring both would incorrectly reject otherwise valid events.
How does the pipeline avoid dropping bad records?
It writes a review envelope for every source record. Invalid rows include a source/run/record identifier and transformation or validation errors, and a run with invalid rows returns exit code 1.
Why is the VPC Flow direction marked Unknown?
A single flow row gives source and destination fields, but does not by itself establish the semantic initiator direction for all cases. The mapper avoids claiming more than the source guarantees.
Why use epoch milliseconds for OCSF time?
OCSF timestamp fields use UTC epoch milliseconds. CloudTrail ISO timestamps are parsed as timezone-aware datetimes; VPC seconds are multiplied by one thousand.
How would you extend the mapper safely?
Add one source/class rule, update the pinned contract only from an authoritative OCSF release, add passing and failing tests, retain per-record diagnostics, run the complete test suite, and review generated JSONL before committing.
Git: commit Stage 2
The Stage 1 commit was reported locally as d8ff6ce feat: add safe YAML mapping engine; pushing it was not confirmed. The Stage 2 files in this working folder are not connected to a Git repository, so run these commands in the user's Windows clone after copying/applying the changes. First inspect status and confirm the VPC fixture exception from Stage 1 is committed if the fixture is tracked:

PowerShell

Set-Location F:\ThreatStream-Engine
git status --short
git check-ignore -v .\data\samples\vpc_flow_synthetic.log
git add .gitignore README.md src/threatstream/__init__.py src/threatstream/cli.py src/threatstream/ocsf.py src/threatstream/ocsf_1_10_0_contract.json data/samples/cloudtrail_console_login_synthetic.json tests/test_ocsf.py
git diff --cached --check
git diff --cached --stat
If the VPC sample is ignored, verify 
.gitignore
 contains this exception and stage the ignore-file change too:

gitignore

*.log
!/data/samples/vpc_flow_synthetic.log
After tests pass and the staged diff looks right:

PowerShell

git commit -m "feat: add focused OCSF 1.10.0 transforms"
git push
Do not add .env, virtual environments, generated data/staging files, or other local data.
ThreatStream Engine
Stage 3 — deterministic event fingerprints, deduplication, and quarantine routing

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps events to a pinned OCSF version, validates and deduplicates events, stores approved events in PostgreSQL and Parquet, then produces PySpark reports.

Current implementation status
Implemented
Stage 0: synthetic fixtures, batch file reading, source detection, JSONL ingestion preview, and tests.
Stage 1: safe, configuration-driven generic YAML mapping preview.
Stage 2: source-aware transformations for CloudTrail API events, CloudTrail ConsoleLogin, and default-format VPC Flow records, with focused local checks against a pinned OCSF 1.10.0 contract.
Stage 3 (this increment): canonical SHA-256 fingerprints, batch-local duplicate detection, and separate accepted, duplicates, and quarantine JSONL outputs. Stage 3 rechecks each event against the supported OCSF contract instead of trusting an incoming status flag alone.
OCSF class choices: API Activity (class_uid=6003), Authentication (3002), and Network Activity (4001).
Tests cover transformations, local contract failures, deterministic fingerprints, duplicate routing, malformed JSONL, and output safety.
Not implemented
The checked-in OCSF contract is a focused subset, not the full compiled OCSF schema or a general-purpose validator for arbitrary OCSF events. OCSF metadata.profiles are not selected. Deduplication is exact-event and batch-local: it does not detect semantic near-duplicates or persist fingerprints across separate runs. Full schema validation, broad CloudTrail operation coverage, custom VPC Flow layouts, durable quarantine, persistent dedupe state, PostgreSQL, Parquet, retries, and PySpark analytics remain future work. A record marked valid means it passed the local supported-subset checks, not every OCSF rule.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

Requirements
Windows PowerShell and Python 3.11 or later.
Java and Docker are not needed for the Stage 0–3 Python previews.
PyYAML==6.0.4 is the only third-party runtime dependency; Stages 2–3 use the Python standard library.
OCSF 1.10.0 is pinned locally in 
ocsf_1_10_0_contract.json
; Stage 2 does not call a live schema service at run time.
Install on F: (PowerShell)
The user's working copy is under F:\ThreatStream-Engine. Keep the virtual environment, package install, pip cache, and temporary files on F: given the low space on C:.

PowerShell

Set-Location F:\ThreatStream-Engine
py -3.11 -m venv .venv

New-Item -ItemType Directory -Force .\.pip-cache | Out-Null
New-Item -ItemType Directory -Force .\.tmp | Out-Null
$env:PIP_CACHE_DIR = Join-Path $PWD ".pip-cache"
$env:TEMP = Join-Path $PWD ".tmp"
$env:TMP = $env:TEMP

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
The Python installation itself may remain on C:. Do not install until you have checked that the commands can run safely; move Docker's data image to F: separately in Docker Desktop settings if/when Docker is needed.

Run the app
The launcher uses the project's virtual environment when present:

PowerShell

.\scripts\run.ps1 --help
.\scripts\run.ps1 --version
Stage 0: inspect raw ingestion previews
PowerShell

.\scripts\run.ps1 ingest --input .\data\samples\cloudtrail_synthetic.json --output .\data\staging\cloudtrail_ingested.jsonl
.\scripts\run.ps1 ingest --input .\data\samples\vpc_flow_synthetic.log --output .\data\staging\vpc_ingested.jsonl
Stage 1: generic YAML mapping preview
PowerShell

.\scripts\run.ps1 map --input .\data\samples\cloudtrail_synthetic.json --mapping .\mappings\cloudtrail_preview.yaml --output .\data\staging\cloudtrail_mapped.jsonl
.\scripts\run.ps1 map --input .\data\samples\vpc_flow_synthetic.log --mapping .\mappings\vpc_flow_preview.yaml --output .\data\staging\vpc_mapped.jsonl
Those are still generic previews and are not OCSF events.

Stage 2: transform and validate supported OCSF events
PowerShell

.\scripts\run.ps1 ocsf --input .\data\samples\cloudtrail_synthetic.json --output .\data\staging\cloudtrail_ocsf_review.jsonl
.\scripts\run.ps1 ocsf --input .\data\samples\cloudtrail_console_login_synthetic.json --output .\data\staging\console_login_ocsf_review.jsonl
.\scripts\run.ps1 ocsf --input .\data\samples\vpc_flow_synthetic.log --output .\data\staging\vpc_ocsf_review.jsonl
The first run should report one valid API Activity; the ConsoleLogin run, one valid Authentication event; and the VPC Flow run, two valid Network Activity events. Output paths are protected: if a file already exists, the command stops. Add --overwrite only when intentionally replacing it.

The Stage 2 command writes one review envelope per input record. Each envelope has run_id, source, source_file, record_number, and status. Valid records include event; failed records include errors and retain a candidate event when transformation completed. A run with any invalid record exits with code 1 after writing the review file; successful runs exit 0. Input/parse errors exit 2. Review the JSONL output and do not silently discard invalid records.

Stage 3: fingerprint, deduplicate, and route
Use one Stage 2 review JSONL as input; accepted, duplicate, and quarantine destinations must be three different paths:

PowerShell

.\scripts\run.ps1 dedupe `
  --input .\data\staging\vpc_ocsf_review.jsonl `
  --accepted .\data\staging\vpc_accepted.jsonl `
  --duplicates .\data\staging\vpc_duplicates.jsonl `
  --quarantine .\data\staging\vpc_quarantine.jsonl
For the supplied VPC sample, expect 2 accepted, 0 duplicates, and 0 quarantined. The command adds event_fingerprint and dedupe_status to each routed row. Identical events within the same input file share a SHA-256 fingerprint; the first is accepted and later matches go to the duplicates file with a duplicate_of reference. Invalid Stage 2 rows, rows that fail the local OCSF recheck, and malformed JSONL lines go to quarantine with reasons and source-line information. Duplicates are normal and do not make the command fail; any quarantined rows make it exit with code 1. Outputs are not overwritten unless --overwrite is supplied.

Fingerprints are computed over canonical JSON for the OCSF event object (sort_keys, compact separators, UTF-8), not the envelope. This makes JSON key order irrelevant and keeps run_id out of identity. It does not normalize semantically equivalent but differently represented events. Detection is limited to the current input file; to compare multiple review files together, combine their JSONL lines into one input first. This stage does not persist a fingerprint index between runs.

What Stage 2 maps
CloudTrail ConsoleLogin maps to Authentication. Other records with eventType=AwsApiCall map to API Activity; known operation prefixes map to their corresponding activity IDs and unrecognized names use Unknown (0). Other explicit CloudTrail event types are rejected by this mapping slice rather than mislabeled.
ConsoleLogin maps to Authentication Logon (activity_id=1) and maps its success/failure result into status_id.
Default-format VPC Flow records map to Network Activity Traffic (activity_id=6), with endpoint IP/ports, byte/packet counts, protocol number, and ACCEPT/REJECT action.
The mapper calculates type_uid = class_uid * 100 + activity_id, converts source time values into epoch milliseconds, and sets metadata.version to 1.10.0.
Source-aware transformations live in 
ocsf.py
, because event class selection, timestamps, and source-specific semantics need explicit logic. The focused class/object contract and source references are in 
ocsf_1_10_0_contract.json
. In particular, Authentication requires user and at least one of service or dst_endpoint; Network Activity applies an at-least-one endpoint constraint, so the validator does not incorrectly require both endpoints for every possible event.

Run tests
PowerShell

.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Expected: 29 tests pass in the current workspace. The tests use Python's built-in unittest; PyYAML is the only third-party dependency.

File guide

cli.py
 — ingest, generic map, Stage 2 ocsf, and Stage 3 dedupe commands.

ocsf.py
 — source-aware CloudTrail/VPC transformations and focused local contract validation.

ocsf_1_10_0_contract.json
 — pinned 1.10.0 supported-class/object rules and official schema API source links.

dedupe.py
 — canonical fingerprints, event revalidation, and accepted/duplicate/quarantine routing.

cloudtrail_console_login_synthetic.json
 — separate authentication sample so the original Stage 1 CloudTrail fixture remains unchanged.

test_ocsf.py
 and 
test_dedupe.py
 — Stage 2 transformation and Stage 3 fingerprint/routing tests.

mapping_engine.py
 and mappings/*_preview.yaml — Stage 1 generic mapper, kept separate from OCSF transformation.
The VPC parser still supports AWS's default 14-field format only. The current dotted path reader in the generic Stage 1 mapper walks dictionaries only; it does not index arrays.

Interview practice: Stage 2 and Stage 3 Python files
Why have a separate ocsf.py instead of adding these rules to the YAML mapper?
Class selection, timestamp normalization, derived IDs, and source semantics require conditional logic. Keeping Stage 1's generic mapper separate avoids hiding those decisions in a less transparent configuration format.
What does type_uid represent, and how is it derived?
It uniquely identifies the class/activity combination. This implementation computes it as class_uid * 100 + activity_id and validates that equation.
Why is the validator described as focused rather than complete?
It checks the pinned base requirements, selected classes, nested objects, data types, enums, and constraints used by this increment. It does not carry the entire compiled OCSF schema, profile handling, every optional field rule, or every class.
Why does the Authentication validator accept either service or dst_endpoint?
OCSF 1.10.0 declares an at-least-one constraint for those fields. Requiring both would incorrectly reject otherwise valid events.
How does the pipeline avoid dropping bad records?
It writes a review envelope for every source record. Invalid rows include a source/run/record identifier and transformation or validation errors, and a run with invalid rows returns exit code 1.
Why is the VPC Flow direction marked Unknown?
A single flow row gives source and destination fields, but does not by itself establish the semantic initiator direction for all cases. The mapper avoids claiming more than the source guarantees.
Why use epoch milliseconds for OCSF time?
OCSF timestamp fields use UTC epoch milliseconds. CloudTrail ISO timestamps are parsed as timezone-aware datetimes; VPC seconds are multiplied by one thousand.
How would you extend the mapper safely?
Add one source/class rule, update the pinned contract only from an authoritative OCSF release, add passing and failing tests, retain per-record diagnostics, run the complete test suite, and review generated JSONL before committing.
Why hash canonical JSON instead of the raw JSONL line?
Sorting object keys and using compact separators makes the fingerprint independent of whitespace and key order. The hash covers the OCSF event, not run-specific envelope metadata.
What does a SHA-256 fingerprint guarantee here?
It provides a stable event-content identifier with extremely low collision probability; it does not prove two differently represented events are semantically equivalent.
How does Stage 3 choose the first copy?
The first valid occurrence in input order is written to accepted output. Later exact matches are duplicates and point back to that first source/run/record identity.
Why revalidate rows whose upstream status says valid?
Status text can be stale or tampered with. Revalidation prevents a bad row from bypassing the local OCSF checks before acceptance.
Is deduplication persistent across runs?
No. The fingerprint index exists only for one input file/run. Durable cross-run deduplication will need persistent state, such as a database with a unique fingerprint constraint.
Git: commit Stage 3
You confirmed Stage 2 is pushed. Stage 3 changes only the CLI, version, dedupe module/tests, and this README. Run the tests and Stage 2 sample commands first; then inspect and stage only these Stage 3 files:

PowerShell

Set-Location F:\ThreatStream-Engine
git status --short
git add README.md src/threatstream/__init__.py src/threatstream/cli.py src/threatstream/dedupe.py tests/test_dedupe.py
git diff --cached --check
git diff --cached --stat
After checking the staged diff:

PowerShell

git commit -m "feat: add batch deduplication and quarantine"
git push
git status -sb
Do not add .env, virtual environments, generated data/staging files, or other local data.