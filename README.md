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

ThreatStream Engine
Stage 4 — idempotent PostgreSQL persistence for accepted OCSF events

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps events to a pinned OCSF version, validates and deduplicates events, stores approved events in PostgreSQL and Parquet, then produces PySpark reports.

Current implementation status
Implemented
Stage 0: synthetic fixtures, batch file reading, source detection, JSONL ingestion preview, and tests.
Stage 1: safe, configuration-driven generic YAML mapping preview.
Stage 2: source-aware transformations for CloudTrail API events, CloudTrail ConsoleLogin, and default-format VPC Flow records, with focused local checks against a pinned OCSF 1.10.0 contract.
Stage 3: canonical SHA-256 fingerprints, batch-local duplicate detection, and separate accepted, duplicates, and quarantine JSONL outputs; it rechecks OCSF instead of trusting an incoming status field.
Stage 4 (this increment): load Stage 3 accepted JSONL into PostgreSQL threatstream_events, revalidate events and fingerprints, and use the fingerprint primary key for idempotent inserts across runs.
OCSF class choices: API Activity (class_uid=6003), Authentication (3002), and Network Activity (4001).
Tests cover transformations, local contract failures, deterministic fingerprints, duplicate routing, database input validation, transactions, and idempotent conflict handling.
Not implemented
The checked-in OCSF contract is a focused subset, not the full compiled OCSF schema or a general-purpose validator for arbitrary OCSF events. OCSF metadata.profiles are not selected. Deduplication before database loading is exact-event and batch-local. The database provides persistent exact-fingerprint idempotency, but does not do semantic near-duplicate matching. Parquet, database reads/reports, migrations beyond the initial idempotent table creation, retries, and PySpark analytics remain future work. A record marked valid means it passed the local supported-subset checks, not every OCSF rule.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

Requirements
Windows PowerShell and Python 3.11 or later; Docker Desktop with Compose is needed only to run the local PostgreSQL service for Stage 4.
Runtime pins: PyYAML==6.0.4, python-dotenv==1.2.4, and psycopg[binary]==3.3.10. Psycopg 3 supports Python 3.10+ and its binary extra includes the Windows-friendly libpq implementation PyPI.
OCSF 1.10.0 is pinned locally in
ocsf_1_10_0_contract.json
; the application does not call a live schema service at run time.
The PostgreSQL container and database in this stage are for local learning, not production deployment.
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

Stage 4: persist accepted events to PostgreSQL
Disk safety first: this machine previously had very little free space on C:. Before pulling/running a database image, confirm Docker Desktop's disk image/data location is already on F: and there is enough free space there. If Docker is still storing data on C:, stop here and move its data location in Docker Desktop settings before starting this stage. The Compose setup uses a named volume, which persists after container recreation; do not run docker compose down -v unless you intentionally want to delete the database and its volume.

Create a local .env from the template, generating different local-only passwords without printing them in the terminal:

PowerShell

if (-not (Test-Path .env)) {
  $appPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $adminPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $settings = Get-Content .env.example -Raw
  $settings = $settings.Replace("replace-with-a-long-random-local-password", $appPassword).Replace("replace-with-a-different-long-random-admin-password", $adminPassword)
  Set-Content -Path .env -Value $settings -Encoding Ascii
}
.env is gitignored. Keep the password values private. The compose file binds the database only to 127.0.0.1 on port 55432, uses a named volume, and creates a separate non-superuser application role for the engine. The official Postgres image only applies its initialization environment variables when its data volume is empty; changing .env later does not automatically change the credentials already stored in the database.

Install the two Stage 4 packages. Keep pip cache/temp on F: as in the install section:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Start PostgreSQL and wait for the health check:

PowerShell

docker compose up -d --wait
docker compose ps
If your Docker Compose version does not support --wait, use docker compose up -d, then wait until docker compose ps reports the service as healthy.

The postgres CLI loads the gitignored .env, reads the Stage 3 accepted JSONL, rechecks each event and recomputes its fingerprint, then inserts rows in one transaction. A malformed, invalid, or mismatched row fails the batch and rolls the transaction back; the accepted JSONL is left untouched so you can fix/retry it. A database unique primary key on event_fingerprint makes re-running the same file idempotent.

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream postgres --input .\data\staging\vpc_accepted.jsonl
First run expected: 2 input rows, 2 new inserts, 0 already present. Running the same command again should report 0 new inserts, 2 already present. To inspect the stored rows without exposing the app password:

PowerShell

docker compose exec postgres psql -U postgres -d threatstream -c "SELECT class_name, class_uid, event_fingerprint, event_time_ms FROM threatstream_events ORDER BY event_time_ms;"
The app role has only the schema permissions needed to create/use this project's table; container admin access is used above only for local inspection. This code has unit tests with a transactional fake connection; a live database smoke test is performed by the commands in this section, not by the automated test suite.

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
Expected: 35 tests pass in the current workspace. Database unit tests use a fake transactional connection; a separate smoke test against a live PostgreSQL instance is described above.

File guide

cli.py
 — ingest, generic map, Stage 2 ocsf, Stage 3 dedupe, and Stage 4 postgres commands.

ocsf.py
 — source-aware transformations and focused local contract validation.

ocsf_1_10_0_contract.json
 — pinned 1.10.0 supported-class/object rules and official schema API source links.

dedupe.py
 — canonical fingerprints and accepted/duplicate/quarantine routing.

postgres_storage.py
 — PostgreSQL schema, revalidation, atomic inserts, and persistent fingerprint conflict handling.

compose.yaml
 and
10-app-role.sh
 — local PostgreSQL service and restricted app-role initialization.

.env.example
 — safe template; copy to ignored .env and set local passwords.

test_ocsf.py
,
test_dedupe.py
,
test_postgres_storage.py
 — OCSF, dedupe, and persistence tests.

mapping_engine.py
 and mappings/*_preview.yaml — Stage 1 generic mapper, kept separate from OCSF transformation.
The VPC parser still supports AWS's default 14-field format only. The current dotted path reader in the generic Stage 1 mapper walks dictionaries only; it does not index arrays.

Interview practice: Stage 2–4 Python files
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
Is Stage 3 deduplication persistent across runs?
The JSONL dedupe step is batch-local. Stage 4's PostgreSQL primary key now provides persistent idempotency for the same exact event fingerprint.
Why use a database unique key as well as Stage 3 dedupe?
A process-local dictionary only sees one input file. The database unique key prevents an event already stored during an earlier run from being inserted again.
Why is the entire accepted JSONL load one transaction?
It prevents a bad later record from leaving a partially loaded batch. On failure, PostgreSQL rolls back schema changes and inserts from that command; the source file remains for correction and retry.
How is JSON stored safely?
The event payload goes into PostgreSQL JSONB using Psycopg's Jsonb adapter, and values are sent with query placeholders rather than formatted into SQL.
What happens on a repeated fingerprint?
INSERT ... ON CONFLICT (event_fingerprint) DO NOTHING RETURNING ... treats it as an idempotent no-op and increments the already-present count.
Where do local credentials come from?
The CLI loads .env without overriding already-set environment variables. .env is gitignored; the template has placeholders only. Credentials are not command-line arguments.
Why not call this production-ready persistence?
This is a local learning slice: it has a single table and simple transaction pattern, not production secrets management, migrations, pooling, observability, backups, or high-volume bulk loading.
Git: commit Stage 4
You confirmed Stage 3 is pushed. After the live PostgreSQL smoke test and all tests pass, inspect and stage only the Stage 4 changes:

PowerShell

Set-Location F:\ThreatStream-Engine
git status --short
git add README.md .env.example requirements.txt compose.yaml docker/postgres/init/10-app-role.sh src/threatstream/__init__.py src/threatstream/cli.py src/threatstream/postgres_storage.py tests/test_postgres_storage.py
git diff --cached --check
git diff --cached --stat
Check carefully that .env is not staged. After reviewing the staged diff:

PowerShell

git commit -m "feat: persist accepted events to PostgreSQL"
git push
git status -sb
Do not add .env, virtual environments, generated data/staging files, or other local data.
ThreatStream Engine
Stage 5 — validated Apache Parquet export for accepted OCSF events

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps events to a pinned OCSF version, validates and deduplicates events, stores approved events in PostgreSQL and Parquet, then produces PySpark reports.

Current implementation status
Implemented
Stage 0: synthetic fixtures, batch file reading, source detection, JSONL ingestion preview, and tests.
Stage 1: safe, configuration-driven generic YAML mapping preview.
Stage 2: source-aware transformations for CloudTrail API events, CloudTrail ConsoleLogin, and default-format VPC Flow records, with focused local checks against a pinned OCSF 1.10.0 contract.
Stage 3: canonical SHA-256 fingerprints, batch-local duplicate detection, and separate accepted, duplicates, and quarantine JSONL outputs; it rechecks OCSF instead of trusting an incoming status field.
Stage 4: load Stage 3 accepted JSONL into PostgreSQL threatstream_events, revalidate events and fingerprints, and use the fingerprint primary key for idempotent inserts across runs.
Stage 5 (this increment): export accepted rows to one compressed Parquet file, with typed filter columns and the complete nested OCSF event preserved as canonical JSON.
OCSF class choices: API Activity (class_uid=6003), Authentication (3002), and Network Activity (4001).
Tests cover transformations, local contract failures, deterministic fingerprints, duplicate routing, database transaction/idempotency, and Parquet schema/round-trip/atomic-write behavior.
Not implemented
The checked-in OCSF contract is a focused subset, not the full compiled OCSF schema or a general-purpose validator for arbitrary OCSF events. OCSF metadata.profiles are not selected. Deduplication before storage is exact-event and batch-local. PostgreSQL provides persistent exact-fingerprint idempotency; Parquet export is a validated file snapshot and is not itself a persistent deduplication index. Database reads/reports, partitioned Parquet datasets, migrations beyond the initial idempotent table creation, retries, and PySpark analytics remain future work. A record marked valid means it passed the local supported-subset checks, not every OCSF rule.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

Requirements
Windows PowerShell and Python 3.11 or later; Docker Desktop with Compose is needed for the local PostgreSQL service, but not for the Parquet export.
Runtime pins: PyYAML==6.0.4, python-dotenv==1.2.4, psycopg[binary]==3.3.10, and pyarrow==26.0.1. PyArrow 26.0.1 publishes a CPython 3.11 Windows x64 wheel of about 29 MB PyPI.
OCSF 1.10.0 is pinned locally in
ocsf_1_10_0_contract.json
; the application does not call a live schema service at run time.
PostgreSQL and Parquet in this stage are local learning sinks, not production deployment designs.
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

Stage 4: persist accepted events to PostgreSQL
Disk safety first: this machine previously had very little free space on C:. Before pulling/running a database image, confirm Docker Desktop's disk image/data location is already on F: and there is enough free space there. If Docker is still storing data on C:, stop here and move its data location in Docker Desktop settings before starting this stage. The Compose setup uses a named volume, which persists after container recreation; do not run docker compose down -v unless you intentionally want to delete the database and its volume.

Create a local .env from the template, generating different local-only passwords without printing them in the terminal:

PowerShell

if (-not (Test-Path .env)) {
  $appPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $adminPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $settings = Get-Content .env.example -Raw
  $settings = $settings.Replace("replace-with-a-long-random-local-password", $appPassword).Replace("replace-with-a-different-long-random-admin-password", $adminPassword)
  Set-Content -Path .env -Value $settings -Encoding Ascii
}
.env is gitignored. Keep the password values private. The compose file binds the database only to 127.0.0.1 on port 55432, uses a named volume, and creates a separate non-superuser application role for the engine. The official Postgres image only applies its initialization environment variables when its data volume is empty; changing .env later does not automatically change the credentials already stored in the database.

Install the two Stage 4 packages. Keep pip cache/temp on F: as in the install section:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Start PostgreSQL and wait for the health check:

PowerShell

docker compose up -d --wait
docker compose ps
If your Docker Compose version does not support --wait, use docker compose up -d, then wait until docker compose ps reports the service as healthy.

The postgres CLI loads the gitignored .env, reads the Stage 3 accepted JSONL, rechecks each event and recomputes its fingerprint, then inserts rows in one transaction. A malformed, invalid, or mismatched row fails the batch and rolls the transaction back; the accepted JSONL is left untouched so you can fix/retry it. A database unique primary key on event_fingerprint makes re-running the same file idempotent.

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream postgres --input .\data\staging\vpc_accepted.jsonl
First run expected: 2 input rows, 2 new inserts, 0 already present. Running the same command again should report 0 new inserts, 2 already present. To inspect the stored rows without exposing the app password:

PowerShell

docker compose exec postgres psql -U postgres -d threatstream -c "SELECT class_name, class_uid, event_fingerprint, event_time_ms FROM threatstream_events ORDER BY event_time_ms;"
The app role has only the schema permissions needed to create/use this project's table; container admin access is used above only for local inspection. This code has unit tests with a transactional fake connection; a live database smoke test is performed by the commands in this section, not by the automated test suite.

Stage 5: export accepted events to Parquet
Install the new Stage 5 dependency from the existing F: virtual environment and pip cache setup:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
The PyArrow Windows wheel is about 29 MB, with a larger installed footprint. Keep the virtual environment, pip cache, and temp files on F: and check available F: space before installing. PyArrow may require the current Microsoft Visual C++ Redistributable if its native DLLs fail to import.

Export the same accepted JSONL used for PostgreSQL:

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream parquet --input .\data\staging\vpc_accepted.jsonl --output .\data\staging\vpc_accepted.parquet
Expected: 2 Parquet rows written. The file includes typed columns for fingerprint, class/category/activity/type IDs, event time, OCSF version, source file, record number, and run ID. The full OCSF event is kept in event_json as canonical UTF-8 JSON so optional nested fields are not discarded. The Parquet schema metadata records OCSF version 1.10.0; rows use Zstandard compression and bounded 10,000-row groups. A malformed, invalid, or fingerprint-mismatched row aborts the export; the target is replaced only after the full input validates and writes successfully. Existing targets are protected unless --overwrite is passed.

The command uses the Python CLI directly, so it does not depend on PowerShell's script execution policy. Read the file in Python to verify a round trip:

PowerShell

.\.venv\Scripts\python.exe -c "import pyarrow.parquet as pq; t=pq.read_table(r'.\data\staging\vpc_accepted.parquet'); print(t.num_rows, t.schema.names); print(t.to_pylist()[0]['class_name'])"
Parquet is an additional sink, not a replacement for the accepted/duplicates/quarantine JSONL or PostgreSQL. This increment writes a single file (not a partitioned dataset); run Stage 3 first so invalid rows stay in quarantine instead of entering Parquet.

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
Expected: 43 tests pass in the current workspace. PostgreSQL logic is unit-tested with a fake transactional connection; Parquet tests read back files written with PyArrow. The live PostgreSQL smoke test is described above.

File guide

cli.py
 — ingest, generic map, Stage 2 ocsf, Stage 3 dedupe, Stage 4 postgres, and Stage 5 parquet commands.

ocsf.py
 — source-aware transformations and focused local contract validation.

ocsf_1_10_0_contract.json
 — pinned 1.10.0 supported-class/object rules and official schema API source links.

dedupe.py
 — canonical fingerprints and accepted/duplicate/quarantine routing.

postgres_storage.py
 — PostgreSQL schema, revalidation, atomic inserts, and persistent fingerprint conflict handling.

parquet_storage.py
 — accepted-row validation, typed Arrow schema, batched Zstandard Parquet, and atomic output replacement.

compose.yaml
 and
10-app-role.sh
 — local PostgreSQL service and restricted app-role initialization.

.env.example
 — safe template; copy to ignored .env and set local passwords.

test_ocsf.py
,
test_dedupe.py
,
test_postgres_storage.py
,
test_parquet_storage.py
 — OCSF, dedupe, database, and Parquet tests.

mapping_engine.py
 and mappings/*_preview.yaml — Stage 1 generic mapper, kept separate from OCSF transformation.
The VPC parser still supports AWS's default 14-field format only. The current dotted path reader in the generic Stage 1 mapper walks dictionaries only; it does not index arrays.

Interview practice: Stage 2–5 Python files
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
Is Stage 3 deduplication persistent across runs?
The JSONL dedupe step is batch-local. Stage 4's PostgreSQL primary key now provides persistent idempotency for the same exact event fingerprint.
Why use a database unique key as well as Stage 3 dedupe?
A process-local dictionary only sees one input file. The database unique key prevents an event already stored during an earlier run from being inserted again.
Why is the entire accepted JSONL load one transaction?
It prevents a bad later record from leaving a partially loaded batch. On failure, PostgreSQL rolls back schema changes and inserts from that command; the source file remains for correction and retry.
How is JSON stored safely?
The event payload goes into PostgreSQL JSONB using Psycopg's Jsonb adapter, and values are sent with query placeholders rather than formatted into SQL.
What happens on a repeated fingerprint?
INSERT ... ON CONFLICT (event_fingerprint) DO NOTHING RETURNING ... treats it as an idempotent no-op and increments the already-present count.
Where do local credentials come from?
The CLI loads .env without overriding already-set environment variables. .env is gitignored; the template has placeholders only. Credentials are not command-line arguments.
Why not call this production-ready persistence?
This is a local learning slice: it has a single table and simple transaction pattern, not production secrets management, migrations, pooling, observability, backups, or high-volume bulk loading.
Why store both typed columns and event_json in Parquet?
Typed columns support filtering and aggregation, while canonical JSON preserves the complete nested event, including optional fields not represented as dedicated columns yet.
Why write to a temporary file before replacing the destination?
A bad row or interrupted write should not leave a partial Parquet file at the requested target. The old output remains in place until the full new file is closed successfully.
Why revalidate the accepted envelope before writing?
Stage 3 status and fingerprints can be stale or corrupted. Stage 5 recomputes the fingerprint and verifies the focused OCSF contract instead of trusting the envelope.
Why use row batches and row groups?
Bounded batches limit peak memory, and Parquet row groups support columnar scans. This first slice uses one output file, not a large partitioned data lake layout.
What does Zstandard compression trade off?
It reduces file size while keeping the output in a standard Parquet format; consumers need a Parquet implementation with Zstandard support.
Does Parquet storage replace PostgreSQL?
No. PostgreSQL provides persistent fingerprint uniqueness for repeated ingestion; Parquet is a file snapshot suited to later analytical scans.
Git: commit Stage 5
Stage 4 is committed and pushed. After PyArrow is installed and all tests pass, inspect and stage only the Stage 5 changes:

PowerShell

Set-Location F:\ThreatStream-Engine
git status --short
git add README.md requirements.txt src/threatstream/__init__.py src/threatstream/cli.py src/threatstream/parquet_storage.py tests/test_parquet_storage.py
git diff --cached --check
git diff --cached --stat
Review the staged list and confirm .env and generated data/staging outputs are not staged. Then:

PowerShell

git commit -m "feat: export accepted events to Parquet"
git push
git status -sb
Do not add .env, virtual environments, generated data/staging files, or other local data.
ThreatStream Engine
Stage 6 — PySpark analytics and reports for accepted OCSF events

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps events to a pinned OCSF version, validates and deduplicates events, stores approved events in PostgreSQL and Parquet, then produces PySpark reports.

Current implementation status
Implemented
Stage 0: synthetic fixtures, batch file reading, source detection, JSONL ingestion preview, and tests.
Stage 1: safe, configuration-driven generic YAML mapping preview.
Stage 2: source-aware transformations for CloudTrail API events, CloudTrail ConsoleLogin, and default-format VPC Flow records, with focused local checks against a pinned OCSF 1.10.0 contract.
Stage 3: canonical SHA-256 fingerprints, batch-local duplicate detection, and separate accepted, duplicates, and quarantine JSONL outputs; it rechecks OCSF instead of trusting an incoming status field.
Stage 4: load Stage 3 accepted JSONL into PostgreSQL threatstream_events, revalidate events and fingerprints, and use the fingerprint primary key for idempotent inserts across runs.
Stage 5: export accepted rows to one compressed Parquet file, with typed filter columns and the complete nested OCSF event preserved as canonical JSON.
Stage 6 (this increment): use optional local PySpark to read Stage 5 Parquet and generate event counts by OCSF class, source, and UTC calendar day, plus a JSON summary.
OCSF class choices: API Activity (class_uid=6003), Authentication (3002), and Network Activity (4001).
Tests cover transformations, local contract failures, deterministic fingerprints, duplicate routing, database transaction/idempotency, Parquet round-trip/atomic writes, and Spark report aggregation.
Not implemented
The checked-in OCSF contract is a focused subset, not the full compiled OCSF schema or a general-purpose validator for arbitrary OCSF events. OCSF metadata.profiles are not selected. Deduplication before storage is exact-event and batch-local. PostgreSQL provides persistent exact-fingerprint idempotency; Parquet export is a validated file snapshot and is not itself a persistent deduplication index. Stage 6 reports read a single Parquet file locally; partitioned datasets, PostgreSQL reads/reports, migrations beyond the initial idempotent table creation, retries, and production deployment are future work. A record marked valid means it passed the local supported-subset checks, not every OCSF rule.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

Requirements
Windows PowerShell and Python 3.11 or later; Docker Desktop with Compose is needed for the local PostgreSQL service, but not for the Parquet export.
Core runtime pins: PyYAML==6.0.4, python-dotenv==1.2.4, psycopg[binary]==3.3.10, and pyarrow==26.0.1. PyArrow 26.0.1 publishes a CPython 3.11 Windows x64 wheel of about 29 MB PyPI.
Optional Stage 6 analytics:
requirements-spark.txt
 pins pyspark==4.3.0. Install it only when using reports; it requires Python 3.11+ and Java 17+ Spark installation guide. PySpark's source distribution is about 456 MB before installation, so check free F: space first PyPI.
OCSF 1.10.0 is pinned locally in
ocsf_1_10_0_contract.json
; the application does not call a live schema service at run time.
PostgreSQL, Parquet, and local Spark in this project are learning tools, not production deployment designs.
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

Stage 4: persist accepted events to PostgreSQL
Disk safety first: this machine previously had very little free space on C:. Before pulling/running a database image, confirm Docker Desktop's disk image/data location is already on F: and there is enough free space there. If Docker is still storing data on C:, stop here and move its data location in Docker Desktop settings before starting this stage. The Compose setup uses a named volume, which persists after container recreation; do not run docker compose down -v unless you intentionally want to delete the database and its volume.

Create a local .env from the template, generating different local-only passwords without printing them in the terminal:

PowerShell

if (-not (Test-Path .env)) {
  $appPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $adminPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $settings = Get-Content .env.example -Raw
  $settings = $settings.Replace("replace-with-a-long-random-local-password", $appPassword).Replace("replace-with-a-different-long-random-admin-password", $adminPassword)
  Set-Content -Path .env -Value $settings -Encoding Ascii
}
.env is gitignored. Keep the password values private. The compose file binds the database only to 127.0.0.1 on port 55432, uses a named volume, and creates a separate non-superuser application role for the engine. The official Postgres image only applies its initialization environment variables when its data volume is empty; changing .env later does not automatically change the credentials already stored in the database.

Install the two Stage 4 packages. Keep pip cache/temp on F: as in the install section:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Start PostgreSQL and wait for the health check:

PowerShell

docker compose up -d --wait
docker compose ps
If your Docker Compose version does not support --wait, use docker compose up -d, then wait until docker compose ps reports the service as healthy.

The postgres CLI loads the gitignored .env, reads the Stage 3 accepted JSONL, rechecks each event and recomputes its fingerprint, then inserts rows in one transaction. A malformed, invalid, or mismatched row fails the batch and rolls the transaction back; the accepted JSONL is left untouched so you can fix/retry it. A database unique primary key on event_fingerprint makes re-running the same file idempotent.

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream postgres --input .\data\staging\vpc_accepted.jsonl
First run expected: 2 input rows, 2 new inserts, 0 already present. Running the same command again should report 0 new inserts, 2 already present. To inspect the stored rows without exposing the app password:

PowerShell

docker compose exec postgres psql -U postgres -d threatstream -c "SELECT class_name, class_uid, event_fingerprint, event_time_ms FROM threatstream_events ORDER BY event_time_ms;"
The app role has only the schema permissions needed to create/use this project's table; container admin access is used above only for local inspection. This code has unit tests with a transactional fake connection; a live database smoke test is performed by the commands in this section, not by the automated test suite.

Stage 5: export accepted events to Parquet
Install the new Stage 5 dependency from the existing F: virtual environment and pip cache setup:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
The PyArrow Windows wheel is about 29 MB, with a larger installed footprint. Keep the virtual environment, pip cache, and temp files on F: and check available F: space before installing. PyArrow may require the current Microsoft Visual C++ Redistributable if its native DLLs fail to import.

Export the same accepted JSONL used for PostgreSQL:

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream parquet --input .\data\staging\vpc_accepted.jsonl --output .\data\staging\vpc_accepted.parquet
Expected: 2 Parquet rows written. The file includes typed columns for fingerprint, class/category/activity/type IDs, event time, OCSF version, source file, record number, and run ID. The full OCSF event is kept in event_json as canonical UTF-8 JSON so optional nested fields are not discarded. The Parquet schema metadata records OCSF version 1.10.0; rows use Zstandard compression and bounded 10,000-row groups. A malformed, invalid, or fingerprint-mismatched row aborts the export; the target is replaced only after the full input validates and writes successfully. Existing targets are protected unless --overwrite is passed.

The command uses the Python CLI directly, so it does not depend on PowerShell's script execution policy. Read the file in Python to verify a round trip:

PowerShell

.\.venv\Scripts\python.exe -c "import pyarrow.parquet as pq; t=pq.read_table(r'.\data\staging\vpc_accepted.parquet'); print(t.num_rows, t.schema.names); print(t.to_pylist()[0]['class_name'])"
Parquet is an additional sink, not a replacement for the accepted/duplicates/quarantine JSONL or PostgreSQL. This increment writes a single file (not a partitioned dataset); run Stage 3 first so invalid rows stay in quarantine instead of entering Parquet.

Stage 6: generate PySpark reports from Parquet
The PySpark dependency is optional and intentionally separate from
requirements.txt
. First check that Java 17+ is available and that F: has enough free space for the large Spark package:

PowerShell

java -version
$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m pip install -r requirements-spark.txt
Run the report command against a Stage 5 Parquet file:

PowerShell

.\.venv\Scripts\python.exe -m threatstream report --input .\data\staging\vpc_accepted.parquet --output .\data\reports\vpc_report
For the supplied VPC sample, expect 2 events analyzed. The output directory contains:

event_counts_by_class.csv — events grouped by OCSF class.
event_counts_by_source.csv — events grouped by source (null source values are labeled unknown).
daily_event_counts_utc.csv — events grouped by UTC calendar date derived from time_ms.
summary.json — total rows and minimum/maximum event timestamps.
The command runs Spark locally with two workers; it does not require a Spark cluster or Hadoop winutils.exe: Spark computes the aggregates, then Python writes the compact CSV results locally. Output is built in a temporary sibling directory and published when all reports finish. Existing report directories are protected; pass --overwrite to replace the entire report directory. The report command aggregates the Stage 5 typed columns and does not independently validate the full OCSF event payload.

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
Expected: 46 tests pass when the optional PySpark dependency is installed. Without PySpark, its Spark integration test is skipped while the core tests still run. PostgreSQL logic is unit-tested with a fake transactional connection; Parquet tests read back files written with PyArrow; the Spark test runs local aggregation against a temporary Parquet file. The live PostgreSQL smoke test is described above.

File guide

cli.py
 — ingest, generic map, Stage 2 ocsf, Stage 3 dedupe, Stage 4 postgres, Stage 5 parquet, and Stage 6 report commands.

ocsf.py
 — source-aware transformations and focused local contract validation.

ocsf_1_10_0_contract.json
 — pinned 1.10.0 supported-class/object rules and official schema API source links.

dedupe.py
 — canonical fingerprints and accepted/duplicate/quarantine routing.

postgres_storage.py
 — PostgreSQL schema, revalidation, atomic inserts, and persistent fingerprint conflict handling.

parquet_storage.py
 — accepted-row validation, typed Arrow schema, batched Zstandard Parquet, and atomic output replacement.

reports.py
 — optional PySpark report generation with single-file CSV outputs and atomic directory publication.

requirements-spark.txt
 — optional pinned PySpark dependency; the core requirements remain lighter.

compose.yaml
 and
10-app-role.sh
 — local PostgreSQL service and restricted app-role initialization.

.env.example
 — safe template; copy to ignored .env and set local passwords.

test_ocsf.py
,
test_dedupe.py
,
test_postgres_storage.py
,
test_parquet_storage.py
,
test_reports.py
 — OCSF, dedupe, database, Parquet, and analytics tests.

mapping_engine.py
 and mappings/*_preview.yaml — Stage 1 generic mapper, kept separate from OCSF transformation.
The VPC parser still supports AWS's default 14-field format only. The current dotted path reader in the generic Stage 1 mapper walks dictionaries only; it does not index arrays.

Interview practice: Stage 2–6 Python files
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
Is Stage 3 deduplication persistent across runs?
The JSONL dedupe step is batch-local. Stage 4's PostgreSQL primary key now provides persistent idempotency for the same exact event fingerprint.
Why use a database unique key as well as Stage 3 dedupe?
A process-local dictionary only sees one input file. The database unique key prevents an event already stored during an earlier run from being inserted again.
Why is the entire accepted JSONL load one transaction?
It prevents a bad later record from leaving a partially loaded batch. On failure, PostgreSQL rolls back schema changes and inserts from that command; the source file remains for correction and retry.
How is JSON stored safely?
The event payload goes into PostgreSQL JSONB using Psycopg's Jsonb adapter, and values are sent with query placeholders rather than formatted into SQL.
What happens on a repeated fingerprint?
INSERT ... ON CONFLICT (event_fingerprint) DO NOTHING RETURNING ... treats it as an idempotent no-op and increments the already-present count.
Where do local credentials come from?
The CLI loads .env without overriding already-set environment variables. .env is gitignored; the template has placeholders only. Credentials are not command-line arguments.
Why not call this production-ready persistence?
This is a local learning slice: it has a single table and simple transaction pattern, not production secrets management, migrations, pooling, observability, backups, or high-volume bulk loading.
Why store both typed columns and event_json in Parquet?
Typed columns support filtering and aggregation, while canonical JSON preserves the complete nested event, including optional fields not represented as dedicated columns yet.
Why write to a temporary file before replacing the destination?
A bad row or interrupted write should not leave a partial Parquet file at the requested target. The old output remains in place until the full new file is closed successfully.
Why revalidate the accepted envelope before writing?
Stage 3 status and fingerprints can be stale or corrupted. Stage 5 recomputes the fingerprint and verifies the focused OCSF contract instead of trusting the envelope.
Why use row batches and row groups?
Bounded batches limit peak memory, and Parquet row groups support columnar scans. This first slice uses one output file, not a large partitioned data lake layout.
What does Zstandard compression trade off?
It reduces file size while keeping the output in a standard Parquet format; consumers need a Parquet implementation with Zstandard support.
Does Parquet storage replace PostgreSQL?
No. PostgreSQL provides persistent fingerprint uniqueness for repeated ingestion; Parquet is a file snapshot suited to later analytical scans.
Why use PySpark for Stage 6 reports?
Spark DataFrames express aggregations in a distributed engine that can later scale beyond local files; this first report run uses Spark local mode for learning and testing.
Which report dimensions are included?
The initial reports count events by OCSF class, source, and UTC calendar day. They summarize the supported dataset and do not infer security meaning beyond those fields.
Why are daily report dates in UTC?
OCSF event time is stored as epoch milliseconds. Setting the Spark session timezone to UTC makes the date grouping consistent regardless of the machine's local timezone.
Why is PySpark optional?
PySpark has a large package and requires Java 17+. Keeping it in a separate requirements file lets the ingest and storage stages run without the Spark install cost.
How are report outputs published safely?
Spark writes into a temporary sibling directory. Only after all CSV aggregations and the summary JSON are complete does the CLI publish the report directory; overwrite replaces the complete directory, not individual files.
Git: commit Stage 6
Stage 5 is committed and pushed. After installing Java 17+ if needed, installing
requirements-spark.txt
, and running the full tests, inspect and stage only the Stage 6 changes:

PowerShell

Set-Location F:\ThreatStream-Engine
git status --short
git add README.md requirements-spark.txt src/threatstream/__init__.py src/threatstream/cli.py src/threatstream/reports.py tests/test_reports.py
git diff --cached --check
git diff --cached --stat
Review the staged list and confirm .env and generated data/reports outputs are not staged. Then:

PowerShell

git commit -m "feat: add PySpark event reports"
git push
git status -sb
Do not add .env, virtual environments, generated data/staging or data/reports files, or other local data.
ThreatStream Engine
Stage 7 — read-only PostgreSQL analytics reports

ThreatStream Engine is a beginner-friendly batch data engineering project. The planned end state ingests AWS CloudTrail and VPC Flow Logs, maps events to a pinned OCSF version, validates and deduplicates events, stores approved events in PostgreSQL and Parquet, then produces PySpark reports.

Current implementation status
Implemented
Stage 0: synthetic fixtures, batch file reading, source detection, JSONL ingestion preview, and tests.
Stage 1: safe, configuration-driven generic YAML mapping preview.
Stage 2: source-aware transformations for CloudTrail API events, CloudTrail ConsoleLogin, and default-format VPC Flow records, with focused local checks against a pinned OCSF 1.10.0 contract.
Stage 3: canonical SHA-256 fingerprints, batch-local duplicate detection, and separate accepted, duplicates, and quarantine JSONL outputs; it rechecks OCSF instead of trusting an incoming status field.
Stage 4: load Stage 3 accepted JSONL into PostgreSQL threatstream_events, revalidate events and fingerprints, and use the fingerprint primary key for idempotent inserts across runs.
Stage 5: export accepted rows to one compressed Parquet file, with typed filter columns and the complete nested OCSF event preserved as canonical JSON.
Stage 6: use optional local PySpark to read Stage 5 Parquet and generate event counts by OCSF class, source, and UTC calendar day, plus a JSON summary.
Stage 7 (this increment): run read-only PostgreSQL aggregations for the same class/source/UTC-day reports, plus count and time-range summary. Output is published as a complete directory after all queries succeed.
OCSF class choices: API Activity (class_uid=6003), Authentication (3002), and Network Activity (4001).
Tests cover transformations, local contract failures, deterministic fingerprints, duplicate routing, database transaction/idempotency, Parquet round-trip/atomic writes, Spark aggregation, and PostgreSQL reporting behavior.
Not implemented
The checked-in OCSF contract is a focused subset, not the full compiled OCSF schema or a general-purpose validator for arbitrary OCSF events. OCSF metadata.profiles are not selected. Deduplication before storage is exact-event and batch-local. PostgreSQL provides persistent exact-fingerprint idempotency; Parquet export is a validated file snapshot and is not itself a persistent deduplication index. Stage 6 reports read a single Parquet file locally; partitioned datasets, broader database reporting and comparisons between the two sinks, migrations beyond the initial idempotent table creation, retries, and production deployment are future work. A record marked valid means it passed the local supported-subset checks, not every OCSF rule.

Kafka is deferred and is not used by this application. An already-running Kafka container is not connected to or modified by this code.

Requirements
Windows PowerShell and Python 3.11 or later; Docker Desktop with Compose is needed for the local PostgreSQL service, but not for the Parquet export.
Core runtime pins: PyYAML==6.0.4, python-dotenv==1.2.4, psycopg[binary]==3.3.10, and pyarrow==26.0.1. PyArrow 26.0.1 publishes a CPython 3.11 Windows x64 wheel of about 29 MB PyPI.
Optional Stage 6 analytics:
requirements-spark.txt
 pins pyspark==4.3.0. Install it only when using reports; it requires Python 3.11+ and Java 17+ Spark installation guide. PySpark's source distribution is about 456 MB before installation, so check free F: space first PyPI.
OCSF 1.10.0 is pinned locally in
ocsf_1_10_0_contract.json
; the application does not call a live schema service at run time.
PostgreSQL, Parquet, and local Spark in this project are learning tools, not production deployment designs.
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

Stage 4: persist accepted events to PostgreSQL
Disk safety first: this machine previously had very little free space on C:. Before pulling/running a database image, confirm Docker Desktop's disk image/data location is already on F: and there is enough free space there. If Docker is still storing data on C:, stop here and move its data location in Docker Desktop settings before starting this stage. The Compose setup uses a named volume, which persists after container recreation; do not run docker compose down -v unless you intentionally want to delete the database and its volume.

Create a local .env from the template, generating different local-only passwords without printing them in the terminal:

PowerShell

if (-not (Test-Path .env)) {
  $appPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $adminPassword = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
  $settings = Get-Content .env.example -Raw
  $settings = $settings.Replace("replace-with-a-long-random-local-password", $appPassword).Replace("replace-with-a-different-long-random-admin-password", $adminPassword)
  Set-Content -Path .env -Value $settings -Encoding Ascii
}
.env is gitignored. Keep the password values private. The compose file binds the database only to 127.0.0.1 on port 55432, uses a named volume, and creates a separate non-superuser application role for the engine. The official Postgres image only applies its initialization environment variables when its data volume is empty; changing .env later does not automatically change the credentials already stored in the database.

Install the two Stage 4 packages. Keep pip cache/temp on F: as in the install section:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Start PostgreSQL and wait for the health check:

PowerShell

docker compose up -d --wait
docker compose ps
If your Docker Compose version does not support --wait, use docker compose up -d, then wait until docker compose ps reports the service as healthy.

The postgres CLI loads the gitignored .env, reads the Stage 3 accepted JSONL, rechecks each event and recomputes its fingerprint, then inserts rows in one transaction. A malformed, invalid, or mismatched row fails the batch and rolls the transaction back; the accepted JSONL is left untouched so you can fix/retry it. A database unique primary key on event_fingerprint makes re-running the same file idempotent.

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream postgres --input .\data\staging\vpc_accepted.jsonl
First run expected: 2 input rows, 2 new inserts, 0 already present. Running the same command again should report 0 new inserts, 2 already present. To inspect the stored rows without exposing the app password:

PowerShell

docker compose exec postgres psql -U postgres -d threatstream -c "SELECT class_name, class_uid, event_fingerprint, event_time_ms FROM threatstream_events ORDER BY event_time_ms;"
The app role has only the schema permissions needed to create/use this project's table; container admin access is used above only for local inspection. This code has unit tests with a transactional fake connection; a live database smoke test is performed by the commands in this section, not by the automated test suite.

Stage 5: export accepted events to Parquet
Install the new Stage 5 dependency from the existing F: virtual environment and pip cache setup:

PowerShell

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
The PyArrow Windows wheel is about 29 MB, with a larger installed footprint. Keep the virtual environment, pip cache, and temp files on F: and check available F: space before installing. PyArrow may require the current Microsoft Visual C++ Redistributable if its native DLLs fail to import.

Export the same accepted JSONL used for PostgreSQL:

PowerShell

$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m threatstream parquet --input .\data\staging\vpc_accepted.jsonl --output .\data\staging\vpc_accepted.parquet
Expected: 2 Parquet rows written. The file includes typed columns for fingerprint, class/category/activity/type IDs, event time, OCSF version, source file, record number, and run ID. The full OCSF event is kept in event_json as canonical UTF-8 JSON so optional nested fields are not discarded. The Parquet schema metadata records OCSF version 1.10.0; rows use Zstandard compression and bounded 10,000-row groups. A malformed, invalid, or fingerprint-mismatched row aborts the export; the target is replaced only after the full input validates and writes successfully. Existing targets are protected unless --overwrite is passed.

The command uses the Python CLI directly, so it does not depend on PowerShell's script execution policy. Read the file in Python to verify a round trip:

PowerShell

.\.venv\Scripts\python.exe -c "import pyarrow.parquet as pq; t=pq.read_table(r'.\data\staging\vpc_accepted.parquet'); print(t.num_rows, t.schema.names); print(t.to_pylist()[0]['class_name'])"
Parquet is an additional sink, not a replacement for the accepted/duplicates/quarantine JSONL or PostgreSQL. This increment writes a single file (not a partitioned dataset); run Stage 3 first so invalid rows stay in quarantine instead of entering Parquet.

Stage 6: generate PySpark reports from Parquet
The PySpark dependency is optional and intentionally separate from
requirements.txt
. First check that Java 17+ is available and that F: has enough free space for the large Spark package:

PowerShell

java -version
$env:PYTHONPATH = Join-Path $PWD "src"
.\.venv\Scripts\python.exe -m pip install -r requirements-spark.txt
Run the report command against a Stage 5 Parquet file:

PowerShell

.\.venv\Scripts\python.exe -m threatstream report --input .\data\staging\vpc_accepted.parquet --output .\data\reports\vpc_report
For the supplied VPC sample, expect 2 events analyzed. The output directory contains:

event_counts_by_class.csv — events grouped by OCSF class.
event_counts_by_source.csv — events grouped by source (null source values are labeled unknown).
daily_event_counts_utc.csv — events grouped by UTC calendar date derived from time_ms.
summary.json — total rows and minimum/maximum event timestamps.
The command runs Spark locally with two workers; it does not require a Spark cluster or Hadoop winutils.exe: Spark computes the aggregates, then Python writes the compact CSV results locally. Output is built in a temporary sibling directory and published when all reports finish. Existing report directories are protected; pass --overwrite to replace the entire report directory. The report command aggregates the Stage 5 typed columns and does not independently validate the full OCSF event payload.

Stage 7: generate read-only PostgreSQL reports
Reuse the Stage 4 .env settings. The report command connects to the database in a read-only transaction and does not modify events or schema. It writes the same report shapes as Stage 6:

PowerShell

.\.venv\Scripts\python.exe -m threatstream postgres-report --output .\data\reports\postgres_report
The output directory contains event_counts_by_class.csv, event_counts_by_source.csv, daily_event_counts_utc.csv, and summary.json. For a database containing only the verified VPC sample, expect 2 events analyzed, class network_activity, source vpc_flow, and the UTC date from the stored event timestamps. Existing report directories are protected unless --overwrite is supplied. The command uses SQL aggregates in PostgreSQL and does not require PySpark.

The automated Stage 7 tests use a fake read-only connection to verify queries and output formatting; they do not replace a smoke test against the user's live local PostgreSQL service.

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
Expected: 51 tests pass when optional PySpark is installed. Without PySpark, its Spark integration test is skipped. PostgreSQL persistence and reporting tests use fake connections; Parquet tests read back files written with PyArrow; the Spark test runs local aggregation against a temporary Parquet file. Stage 7's automated tests do not replace the live PostgreSQL smoke test.

File guide

cli.py
 — ingest, generic map, Stage 2 ocsf, Stage 3 dedupe, Stage 4 postgres, Stage 5 parquet, Stage 6 report, and Stage 7 postgres-report commands.

ocsf.py
 — source-aware transformations and focused local contract validation.

ocsf_1_10_0_contract.json
 — pinned 1.10.0 supported-class/object rules and official schema API source links.

dedupe.py
 — canonical fingerprints and accepted/duplicate/quarantine routing.

postgres_storage.py
 — PostgreSQL schema, revalidation, atomic inserts, and persistent fingerprint conflict handling.

parquet_storage.py
 — accepted-row validation, typed Arrow schema, batched Zstandard Parquet, and atomic output replacement.

reports.py
 — optional PySpark report generation with single-file CSV outputs and atomic directory publication.

postgres_reporting.py
 — read-only SQL reports from the PostgreSQL event table.

requirements-spark.txt
 — optional pinned PySpark dependency; the core requirements remain lighter.

compose.yaml
 and
10-app-role.sh
 — local PostgreSQL service and restricted app-role initialization.

.env.example
 — safe template; copy to ignored .env and set local passwords.

test_ocsf.py
,
test_dedupe.py
,
test_postgres_storage.py
,
test_parquet_storage.py
,
test_reports.py
,
test_postgres_reporting.py
 — OCSF, dedupe, database, Parquet, Spark, and PostgreSQL reporting tests.

mapping_engine.py
 and mappings/*_preview.yaml — Stage 1 generic mapper, kept separate from OCSF transformation.
The VPC parser still supports AWS's default 14-field format only. The current dotted path reader in the generic Stage 1 mapper walks dictionaries only; it does not index arrays.

Interview practice: Stage 2–6 Python files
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
Is Stage 3 deduplication persistent across runs?
The JSONL dedupe step is batch-local. Stage 4's PostgreSQL primary key now provides persistent idempotency for the same exact event fingerprint.
Why use a database unique key as well as Stage 3 dedupe?
A process-local dictionary only sees one input file. The database unique key prevents an event already stored during an earlier run from being inserted again.
Why is the entire accepted JSONL load one transaction?
It prevents a bad later record from leaving a partially loaded batch. On failure, PostgreSQL rolls back schema changes and inserts from that command; the source file remains for correction and retry.
How is JSON stored safely?
The event payload goes into PostgreSQL JSONB using Psycopg's Jsonb adapter, and values are sent with query placeholders rather than formatted into SQL.
What happens on a repeated fingerprint?
INSERT ... ON CONFLICT (event_fingerprint) DO NOTHING RETURNING ... treats it as an idempotent no-op and increments the already-present count.
Where do local credentials come from?
The CLI loads .env without overriding already-set environment variables. .env is gitignored; the template has placeholders only. Credentials are not command-line arguments.
Why not call this production-ready persistence?
This is a local learning slice: it has a single table and simple transaction pattern, not production secrets management, migrations, pooling, observability, backups, or high-volume bulk loading.
Why store both typed columns and event_json in Parquet?
Typed columns support filtering and aggregation, while canonical JSON preserves the complete nested event, including optional fields not represented as dedicated columns yet.
Why write to a temporary file before replacing the destination?
A bad row or interrupted write should not leave a partial Parquet file at the requested target. The old output remains in place until the full new file is closed successfully.
Why revalidate the accepted envelope before writing?
Stage 3 status and fingerprints can be stale or corrupted. Stage 5 recomputes the fingerprint and verifies the focused OCSF contract instead of trusting the envelope.
Why use row batches and row groups?
Bounded batches limit peak memory, and Parquet row groups support columnar scans. This first slice uses one output file, not a large partitioned data lake layout.
What does Zstandard compression trade off?
It reduces file size while keeping the output in a standard Parquet format; consumers need a Parquet implementation with Zstandard support.
Does Parquet storage replace PostgreSQL?
No. PostgreSQL provides persistent fingerprint uniqueness for repeated ingestion; Parquet is a file snapshot suited to later analytical scans.
Why use PySpark for Stage 6 reports?
Spark DataFrames express aggregations in a distributed engine that can later scale beyond local files; this first report run uses Spark local mode for learning and testing.
Which report dimensions are included?
The initial reports count events by OCSF class, source, and UTC calendar day. They summarize the supported dataset and do not infer security meaning beyond those fields.
Why are daily report dates in UTC?
OCSF event time is stored as epoch milliseconds. Setting the Spark session timezone to UTC makes the date grouping consistent regardless of the machine's local timezone.
Why is PySpark optional?
PySpark has a large package and requires Java 17+. Keeping it in a separate requirements file lets the ingest and storage stages run without the Spark install cost.
How are report outputs published safely?
Spark computes the aggregations; Python writes their compact results into a temporary sibling directory. Only after all CSVs and the summary JSON are complete does the CLI publish the directory; overwrite replaces the complete directory, not individual files.
How does Stage 7 prevent a reporting command from changing the database?
It issues SET TRANSACTION READ ONLY before its SELECT aggregates and performs no schema or data writes.
How are the SQL daily buckets kept timezone-stable?
PostgreSQL converts epoch milliseconds with AT TIME ZONE 'UTC' before casting to a date, so host/database timezone settings do not shift events into another day.
Do the PostgreSQL report tests prove the live database works?
No. Automated tests use a fake connection to validate SQL selection and output handling; a separate smoke test against the actual local database checks permissions, table presence, and driver connectivity.
Git: commit Stage 7
Stage 6 is confirmed committed and pushed. After applying the Stage 7 patch, run the tests and the live PostgreSQL report command described above, then inspect and stage only the Stage 7 files:

PowerShell

Set-Location F:\ThreatStream-Engine
git status --short
git add README.md src/threatstream/__init__.py src/threatstream/cli.py src/threatstream/postgres_reporting.py tests/test_postgres_reporting.py
git diff --cached --check
git diff --cached --stat
Review the staged list and confirm .env and generated data/reports outputs are not staged. Then:

PowerShell

git commit -m "feat: add PostgreSQL event reports"
git push
git status -sb
Do not add .env, virtual environments, generated data/staging or data/reports files, or other local data.
