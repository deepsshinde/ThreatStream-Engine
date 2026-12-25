ThreatStream Engine — Stage 9 disk-backed Dedupe patch

This patch replaces the in-memory batch fingerprint dictionary with a temporary SQLite index. It preserves input-order first acceptance, exact SHA-256 fingerprinting, duplicate_of attribution, OCSF revalidation, quarantine reasons, and batch-local semantics. SQLite's page cache is configured to 32 MiB; its scratch database is deleted at run end. No new package is required.

Apply
1. Keep the Stage 8 commit intact; make a backup or check `git status` first.
2. Extract the ZIP into the project root, preserving paths and replacing included files.
3. From PowerShell:
   $env:PYTHONPATH = Join-Path $PWD "src"
   .\.venv\Scripts\python.exe -m compileall -q src tests scripts
   .\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_dedupe_stage9.py" -v
4. When those pass, smoke-test only the existing 10K mixed review file (fresh output folder):
   .\.venv\Scripts\python.exe .\scripts\benchmark_stage.py --stage dedupe --input .\data\benchmarks\after-streaming\10k\ocsf-mixed-check\review.jsonl --output-dir .\data\benchmarks\after-streaming\10k\dedupe-stage9-check --dataset-label stage9-10k-mixed-dedupe --results-csv .\data\benchmarks\results.csv
   Expected: 9,000 accepted, 500 duplicates, 500 quarantined. A dedupe CLI exit status of 1 is expected because quarantine rows were written; the benchmark harness should complete normally.
5. Inspect `git status --short` and `git diff --check` before staging.

Scratch index
- Default scratch location is beside the accepted output. Put outputs on F: to keep the temporary SQLite file off C:.
- Optional `--temp-dir` selects an alternate scratch directory.
- The SQLite file is temporary and removed after success/failure. The accepted/duplicate/quarantine JSONL outputs are the durable artifacts.
- Ensure there is free disk space for outputs and the temporary index. Do not run a 1M pipeline with the current laptop memory constraints.

Validation performed in the patch workspace
- Full suite: 61 tests passed; compileall succeeded.
- 10K mixed and 100K valid-only smoke runs passed in the isolated development environment. Timings/RSS from that environment are not Windows results.
- Stage 9 has not yet been tested on the user's Windows machine. Keep the Stage 8 commit/push separate; commit Stage 9 only after Windows validation and review.
