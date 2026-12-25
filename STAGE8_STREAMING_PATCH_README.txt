ThreatStream Engine — Stage 8 bounded-memory OCSF and PostgreSQL batching patch

Apply
1. Make a backup or commit your current working tree first.
2. Extract this ZIP into the root of F:\ThreatStream-Engine, preserving folders and allowing the included intended files to be replaced.
3. From PowerShell, run:
   .\.venv\Scripts\python.exe -m compileall -q src tests scripts
   .\.venv\Scripts\python.exe -m unittest discover -s tests -v
4. Review `git diff` and `git status --short` before staging. Do not stage .env files or generated data/benchmarks, staging, or reports.

What changes
- VPC Flow OCSF reads one physical line at a time and emits review envelopes incrementally to a temporary output, then atomically publishes it.
- Parse failures (including wrong field counts) and transform/validation failures are retained with source file, run ID, physical line number, and error stage; processing continues to later rows. A raw_line is included for VPC parse failures.
- `ocsf --source vpc_flow` forces source handling for files containing no recognizable valid VPC line. Default remains auto-detect.
- CloudTrail remains parsed as a complete JSON document; this patch does not claim live streaming.
- PostgreSQL creates parameterized multi-row inserts in batches of 1,000 by default while retaining event/fingerprint validation, `ON CONFLICT DO NOTHING`, and one all-or-nothing transaction. The function also accepts a batch_size for tests/callers.
- Benchmark OCSF explicitly selects VPC Flow so mixed/all-malformed test inputs can be handled consistently.

Validation performed in the patch workspace
- `compileall` succeeded.
- Full test suite: 58 tests passed.
- 100K valid-row OCSF smoke in the isolated patch environment: 100,000 processed, 100,000 valid, 0 invalid; sampled peak process-tree RSS 21,991,424 bytes. This is a smoke result on a different environment, not comparable to the user's Windows baseline and not evidence of a speedup.

Safety
- No PostgreSQL server or volume was touched by these tests.
- Do not start the 1M full pipeline yet on the user's Windows machine: the reported available memory was 1.4 GB. First apply/test this patch, then run a controlled 100K memory check. Keep benchmark DB data isolated and never delete the normal DB volume.
