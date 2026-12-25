Stage 8 — measured results and resource-limited closeout
Scope and status
This closeout covers the Stage 8 implementation and the runs that were safe on the Windows laptop. It does not claim that the complete 1M-record pipeline or 100K-row post-batching PostgreSQL load was validated. At the latest check, Windows reported 0.81 GB available memory; further larger database and full-pipeline runs are deferred to protect the working machine.

Implemented and Windows-tested:

VPC Flow OCSF file processing is record-by-record with malformed and semantic failures retained in review JSONL; later records continue to process. This is batch file streaming, not live streaming. CloudTrail remains a whole-document JSON parse.
PostgreSQL persistence uses bounded multi-row INSERT batches (default 1,000 rows) and retains validation, the fingerprint uniqueness constraint, idempotent conflicts, and one all-or-nothing transaction.
The deterministic generator, benchmark harness, baseline runs, mixed-input OCSF and Dedupe checks, and live PostgreSQL batch checks are in place.
The full Windows test suite passed: 58 tests.
Measurements
All entries are single observed runs, startup-inclusive where measured by the benchmark harness. RSS is approximate sampled process-tree RSS; for PostgreSQL it is the benchmarked application process tree and does not include the server inside Docker. These are not repeated-run medians.

VPC OCSF, 100K valid rows
Run	Elapsed	Sampled peak process-tree RSS	Throughput	Counts
Pre-change baseline	6.707512 s	386,019,328 B	14,908.658 rows/s	100,000 processed; 100,000 valid; 0 invalid
Bounded-memory version	8.810256 s	25,276,416 B	11,350.407 rows/s	100,000 processed; 100,000 valid; 0 invalid
Observed: sampled RSS was about 93.4% lower, while elapsed time was about 31.3% higher. This is a memory/performance tradeoff, not an overall speedup.

Mixed-input OCSF and Dedupe, 10K physical rows
Generator: 9,000 unique valid rows, 500 exact duplicate rows, 200 malformed rows, and 300 parseable OCSF-invalid rows.
OCSF: 10,000 processed, 9,500 valid, 500 invalid; 0.974768 s; sampled RSS 25,268,224 B. The CLI returned status 1 because invalid records were retained, as designed.
Dedupe: 9,000 accepted, 500 duplicates, 500 quarantined; 2.066512 s; sampled RSS 31,756,288 B. Its status 1 reflected quarantined records, as designed.
PostgreSQL, 10K valid rows
Run	Elapsed	Sampled peak process-tree RSS	Throughput	Counts
Pre-change fresh-load baseline	22.249528 s	42,643,456 B	449.448 rows/s	10,000 input; 10,000 inserted; 0 present
Batched fresh load	5.309242 s	53,866,496 B	1,883.508 rows/s	10,000 input; 10,000 inserted; 0 present
Batched conflict rerun	3.471207 s	53,866,496 B	2,880.843 rows/s	10,000 input; 0 inserted; 10,000 present
The fresh-load result is about 76% lower elapsed time than the earlier 10K fresh-load baseline in one run. Treat this as preliminary: there was one successful after-change fresh-load measurement, the benchmark server instance differed, and no repeated-run median was collected. The conflict rerun verifies idempotency; there is no directly comparable pre-change conflict-heavy result in this closeout.

Explicitly deferred
The full 1M-record pipeline is deferred because of laptop memory constraints.
The post-batching 100K PostgreSQL comparison is deferred at 0.81 GB available memory. The earlier pre-change 100K PostgreSQL result remains a baseline only (123.363208 s, 43,081,728 B sampled process-tree RSS, 100,000 inserted); no after-batching 100K result is claimed.
Repeated comparable runs/medians and further throughput tuning are future work. The single-run observations above must not be generalized to every machine or dataset.
Stage 5 Parquet and Stage 6 Spark were not rerun after the OCSF/PostgreSQL changes; their existing baseline results remain unchanged and are not an optimization comparison.
The complete local benchmark log remains in Git-ignored data/benchmarks/results.csv; this document records the verified Windows results and limitations intended for source control.