# Stage 9 — disk-backed batch Dedupe index

## What changed

Dedupe used to keep every unique event fingerprint and the first record’s identity in a Python dictionary. This grows with the number of unique events. Stage 9 moves that lookup into a temporary SQLite file. Its page cache is capped at 32 MiB, and at most 500 validated records are buffered for each lookup batch.

The first valid occurrence is still accepted. Later exact matches still go to the duplicates file with the original record attribution. Invalid or malformed rows still go to quarantine. The SQLite index is temporary and deleted after the run; PostgreSQL remains the cross-run duplicate protection.

SQLite is included with Python; no new package is required. By default, scratch files are created beside the accepted output. Use `--temp-dir PATH` to choose another location. Keep enough free disk space for the temporary index and output files.

## Windows validation

The 9 existing and Stage 9 Dedupe tests passed on Windows. The full Windows test suite has not been rerun after Stage 9.

On the 10K mixed review file, the disk-backed version routed 9,000 accepted, 500 duplicates, and 500 quarantined in 2.203148 seconds. Sampled process-tree RSS was 33,869,824 bytes. The earlier in-memory run on that same file took 2.066512 seconds and sampled 31,756,288 bytes. These were single runs: the disk-backed version was about 6.6% slower and sampled about 6.7% more RSS at this size. This small run does not demonstrate its expected memory benefit on large unique datasets.

A 100K sandbox run completed in 11.095404 seconds, but that was not on Windows and is not a Windows performance result. With 0.81 GB available memory, Windows 100K and 1M tests remain deferred.
