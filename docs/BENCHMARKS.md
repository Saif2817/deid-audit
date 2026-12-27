# Reproducible Performance and Memory Benchmarks

This document records local synthetic performance and memory measurements for
`deid-audit` executed offline via [scripts/run_benchmarks.py](../scripts/run_benchmarks.py).
All benchmark datasets are 100% synthetic FHIR R4 JSON/NDJSON generated
dynamically in a temporary directory and deleted immediately on exit (never
committed to Git).

## Hardware and Environment Baseline

- **Post-Streaming Commit SHA Tested:** `f7465872302a9349bfe4469a5d1640f8e4585af5`
- **Prior Pre-Streaming Baseline SHA:** `37138a9049d3defeff319def6fb620d5370f6c03`
- **Operating System:** `Windows-10-10.0.26300-SP0` (Windows 11 / Win32 x86_64)
- **CPU:** `Intel(R) Core(TM) Ultra 7 258V` (8 logical cores)
- **Total Physical RAM:** `31.55 GiB`
- **Python Version:** `CPython 3.11.15` (`.venv\Scripts\python.exe`, zero runtime dependencies)

## Methodology

- Each measured configuration runs inside a freshly spawned isolated child
  process (`multiprocessing.get_context("spawn")`) so memory measurements are not
  contaminated by dataset generation or prior tiers.
- **Wall-clock runtime & OS Peak RSS:** Measured in un-instrumented runs (median
  of 3 runs for Small/Medium; 1 run for Large) using `time.perf_counter()` and
  Windows `psapi.GetProcessMemoryInfo` (`PeakWorkingSetSize`), avoiding
  `tracemalloc` instrumentation slowdown on timing or OS working-set figures.
- **Peak Python traced heap:** Measured separately per tier in a dedicated
  isolated child process with `tracemalloc.start()` / `tracemalloc.get_traced_memory()`.
  Traced Python heap reflects Python object allocations tracked by `tracemalloc`,
  whereas OS Peak RSS (`PeakWorkingSetSize`) includes the interpreter binary,
  shared libraries, CPython arenas/free lists, and allocator fragmentation.

## Benchmark Results (Post-Streaming)

| Tier | Mode / Ref Policy | Dataset Size | Resources Scanned | Runs | Median Wall-Clock (s) | Scaling vs Small `check` | Throughput (MiB/s) | Peak Traced Heap (MiB) | OS Peak RSS (MiB) | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Small (~500 KB Bundle) | `check`, `strict_internal` | `0.448 MiB` (`469,982 B`) | 745 | 3 | `0.1117` (`0.1155, 0.1117, 0.1065`) | `1.00x` | `4.01` | `4.84` | `30.74` | `PASS` |
| Small (~500 KB Bundle) | `diff`, `strict_internal` | `0.448 MiB` (`469,982 B`) | 745 | 3 | `0.2488` (`0.2547, 0.2488, 0.2242`) | `2.23x` | `1.80` | `6.44` | `32.50` | `PASS` |
| Medium (~10 MB NDJSON) | `check`, `strict_internal` | `10.06 MiB` (`10,544,000 B`) | 10,000 | 3 | `2.0277` (`2.0114, 2.0277, 2.0547`) | `18.15x` | `4.96` | `4.56` | `30.61` | `PASS` |
| Medium (~10 MB NDJSON) | `check`, `off` | `10.06 MiB` (`10,544,000 B`) | 10,000 | 3 | `1.8159` (`1.8356, 1.8159, 1.7491`) | `16.26x` | `5.54` | `0.67` | `26.46` | `PASS` |
| Large (~100 MB NDJSON) | `check`, `strict_internal` | `108.32 MiB` (`113,585,000 B`) | 100,000 | 1 | `21.0417` | `188.38x` | `5.15` | `39.85` | `67.74` | `PASS` |
| Large (~100 MB NDJSON) | `check`, `off` | `108.32 MiB` (`113,585,000 B`) | 100,000 | 1 | `19.2716` | `172.53x` | `5.62` | `0.73` | `26.53` | `PASS` |
| Large Cap Probe (>2M nodes) | `check`, `strict_internal` | `112.57 MiB` (`118,040,000 B`) | 86,957 | 1 | `20.5177` | `183.69x` | `5.49` | `35.33` | `63.32` | `ERROR` |

## Streaming NDJSON Optimization Comparison (Before vs. After)

| Tier | Before Peak Traced Heap (MiB) | After Peak Traced Heap (MiB) | Heap Reduction | Before OS Peak RSS (MiB) | After OS Peak RSS (MiB) | RSS Reduction |
| --- | --- | --- | --- | --- | --- | --- |
| Medium (~10 MB NDJSON), `strict_internal` | `32.21` | `4.56` | `7.1x` | `60.42` | `30.61` | `2.0x` |
| Medium (~10 MB NDJSON), `off` | `31.23` | `0.67` | `46.6x` | `59.21` | `26.46` | `2.2x` |
| Large (~100 MB NDJSON), `strict_internal` | `330.90` | `39.85` | `8.3x` | `385.53` | `67.74` | `5.7x` |
| Large (~100 MB NDJSON), `off` | `320.76` | `0.73` | `439.4x` | `373.84` | `26.53` | `14.1x` |
| Large Cap Probe (>2M nodes) | `401.78` | `35.33` | `11.4x` | `460.36` | `63.32` | `7.3x` |

## Scaling & Default `ResourceLimits` Observations

1. **Flat O(1) memory for streaming NDJSON `check` with `ref_policy="off"`:**
   Moving from `10.06 MiB` (`10,000` resources) to `108.32 MiB` (`100,000` resources)
   keeps Peak Traced Heap essentially flat (`0.67 MiB -> 0.73 MiB`) and OS Peak RSS
   essentially flat (`26.46 MiB -> 26.53 MiB`) because each parsed dict is processed
   and released immediately per line.
2. **Compact streaming reference index for `ref_policy="strict_internal"`:**
   `StreamingRefIndex` retains only `(resourceType, id)`, `fullUrl`, and lightweight
   outgoing reference tuples (with interned structural paths) instead of full parsed
   FHIR dicts, cutting Large `108.32 MiB` Peak Traced Heap from `330.90 MiB` to
   `39.85 MiB` (`8.3x` lower) and OS Peak RSS from `385.53 MiB` to `67.74 MiB`
   (`5.7x` lower).
3. **Early cap break on `ERR_TOTAL_NODES_LIMIT`:**
   On the Large Cap Probe (`112.57 MiB`, `>2,000,000` nodes), execution now halts
   immediately at `86,957` resources scanned and records exactly **1**
   `ERR_TOTAL_NODES_LIMIT` error (down from `13,044` duplicate errors previously).
4. **Throughput stays near-linear:** `108.32 MiB` (`100,000` resources) completes in
   `19.27s` (`ref_policy="off"`, `5.62 MiB/s`) and `21.04s` (`ref_policy="strict_internal"`,
   `5.15 MiB/s`).

## `check` vs. `diff` Scaling

`check` streams NDJSON. `diff` needs the source identifiers and record pairs, so it keeps
the parsed resources of both sides in memory. Measured with
`python scripts/run_benchmarks.py --tiers diff` on the release candidate source (median
of 3 runs, same hardware; dataset size is per side):

| Tier | Dataset per side | Resources per side | Median Wall-Clock (s) | Peak Traced Heap (MiB) | OS Peak RSS (MiB) | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| Paired NDJSON, `diff` | `2.51 MiB` | 2,500 | `1.34` (`1.74, 1.31, 1.34`) | `16.86` | `44.62` | `PASS` |
| Paired NDJSON, `diff` | `10.06 MiB` | 10,000 | `7.39` (`9.22, 7.39, 6.79`) | `65.40` | `97.28` | `PASS` |

- **Memory grows with input.** Four times the data used about four times the heap, or
  roughly `6.5 MiB` of traced heap per MiB of input on one side. `check` on the same
  `10.06 MiB` output needed `4.62 MiB`.
- **Work is bounded.** `ResourceLimits` caps bytes, resources (on both sides), nodes,
  canary tokens, and matching work (`max_canary_match_units`, default `200,000,000`). A
  run that reaches a cap returns `ERROR`; it never returns a partial `PASS`.
- **Matching is indexed by identifier length.** On a `3.3 MiB` synthetic NDJSON pair,
  this reduced `diff` from `12.74 s` to `1.93 s` compared with the previous linear scan.
- **For large datasets**, split paired data into batches that keep each patient's records
  together. Streaming `diff` is not implemented.

## Release Candidate Re-Measurement of `check`

The main table above is the original measurement and is kept as a dated baseline. The
release candidate was measured again on the same hardware:

- **Memory is essentially unchanged.** Peak traced heap on the `108.32 MiB` dataset was
  `0.93 MiB` (`off`) and `40.21 MiB` (`strict_internal`).
- **Speed is unchanged within noise.** The machine was busier during this session, so
  absolute times were longer than in the table. To separate the two effects, the old and
  new source were run alternately, three times each, on the `108.32 MiB` dataset with
  `strict_internal`. Both averaged `24.5 s` of CPU time.

## Explicit Honesty Disclaimer

These numbers were measured strictly on local 100% synthetic FHIR R4 fixtures on
this specific hardware (`Intel(R) Core(TM) Ultra 7 258V`, `31.55 GiB` RAM,
Windows 11, CPython `3.11.15`). They are **not** a universal performance
guarantee across arbitrary real-world clinical cohorts, dense nested Bundles,
large Base64 attachments, or different hardware/OS environments, and `ResourceLimits`
bounds processing work units rather than enforcing hard OS memory ceilings.
