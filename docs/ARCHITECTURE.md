# Architecture

## Overview

`deid-audit` implements a strictly offline, zero-runtime-dependency FHIR R4
privacy regression testing, policy verification, and residual-identifier
detection engine under `src/deid_audit/` targeting Python 3.11+ standard
library only:

| Module | Responsibility |
| --- | --- |
| `limits.py` | Frozen `ResourceLimits` with runtime validation and `HARD_MAX_*` ceilings (including canary, canary matching work, reference-index, resource-ID, duplicate-ID, and correspondence caps). |
| `io_guard.py` | Lexical Windows path validation, filesystem-object verification, opaque `input_NNN` / `source_NNN` / `manifest_NNN` aliases, bounded JSON document reads, and line-by-line NDJSON reads. |
| `parser.py` | Strict UTF-8 decoding, pre-parse linear nesting depth guard, `json.loads()` hardened hooks, and sanitized error conversion. |
| `walker.py` | Iterative FHIR R4 traversal, closed structural inventory (`StructuralPath`), safe `html.parser` XHTML stripping, and MIME-allowlisted Base64 decoding. |
| `verdict.py` | Orthogonal `AuditSignals`, `CoverageLedger`, `Verdict`/`ExitCode`/`FindingClass`/`ConfidenceTier` enums, and 16-state precedence evaluation. |
| `sanitizer.py` | Value-free `Finding`, `AuditError`, `AuditReport`, enum-keyed message templates, canonical JSON serialization, safe logger, and exception sanitizer. |
| `canary.py` | Paired raw-vs-transformed synthetic canary engine stored strictly in volatile RAM with NFKC/casefold/diacritic/name-reversal/digit/date normalization and false-positive controls. |
| `policy.py` | Declarative TOML policy engine via stdlib `tomllib`, 8-field rule provenance validation, FHIR R4 version guard, and built-in profiles (`profiles/*.toml`). |
| `integrity.py` | Two-pass bounded in-memory referential integrity checker (8 FHIR reference classes) and explicit-correspondence temporal shift/precision/redaction checker. |
| `api.py` | Frozen `CheckConfig` / `DiffConfig` API (`run_check`, `run_diff`, `run_demo_outcome`) orchestrating all verification layers. |
| `exporters.py` | Value-free canonical JSON, OASIS SARIF 2.1.0 (zero network fetch, `region.snippet` omitted, opaque fingerprints), and Markdown summary exporters. |
| `cli.py` | Hardened `deid-audit` CLI (`check`, `diff`, `demo`, `explain`, `version`) with value-free `_SafeArgumentParser` error boundary and strict exit codes `0/1/2/3`. |

## Data-Flow Guarantees

1. Inputs enter exclusively through `io_guard.py` read-only handles.
2. Core runtime writes zero temporary files to disk or `%TEMP%`.
3. `parser.py` enforces UTF-8, nesting depth, duplicate-key, and numeric guards
   before `walker.py` ever receives parsed data.
4. `walker.py` emits typed `StructuralPath` objects drawn strictly from a
   closed FHIR R4 inventory; every unrecognised key maps to `<custom_key>`.
   All modules take the resource root from `walker.resource_root_path()`, so an
   unrecognised resource type is always `<custom_resource>`.
5. `sanitizer.py` validates every report object at construction (`__post_init__`)
   and again at canonical JSON serialization (`sort_keys=True`,
   `allow_nan=False`, bounded by `max_report_bytes`).

## I/O Model: Bounded JSON vs. Line-by-Line NDJSON

- **`read_bounded_json_document(...)`** performs a bounded whole-document read
  (`read(max_json_bytes + 1)`) and checks both `max_json_bytes` and cumulative
  `max_total_bytes` **before** UTF-8 decoding or JSON parsing. It does **not**
  claim to stream multi-line JSON documents.
- **`iter_bounded_ndjson_lines(...)`** performs true line-by-line streaming
  reads in bounded chunks, enforcing `max_ndjson_line_bytes` per line and
  cumulative `max_total_bytes` across the stream.

- **`check` streams NDJSON; `diff` does not.** `diff` needs the source identifiers and
  record pairs, so it keeps the parsed resources of both sides in memory within
  `ResourceLimits`. Streaming `diff` is not implemented. See
  [BENCHMARKS.md](BENCHMARKS.md) for measurements.

## Rule Coverage Accounting

`policy.py` records which rules apply to the resource types actually found.

- `applicable_rules_evaluated` counts those rules, not all rules in the profile.
- Recognized types without a type-specific rule are listed as
  `OUT_OF_SCOPE_RESOURCE_TYPE`. Unrecognized types make the run `INCONCLUSIVE` unless
  the caller explicitly allows them.
- A run in which no rule applies is `INCONCLUSIVE`, never `PASS`.
- `HIPAA-DATE-001` (date precision) and `uniform_shift` (shift consistency) are
  independent checks over the same clinical date fields. If a profile leaves out or
  narrows the date rule, a `uniform_shift` run reports `DATE_PRECISION_RULE_EXCLUDED`.

## Numeric Representation Policy

- Only finite IEEE-754 floating-point numbers and bounded JSON integers are
  permitted.
- Literal `NaN`, `Infinity`, and `-Infinity` are rejected by `parse_constant`.
- Valid-syntax float overflows (such as `1e9999` and `-1e9999`) are rejected by
  `parse_float` checking `math.isfinite(val)`.
- Python 3.11+ integer-string digit limit overflows (`ValueError` from
  `sys.int_max_str_digits`) are converted to sanitized `AuditError` records.
- Canonical JSON serialization uses `allow_nan=False`.

## Scaling Caps and Memory Semantics

`ResourceLimits` bounds per-item and cumulative processing work (bytes read,
nesting depth, Base64 decoded bytes, file count, resource count, walked JSON
nodes, findings, and serialized report bytes). These caps **do not** constitute
a hard OS process-memory ceiling; Python object overhead, allocator retention,
and transient decode buffers can exceed raw input byte counts.

## Windows Filesystem Limitations

- **TOCTOU:** Component-by-component `os.lstat()` inspection followed by opening
  a descriptor and verifying `os.fstat(fd)` reduces exposure to symlink,
  junction, reparse-point, hard-link, and special-file abuse, but is **not**
  race-free against a concurrent local attacker modifying the directory tree
  between check and open.
- **8.3 short-name aliases:** NTFS volumes with 8.3 short-name generation
  enabled can expose alternate lexical names for the same file; canonical path
  checks, `os.path.realpath`, `os.path.samestat`, and `(st_dev, st_ino)`
  comparisons mitigate input/output overlap, while callers should avoid
  untrusted mutable roots.
- **Symlink privileges:** On Windows without Developer Mode or elevation,
  creating OS symlinks may raise `WinError 1314`; runtime detection still checks
  `S_ISLNK` and `FILE_ATTRIBUTE_REPARSE_POINT`, while unprivileged test hosts
  record this privilege boundary explicitly.

## Non-OS-Level Zero-Egress Scope

Offline execution is reinforced by zero runtime dependencies and verified in
tests via Python-level socket, DNS, and subprocess guard fixtures. This does
not claim OS-level zero-egress enforcement or firewall isolation.
