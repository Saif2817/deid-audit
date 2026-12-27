# Threat Model

`deid-audit` treats all audited inputs, filenames, paths, JSON keys, extension
URLs, XHTML narratives, Base64 attachments, and configuration/profile files as
untrusted. Value-free reporting is a mandatory security invariant verified
within the threat model below and the repository's finite synthetic test
boundary.

## Threat Register (T1–T17)

| ID | Threat | Primary Mitigation | Status / Notes |
| --- | --- | --- | --- |
| T1 | Raw input exposure | Closed enum-keyed report templates; zero raw snippets in reports or stdout (`sanitizer.py`). | Implemented & tested |
| T2 | Residual identifiers in nested/encoded surfaces | Iterative walker covers `Reference.display`, `text.div`, `contained[]`, `extension[]`, `value[x]`, and allowlisted Base64 `Attachment.data` (`walker.py`). | Traversal and detectors implemented & tested |
| T3 | Log leakage | Safe structured logger accepting only static event enums, `file_alias`, `StructuralPath`, and ints (`sanitizer.py`). | Implemented & tested |
| T4 | Exception leakage | `parser.py` and top-level sanitizer convert `JSONDecodeError`, `ValueError`, `RecursionError`, `MemoryError`, and unexpected errors into static `ErrorCode` records with optional integer line/offset only. | Implemented & tested |
| T5 | Malicious or oversized FHIR documents | Bounded whole-document JSON reads (`max_json_bytes`), bounded NDJSON line reads (`max_ndjson_line_bytes`), and cumulative `max_total_bytes` (`io_guard.py`). | Implemented & tested |
| T6 | Parser resource exhaustion | Pre-parse linear depth state machine before `json.loads()` (`max_depth`), explicit iterative walker stack (`max_nodes_per_resource`, `max_total_nodes`), no untrusted regexes. In `diff`, `max_resources` also bounds the source side and `max_canary_match_units` bounds matching work. | Implemented & tested |
| T7 | Malicious XHTML (`text.div`) | Uses stdlib `html.parser.HTMLParser` only (zero `xml.etree`/`lxml`, no DTD/XXE/entity expansion) with bounded input and output lengths. Text beyond the limit is reported as `OVERSIZED_NARRATIVE` (`INCONCLUSIVE`), never dropped silently (`walker.py`). | Implemented & tested |
| T8 | Base64 decoding abuse | Allowlisted text MIME types only; pre-strip raw length cap (whitespace-flood protection); exact padded upper bound; `base64.b64decode(..., validate=True)`; per-item and cumulative decoded-byte caps; strict UTF-8 check (`walker.py`). | Implemented & tested |
| T9 | Untrusted extension content | Closed FHIR R4 structural inventory (`frozenset`); unrecognised JSON keys become `<custom_key>`; unallowlisted extension URLs become `<unallowlisted_extension_url>` (`walker.py`). | Implemented & tested |
| T10 | Dependency compromise | `dependencies = []` (Python 3.11+ stdlib only); dev/build dependencies pinned with SHA-256 hashes in `requirements-dev.lock`. | Implemented & tested |
| T11 | Untrusted configuration | Zero implicit CWD config auto-discovery; declarative profiles use stdlib `tomllib` only (`policy.py`). | Implemented & tested |
| T12 | Temporary-file persistence | Core runtime (`src/deid_audit/`) writes zero temporary files to disk or `%TEMP%`. (Distinct from synthetic test fixtures created inside pytest `tmp_path`.) | Implemented & tested |
| T13 | Unsafe CI uploads and action inputs | Synthetic-only fixture policy (`SECURITY.md`, `CONTRIBUTING.md`) and value-free output invariants. The action accepts only an exact version or a local `deid_audit` wheel, rejects option-like inputs, and runs Python in isolated mode (`scripts/action_entry.py`). | Implemented & tested; synthetic-only policy active |
| T14 | Path traversal & lexical smuggling | Pre-I/O lexical validation rejecting `..`, drive-relative (`F:rel`), UNC (`\\`, `//`), device prefixes (`\\?\`, `\\.\`), reserved Windows device names & variants (`CON`, `NUL.json`, etc.), ADS (`:`), and trailing dots/spaces (`io_guard.py`). | Implemented & tested |
| T15 | Filesystem object & alias abuse | Component-level `os.lstat()` checks for symlinks, junctions, and `FILE_ATTRIBUTE_REPARSE_POINT`; `os.fstat(fd)` checks for `S_ISREG` and `st_nlink == 1`; case-insensitive collision check; output-path overlap and ancestor checks (`os.path.realpath`, `os.path.commonpath`, `os.path.samestat`, `(st_dev, st_ino)`, and ancestor reparse-point inspection). | Implemented; TOCTOU & 8.3 alias limits documented |
| T16 | Report metadata leakage | Opaque `input_NNN`, `source_NNN`, and `manifest_NNN` file aliases; zero filenames, host paths, resource IDs, custom keys, FHIRPath predicates, or raw JSON Pointers emitted (`io_guard.py`, `walker.py`, `sanitizer.py`). | Implemented & tested. The opt-in `--emit-paths relative` discloses relative output paths by design. |
| T17 | Low-entropy identifier hashing & structural side channels | Zero raw or salted identifier hashes emitted by default (`sanitizer.py`). | Residual side-channel risk documented below |

## Residual Risks and Side Channels

1. **Structural side channels (T17):** Finding counts, integer line numbers,
   resource indices, and closed-inventory structural paths (e.g., whether a
   `Patient` resource contained an `extension` or `text.div`) can reveal
   coarse structural facts about an input corpus. Consumers must still treat
   report access appropriately when auditing sensitive datasets.
2. **Windows TOCTOU and 8.3 short-name aliases (T15):** Userspace path checks
   cannot provide race-free filesystem isolation against a concurrent local
   attacker modifying the input tree between `lstat()` and `open()`.
3. **No hard OS process-memory ceiling (T5/T6):** `ResourceLimits` bounds work
   units rather than RSS or commit charge.
4. **No OS-level zero-egress guarantee (T10):** Python-level socket/DNS/subprocess
   guards in the test suite detect in-process egress attempts but do not replace
   OS firewalling or container isolation.
5. **Recognized is not the same as covered (T2):** Recognizing a resource type only
   gives it a readable structural path. Type-specific privacy rules exist for a subset
   of types; the report lists the others as `OUT_OF_SCOPE_RESOURCE_TYPE`.
6. **No compliance certification or anonymization guarantee:** Passing a
   `deid-audit` check means only that enabled rules produced no confirmed
   violations over the covered surfaces within the declared scope.
