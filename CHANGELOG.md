# Changelog

All notable changes to `deid-audit` are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - Maintenance Release

### Fixed
- **Resource-context scoping for `CANARY-PARTIAL-001` (`canary.py`):**
  Scoped blocking `Address.city` differential canary checks (`CANARY-PARTIAL-001`)
  in `_match_node_variant` to person/identity resources (`Patient`,
  `RelatedPerson`, `Person`, `Practitioner`) and exempted profile-allowed
  facility business addresses (`Organization`, `Location`) from false-positive
  `city` findings when patients and facilities share a city. Added `Person` to
  `_IDENTITY_RESOURCE_TYPES` and `_DIRECT_ID_RESOURCE_TYPES` for consistent
  extraction and matching. Sensitive `Patient` tokens (full/partial names,
  SSNs, phone numbers, emails, street addresses, 5-digit postal codes) leaked
  into `Organization` fields continue to fail strictly.
- **`Bundle.entry` traversal for `HIPAA-PAT-001` (`policy.py`):**
  Updated `_inspect_resource` so the recursive pattern/structure scan skips
  only `Bundle.entry[].resource` dict payloads (which are already inspected
  recursively), rather than skipping all of `Bundle.entry`. `HIPAA-PAT-001` and
  `FHIR-EXT-001` now inspect `Bundle.entry.fullUrl`, `request.url`,
  `response.location`, `link.url`, and entry extensions without double-counting
  child resources. (`deid-audit demo` now emits 10 blocking findings, adding
  `HIPAA-PAT-001` on `Bundle.entry[0].fullUrl`.)

## [0.1.1] - Maintenance Release

### Added
- **CLI version flag:** Added `-V` / `--version` top-level CLI flag (exits `0`)
  while preserving `deid-audit version` JSON output (`supported_fhir_version`
  and bundled profile versions) unchanged.
- **Automated post-PyPI GitHub Release:** Added `create-github-release` job to
  `.github/workflows/release.yml` (`needs: [build-and-verify, attest-and-publish]`,
  job-scoped `contents: write`), verifying downloaded `.whl` and `.tar.gz`
  SHA-256 digests against `SHA256SUMS.txt`, handling existing releases
  idempotently, and publishing via `gh release create "$GITHUB_REF_NAME" --verify-tag`
  with notes extracted from `CHANGELOG.md`.

### Changed
- **PEP 639 license metadata:** Updated `pyproject.toml` to emit
  `License-Expression: Apache-2.0` and `License-File` entries for `LICENSE` and
  `NOTICE` (compatible with `flit-core==4.2.0` and `twine check --strict`), with
  empty `Requires-Dist`.
- **Canonical Apache-2.0 `LICENSE`:** Normalized root `LICENSE` to the
  canonical Apache License, Version 2.0 text for clean SPDX detection while
  preserving `NOTICE` attributions intact.
- **Documentation & Marketplace metadata:** Updated `README.md`, `action.yml`,
  `examples/quickstart/README.md`, and `docs/SUPPLY_CHAIN_PINS.md` with clear
  `pip install deid-audit` instructions, pinned GitHub Action usage, Marketplace
  `description` length compliance, and accurate `upload-sarif` pin
  documentation.

## [0.1.0] - Unreleased (Release Candidate)

`deid-audit` is an independent, offline-first FHIR privacy regression testing,
policy verification, and residual-identifier detection tool. It does not
certify regulatory compliance or guarantee complete anonymization.

### Added
- **Security-critical core:**
  - `ResourceLimits` with strict validation rejecting booleans, non-ints, `<= 0`,
    and values exceeding hard maxima.
  - Windows lexical path validation, NTFS symlink/junction/reparse-point and
    hard-link guards, non-overlap checks, and bounded read-only file/NDJSON I/O.
  - Bounded JSON/NDJSON parser rejecting duplicate keys, invalid UTF-8, deep
    nesting before `json.loads()`, and non-finite numbers (`NaN`, `Infinity`,
    float overflow).
  - Iterative FHIR R4 walker with closed structural inventory (`<custom_key>`),
    safe allowlisted text Base64 decoding, and `html.parser` XHTML stripping.
  - 16-state verdict truth table (`PASS=0`, `FAIL=1`, `INCONCLUSIVE=2`,
    `ERROR=3`) with vacuous-run `INCONCLUSIVE` enforcement and value-free
    reporting/logging/exception sanitization.
- **MVP engine, profiles, checkers, CLI, exporters, and demo:**
  - Differential synthetic canary engine (`canary.py`) operating strictly in
    volatile RAM with NFKC/diacritic/casefold normalization, reversed names,
    digit-sequence matching, URL percent-decoding, and locus-aware
    false-positive controls for clinical terminology (`Coding.display`).
  - Declarative TOML policy engine (`policy.py`, stdlib `tomllib`) with built-in
    `hipaa-safe-harbor-tech-subset-r4` (17 pinned 2000 Census ZIP3 prefixes,
    explicit `--reference-year`) and `hl7-dapl-ballot-subset-r4` (Trial-use
    `1.0.0-ballot`, Maturity Level 2), plus a FHIR R4 version guard rejecting input
    that declares another FHIR version or contains R5-only elements.
  - Policy-aware referential integrity verifier and explicit-correspondence
    temporal checker (`integrity.py`; `uniform_shift` never infers pairings
    from file/line order).
  - Canonical deterministic JSON, OASIS SARIF 2.1.0 (zero network fetch,
    `region.snippet` omitted, opaque fingerprints), and Markdown exporters.
  - Hardened CLI (`check`, `diff`, `demo`, `explain`, `version`) and bundled
    100% synthetic demo.
- **Adversarial corpus, benchmarks, and release hardening:**
  - 55-file 100% synthetic adversarial corpus (`fixtures/synthetic_corpus/`) and
    reproducible offline benchmark suite (`scripts/run_benchmarks.py`).
  - Least-privilege GitHub Actions CI matrix (`.github/workflows/ci.yml`),
    offline `--network=none` container check, tag-gated OIDC release workflow
    (`.github/workflows/release.yml`), and synthetic-only composite GitHub
    Action (root `action.yml`).
  - Immutable supply-chain pinning for all 6 GitHub Actions (full dereferenced
    40-char commit SHAs) and `python:3.11-slim` OCI image index SHA-256 digest,
    documented in `docs/SUPPLY_CHAIN_PINS.md`.
  - Self-contained 100% synthetic quick-start dataset (`examples/quickstart/`),
    GitHub issue templates enforcing synthetic-only attestations, and updated
    `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `SUPPORT.md` (limited
    best-effort maintenance policy).

- **Date-shift example:** `examples/quickstart/date_shift_profile.toml` and matching
  synthetic output show how to audit consistently shifted dates without silently
  disabling `HIPAA-DATE-001`.
- **Release checks:** `scripts/verify_release.py` verifies the tag, all source versions,
  and the metadata of the built files. `docs/RELEASING.md` documents retries and partial
  publication.

### Changed
- Reports from `diff` now name source files `source_NNN` and the manifest
  `manifest_NNN`. `input_NNN` always means audited output. Previously the same alias
  could refer to two different files.
- `rules_evaluated` (`applicable_rules_evaluated` in JSON) counts only rules that apply
  to the resource types found in the input, not every rule in the profile.
- Input with an unrecognized resource type now returns `INCONCLUSIVE`
  (`UNSUPPORTED_RESOURCE_TYPE`) instead of `PASS`. Use
  `--allow-unsupported UNSUPPORTED_RESOURCE_TYPE` to accept it explicitly.
- The action's `package-spec` input accepts only an exact version, or an existing local
  `deid_audit` wheel. Directories, sdists, URLs, version ranges, and pip options are
  rejected.
- The action has a new `sarif-ready` output, so callers can upload SARIF for `FAIL` and
  `INCONCLUSIVE` but never for `ERROR`.

### Fixed (Privacy, Coverage, and Verdict Accuracy)
- Names, addresses, and telecom values in `Patient.contact[]` are now checked by the
  name, geography, ZIP, and contact rules, and are used as canaries in `diff`.
- Findings on unrecognized resource types no longer report a `Bundle` path. They use
  `<custom_resource>`. Nine more R4 resource types are recognized. Recognizing a type
  does not mean every privacy rule covers it.
- `uniform_shift` no longer skips dropped, added, truncated, or invalid dates when other
  dates match. They return `INCONCLUSIVE` with `TEMPORAL_PAIR_INCOMPLETE` or
  `TEMPORAL_VALUE_INVALID`.
- `text.div` narratives longer than the processing limit return `INCONCLUSIVE`
  (`OVERSIZED_NARRATIVE`) instead of being cut off silently.
- Input that declares FHIR DSTU2, STU3, R4B, or R5 is rejected. Input without a version
  declaration is still audited as R4.
- `HIPAA-DATE-001` and the temporal checks now cover the same clinical date fields,
  including `Immunization` and `MedicationRequest`.
- A run in which no rule applies, or a `diff` whose source contains no identifiers to
  look for, returns `INCONCLUSIVE` instead of `PASS`.
- `diff` applies `max_resources` to the source side and limits matching work with the
  new `max_canary_match_units`. Matching is also considerably faster on large inputs.
- The release workflow keeps checksums out of `dist/`, where PyPI would have rejected
  them, and publishes only after the full CI matrix and all artifact checks succeed.
- The action runs Python in isolated mode, so files in the audited checkout cannot
  replace `pip` or standard library modules.
- `HIPAA-PAT-001` now cites the relevant 45 CFR 164.514(b)(2)(i) identifier classes and
  is labeled as a heuristic. Its patterns are unchanged.

### Known Limitations
- `allowlisted_url_prefixes` is available in the Python API but not as a CLI option.
- Two names in one directory that differ only by letter case cause `ERROR`, even when
  neither file is FHIR data.
- `diff` keeps both sides in memory. See `docs/BENCHMARKS.md`.

### Fixed (Audit Defect Resolution)
- Eliminated custom TOML profile metadata smuggling into JSON, SARIF, Markdown,
  and `explain` outputs by enforcing `is_builtin` provenance checks and static
  placeholder redaction at the exporter boundary.
- Blocked `--out` writes through rejected NTFS junctions, symlinks, and reparse
  points across `check`, `diff`, and `demo`; allowed single-file sibling
  `--out` paths while still rejecting same-file, parent-directory, and alias
  overlaps.
- Added NFKC normalization in `canary._digits_only()` and bounded URL
  percent-decoding (up to 2 passes) in `canary.py`.
- Extended `FHIR-REF-001` to detect stripped `Reference.display` objects across
  a closed set of R4 `Reference`-typed elements without false positives on
  `Coding.display`.
- Scanned decoded Base64 `text/plain` and stripped XHTML nodes with
  `HIPAA-PAT-001` during standalone `check` and `diff`.
- Mapped skipped internal symlinks/junctions/reparse points/hard links inside a
  valid input directory to `INCONCLUSIVE (2)` while keeping rejected input roots
  as `ERROR (3)`.
- Forwarded `allowlisted_url_prefixes` into `HIPAA-PAT-001`.
- Hardened `action.yml` installs: local `.whl` files use `--no-index --no-deps`, and
  the action checkout is built with the hash-pinned `requirements-build.lock`
  (`flit-core==4.2.0`) and `--no-build-isolation --no-deps`, so pip never silently
  resolves an unpinned isolated build backend.
- Implemented true streaming NDJSON `check` processing with a compact
  `StreamingRefIndex` (reducing 100 MB NDJSON Peak Traced Heap from `320.76 MiB`
  to `0.73 MiB` for `ref_policy="off"` and `330.90 MiB` to `39.85 MiB` for
  `ref_policy="strict_internal"`), early limit-cap break (single
  `ERR_TOTAL_NODES_LIMIT` error instead of duplicate flood), and consistent
  `max_findings` / `max_report_bytes` enforcement across all exporters.
