# Changelog

All notable changes to `deid-audit` are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
    `1.0.0-ballot`, Maturity Level 2), plus FHIR R4 version guard rejecting R5
    markers.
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
- Hardened `action.yml` custom `package-spec` handling: local `.whl` installs
  use `--no-index --no-deps`; local directories, sdists, or pinned remote specs
  install hash-pinned `requirements-build.lock` (`flit-core==4.2.0`) and use
  `--no-build-isolation --no-deps` so pip never silently resolves an unpinned
  isolated build backend.
- Implemented true streaming NDJSON `check` processing with a compact
  `StreamingRefIndex` (reducing 100 MB NDJSON Peak Traced Heap from `320.76 MiB`
  to `0.73 MiB` for `ref_policy="off"` and `330.90 MiB` to `39.85 MiB` for
  `ref_policy="strict_internal"`), early limit-cap break (single
  `ERR_TOTAL_NODES_LIMIT` error instead of duplicate flood), and consistent
  `max_findings` / `max_report_bytes` enforcement across all exporters.
