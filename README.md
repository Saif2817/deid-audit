# deid-audit

An independent, offline-first tool for engine-neutral auditing of paired source
and de-identified FHIR R4 data, using deterministic verification and
structurally value-free reporting within explicitly supported coverage
boundaries.

- **Runtime:** Python `>=3.11`, **zero runtime dependencies**
  (`dependencies = []`; Python standard library only under `src/deid_audit/`).
- **Tested / Supported Matrix:** Intended for **Python 3.11, 3.12, and 3.13**
  on Windows, Linux, and macOS (untested `3.14+` compatibility is not claimed).
  Local `v0.1.0` verification ran on CPython `3.11.15` (Windows); cross-OS
  hosted CI verification is pending public repository creation and live CI.
- **Supported FHIR Version:** HL7® FHIR® R4 (`4.0.1`).
- **Status:** `v0.1.0` Release Candidate (local pre-publication baseline;
  target repository URL `https://github.com/Saif2817/deid-audit` — not yet live).

## Problem Solved & Why Independent Verification Matters

De-identification pipelines routinely fail silently after routine upgrades,
mapping changes, or schema additions. A pipeline can strip top-level
`Patient.name` and `Patient.identifier` yet still leak:

- residual names inside `Reference.display` (e.g., `Encounter.subject.display`),
- originating server URLs and raw resource IDs inside `Bundle.entry.fullUrl`,
- unredacted identifiers inside XHTML `text.div` or Base64 `text/plain`
  attachments, or
- inconsistent per-resource date shifts across a patient's linked records
  (e.g., `Encounter` shifted by +14 days while `Observation` shifted by +31 days).

Independent regression verification is distinct from de-identification
transformation itself: it treats the transformed output (and, in `diff` mode,
synthetic source-output pairs) as untrusted and validates structural and
content rules separately from whichever engine produced the data.

## Standards Context (Non-Binding Guidance & Ballot Drafts)

- **IHE ITI De-Identification Handbook `2.0.0`** (`ihe.iti.deid#2.0.0`,
  normative IHE implementation guidance — **not** a binding legal mandate):
  `process.html` recommends validating implementations with test data,
  performing operational validation, and continuously monitoring and
  periodically auditing processes; `concepts.html` and `ihe-use.html` advise
  assessing anonymization from the data recipient's perspective and requiring
  recipient-side verification before use.
- **HL7® FHIR® DAPL & DARTS `1.0.0-ballot` (`2026MAY`):** Both
  `hl7.fhir.us.dapl#1.0.0-ballot` and `hl7.fhir.us.darts#1.0.0-ballot` are
  **Trial-use / Maturity Level 2** ballot specifications (*"No current official
  version has been published yet"*). They are non-binding drafts defining output
  profiles and transformation service operations without built-in audit or
  verification operations. See [docs/STANDARDS_MATRIX.md](docs/STANDARDS_MATRIX.md).

## Installation

`deid-audit` has **zero runtime dependencies** (`dependencies = []`).

From a locally built wheel (100% offline):

```text
python -m pip install --no-deps --no-index path/to/deid_audit-0.1.0-py3-none-any.whl
```

From a local source checkout (install hash-pinned `flit-core` first, then
disable build isolation so `pip` does not fetch an unpinned build backend):

```text
python -m pip install --require-hashes --no-deps --no-cache-dir -r requirements-build.lock
python -m pip install --no-build-isolation --no-deps --no-cache-dir .
```

*(Note: Once published to PyPI, `python -m pip install --no-deps deid-audit` will
be supported. Downloading wheels or `requirements-build.lock` from PyPI is
installation/build-time network access, distinct from `deid-audit`'s offline
runtime.)*

## Quick Start (100% Synthetic)

Run the bundled synthetic offline demo (no external files needed):

```text
deid-audit demo --format md
deid-audit demo --format json
deid-audit demo --format sarif
```

Or run the self-contained demonstration dataset in
[examples/quickstart/](examples/quickstart/README.md) covering all four verdict
states (`PASS=0`, `FAIL=1`, `INCONCLUSIVE=2`, `ERROR=3`):

```text
# Clean bundle -> PASS (exit 0)
deid-audit check examples/quickstart/clean_bundle.json \
  --profile hipaa-safe-harbor-tech-subset-r4 \
  --reference-year 2025 \
  --ref-policy strict_internal \
  --temporal-policy truncate_year \
  --format json

# Residual Reference.display & HTTP fullUrl -> FAIL (exit 1)
deid-audit check examples/quickstart/leaked_bundle.json \
  --profile hipaa-safe-harbor-tech-subset-r4 \
  --reference-year 2025 \
  --ref-policy strict_internal \
  --temporal-policy truncate_year \
  --format json

# Unsupported Base64 PDF attachment -> INCONCLUSIVE (exit 2)
deid-audit check examples/quickstart/unsupported_pdf_bundle.json \
  --profile hipaa-safe-harbor-tech-subset-r4 \
  --reference-year 2025 \
  --format json

# Malformed/truncated JSON -> ERROR (exit 3)
deid-audit check examples/quickstart/malformed_bundle.json \
  --profile hipaa-safe-harbor-tech-subset-r4 \
  --reference-year 2025 \
  --format json
```

## Standalone `check` & Paired Synthetic `diff`

**Standalone `check`** audits transformed FHIR R4 JSON or NDJSON against a
declarative TOML policy profile (`hipaa-safe-harbor-tech-subset-r4` or
`hl7-dapl-ballot-subset-r4`), referential integrity rules, and temporal policy:

```text
deid-audit check path/to/output_bundle.json \
  --profile hipaa-safe-harbor-tech-subset-r4 \
  --reference-year 2025 \
  --ref-policy strict_internal \
  --temporal-policy truncate_year \
  --format json
```

**Paired synthetic `diff`** compares synthetic source and transformed outputs
using an explicit correspondence manifest (`uniform_shift` never infers pairings
from file or line order) to detect surviving synthetic canaries and temporal
shift drift:

```text
deid-audit diff \
  --source examples/quickstart/paired_source.json \
  --output examples/quickstart/paired_output_leaked.json \
  --manifest examples/quickstart/paired_manifest.json \
  --correspondence-mode manifest \
  --temporal-policy uniform_shift \
  --shift-bounds=-50:50 \
  --reference-year 2025 \
  --format json
```

Inspect built-in profiles and 8-field rule provenance:

```text
deid-audit explain --list-profiles
deid-audit explain --list-rules --profile hipaa-safe-harbor-tech-subset-r4
deid-audit explain HIPAA-ZIP-001
deid-audit version
```

## Example Sanitised Output

Actual output from `deid-audit demo --format md` (exit `1`; synthetic names,
SSNs, and hostnames are never echoed):

```markdown
# deid-audit Report

> deid-audit is an independent, offline-first FHIR privacy regression testing, policy verification, and residual-identifier detection tool. It does not certify regulatory compliance or guarantee complete anonymization.

- **Verdict:** `FAIL` (exit code `1`)
- **Profile:** `hipaa-safe-harbor-tech-subset-r4` v`0.1.0` (FHIR `4.0.1`)
- **Resources Scanned:** 4
- **Rules Evaluated:** 14
- **Blocking Findings:** 9
- **Advisory Findings:** 0
- **Execution Errors:** 0
- **Incomplete Coverage:** False
- **Scope Intentionally Limited:** False

## Findings

| Rule ID | Class | Severity | Advisory | File Alias | Structural Path | Line |
| --- | --- | --- | --- | --- | --- | --- |
| `CANARY-EXACT-001` | `CONFIRMED_SYNTHETIC_CANARY` | `HIGH` | no | `input_002` | `Bundle.entry[0].resource.text.div` | - |
| `CANARY-EXACT-001` | `CONFIRMED_SYNTHETIC_CANARY` | `HIGH` | no | `input_002` | `Bundle.entry[1].resource.subject.display` | - |
| `FHIR-FULLURL-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[0].fullUrl` | - |
| `FHIR-TEXT-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[0].resource.text.div` | - |
| `HIPAA-DATE-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[1].resource.period.start` | - |
| `HIPAA-DATE-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[1].resource.period.end` | - |
| `FHIR-REF-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[1].resource.subject.display` | - |
| `HIPAA-DATE-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[2].resource.effectiveDateTime` | - |
| `TEMP-DRIFT-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[2].resource.effectiveDateTime` | - |

## Errors

No execution errors.
```

Actual JSON output from `clean_bundle.json` (exit `0`):

```json
{"assurance_disclaimer":"deid-audit is an independent, offline-first FHIR privacy regression testing, policy verification, and residual-identifier detection tool. It does not certify regulatory compliance or guarantee complete anonymization.","audit_signals":{"confirmed_violations":false,"execution_errors":false,"incomplete_coverage":false,"scope_intentionally_limited":false},"coverage":{"applicable_rules_evaluated":13,"explicit_exclusions":[],"resources_scanned":3,"unhandled_reasons":[]},"errors":[],"exit_code":0,"findings":[],"mode":"check","profile":{"assurance_notice":"Limited technical subset inspired by 45 CFR 164.514(b)(2) structural surfaces for HL7 FHIR R4. This profile is NOT HIPAA compliance certification, NOT Expert Determination, and does NOT guarantee complete anonymization or zero residual PHI.","fhir_version":"4.0.1","profile_id":"hipaa-safe-harbor-tech-subset-r4","profile_version":"0.1.0","rule_count":13,"schema_version":"1.0"},"summary_counts":{"advisory_findings":0,"blocking_findings":0,"confirmed_synthetic_canaries":0,"context_dependent_identifiers":0,"errors":0,"policy_violations":0,"total_findings":0},"verdict":"PASS"}
```

## 4-State Verdict & Exit-Code Table

| Verdict | Exit Code | Meaning |
| --- | --- | --- |
| `PASS` | `0` | No violations were detected within the supported checks and supplied policy scope (and zero execution errors or coverage gaps). Does **not** prove complete de-identification, absence of PHI, negligible re-identification risk, or regulatory compliance. |
| `FAIL` | `1` | One or more blocking policy violations, referential/temporal failures, or surviving synthetic canaries detected (no execution errors). |
| `INCONCLUSIVE` | `2` | Vacuous run, unsupported attachment MIME, skipped internal link/junction, missing `--reference-year`, untrusted correspondence, or unverifiable external reference (never treated as `PASS`). |
| `ERROR` | `3` | Execution error such as malformed JSON/UTF-8, duplicate JSON keys, deep nesting, resource/node limit exceeded, rejected input root, invalid CLI argument, or unsafe/overlapping `--out` path. |

Precedence is strictly `ERROR (3) > FAIL (1) > INCONCLUSIVE (2) > PASS (0)`.

## Supported Formats & Explicit Limitations

- **Supported FHIR Version:** HL7® FHIR® R4 (`4.0.1`). R5 markers are rejected
  with `ERR_UNSUPPORTED_FHIR_VERSION`.
- **Supported Input Formats:** Bounded whole-document JSON (`read(max_json_bytes + 1)`)
  and true line-by-line NDJSON (`iter_bounded_ndjson_lines`).
  See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for local synthetic memory
  measurements (flat `~0.73 MiB` peak traced heap on 108 MiB / 100k NDJSON with
  `--ref-policy off`).
- **Unsupported Content & Explicit Limitations:**
  - Binary/image/PDF/encrypted attachments (e.g., `application/pdf`, `image/png`)
    are never decoded and record `INCONCLUSIVE` (`UNSUPPORTED_ATTACHMENT_MIME`).
  - No general-purpose NLP/NER for unstructured clinical free text.
  - No statistical re-identification risk scoring (k-anonymity, l-diversity,
    Expert Determination).
  - `HIPAA-ZIP-001` defaults to the 17 pinned HHS 2000 Census restricted ZIP3
    prefixes; entities must verify current US Census Bureau population data.
  - `hl7-dapl-ballot-subset-r4` tracks Trial-use `1.0.0-ballot` (Maturity Level
    2), not a settled normative standard.

## Security & Privacy Boundaries

- **Value-free reporting invariant:** Raw input values, snippets, filenames,
  host paths, resource IDs, custom JSON keys (masked as `<custom_key>`),
  unallowlisted extension URLs, FHIRPath predicates, and identifier hashes are
  never emitted into JSON, SARIF, Markdown, logs, or exceptions.
- **Offline runtime vs. installation/build time:** Core execution uses Python
  3.11+ standard library only (`dependencies = []`) and writes zero temporary
  files to disk. Installing `deid-audit` or build/dev packages from PyPI is
  separate installation/build-time network access.
- **Non-guarantees:** `deid-audit` does **not** certify HIPAA/GDPR/EHDS/DPDP
  compliance, guarantee complete anonymization or zero residual PHI, enforce
  hard OS process-memory ceilings, guarantee race-free Windows filesystem
  isolation (TOCTOU / 8.3 aliases), or provide OS-level firewall isolation.
  See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## CI Integration (Synthetic Fixtures Only)

> **WARNING:** Hosted GitHub Actions are strictly for **100% synthetic,
> non-identifiable fixtures only**. Never pass real patient data or PHI into
> hosted CI runners, workflow artifacts, or Code Scanning uploads.

> **Pre-release Action Reference Note:** The remote repository
> `https://github.com/Saif2817/deid-audit` is pending public release. Inside a
> repository checkout, invoke the local composite action with `uses: ./`. The
> external SHA-pinned example below is a placeholder to be finalized once the
> `v0.1.0` public release tag and commit SHA exist.

```yaml
jobs:
  synthetic-fhir-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # Optional: only if uploading SARIF to Code Scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Run deid-audit from repository checkout (local action)
        uses: ./
        with:
          mode: check
          output-path: examples/quickstart/clean_bundle.json
          profile: hipaa-safe-harbor-tech-subset-r4
          reference-year: "2025"
          format: sarif
          report-path: deid-audit-report.sarif
      # Pending external pin (after v0.1.0 public release tag is published):
      # - name: Run deid-audit (external pinned release)
      #   uses: Saif2817/deid-audit@<v0.1.0-release-commit-sha>  # Finalised upon v0.1.0 public release tag
      #   with:
      #     mode: check
      #     output-path: examples/quickstart/clean_bundle.json
      #     profile: hipaa-safe-harbor-tech-subset-r4
      #     reference-year: "2025"
      #     format: sarif
      #     report-path: deid-audit-report.sarif
```

`deid-audit` emits value-free **OASIS SARIF 2.1.0** (`region.snippet` omitted,
zero network fetches, opaque `input_NNN` artifact URIs, deterministic
fingerprints). **Live GitHub Code Scanning SARIF ingestion is pending live
repository verification.** See
[docs/SUPPLY_CHAIN_PINS.md](docs/SUPPLY_CHAIN_PINS.md) for all verified Action
commit SHAs and container image digest pins.

## Documentation, Contributing, Security & License

- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Threat model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Benchmarks:** [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
- **Standards matrix:** [docs/STANDARDS_MATRIX.md](docs/STANDARDS_MATRIX.md)
- **Supply-chain pins:** [docs/SUPPLY_CHAIN_PINS.md](docs/SUPPLY_CHAIN_PINS.md)
- **Dependencies:** [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Support & maintenance policy:** [SUPPORT.md](SUPPORT.md)
- **Vulnerability reporting:** [SECURITY.md](SECURITY.md)
- **Contributing & DCO 1.1:** [CONTRIBUTING.md](CONTRIBUTING.md)
  (contributions require `git commit -s` DCO 1.1 origin attestation; DCO is not
  a cryptographic commit signature).
- **License:** **Apache License, Version 2.0** ([LICENSE](LICENSE),
  [NOTICE](NOTICE)).

## Trademark Notice

HL7® and FHIR® are registered trademarks of Health Level Seven International
(HL7). References to HL7® FHIR® in this repository are purely descriptive and
indicate format interoperability goals. This project is independent and is not
affiliated with, sponsored by, or endorsed by HL7.
