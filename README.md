# deid-audit

An independent, offline-first tool for engine-neutral auditing of paired source
and de-identified FHIR R4 data, using deterministic verification and
structurally value-free reporting within explicitly supported coverage
boundaries.

- **Runtime:** Python `>=3.11`, **zero runtime dependencies**
  (`dependencies = []`; Python standard library only under `src/deid_audit/`).
- **Supported Matrix:** **Linux**, **Windows**, and **macOS** on Python
  `>=3.11` (Python `3.11`, `3.12`, and `3.13` tested across every cell of the
  [CI workflow](.github/workflows/ci.yml)). Compatibility with `3.14+` is not
  claimed.
- **Supported FHIR Version:** HL7® FHIR® R4 (`4.0.1`).
- **Status:** Pre-1.0. See [CHANGELOG.md](CHANGELOG.md) for what each version
  contains, and the repository's Releases page for what has been published.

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

`deid-audit` requires **Python `>=3.11`** (tested on **Linux**, **Windows**, and
**macOS** across Python `3.11`–`3.13`) and has **zero runtime dependencies**
(`dependencies = []`).

From PyPI:

```text
pip install deid-audit
```

Or install explicitly without dependency resolution (`Requires-Dist` is empty):

```text
python -m pip install --no-deps deid-audit
```

From a locally built wheel (100% offline):

```text
python -m pip install --no-deps --no-index path/to/deid_audit-0.1.2-py3-none-any.whl
```

From a local source checkout (install hash-pinned `flit-core` first, then
disable build isolation so `pip` does not fetch an unpinned build backend):

```text
python -m pip install --require-hashes --no-deps --no-cache-dir -r requirements-build.lock
python -m pip install --no-build-isolation --no-deps --no-cache-dir .
```

*(Downloading packages or `requirements-build.lock` from PyPI is
installation/build-time network access, distinct from `deid-audit`'s offline
runtime. Once installed, `deid-audit` executes strictly offline using Python's
standard library.)*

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

`check` streams NDJSON and keeps only compact reference metadata. `diff` holds both
sides in memory, so its memory use grows with input size. See
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) before running `diff` on large datasets.

### Auditing date-shifted output

`HIPAA-DATE-001` and `--temporal-policy uniform_shift` check different things:

- `HIPAA-DATE-001` rejects every clinical date more precise than a year, as Safe
  Harbor requires. A shifted full date always fails it.
- `uniform_shift` verifies that all of a patient's dates moved by the same number of
  days. It does not judge whether shifted dates are acceptable.

To audit a date-shifting pipeline, use a custom profile that leaves out
`HIPAA-DATE-001`. The example profile is the built-in HIPAA profile without that one
rule:

```text
# Consistent shift, date-shift profile -> PASS (exit 0)
deid-audit diff \
  --source examples/quickstart/paired_source.json \
  --output examples/quickstart/paired_output_shifted.json \
  --manifest examples/quickstart/paired_manifest.json \
  --correspondence-mode manifest \
  --profile examples/quickstart/date_shift_profile.toml \
  --temporal-policy uniform_shift \
  --shift-bounds=-50:50 \
  --reference-year 2025 \
  --format json
```

The rule is never disabled silently. Every such report lists
`DATE_PRECISION_RULE_EXCLUDED` in `explicit_exclusions` and sets
`scope_intentionally_limited`. Without `--profile`, the same command returns `FAIL`
because the HIPAA profile rejects the shifted dates.

Under `uniform_shift`, dates that cannot be compared are never skipped silently:

| Situation | Result |
| --- | --- |
| Date dropped, added, or reduced in precision; dated `contained` resource | `INCONCLUSIVE` (`TEMPORAL_PAIR_INCOMPLETE`) |
| Impossible date, time, or UTC offset | `INCONCLUSIVE` (`TEMPORAL_VALUE_INVALID`) |
| Dated record missing from the manifest | `INCONCLUSIVE` (`UNTRUSTED_RECORD_CORRESPONDENCE`) |
| Birth date removed or reduced to a year for a patient over 89 | Allowed, reported as `AGE_OVER_89_TOP_CODED` |

A confirmed violation in the same run still takes precedence and returns `FAIL`.

### Inspecting profiles and rules

```text
deid-audit explain --list-profiles
deid-audit explain --list-rules --profile hipaa-safe-harbor-tech-subset-r4
deid-audit explain HIPAA-ZIP-001
deid-audit --version
deid-audit version
```

## Example Sanitised Output

Actual output from `deid-audit demo --format md` (exit `1`; synthetic names,
SSNs, and hostnames are never echoed). `TEMPORAL_PAIR_INCOMPLETE` appears because the
demo output reduces a birth date to a year, so that date cannot confirm the shift:

```markdown
# deid-audit Report

> deid-audit is an independent, offline-first FHIR privacy regression testing, policy verification, and residual-identifier detection tool. It does not certify regulatory compliance or guarantee complete anonymization.

- **Verdict:** `FAIL` (exit code `1`)
- **Profile:** `hipaa-safe-harbor-tech-subset-r4` v`0.1.0` (FHIR `4.0.1`)
- **Resources Scanned:** 4
- **Rules Evaluated:** 14
- **Blocking Findings:** 10
- **Advisory Findings:** 0
- **Execution Errors:** 0
- **Incomplete Coverage:** True
- **Scope Intentionally Limited:** False
- **Unhandled Reasons:** `TEMPORAL_PAIR_INCOMPLETE`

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
| `HIPAA-PAT-001` | `POLICY_VIOLATION` | `HIGH` | no | `input_002` | `Bundle.entry[0].fullUrl` | - |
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
| `INCONCLUSIVE` | `2` | Vacuous run (no resources, no applicable rules, or a `diff` source without identifiers to look for), unsupported resource type or attachment MIME, oversized narrative, skipped internal link/junction, missing `--reference-year`, incomplete temporal pairs, untrusted correspondence, or unverifiable external reference (never treated as `PASS`). |
| `ERROR` | `3` | Execution error such as malformed JSON/UTF-8, duplicate JSON keys, deep nesting, resource/node limit exceeded, rejected input root, invalid CLI argument, or unsafe/overlapping `--out` path. |

Precedence is strictly `ERROR (3) > FAIL (1) > INCONCLUSIVE (2) > PASS (0)`.

## Supported Formats & Explicit Limitations

- **Supported FHIR Version:** HL7® FHIR® R4 (`4.0.1`). Input that declares another
  version (DSTU2, STU3, R4B, R5, or later) or contains R5-only elements is rejected
  with `ERR_UNSUPPORTED_FHIR_VERSION`. Input without a version declaration is
  audited as R4.
- **Supported Input Formats:** Bounded whole-document JSON (`read(max_json_bytes + 1)`)
  and true line-by-line NDJSON (`iter_bounded_ndjson_lines`).
  See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for local synthetic memory
  measurements (under `1 MiB` peak traced heap on 108 MiB / 100k NDJSON with
  `--ref-policy off`).
- **Rule Coverage by Resource Type:**
  - `applicable_rules_evaluated` counts only rules that apply to the resource types
    found in the input.
  - Unrecognized resource types get only the generic pattern and structure checks. They
    appear as `<custom_resource>` and return `INCONCLUSIVE`
    (`UNSUPPORTED_RESOURCE_TYPE`). If that is acceptable for your data, pass
    `--allow-unsupported UNSUPPORTED_RESOURCE_TYPE` to record it as an explicit
    exclusion instead.
  - A recognized type is not necessarily a fully covered type. For example, `Claim` and
    `Appointment` have no type-specific privacy rules. Reports that include such types
    list `OUT_OF_SCOPE_RESOURCE_TYPE` in `explicit_exclusions`.
- **Unsupported Content & Explicit Limitations:**
  - Binary/image/PDF/encrypted attachments (e.g., `application/pdf`, `image/png`)
    are never decoded and record `INCONCLUSIVE` (`UNSUPPORTED_ATTACHMENT_MIME`).
  - `text.div` narratives longer than the processing limit return `INCONCLUSIVE`
    (`OVERSIZED_NARRATIVE`), because the remainder is not inspected.
  - Allowlisting extra URL prefixes for `HIPAA-PAT-001` and reference checks is
    available only in the Python API (`allowlisted_url_prefixes`), not as a CLI option.
    Without it, such URLs are reported as findings.
  - If two names in one input directory differ only by letter case, the run returns
    `ERROR` (`ERR_CASE_COLLISION`), even when neither file is FHIR data. Keep
    unrelated files out of audited directories.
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
  never emitted into JSON, SARIF, Markdown, logs, or exceptions. The only exception is
  the opt-in `--emit-paths relative` setting described below.
- **File aliases:** Reports name files by opaque alias: `input_NNN` for audited output,
  and in `diff` mode `source_NNN` for source files and `manifest_NNN` for the manifest.
  Numbering follows sorted path order and is stable for the same set of files.
- **`--emit-paths relative` discloses file names.** This opt-in setting replaces
  `input_NNN` with paths relative to the audited directory. Do not use it if file or
  folder names could contain patient identifiers. Source files and manifests keep
  their opaque aliases even then.
- **`--out` and macOS:** Report paths that pass through a symbolic link are rejected. On
  macOS `/tmp` and `/var` are links, so write to `/private/tmp/...` or
  `/private/var/...`, or to a directory in your workspace.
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

Inside a checkout of this repository, call the action with `uses: ./`. From another
repository, reference a release tag such as `Saif2817/deid-audit@v0.1.2` or, for
stronger supply-chain immutability, pin the action to the full 40-character
commit SHA of the published release (verify upstream pins before adopting in
external workflows):

```yaml
jobs:
  synthetic-fhir-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # Optional: only if uploading SARIF to Code Scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Run deid-audit
        id: deid-audit
        uses: Saif2817/deid-audit@v0.1.2  # Or pin by 40-char commit SHA for immutability (within this repo: ./)
        with:
          mode: check
          output-path: examples/quickstart/clean_bundle.json
          profile: hipaa-safe-harbor-tech-subset-r4
          reference-year: "2025"
          format: sarif
          report-path: deid-audit-report.sarif
      - name: Upload value-free SARIF
        if: ${{ !cancelled() && steps.deid-audit.outputs.sarif-ready == 'true' }}
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: ${{ steps.deid-audit.outputs.report-path }}
```

**Uploading SARIF from a failing gate.** `FAIL` and `INCONCLUSIVE` make the action step
fail, so an upload step without a condition would be skipped exactly when its results
matter. The condition above handles this:

- `sarif-ready` is `true` only if the audit finished (`PASS`, `FAIL`, or
  `INCONCLUSIVE`) and wrote a valid `deid-audit` SARIF file.
- After an `ERROR` it is `false`. Uploading the empty result set of a crashed run could
  close alerts that are still open.
- The job still fails, because the audit step's result is unchanged. Do not add
  `continue-on-error` to the audit step; that would turn a failed audit green.

**Choosing the installed version.** By default the action installs its own checkout.
`package-spec` accepts only an exact version (`0.1.2`), resolved as a wheel from PyPI, or
the path of an existing local `deid_audit-X.Y.Z-py3-none-any.whl`. pip options, URLs,
directories, other packages, and version ranges are rejected before pip runs.

Reports use **OASIS SARIF 2.1.0** (`region.snippet` omitted, zero network fetches, opaque
`input_NNN` artifact URIs, deterministic fingerprints). See
[docs/SUPPLY_CHAIN_PINS.md](docs/SUPPLY_CHAIN_PINS.md) for the pinned Action commit SHAs
and container image digests used in this repository.

## Documentation, Contributing, Security & License

- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Threat model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Benchmarks:** [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
- **Standards matrix:** [docs/STANDARDS_MATRIX.md](docs/STANDARDS_MATRIX.md)
- **Supply-chain pins:** [docs/SUPPLY_CHAIN_PINS.md](docs/SUPPLY_CHAIN_PINS.md)
- **Dependencies:** [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)
- **Release process:** [docs/RELEASING.md](docs/RELEASING.md)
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
