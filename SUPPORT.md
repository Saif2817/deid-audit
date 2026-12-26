# Support Policy

## Project Scope

`deid-audit` is an independent, offline-first FHIR privacy regression testing,
policy verification, and residual-identifier detection tool. It is **not** a
compliance certification tool (HIPAA, GDPR, EHDS, DPDP, or any other regime) and
does **not** guarantee complete anonymization, zero residual PHI, or universal
identifier detection.

Support is scoped to:

- Bugs and regressions in the CLI, Python API, built-in FHIR R4 (`4.0.1`)
  profiles, declarative TOML engine, exporters (JSON, SARIF 2.1.0, Markdown),
  and documentation.
- False-positive or false-negative reproductions using **100% synthetic** FHIR
  R4 payloads.
- Security vulnerability reports (see [SECURITY.md](SECURITY.md)).

## Supported Python Matrix

- `requires-python = ">=3.11"` sets the minimum runtime floor.
- The intended tested and supported matrix is **Python 3.11, 3.12, and 3.13**
  on Windows, Linux, and macOS (untested `3.14+` compatibility is not claimed).
- Local v0.1.0 pre-release verification ran on CPython `3.11.15` on Windows;
  cross-OS and Python `3.12`/`3.13` hosted CI verification is pending live
  publication.

## Zero Real PHI Rule

**Never post real patient data, protected health information (PHI), sensitive
clinical extracts, internal server URLs, or unredacted institutional identifiers
in GitHub Issues, Pull Requests, Discussions, or hosted CI logs.**

- Every bug report or reproduction case MUST use strictly synthetic,
  non-identifiable fixtures.
- Hosted GitHub Actions (`action.yml`, `.github/workflows/`) are strictly for
  synthetic, non-identifiable fixtures only. Never run real patient data in
  hosted CI.

## Maintenance Policy & Response Expectations

`deid-audit` is maintained on a **limited, best-effort basis** with no
commercial SLA:

- **Security reports:** Initial acknowledgment targeted within 7–14 days on a
  best-effort basis (see [SECURITY.md](SECURITY.md)).
- **Bug reports & PRs:** Triaged opportunistically as maintainer capacity
  permits. Well-scoped PRs with synthetic reproduction tests and DCO sign-off
  (`git commit -s`) are reviewed first.
- **Maintenance-only windows:** The repository may periodically enter temporary
  maintenance-only periods (critical security fixes and severe regressions
  only; new features paused). Any planned window will be noted in release notes
  or repository notices.
- **Update policy:**
  - Critical security defects and value-free reporting bypasses are prioritized.
  - Third-party GitHub Action commit SHAs, container digests, and dev/build
    lockfiles (`requirements-build.lock`, `requirements-dev.lock`,
    `requirements-dev-pinned.txt`) are reviewed periodically; see
    [docs/SUPPLY_CHAIN_PINS.md](docs/SUPPLY_CHAIN_PINS.md).
  - Runtime dependencies remain `dependencies = []` (Python stdlib only).
  - Feature requests are evaluated conservatively against the offline-first,
    zero-runtime-dependency FHIR R4 scope.
