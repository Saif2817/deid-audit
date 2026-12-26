# Security Policy

## Reporting a Vulnerability

If you discover a security defect in `deid-audit` (for example, a value-free
reporting bypass, parser bound bypass, path traversal issue, or unexpected
network or subprocess invocation), please report it **privately** rather than
opening a public issue.

Once the public GitHub repository is live, use **GitHub Private Vulnerability
Reporting** (Security tab -> "Report a vulnerability"). Until the repository is
published, record findings privately with the repository maintainer outside
public channels.

Do not include sensitive data in public issue trackers, pull requests, or
discussions. Initial triage acknowledgment is targeted within 7–14 days on a
best-effort basis (see [SUPPORT.md](SUPPORT.md)).

## Strict Prohibition on Real Patient Data

**NEVER submit real patient data, Protected Health Information (PHI), personal
credentials, or institutional clinical extracts** in:

- vulnerability reports,
- reproduction scripts,
- pull requests,
- test fixtures, or
- CI artifacts.

All reproduction cases MUST use 100% synthetic data (for example, canary tokens
such as `CANARY_PATIENT_X9K2`).

## Security Design Scope

`deid-audit` is an independent, offline-first FHIR privacy regression testing,
policy verification, and residual-identifier detection tool. Value-free
reporting is enforced as a mandatory security invariant within the documented
threat model (`docs/THREAT_MODEL.md`) and finite synthetic test boundary.

Known non-guarantees include:

- No certification of compliance with HIPAA, GDPR, EHDS, DPDP, or similar laws.
- No guarantee of complete anonymization, zero residual PHI, or universal
  identifier detection across arbitrary unstructured text.
- Resource limits bound per-item and cumulative processing work, not OS process
  memory ceilings.
- Windows filesystem checks reduce alias/link exposure but are not race-free
  against concurrent local attackers modifying the directory tree (TOCTOU).
- Offline runtime operation is reinforced by `dependencies = []` and tested
  in-process via Python socket/DNS/subprocess guards; it is not an OS-level
  sandbox or firewall. (Installing packages or build backends from PyPI is
  separate installation/build-time network access.)
