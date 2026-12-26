# Contributing to `deid-audit`

Thank you for your interest in contributing to `deid-audit`.

## Scope and Clean-Room Rules

1. **Clean-room authoring only.** Do not copy code, schemas, rules, or fixtures
   from unrelated private, commercial, or third-party proprietary projects, or
   from external repositories without compatible licensing and explicit
   provenance.
2. **100% synthetic data only.** Never commit real patient data, personal
   identifiers, credentials, or confidential clinical schemas. All tests and
   examples must use clearly synthetic fixtures.
3. **Zero runtime dependencies.** `pyproject.toml` MUST keep `dependencies = []`
   and rely strictly on the Python 3.11+ standard library. Declarative policy
   profiles use stdlib `tomllib`.
4. **Value-free reporting invariant.** Never emit raw input values, snippets,
   filenames, host paths, resource IDs, custom JSON keys, FHIRPath predicates,
   JSON Pointers with untrusted keys, or identifier hashes into reports, logs,
   or exceptions.
5. **Accurate assurance wording.** Describe `deid-audit` strictly as an
   independent, offline-first FHIR privacy regression testing, policy
   verification, and residual-identifier detection tool. Do not claim compliance
   certification, guaranteed anonymization, or zero residual PHI.

## Developer Certificate of Origin (DCO 1.1)

All commits MUST carry a DCO sign-off trailer:

```text
git commit -s -m "feat(scope): concise description"
```

This adds `Signed-off-by: Name <email>`, attesting that you have the legal right
to contribute the work under the Apache License 2.0 per the DCO 1.1 text
(https://developercertificate.org/).

> **Note:** A DCO `Signed-off-by` trailer is a legal attestation of origin. It
> is **not** a cryptographic commit signature (such as GPG or SSH signing) and
> does not by itself prove third-party license compliance or source provenance.

## Local Development Workflow

1. Use a project-local `.venv` (Python 3.11+) provisioned from hash-pinned
   `requirements-dev.lock` (on `win_amd64` / CPython 3.11) or exact version pins
   in `requirements-dev-pinned.txt`.
2. Write or update tests before changing security-critical behavior. Do not
   delete, skip, or weaken security or negative-control tests.
3. Run before committing:
   - `pytest -q`
   - `ruff check src tests scripts`
   - `mypy --strict src`
4. Use reversible commits only. Do not rewrite shared history or run
   destructive commands such as `git reset --hard` or `git clean -fd`.
