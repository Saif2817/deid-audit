# Supply-Chain Pins

All third-party GitHub Actions and container images referenced by CI/CD
workflows and the composite GitHub Action are pinned to immutable,
live-verified identifiers (full 40-character Git commit SHAs dereferenced to
commit objects, and an OCI image index SHA-256 digest).

**Verification Date:** `2026-12-27` (Action pins verified read-only via HTTPS
`git ls-remote --tags` + `raw.githubusercontent.com` + GitHub REST API on
`2026-12-26T18:29:46Z`–`18:30:21Z`, and `github/codeql-action/upload-sarif`
verified live on `2026-12-27`; container image digest retained from
`2026-12-26T17:38:41Z`–`17:39:28Z` lookup).

## GitHub Actions Pins (Node.js 24 & Composite)

All direct and transitive Action runtimes are `node24` or `composite` delegating
strictly to `node24` actions — zero `node20` runtime dependencies remain.
Self-hosted runners executing `node24` Actions require GitHub Actions Runner
`>= v2.327.1` (GitHub-hosted runners support `node24` natively).

| Upstream Repository | Pinned Version | Commit SHA (Dereferenced) | Tag Object Type | Action Runtime | Minimum Runner | Breaking-Change / Compatibility Notes | Files |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `commit` | `node24` | `>= v2.327.1` (`>= v2.329.0` for container auth Git) | Upgraded from `v4.4.0`. `v5`: Node.js 24. `v6`: `persist-credentials` stores token under `$RUNNER_TEMP` instead of `.git/config`; ESM migration. `v7`: refuses fork PR checkout on `pull_request_target`/`workflow_run` unless `allow-unsafe-pr-checkout: true` (our workflows use `push`, `pull_request`, `workflow_dispatch`, and tags only). | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/verify-public-security.yml`, `README.md` |
| `actions/setup-python` | `v7.1.0` | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | `commit` | `node24` | `>= v2.327.1` | Upgraded from `v5.6.0`. `v6`: Node.js 24. `v7`: ESM migration; `python-version` input and outputs unchanged (unused `pip-install` input omitted in `v7.1.0`). | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/verify-public-security.yml`, `action.yml` |
| `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | `commit` | `node24` | `>= v2.327.1` | Upgraded from `v4.6.2`. `v6`: Node.js 24. `v7`: adds `archive` input (default `'true'`); existing `name`, `path`, and `if-no-files-found: error` behavior unchanged. Used for the `dist` and `checksums` artifacts. | `.github/workflows/release.yml` |
| `actions/download-artifact` | `v8.0.2` | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | `commit` | `node24` | `>= v2.327.1` | Upgraded from `v4.3.0`. `v7`: Node.js 24. `v8`: cross-run/repo download inputs added (`github-token`, `run-id`, `repository`); `digest-mismatch` defaults to `'error'`. Same-run `name` / `path` usage unchanged. Used for the `dist` and `checksums` artifacts. | `.github/workflows/release.yml` |
| `actions/attest-build-provenance` | `v4.2.2` | `4d101475d8b20a2381f78447822ac1eab6504dd8` | `commit` | `composite` (delegates to `actions/attest@508db95dd578ae2727ebd6217d5ba78e4fbda05d # v4.2.1`, `node24`) | `>= v2.327.1` | Upgraded from `v2.4.0`. `v4` is a thin composite wrapper around `actions/attest@v4.2.1`. `subject-path` lists `dist/*.whl` and `dist/*.tar.gz`; required caller permissions (`contents: read`, `id-token: write`, `attestations: write`, scoped strictly to `attest-and-publish` and `attestation-non-publishing-verify`) remain unchanged. `packages: write` is not needed (`push-to-registry: false`). | `.github/workflows/release.yml`, `.github/workflows/verify-public-security.yml` |
| `pypa/gh-action-pypi-publish` | `v1.14.3` | `7245906fb61fa33a13554f9d5fb856fe61758086` | `tag` (`aef6c9b6e301dc803e1bc9133e9ce67ae9b0906b`) dereferenced to `commit` | `composite` (fallback `actions/setup-python@a309ff8b426b58ec0e2a45f0f869d46889d02405 # v6.2.0`, `node24`) | `>= v2.327.1` | Verified latest maintained release (includes `GHSA-5xjx-3w67-w9x9` fix). Zero `node20` dependency. | `.github/workflows/release.yml` |
| `github/codeql-action/upload-sarif` | `v4.39.7` | `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` | `tag` (`faf3e3d1797bc5b1e86869552ce4a683cbc8d678`) dereferenced to `commit` | `node24` | `>= v2.327.1` | Uploads value-free OASIS SARIF 2.1.0 outputs from synthetic quickstart verification in `sarif-action-verify` (`security-events: write` scoped strictly to that job). | `.github/workflows/verify-public-security.yml`, `README.md` |

### Exceptions

None. All 7 GitHub Actions cleanly resolve to maintained `node24` (or
`node24`-backed `composite`) releases compatible with standard GitHub-hosted
runners and least-privilege `permissions:` blocks.

### Verified Action Usage in Documentation

`README.md`'s CI Integration example references `github/codeql-action/upload-sarif`
pinned to `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` (`v4.39.7`), matching the
live pin exercised in `.github/workflows/verify-public-security.yml`. External
consumers should verify current upstream commits and digests before adopting pins
in their own repositories.

### Verified Transitive Composite Action Targets

- `actions/attest-build-provenance@v4.2.2` -> `actions/attest@508db95dd578ae2727ebd6217d5ba78e4fbda05d # v4.2.1` (`runs.using: node24`).
- `pypa/gh-action-pypi-publish@v1.14.3` -> `actions/setup-python@a309ff8b426b58ec0e2a45f0f869d46889d02405 # v6.2.0` (`runs.using: node24`, invoked only if `python3` is missing on the Linux runner).

## Container Image Digest Pin

| Image | Digest Type | Pinned Reference | Last Updated (UTC) | Compatible Platforms | File |
| --- | --- | --- | --- | --- | --- |
| `python:3.11-slim` | Multi-platform OCI Image Index (`application/vnd.oci.image.index.v1+json`) | `python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d` | `2026-12-23T20:06:34Z` | Includes `linux/amd64` and `linux/arm64` (used on `ubuntu-latest`) | `.github/workflows/ci.yml` (`offline-zero-egress-linux`) |

Platform-specific child manifests observed inside the index at verification time:

- `linux/amd64` (`application/vnd.oci.image.manifest.v1+json`): `sha256:0601b079dbe4641570f9a6f8094aa12f927dca72f81bf7419fb32fd40184dbcb`
- `linux/arm64` (`application/vnd.oci.image.manifest.v1+json`): `sha256:9c504e2d8eba50b78e60b845f7d93fd7dc10017060e6a462ee09c020cf506876`

## Verification Sources

- **GitHub Actions:** Official GitHub endpoints (read-only HTTPS):
  - `git ls-remote --tags https://github.com/<namespace>/<repo>.git` (annotated tag dereferencing to exact `commit` SHA)
  - `https://raw.githubusercontent.com/<namespace>/<repo>/<tag-or-sha>/action.yml` (runtime declarations & inputs)
  - `https://api.github.com/repos/<namespace>/<repo>/releases/latest` (release metadata where unauthenticated quota permitted)
- **Container Image:** Official Docker Hub registry endpoints (verified `2026-12-26T17:38Z`–`17:39Z`):
  - `https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull`
  - `https://registry-1.docker.io/v2/library/python/manifests/3.11-slim` (`Docker-Content-Digest` header)
  - `https://hub.docker.com/v2/repositories/library/python/tags/3.11-slim`

## Maintenance and Update Procedure

1. Query the official upstream GitHub repository tags/releases, inspect release
   notes for breaking changes and runner runtime requirements (`node24` /
   `composite`), and dereference annotated tags down to the exact 40-character
   `commit` SHA.
2. For `composite` actions, also verify the `runs.using` declaration of any
   nested `uses:` actions.
3. Query Docker Hub's official manifest endpoint for `python:3.11-slim` and
   record the `Docker-Content-Digest` multi-platform OCI index digest (plus
   `linux/amd64` / `linux/arm64` child manifests).
4. Update `.github/workflows/ci.yml`, `.github/workflows/release.yml`,
   `action.yml`, `README.md`, and this file together in a single DCO-signed
   commit (`git commit -s`), preserving `# vX.Y.Z` trailing comments.
5. Keep build/dev dependencies synchronized with `requirements-build.lock`,
   `requirements-dev.lock`, `requirements-release.lock`, and
   `requirements-dev-pinned.txt` (see
   [docs/DEPENDENCIES.md](DEPENDENCIES.md)).
6. Never fabricate SHAs or digests offline; leave pins unchanged if an upstream
   registry cannot be verified live.
7. Any additional GitHub Action introduced during future remote CI verification
   must undergo identical upstream verification and immutable 40-character
   commit-SHA pinning before merge.
