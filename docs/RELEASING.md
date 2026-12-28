# Release Process

Releases are published by [`.github/workflows/release.yml`](../.github/workflows/release.yml)
when a maintainer pushes a final `vX.Y.Z` tag. PyPI uploads cannot be undone, so every
check that can fail runs before the publishing job starts.

## Before tagging

1. Set the same version in `pyproject.toml`, `src/deid_audit/__init__.py`
   (`__version__`), and `src/deid_audit/exporters.py` (`TOOL_VERSION`), and update
   `CHANGELOG.md`.
2. Run the local gates: `pytest -q`, `mypy --strict src`, and
   `ruff check src tests scripts`.
3. Rehearse the build offline. This publishes nothing:

   ```text
   python scripts/verify_release.py tag vX.Y.Z
   mkdir dist
   python -c "import flit_core.buildapi as b; b.build_sdist('dist'); b.build_wheel('dist')"
   python scripts/verify_release.py dist dist --checksums checksums/SHA256SUMS.txt
   ```

## What the workflow enforces

| Order | Job | Check |
| --- | --- | --- |
| 1 | `ci` | The complete CI matrix passes on the tagged commit. |
| 1 | `build-and-verify` | The tag is exactly `vX.Y.Z` and matches all three source versions. Prerelease, post-release, development, and local versions are rejected. |
| 1 | `build-and-verify` | `dist/` holds exactly one wheel and one sdist. Both have valid core metadata, the expected name and version, a Markdown description, and no runtime dependencies. |
| 1 | `build-and-verify` | `SHA256SUMS.txt` is written to `checksums/`, never to `dist/`. |
| 2 | `attest-and-publish` | Starts only if both jobs above succeed. It checks the downloaded files against the checksums, creates the build provenance attestation, and then uploads to PyPI. |
| 3 | `create-github-release` | Starts only after `build-and-verify` and `attest-and-publish` succeed (`permissions: contents: write`). Uses `scripts/verify_release.py` (`tag-target`, `notes`, `github-release`) to verify the checkout commit and remote tag target match `$GITHUB_SHA`, validate `.whl` and `.tar.gz` SHA-256 digests against `SHA256SUMS.txt`, extract sanitized notes from `CHANGELOG.md`, fail closed if an existing release has missing/mismatched digests or incomplete state, and create the GitHub Release via `gh release create "$GITHUB_REF_NAME" --verify-tag`. |

The `pypi` environment can also require a manual approval before step 2 starts.

## Retries and partial publication

- **A check failed before publishing.** Nothing was uploaded. Fix the problem on `main`.
  If the tag has to change, prefer a new patch version over moving a tag that others may
  have fetched.
- **The publishing job failed.** Use "Re-run failed jobs" on the same workflow run. It
  reuses the files that were already built and checked. Do not start a new build for the
  same version, because its files may differ from any that were already uploaded.
- **Only one of the two files reached PyPI.** Re-run the failed job as above. If the
  upload is refused because a file already exists, compare the SHA-256 digests shown on
  PyPI with the run's `checksums` artifact:
  - If they match, upload only the missing file from the run's `dist` artifact.
  - If they do not match, yank the version and release a new patch version.
- **A published version is broken.** Yank it on PyPI and release a new patch version.
  PyPI never accepts different content under a file name that was already used.
- **The attestation succeeded but the upload failed.** The attestation only describes
  files by digest. Re-running creates another one for the same digests, which is harmless.
- **PyPI succeeded but GitHub Release creation failed.** Re-run failed jobs on the same
  workflow run. `create-github-release` (via `scripts/verify_release.py github-release`)
  checks whether the release already exists with all expected uploaded asset names, sizes,
  and non-empty SHA-256 digests — skipping cleanly if already complete, failing closed
  without overwriting on any discrepancy or missing digest, and never re-uploading to PyPI.
