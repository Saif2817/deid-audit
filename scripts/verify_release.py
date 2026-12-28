"""Pre-publication and post-PyPI GitHub Release checks for deid-audit.

Used by .github/workflows/release.yml and runnable offline from a checkout:

    python scripts/verify_release.py tag v0.1.1
    python scripts/verify_release.py dist dist --checksums checksums/SHA256SUMS.txt
    python scripts/verify_release.py tag-target v0.1.1 --repo owner/repo --sha <40-hex>
    python scripts/verify_release.py notes v0.1.1 --changelog CHANGELOG.md --out notes.md
    python scripts/verify_release.py github-release v0.1.1 --repo owner/repo --sha <40-hex> \
        --dist release-dist --checksums release-checksums/SHA256SUMS.txt --notes-file notes.md

Metadata validation in `dist` uses `packaging`, the PyPA reference implementation
(hash-pinned in requirements-release.lock).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path

PROJECT_NAME = "deid-audit"
_FINAL_VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
_SHA_HEX40_RE = re.compile(r"[0-9a-f]{40}")
_SHA256_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_CHECKSUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  (\S+)$")
_LOCAL_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|/Users/|/home/|file://)")
_VERSION_CONSTANTS = (
    ("src/deid_audit/__init__.py", "__version__"),
    ("src/deid_audit/exporters.py", "TOOL_VERSION"),
)

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


class ReleaseError(Exception):
    """A release prerequisite is not met."""


def _default_run_command(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        list(args),
        check=False,
        capture_output=True,
        text=True,
    )


def parse_release_tag(tag: str) -> str:
    """Return X.Y.Z for an exact vX.Y.Z tag; reject everything else, prereleases included."""
    version = tag.removeprefix("v")
    if tag == f"v{version}" and _FINAL_VERSION_RE.fullmatch(version):
        return version
    try:
        from packaging.version import InvalidVersion, Version
    except ModuleNotFoundError:
        raise ReleaseError(f"tag {tag!r} is not in canonical vX.Y.Z form") from None
    try:
        parsed = Version(version)
    except InvalidVersion:
        raise ReleaseError(f"tag {tag!r} is not vX.Y.Z") from None
    if parsed.is_prerelease or parsed.is_postrelease or parsed.local or parsed.epoch:
        raise ReleaseError(f"tag {tag!r} is not a final release; only vX.Y.Z is published")
    raise ReleaseError(f"tag {tag!r} is not in canonical vX.Y.Z form")


def _read_string_constant(path: Path, name: str) -> str:
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node.value.value
    raise ReleaseError(f"{path.name} does not define {name} as a string constant")


def read_source_version(root: Path) -> str:
    """Return the project version after checking that every source location agrees."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if project["name"] != PROJECT_NAME:
        raise ReleaseError(f"unexpected project name {project['name']!r}")
    versions = {"pyproject.toml": str(project["version"])}
    for rel, name in _VERSION_CONSTANTS:
        versions[f"{rel}:{name}"] = _read_string_constant(root / rel, name)
    if len(set(versions.values())) != 1:
        raise ReleaseError(f"source versions disagree: {versions}")
    return versions["pyproject.toml"]


def verify_tag_matches_source(root: Path, tag: str) -> str:
    """Verify tag is canonical vX.Y.Z and matches all declared source versions."""
    version = read_source_version(root)
    tagged = parse_release_tag(tag)
    if tagged != version:
        raise ReleaseError(f"tag version {tagged} does not match source {version}")
    return version


def _read_wheel_metadata(path: Path, version: str) -> bytes:
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None:
            raise ReleaseError(f"{path.name} contains a corrupt member")
        return archive.read(f"deid_audit-{version}.dist-info/METADATA")


def _read_sdist_metadata(path: Path, version: str) -> bytes:
    with tarfile.open(path, "r:gz") as archive:
        member = archive.extractfile(f"deid_audit-{version}/PKG-INFO")
        if member is None:
            raise ReleaseError(f"{path.name} has no regular PKG-INFO file")
        return member.read()


def _validate_metadata(name: str, raw: bytes, version: str) -> None:
    from packaging.metadata import InvalidMetadata, Metadata

    try:
        meta = Metadata.from_email(raw, validate=True)
    except (InvalidMetadata, ExceptionGroup) as exc:
        problems = exc.exceptions if isinstance(exc, ExceptionGroup) else (exc,)
        details = "; ".join(str(p) for p in problems)
        raise ReleaseError(f"{name} has invalid metadata: {details}") from None
    if meta.name != PROJECT_NAME or str(meta.version) != version:
        raise ReleaseError(f"{name} declares {meta.name} {meta.version}, expected {version}")
    if meta.requires_dist:
        raise ReleaseError(f"{name} declares runtime dependencies: {meta.requires_dist}")
    if meta.description_content_type != "text/markdown" or not (meta.description or "").strip():
        raise ReleaseError(f"{name} has no Markdown long description")


def verify_dist(dist: Path, version: str) -> list[Path]:
    """Check that dist holds exactly one valid wheel and one valid sdist for version."""
    if not dist.is_dir():
        raise ReleaseError(f"{dist} is not a directory")
    wheel = dist / f"deid_audit-{version}-py3-none-any.whl"
    sdist = dist / f"deid_audit-{version}.tar.gz"
    found = sorted(p.name for p in dist.iterdir())
    expected = sorted([wheel.name, sdist.name])
    if found != expected:
        raise ReleaseError(f"{dist.name}/ must contain exactly {expected}, found {found}")
    if not wheel.is_file() or not sdist.is_file():
        raise ReleaseError(f"{dist.name}/ entries must be regular files")
    try:
        _validate_metadata(wheel.name, _read_wheel_metadata(wheel, version), version)
        _validate_metadata(sdist.name, _read_sdist_metadata(sdist, version), version)
    except (KeyError, OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise ReleaseError(f"unreadable distribution: {type(exc).__name__}") from None
    return [wheel, sdist]


def write_checksums(files: list[Path], target: Path) -> None:
    """Write a sha256sum-compatible file outside the distribution directory."""
    if any(target.resolve().parent == f.resolve().parent for f in files):
        raise ReleaseError("checksums must not be written into the distribution directory")
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files]
    target.write_text("".join(lines), encoding="utf-8", newline="\n")


def verify_tag_target(
    *,
    root: Path,
    tag: str,
    repo: str,
    expected_sha: str,
    verify_checkout: bool = True,
    run_cmd: CommandRunner = _default_run_command,
) -> str:
    """Verify checkout HEAD and remote annotated/lightweight tag target match expected_sha."""
    verify_tag_matches_source(root, tag)
    if not repo or "/" not in repo or any(ch.isspace() for ch in repo):
        raise ReleaseError(f"invalid GitHub repository slug {repo!r}")
    if not _SHA_HEX40_RE.fullmatch(expected_sha):
        raise ReleaseError(
            f"expected commit SHA must be 40 lowercase hex chars, got {expected_sha!r}"
        )

    if verify_checkout:
        git_proc = run_cmd(["git", "-C", str(root), "rev-parse", "HEAD"])
        if git_proc.returncode != 0:
            raise ReleaseError(f"checkout commit lookup failed: {git_proc.stderr.strip()}")
        checked_out = git_proc.stdout.strip()
        if checked_out != expected_sha:
            raise ReleaseError(
                f"checked-out HEAD {checked_out} does not match expected commit {expected_sha}"
            )

    ref_proc = run_cmd(["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"])
    if ref_proc.returncode != 0:
        raise ReleaseError(f"remote tag refs/tags/{tag} lookup failed: {ref_proc.stderr.strip()}")
    try:
        ref_payload = json.loads(ref_proc.stdout)
        obj = ref_payload["object"]
        obj_type = obj["type"]
        target_sha = obj["sha"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ReleaseError(f"malformed remote tag ref payload: {type(exc).__name__}") from None

    if obj_type == "tag":
        if not isinstance(target_sha, str) or not _SHA_HEX40_RE.fullmatch(target_sha):
            raise ReleaseError(f"malformed annotated tag object SHA: {target_sha!r}")
        tag_proc = run_cmd(["gh", "api", f"repos/{repo}/git/tags/{target_sha}"])
        if tag_proc.returncode != 0:
            raise ReleaseError(f"annotated tag dereference failed: {tag_proc.stderr.strip()}")
        try:
            tag_payload = json.loads(tag_proc.stdout)
            inner_obj = tag_payload["object"]
            if inner_obj.get("type") != "commit":
                raise ReleaseError(f"annotated tag {tag} points to non-commit object")
            target_sha = inner_obj["sha"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ReleaseError(
                f"malformed annotated tag payload: {type(exc).__name__}"
            ) from None
    elif obj_type != "commit":
        raise ReleaseError(f"remote tag {tag} has unsupported object type {obj_type!r}")

    if not isinstance(target_sha, str) or target_sha != expected_sha:
        raise ReleaseError(f"remote tag {tag} points to {target_sha}, expected {expected_sha}")
    return target_sha


def validate_release_notes_text(notes: str) -> None:
    """Reject empty notes or accidental local path references."""
    if not notes.strip():
        raise ReleaseError("release notes cannot be empty")
    if _LOCAL_PATH_RE.search(notes):
        raise ReleaseError("release notes contain disallowed local path reference")


def extract_release_notes(
    changelog_path: Path,
    tag: str,
    output_path: Path | None = None,
) -> str:
    """Extract sanitized release notes for tag from CHANGELOG.md."""
    version = parse_release_tag(tag)
    if not changelog_path.is_file():
        raise ReleaseError(f"changelog file not found: {changelog_path.name}")
    changelog = changelog_path.read_text(encoding="utf-8")
    heading_re = re.compile(rf"^## \[{re.escape(version)}\](?:[ \t][^\n]*)?$", re.MULTILINE)
    match = heading_re.search(changelog)
    if match is None:
        raise ReleaseError(f"CHANGELOG.md has no section for version {version}")
    start = changelog.find("\n", match.end())
    if start == -1:
        raise ReleaseError(f"CHANGELOG.md section for {version} is empty")
    next_heading = re.search(r"^## \[", changelog[start + 1 :], re.MULTILINE)
    end = start + 1 + next_heading.start() if next_heading else len(changelog)
    body = changelog[start + 1 : end].strip()
    if not body:
        raise ReleaseError(f"CHANGELOG.md section for {version} has no notes")
    validate_release_notes_text(body)

    notes = f"# {PROJECT_NAME} {tag}\n\n{body}\n"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(notes, encoding="utf-8", newline="\n")
    return notes


def verify_checksum_bundle(
    dist_dir: Path,
    checksums_path: Path,
    version: str,
) -> tuple[Path, Path, dict[str, tuple[int, str]]]:
    """Validate exact 2-file dist directory and 2-line SHA256SUMS.txt, returning asset digests."""
    if not dist_dir.is_dir():
        raise ReleaseError(f"{dist_dir} is not a directory")
    wheel = dist_dir / f"deid_audit-{version}-py3-none-any.whl"
    sdist = dist_dir / f"deid_audit-{version}.tar.gz"
    found_dist = sorted(p.name for p in dist_dir.iterdir())
    expected_dist = sorted([wheel.name, sdist.name])
    if found_dist != expected_dist:
        raise ReleaseError(
            f"{dist_dir.name}/ must contain exactly {expected_dist}, found {found_dist}"
        )
    if not wheel.is_file() or not sdist.is_file():
        raise ReleaseError(f"{dist_dir.name}/ entries must be regular files")

    if not checksums_path.is_file():
        raise ReleaseError(f"checksums file missing: {checksums_path.name}")
    if checksums_path.resolve().parent == dist_dir.resolve():
        raise ReleaseError("checksums file must reside outside the distribution directory")
    found_sums = sorted(p.name for p in checksums_path.parent.iterdir())
    if found_sums != [checksums_path.name]:
        raise ReleaseError(
            f"{checksums_path.parent.name}/ must contain only {checksums_path.name}, "
            f"found {found_sums}"
        )

    lines = checksums_path.read_text(encoding="utf-8").splitlines()
    if len(lines) != 2:
        raise ReleaseError(
            f"{checksums_path.name} must contain exactly 2 entries, found {len(lines)}"
        )

    recorded: dict[str, str] = {}
    for line in lines:
        match = _CHECKSUM_LINE_RE.fullmatch(line)
        if match is None:
            raise ReleaseError(f"malformed checksum line in {checksums_path.name}")
        digest, fname = match.groups()
        if fname in recorded:
            raise ReleaseError(f"duplicate entry {fname!r} in {checksums_path.name}")
        recorded[fname] = digest

    if sorted(recorded) != expected_dist:
        raise ReleaseError(
            f"{checksums_path.name} entries {sorted(recorded)} do not match {expected_dist}"
        )

    actual_assets: dict[str, tuple[int, str]] = {}
    for path in (wheel, sdist, checksums_path):
        data = path.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        if path != checksums_path and sha != recorded[path.name]:
            raise ReleaseError(
                f"SHA-256 mismatch for {path.name}: expected {recorded[path.name]}, got {sha}"
            )
        actual_assets[path.name] = (len(data), sha)
    return wheel, sdist, actual_assets


def _verify_existing_release(
    *,
    release_payload: dict[str, object],
    tag: str,
    expected_assets: dict[str, tuple[int, str]],
) -> None:
    """Validate an existing GitHub Release idempotently, failing closed on any discrepancy."""
    if release_payload.get("isDraft") is not False:
        raise ReleaseError(f"existing release {tag} is a draft; refusing to overwrite")
    if release_payload.get("tagName") != tag:
        raise ReleaseError(
            f"existing release tagName {release_payload.get('tagName')!r} != {tag!r}"
        )

    raw_assets = release_payload.get("assets")
    if not isinstance(raw_assets, list):
        raise ReleaseError(f"existing release {tag} has invalid assets payload")

    assets_by_name: dict[str, dict[str, object]] = {}
    for item in raw_assets:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ReleaseError(f"existing release {tag} has malformed asset entry")
        name = item["name"]
        if name in assets_by_name:
            raise ReleaseError(f"existing release {tag} contains duplicate asset {name!r}")
        assets_by_name[name] = item

    if sorted(assets_by_name) != sorted(expected_assets):
        raise ReleaseError(
            f"existing release {tag} assets {sorted(assets_by_name)} "
            f"differ from expected {sorted(expected_assets)}"
        )

    for name, (exp_size, exp_sha) in expected_assets.items():
        asset = assets_by_name[name]
        if asset.get("state") != "uploaded":
            raise ReleaseError(f"existing release asset {name} state is {asset.get('state')!r}")
        if asset.get("size") != exp_size:
            raise ReleaseError(
                f"existing release asset {name} size {asset.get('size')!r} != {exp_size}"
            )
        raw_digest = asset.get("digest")
        if not isinstance(raw_digest, str) or not raw_digest.strip():
            raise ReleaseError(
                f"existing release asset {name} has missing or empty digest (fail closed)"
            )
        prefix, sep, hex_part = raw_digest.strip().lower().partition(":")
        if prefix != "sha256" or sep != ":" or not _SHA256_HEX64_RE.fullmatch(hex_part):
            raise ReleaseError(f"existing release asset {name} has invalid digest format")
        if hex_part != exp_sha:
            raise ReleaseError(f"existing release asset {name} SHA-256 digest mismatch")


def publish_github_release(
    *,
    root: Path,
    tag: str,
    repo: str,
    expected_sha: str,
    dist_dir: Path,
    checksums_path: Path,
    notes_file: Path,
    verify_checkout: bool = True,
    run_cmd: CommandRunner = _default_run_command,
) -> str:
    """Verify tag target, artifacts, and checksums, then create or idempotently verify release."""
    version = verify_tag_matches_source(root, tag)
    verify_tag_target(
        root=root,
        tag=tag,
        repo=repo,
        expected_sha=expected_sha,
        verify_checkout=verify_checkout,
        run_cmd=run_cmd,
    )
    wheel, sdist, expected_assets = verify_checksum_bundle(dist_dir, checksums_path, version)
    if not notes_file.is_file():
        raise ReleaseError(f"release notes file not found: {notes_file.name}")
    validate_release_notes_text(notes_file.read_text(encoding="utf-8"))

    view_proc = run_cmd(
        [
            "gh",
            "release",
            "view",
            tag,
            "--repo",
            repo,
            "--json",
            "isDraft,tagName,assets",
        ]
    )
    if view_proc.returncode == 0:
        try:
            payload = json.loads(view_proc.stdout)
        except ValueError as exc:
            raise ReleaseError(
                f"malformed gh release view payload: {type(exc).__name__}"
            ) from None
        if not isinstance(payload, dict):
            raise ReleaseError("unexpected gh release view JSON type")
        _verify_existing_release(
            release_payload=payload,
            tag=tag,
            expected_assets=expected_assets,
        )
        return "skipped_existing"

    if "release not found" not in view_proc.stderr.lower():
        raise ReleaseError(
            f"failed to query existing GitHub Release state: {view_proc.stderr.strip()}"
        )

    create_proc = run_cmd(
        [
            "gh",
            "release",
            "create",
            tag,
            str(wheel),
            str(sdist),
            str(checksums_path),
            "--repo",
            repo,
            "--verify-tag",
            "--title",
            f"{PROJECT_NAME} {tag}",
            "--notes-file",
            str(notes_file),
        ]
    )
    if create_proc.returncode != 0:
        raise ReleaseError(f"gh release create failed: {create_proc.stderr.strip()}")
    return "created"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0] if __doc__ else None)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    sub = parser.add_subparsers(dest="command", required=True)

    p_tag = sub.add_parser("tag", help="Check a release tag against the source version.")
    p_tag.add_argument("tag")

    p_dist = sub.add_parser("dist", help="Check built artifacts against the source version.")
    p_dist.add_argument("dist", type=Path)
    p_dist.add_argument("--checksums", type=Path, default=None)

    p_target = sub.add_parser(
        "tag-target",
        help="Verify checkout HEAD and remote annotated/lightweight tag target match SHA.",
    )
    p_target.add_argument("tag")
    p_target.add_argument("--repo", required=True)
    p_target.add_argument("--sha", required=True)
    p_target.add_argument("--no-verify-checkout", action="store_true")

    p_notes = sub.add_parser(
        "notes",
        help="Extract sanitized release notes for tag from CHANGELOG.md.",
    )
    p_notes.add_argument("tag")
    p_notes.add_argument("--changelog", type=Path, default=None)
    p_notes.add_argument("--out", type=Path, required=True)

    p_rel = sub.add_parser(
        "github-release",
        help="Verify artifacts/checksums/tag and create or idempotently verify GitHub Release.",
    )
    p_rel.add_argument("tag")
    p_rel.add_argument("--repo", required=True)
    p_rel.add_argument("--sha", required=True)
    p_rel.add_argument("--dist", type=Path, required=True)
    p_rel.add_argument("--checksums", type=Path, required=True)
    p_rel.add_argument("--notes-file", type=Path, required=True)
    p_rel.add_argument("--no-verify-checkout", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.command == "tag":
            version = verify_tag_matches_source(args.root, args.tag)
            print(f"RELEASE_VERSION={version}")
        elif args.command == "dist":
            version = read_source_version(args.root)
            files = verify_dist(args.dist, version)
            if args.checksums is not None:
                write_checksums(files, args.checksums)
            print("WHEEL_REQUIRES_DIST=[]")
            print(f"DIST_OK={[f.name for f in files]}")
        elif args.command == "tag-target":
            target_sha = verify_tag_target(
                root=args.root,
                tag=args.tag,
                repo=args.repo,
                expected_sha=args.sha,
                verify_checkout=not args.no_verify_checkout,
            )
            print(f"TAG_TARGET_OK={target_sha}")
        elif args.command == "notes":
            changelog = args.changelog if args.changelog is not None else args.root / "CHANGELOG.md"
            notes = extract_release_notes(changelog, args.tag, output_path=args.out)
            print(f"RELEASE_NOTES_OK chars={len(notes)}")
        elif args.command == "github-release":
            status = publish_github_release(
                root=args.root,
                tag=args.tag,
                repo=args.repo,
                expected_sha=args.sha,
                dist_dir=args.dist,
                checksums_path=args.checksums,
                notes_file=args.notes_file,
                verify_checkout=not args.no_verify_checkout,
            )
            print(f"GITHUB_RELEASE_STATUS={status}")
    except ReleaseError as exc:
        print(f"release check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
