"""Pre-publication release checks for the tag, source versions, and built artifacts.

Used by .github/workflows/release.yml and runnable offline from a checkout:

    python scripts/verify_release.py tag v0.1.0
    python scripts/verify_release.py dist dist --checksums checksums/SHA256SUMS.txt

Metadata validation uses `packaging`, the PyPA reference implementation
(hash-pinned in requirements-release.lock).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import re
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

from packaging.metadata import InvalidMetadata, Metadata
from packaging.version import InvalidVersion, Version

PROJECT_NAME = "deid-audit"
_FINAL_VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
_VERSION_CONSTANTS = (
    ("src/deid_audit/__init__.py", "__version__"),
    ("src/deid_audit/exporters.py", "TOOL_VERSION"),
)


class ReleaseError(Exception):
    """A release prerequisite is not met."""


def parse_release_tag(tag: str) -> str:
    """Return X.Y.Z for an exact vX.Y.Z tag; reject everything else, prereleases included."""
    version = tag.removeprefix("v")
    if tag == f"v{version}" and _FINAL_VERSION_RE.fullmatch(version):
        return version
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
    wheel = dist / f"deid_audit-{version}-py3-none-any.whl"
    sdist = dist / f"deid_audit-{version}.tar.gz"
    found = sorted(p.name for p in dist.iterdir())
    expected = sorted([wheel.name, sdist.name])
    if found != expected:
        raise ReleaseError(f"{dist.name}/ must contain exactly {expected}, found {found}")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0] if __doc__ else None)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    sub = parser.add_subparsers(dest="command", required=True)
    p_tag = sub.add_parser("tag", help="Check a release tag against the source version.")
    p_tag.add_argument("tag")
    p_dist = sub.add_parser("dist", help="Check built artifacts against the source version.")
    p_dist.add_argument("dist", type=Path)
    p_dist.add_argument("--checksums", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        version = read_source_version(args.root)
        if args.command == "tag":
            tagged = parse_release_tag(args.tag)
            if tagged != version:
                raise ReleaseError(f"tag version {tagged} does not match source {version}")
            print(f"RELEASE_VERSION={version}")
        else:
            files = verify_dist(args.dist, version)
            if args.checksums is not None:
                write_checksums(files, args.checksums)
            print("WHEEL_REQUIRES_DIST=[]")
            print(f"DIST_OK={[f.name for f in files]}")
    except ReleaseError as exc:
        print(f"release check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
