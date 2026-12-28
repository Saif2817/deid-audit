"""Release artifact checks and GitHub Action input trust boundary."""

from __future__ import annotations

import email.parser
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from packaging.metadata import Metadata

from deid_audit.cli import main as cli_main

ROOT = Path(__file__).resolve().parents[2]
QUICKSTART = ROOT / "examples" / "quickstart"


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = _load_script("verify_release")
action = _load_script("action_entry")


# --- Release tag and version consistency ------------------------------------------------


def test_final_tag_matching_every_source_version_is_accepted() -> None:
    version = release.read_source_version(ROOT)
    assert release.parse_release_tag(f"v{version}") == version
    assert release.main(["tag", f"v{version}"]) == 0


@pytest.mark.parametrize(
    "tag",
    [
        "v0.1.0rc1",
        "v0.1.0-rc.1",
        "v0.1.0a1",
        "v0.1.0.dev1",
        "v0.1.0.post1",
        "v0.1.0+local",
        "v1!0.1.0",
        "0.1.0",
        "v0.1",
        "v0.1.0.0",
        "v00.1.0",
        "V0.1.0",
        "v0.1.0\n",
        "v0.1.x",
        "",
    ],
)
def test_prerelease_or_malformed_tags_are_rejected(tag: str) -> None:
    with pytest.raises(release.ReleaseError):
        release.parse_release_tag(tag)
    assert release.main(["tag", tag]) == 1


def test_tag_that_does_not_match_the_source_is_rejected() -> None:
    assert release.main(["tag", "v99.0.0"]) == 1


@pytest.mark.parametrize(
    "rel", ["pyproject.toml", "src/deid_audit/__init__.py", "src/deid_audit/exporters.py"]
)
def test_disagreeing_source_versions_are_rejected(tmp_path: Path, rel: str) -> None:
    for name in ("pyproject.toml", "src/deid_audit/__init__.py", "src/deid_audit/exporters.py"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, tmp_path / name)
    version = release.read_source_version(tmp_path)
    target = tmp_path / rel
    text = target.read_text(encoding="utf-8")
    target.write_text(text.replace(f'"{version}"', '"9.9.9"', 1), encoding="utf-8")
    with pytest.raises(release.ReleaseError, match="disagree"):
        release.read_source_version(tmp_path)


# --- Built artifacts --------------------------------------------------------------------


@pytest.fixture
def dist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Build a real wheel and sdist offline, exactly as release.yml does."""
    from flit_core import buildapi

    out = tmp_path / "dist"
    out.mkdir()
    monkeypatch.chdir(ROOT)
    buildapi.build_sdist(str(out))
    buildapi.build_wheel(str(out))
    return out


def test_real_build_passes_and_checksums_stay_outside_dist(dist: Path) -> None:
    sums = dist.parent / "checksums" / "SHA256SUMS.txt"
    assert release.main(["dist", str(dist), "--checksums", str(sums)]) == 0
    assert sorted(p.suffix for p in dist.iterdir()) == [".gz", ".whl"]
    lines = sums.read_bytes().decode("ascii").splitlines(keepends=True)
    assert len(lines) == 2
    assert all(re.fullmatch(r"[0-9a-f]{64}  deid_audit-\S+\n", line) for line in lines)


def test_non_distribution_file_in_dist_is_rejected(dist: Path) -> None:
    (dist / "SHA256SUMS.txt").write_text("x", encoding="utf-8")
    assert release.main(["dist", str(dist)]) == 1


def test_checksums_cannot_be_written_into_dist(dist: Path) -> None:
    assert release.main(["dist", str(dist), "--checksums", str(dist / "SHA256SUMS.txt")]) == 1
    assert not (dist / "SHA256SUMS.txt").exists()


def test_missing_sdist_and_wrong_version_are_rejected(dist: Path) -> None:
    with pytest.raises(release.ReleaseError, match="exactly"):
        release.verify_dist(dist, "9.9.9")
    next(dist.glob("*.tar.gz")).unlink()
    assert release.main(["dist", str(dist)]) == 1


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (b"Name: deid-audit\n", b"Name: deid-audit\nRequires-Dist: requests\n", "dependencies"),
        (b"Requires-Python: >=3.11", b"Requires-Python: not-a-specifier", "invalid metadata"),
        (b"__CURRENT_VERSION__", b"Version: 9.9.9\n", "expected"),
        (b"text/markdown", b"text/plain", "Markdown"),
    ],
)
def test_invalid_wheel_metadata_is_rejected(
    dist: Path, old: bytes, new: bytes, message: str
) -> None:
    version = release.read_source_version(ROOT)
    target_old = f"Version: {version}\n".encode("ascii") if old == b"__CURRENT_VERSION__" else old
    wheel = next(dist.glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    meta = next(name for name in members if name.endswith("METADATA"))
    assert target_old in members[meta]
    members[meta] = members[meta].replace(target_old, new, 1)
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    with pytest.raises(release.ReleaseError, match=message):
        release.verify_dist(dist, version)


# --- Workflow wiring --------------------------------------------------------------------


def test_release_workflow_finishes_every_check_before_publishing() -> None:
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    before_publish, publish = text.split("  attest-and-publish:", 1)
    assert "uses: ./.github/workflows/ci.yml" in before_publish
    assert 'verify_release.py tag "$GITHUB_REF_NAME"' in before_publish
    assert "verify_release.py dist dist --checksums checksums/" in before_publish
    assert "needs: [ci, build-and-verify]" in publish
    assert publish.index("sha256sum --check --strict") < publish.index("attest-build-provenance@")
    assert publish.index("attest-build-provenance@") < publish.index("gh-action-pypi-publish@")
    assert "id-token: write" not in before_publish
    assert "dist/SHA256SUMS" not in text
    assert "workflow_call:" in (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


def test_every_third_party_action_is_pinned_to_a_commit() -> None:
    files = (
        "action.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/workflows/verify-public-security.yml",
    )
    for rel in files:
        refs = re.findall(r"uses:\s*(\S+)", (ROOT / rel).read_text(encoding="utf-8"))
        assert refs
        for ref in refs:
            ok = ref.startswith("./") or re.fullmatch(r"[\w.-]+(?:/[\w.-]+)+@[0-9a-f]{40}", ref)
            assert ok, ref


def test_release_workflow_github_release_job_contract() -> None:
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    top, rest = text.split("jobs:", 1)
    assert "contents: read" in top
    assert "contents: write" not in top
    assert "id-token: write" not in top

    before_rel, gh_rel = rest.split("  create-github-release:", 1)
    assert "  attest-and-publish:" in before_rel
    assert "needs: [ci, build-and-verify]" in before_rel
    assert "name: pypi" in before_rel
    assert "id-token: write" in before_rel
    assert "attestations: write" in before_rel

    # Criterion 5 & 12: strict dependency gate (no if:/always()/failure() bypass) and scoped perms.
    assert "needs: [build-and-verify, attest-and-publish]" in gh_rel
    assert "contents: write" in gh_rel
    assert "id-token: write" not in gh_rel
    assert "attestations: write" not in gh_rel
    assert "environment:" not in gh_rel
    assert "persist-credentials: false" in gh_rel
    assert "requirements-release.lock" in gh_rel
    assert not re.search(r"^\s+if:", gh_rel, flags=re.MULTILINE)
    assert "always()" not in gh_rel
    assert "failure()" not in gh_rel
    assert "cancelled()" not in gh_rel
    assert "python - " not in gh_rel
    assert "python -c" not in gh_rel
    assert "shell: python" not in gh_rel
    assert "<<" not in gh_rel
    assert "scripts/verify_release.py tag-target" in gh_rel
    assert "scripts/verify_release.py notes" in gh_rel
    assert "scripts/verify_release.py github-release" in gh_rel

    # Confirm CHANGELOG.md contains a non-empty section for the current source version.
    version = release.read_source_version(ROOT)
    notes = release.extract_release_notes(ROOT / "CHANGELOG.md", f"v{version}")
    assert notes.startswith(f"# deid-audit v{version}\n")


def _prepare_github_release_inputs(dist: Path) -> tuple[str, str, Path, Path, Path]:
    version = release.read_source_version(ROOT)
    tag = f"v{version}"
    sums = dist.parent / "checksums" / "SHA256SUMS.txt"
    assert release.main(["dist", str(dist), "--checksums", str(sums)]) == 0
    notes = dist.parent / "release-notes.md"
    assert (
        release.main(
            [
                "notes",
                tag,
                "--changelog",
                str(ROOT / "CHANGELOG.md"),
                "--out",
                str(notes),
            ]
        )
        == 0
    )
    return version, tag, dist / f"deid_audit-{version}-py3-none-any.whl", sums, notes


def _expected_release_assets(dist: Path, sums: Path, version: str) -> list[dict[str, object]]:
    wheel = dist / f"deid_audit-{version}-py3-none-any.whl"
    sdist = dist / f"deid_audit-{version}.tar.gz"
    return [
        {
            "name": path.name,
            "size": path.stat().st_size,
            "state": "uploaded",
            "digest": f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}",
        }
        for path in (wheel, sdist, sums)
    ]


class _FakeGhRunner:
    """In-memory command recorder simulating git + gh CLI responses with zero network."""

    def __init__(
        self,
        *,
        expected_sha: str,
        checkout_sha: str | None = None,
        tag_type: str = "tag",
        tag_target_sha: str | None = None,
        release_view_rc: int = 1,
        release_view_stdout: str = "",
        release_view_stderr: str = "release not found",
        release_create_rc: int = 0,
        release_create_stderr: str = "",
        ref_api_rc: int = 0,
        ref_api_stdout: str | None = None,
    ) -> None:
        self.expected_sha = expected_sha
        self.checkout_sha = checkout_sha if checkout_sha is not None else expected_sha
        self.tag_type = tag_type
        self.tag_target_sha = tag_target_sha if tag_target_sha is not None else expected_sha
        self.release_view_rc = release_view_rc
        self.release_view_stdout = release_view_stdout
        self.release_view_stderr = release_view_stderr
        self.release_create_rc = release_create_rc
        self.release_create_stderr = release_create_stderr
        self.ref_api_rc = ref_api_rc
        self.ref_api_stdout = ref_api_stdout
        self.commands: list[list[str]] = []

    def __call__(
        self, args: Sequence[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        cmd = [str(a) for a in args]
        self.commands.append(cmd)
        if cmd[:1] == ["git"] and "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{self.checkout_sha}\n", stderr="")
        if cmd[:2] == ["gh", "api"] and "/git/ref/tags/" in cmd[2]:
            if self.ref_api_rc != 0:
                return subprocess.CompletedProcess(
                    cmd, self.ref_api_rc, stdout="", stderr="Not Found"
                )
            if self.ref_api_stdout is not None:
                return subprocess.CompletedProcess(cmd, 0, stdout=self.ref_api_stdout, stderr="")
            obj_sha = "f" * 40 if self.tag_type == "tag" else self.tag_target_sha
            payload = {"object": {"type": self.tag_type, "sha": obj_sha}}
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        if cmd[:2] == ["gh", "api"] and "/git/tags/" in cmd[2]:
            payload = {"object": {"type": "commit", "sha": self.tag_target_sha}}
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        if cmd[:3] == ["gh", "release", "view"]:
            return subprocess.CompletedProcess(
                cmd,
                self.release_view_rc,
                stdout=self.release_view_stdout,
                stderr=self.release_view_stderr,
            )
        if cmd[:3] == ["gh", "release", "create"]:
            return subprocess.CompletedProcess(
                cmd,
                self.release_create_rc,
                stdout="https://github.com/Saif2817/deid-audit/releases/tag/v0.1.1\n"
                if self.release_create_rc == 0
                else "",
                stderr=self.release_create_stderr,
            )
        raise AssertionError(f"Unexpected command invoked: {cmd}")


def _assert_no_destructive_or_retry_commands(
    commands: list[list[str]], *, allow_create: int = 0
) -> None:
    create_count = 0
    for cmd in commands:
        joined = " ".join(cmd)
        assert "delete" not in cmd, f"Unexpected delete command: {joined}"
        assert "upload" not in cmd, f"Unexpected upload command: {joined}"
        assert "--clobber" not in cmd, f"Unexpected --clobber flag: {joined}"
        assert cmd[:2] != ["git", "tag"], f"Unexpected git tag command: {joined}"
        assert "-f" not in cmd, f"Unexpected force flag: {joined}"
        if cmd[:3] == ["gh", "release", "create"]:
            create_count += 1
    assert create_count <= allow_create, f"Expected <= {allow_create} creates, got {create_count}"


def test_github_release_valid_bundle_creates_release_with_verify_tag(
    dist: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Criterion 1: valid tag, 3 verified files, and checksums invoke gh release create."""
    version, tag, wheel, sums, notes = _prepare_github_release_inputs(dist)
    sdist = dist / f"deid_audit-{version}.tar.gz"
    sha = "a" * 40
    runner = _FakeGhRunner(expected_sha=sha, tag_type="tag")
    monkeypatch.setattr(release.subprocess, "run", runner)

    assert (
        release.main(
            [
                "tag-target",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
            ]
        )
        == 0
    )
    assert f"TAG_TARGET_OK={sha}" in capsys.readouterr().out

    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 0
    )
    assert "GITHUB_RELEASE_STATUS=created" in capsys.readouterr().out
    _assert_no_destructive_or_retry_commands(runner.commands, allow_create=1)

    create_cmds = [c for c in runner.commands if c[:3] == ["gh", "release", "create"]]
    assert len(create_cmds) == 1
    assert create_cmds[0] == [
        "gh",
        "release",
        "create",
        tag,
        str(wheel),
        str(sdist),
        str(sums),
        "--repo",
        "Saif2817/deid-audit",
        "--verify-tag",
        "--title",
        f"deid-audit {tag}",
        "--notes-file",
        str(notes),
    ]


def test_github_release_rejects_bad_tag_or_tag_target_mismatch(
    dist: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Criterion 2: bad tags and annotated/lightweight SHA mismatches abort before create."""
    _, tag, _, sums, notes = _prepare_github_release_inputs(dist)
    expected_sha = "b" * 40
    wrong_sha = "c" * 40

    # Annotated and lightweight tag SHA mismatches, plus checkout mismatch and bad inputs.
    for kwargs in (
        {"checkout_sha": wrong_sha, "tag_type": "tag", "tag_target_sha": expected_sha},
        {"tag_type": "tag", "tag_target_sha": wrong_sha},
        {"tag_type": "commit", "tag_target_sha": wrong_sha},
    ):
        runner = _FakeGhRunner(expected_sha=expected_sha, **kwargs)  # type: ignore[arg-type]
        monkeypatch.setattr(release.subprocess, "run", runner)
        rc = release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                expected_sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        assert rc == 1
        _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)

    for bad_tag, bad_sha in (
        ("v0.1.1rc1", expected_sha),
        ("v9.9.9", expected_sha),
        (tag, "not-a-40-char-sha"),
    ):
        runner = _FakeGhRunner(expected_sha=expected_sha)
        monkeypatch.setattr(release.subprocess, "run", runner)
        assert (
            release.main(
                [
                    "github-release",
                    bad_tag,
                    "--repo",
                    "Saif2817/deid-audit",
                    "--sha",
                    bad_sha,
                    "--dist",
                    str(dist),
                    "--checksums",
                    str(sums),
                    "--notes-file",
                    str(notes),
                ]
            )
            == 1
        )
        _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)

    # Control: valid lightweight tag matching expected_sha succeeds.
    ok_lightweight = _FakeGhRunner(expected_sha=expected_sha, tag_type="commit")
    monkeypatch.setattr(release.subprocess, "run", ok_lightweight)
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                expected_sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 0
    )


def test_github_release_rejects_missing_unexpected_or_duplicate_artifacts(
    dist: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Criterion 3: missing, extra, or duplicate dist/checksum artifacts fail before create."""
    version, tag, wheel, sums, notes = _prepare_github_release_inputs(dist)
    sdist = dist / f"deid_audit-{version}.tar.gz"
    sha = "d" * 40
    runner = _FakeGhRunner(expected_sha=sha)
    monkeypatch.setattr(release.subprocess, "run", runner)

    def _run_release(checksums_arg: Path = sums) -> int:
        return release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(checksums_arg),
                "--notes-file",
                str(notes),
            ]
        )

    # Extra unexpected file in dist/
    extra_dist = dist / "extra.txt"
    extra_dist.write_text("x", encoding="utf-8")
    assert _run_release() == 1
    extra_dist.unlink()

    # Checksums placed inside dist/
    in_dist_sums = dist / "SHA256SUMS.txt"
    shutil.copyfile(sums, in_dist_sums)
    assert _run_release(in_dist_sums) == 1
    in_dist_sums.unlink()

    # Extra file in checksums/
    extra_sums = sums.parent / "extra.txt"
    extra_sums.write_text("x", encoding="utf-8")
    assert _run_release() == 1
    extra_sums.unlink()

    # Duplicate entry in SHA256SUMS.txt
    orig_lines = sums.read_text(encoding="utf-8").splitlines()
    sums.write_text(f"{orig_lines[0]}\n{orig_lines[0]}\n", encoding="utf-8")
    assert _run_release() == 1

    # Single-line SHA256SUMS.txt (missing sdist entry)
    sums.write_text(f"{orig_lines[0]}\n", encoding="utf-8")
    assert _run_release() == 1
    sums.write_text("\n".join(orig_lines) + "\n", encoding="utf-8")

    # Missing wheel in dist/
    saved_wheel = wheel.read_bytes()
    wheel.unlink()
    assert _run_release() == 1
    wheel.write_bytes(saved_wheel)

    # Duplicate wheel-like archive in dist/
    dup_wheel = dist / f"deid_audit-{version}-dup.whl"
    dup_wheel.write_bytes(saved_wheel)
    assert _run_release() == 1
    dup_wheel.unlink()

    # Missing sdist in dist/
    sdist.unlink()
    assert _run_release() == 1

    _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)


def test_github_release_rejects_tampered_checksum_mismatch(
    dist: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Criterion 4: 1-byte tampered .whl/.tar.gz or checksum aborts before gh release create."""
    version, tag, wheel, sums, notes = _prepare_github_release_inputs(dist)
    sdist = dist / f"deid_audit-{version}.tar.gz"
    sha = "e" * 40
    runner = _FakeGhRunner(expected_sha=sha)
    monkeypatch.setattr(release.subprocess, "run", runner)

    # Tamper 1 byte in wheel
    orig_whl = wheel.read_bytes()
    wheel.write_bytes(orig_whl[:-1] + bytes([orig_whl[-1] ^ 0xFF]))
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 1
    )
    wheel.write_bytes(orig_whl)

    # Tamper 1 byte in sdist
    orig_sdist = sdist.read_bytes()
    sdist.write_bytes(orig_sdist[:-1] + bytes([orig_sdist[-1] ^ 0xFF]))
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 1
    )
    sdist.write_bytes(orig_sdist)

    # Tamper 1 hex digit in SHA256SUMS.txt
    orig_sums = sums.read_text(encoding="utf-8")
    flipped = ("0" if orig_sums[0] != "0" else "1") + orig_sums[1:]
    sums.write_text(flipped, encoding="utf-8")
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 1
    )
    _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)


def test_github_release_idempotent_skip_when_verified_assets_exist(
    dist: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Criterion 6: identical verified existing release skips creation idempotently (exit 0)."""
    version, tag, _, sums, notes = _prepare_github_release_inputs(dist)
    sha = "1" * 40
    existing = {
        "isDraft": False,
        "tagName": tag,
        "assets": _expected_release_assets(dist, sums, version),
    }
    runner = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=0,
        release_view_stdout=json.dumps(existing),
        release_view_stderr="",
    )
    monkeypatch.setattr(release.subprocess, "run", runner)

    rc = release.main(
        [
            "github-release",
            tag,
            "--repo",
            "Saif2817/deid-audit",
            "--sha",
            sha,
            "--dist",
            str(dist),
            "--checksums",
            str(sums),
            "--notes-file",
            str(notes),
        ]
    )
    assert rc == 0
    assert "GITHUB_RELEASE_STATUS=skipped_existing" in capsys.readouterr().out
    _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)


@pytest.mark.parametrize(
    "case",
    [
        "is_draft",
        "wrong_tag_name",
        "missing_asset",
        "extra_asset",
        "not_uploaded_state",
        "size_mismatch",
        "digest_mismatch",
    ],
)
def test_github_release_fails_safely_on_existing_release_discrepancies(
    dist: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Criterion 7: draft, tag mismatch, asset set/state/size/digest mismatches fail safely."""
    version, tag, _, sums, notes = _prepare_github_release_inputs(dist)
    sha = "2" * 40
    assets = _expected_release_assets(dist, sums, version)
    existing: dict[str, object] = {"isDraft": False, "tagName": tag, "assets": assets}

    if case == "is_draft":
        existing["isDraft"] = True
    elif case == "wrong_tag_name":
        existing["tagName"] = "v9.9.9"
    elif case == "missing_asset":
        existing["assets"] = assets[:2]
    elif case == "extra_asset":
        existing["assets"] = [
            *assets,
            {"name": "rogue.zip", "size": 1, "state": "uploaded", "digest": f"sha256:{'0' * 64}"},
        ]
    elif case == "not_uploaded_state":
        assets[0]["state"] = "starter"
    elif case == "size_mismatch":
        assets[0]["size"] = int(assets[0]["size"]) + 1  # type: ignore[arg-type]
    elif case == "digest_mismatch":
        assets[1]["digest"] = f"sha256:{'0' * 64}"

    runner = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=0,
        release_view_stdout=json.dumps(existing),
        release_view_stderr="",
    )
    monkeypatch.setattr(release.subprocess, "run", runner)
    rc = release.main(
        [
            "github-release",
            tag,
            "--repo",
            "Saif2817/deid-audit",
            "--sha",
            sha,
            "--dist",
            str(dist),
            "--checksums",
            str(sums),
            "--notes-file",
            str(notes),
        ]
    )
    assert rc == 1
    _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)


@pytest.mark.parametrize(
    "bad_digest",
    [None, "", "   ", "md5:" + "0" * 32, "sha256:nothex", "MISSING"],
)
def test_github_release_fails_closed_on_missing_or_invalid_asset_digest(
    dist: Path, monkeypatch: pytest.MonkeyPatch, bad_digest: str | None
) -> None:
    """Criterion 8: existing assets with missing, empty, or malformed digest fail closed."""
    version, tag, _, sums, notes = _prepare_github_release_inputs(dist)
    sha = "3" * 40
    assets = _expected_release_assets(dist, sums, version)
    if bad_digest == "MISSING":
        assets[0].pop("digest")
    else:
        assets[0]["digest"] = bad_digest

    existing = {"isDraft": False, "tagName": tag, "assets": assets}
    runner = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=0,
        release_view_stdout=json.dumps(existing),
        release_view_stderr="",
    )
    monkeypatch.setattr(release.subprocess, "run", runner)
    rc = release.main(
        [
            "github-release",
            tag,
            "--repo",
            "Saif2817/deid-audit",
            "--sha",
            sha,
            "--dist",
            str(dist),
            "--checksums",
            str(sums),
            "--notes-file",
            str(notes),
        ]
    )
    assert rc == 1
    _assert_no_destructive_or_retry_commands(runner.commands, allow_create=0)


def test_github_release_handles_api_errors_notes_leaks_and_interrupted_create(
    dist: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Criteria 9 & 10: API failures, interrupted create, and unsafe notes fail cleanly."""
    _, tag, _, sums, notes = _prepare_github_release_inputs(dist)
    sha = "4" * 40

    # Non-"release not found" view error must abort before create.
    api_err = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=1,
        release_view_stderr="HTTP 403: API rate limit exceeded",
    )
    monkeypatch.setattr(release.subprocess, "run", api_err)
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 1
    )
    assert "failed to query existing GitHub Release state" in capsys.readouterr().err
    _assert_no_destructive_or_retry_commands(api_err.commands, allow_create=0)

    # Tag ref API failure aborts cleanly.
    ref_err = _FakeGhRunner(expected_sha=sha, ref_api_rc=1)
    monkeypatch.setattr(release.subprocess, "run", ref_err)
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 1
    )
    _assert_no_destructive_or_retry_commands(ref_err.commands, allow_create=0)

    # Interrupted gh release create (non-zero exit) fails with zero delete/retry calls.
    create_err = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=1,
        release_view_stderr="release not found",
        release_create_rc=1,
        release_create_stderr="HTTP 502 Bad Gateway during asset upload",
    )
    monkeypatch.setattr(release.subprocess, "run", create_err)
    assert (
        release.main(
            [
                "github-release",
                tag,
                "--repo",
                "Saif2817/deid-audit",
                "--sha",
                sha,
                "--dist",
                str(dist),
                "--checksums",
                str(sums),
                "--notes-file",
                str(notes),
            ]
        )
        == 1
    )
    assert "gh release create failed" in capsys.readouterr().err
    _assert_no_destructive_or_retry_commands(create_err.commands, allow_create=1)

    # Changelog extraction rejects missing section and disallowed local path strings.
    bad_changelog = dist.parent / "BAD_CHANGELOG.md"
    bad_changelog.write_text(f"## [{tag[1:]}]\nBuilt from C:\\Users\\dev\\repo\n", encoding="utf-8")
    with pytest.raises(release.ReleaseError, match="local path"):
        release.extract_release_notes(bad_changelog, tag)
    bad_changelog.write_text("## [0.0.1]\n- Old release\n", encoding="utf-8")
    with pytest.raises(release.ReleaseError, match="no section"):
        release.extract_release_notes(bad_changelog, tag)


def test_github_release_partial_failure_rerun_recovery_semantics(
    dist: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Criterion 11: rerun creates missing release, skips complete one, and blocks partial one."""
    version, tag, _, sums, notes = _prepare_github_release_inputs(dist)
    sha = "5" * 40
    args = [
        "github-release",
        tag,
        "--repo",
        "Saif2817/deid-audit",
        "--sha",
        sha,
        "--dist",
        str(dist),
        "--checksums",
        str(sums),
        "--notes-file",
        str(notes),
    ]

    # 1) Rerun when PyPI succeeded and GitHub Release was not yet created -> creates cleanly.
    r1 = _FakeGhRunner(expected_sha=sha, release_view_rc=1, release_view_stderr="release not found")
    monkeypatch.setattr(release.subprocess, "run", r1)
    assert release.main(args) == 0
    assert "GITHUB_RELEASE_STATUS=created" in capsys.readouterr().out
    _assert_no_destructive_or_retry_commands(r1.commands, allow_create=1)

    # 2) Subsequent rerun after release already exists with verified assets -> idempotent skip.
    complete_release = {
        "isDraft": False,
        "tagName": tag,
        "assets": _expected_release_assets(dist, sums, version),
    }
    r2 = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=0,
        release_view_stdout=json.dumps(complete_release),
        release_view_stderr="",
    )
    monkeypatch.setattr(release.subprocess, "run", r2)
    assert release.main(args) == 0
    assert "GITHUB_RELEASE_STATUS=skipped_existing" in capsys.readouterr().out
    _assert_no_destructive_or_retry_commands(r2.commands, allow_create=0)

    # 3) Rerun after partial upload left draft or partial assets -> fails safely without overwrite.
    partial_release = {
        "isDraft": True,
        "tagName": tag,
        "assets": _expected_release_assets(dist, sums, version)[:1],
    }
    r3 = _FakeGhRunner(
        expected_sha=sha,
        release_view_rc=0,
        release_view_stdout=json.dumps(partial_release),
        release_view_stderr="",
    )
    monkeypatch.setattr(release.subprocess, "run", r3)
    assert release.main(args) == 1
    _assert_no_destructive_or_retry_commands(r3.commands, allow_create=0)


def test_pep639_wheel_and_sdist_metadata(dist: Path) -> None:
    version = release.read_source_version(ROOT)
    wheel = dist / f"deid_audit-{version}-py3-none-any.whl"
    sdist = dist / f"deid_audit-{version}.tar.gz"
    assert wheel.is_file()
    assert sdist.is_file()

    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        assert f"deid_audit-{version}.dist-info/licenses/LICENSE" in names
        assert f"deid_audit-{version}.dist-info/licenses/NOTICE" in names
        raw_wheel_meta = archive.read(f"deid_audit-{version}.dist-info/METADATA")

    msg = email.parser.BytesParser().parsebytes(raw_wheel_meta)
    assert msg["License-Expression"] == "Apache-2.0"
    assert sorted(msg.get_all("License-File") or []) == ["LICENSE", "NOTICE"]
    assert msg.get_all("Requires-Dist") is None
    assert not any(c.startswith("License ::") for c in (msg.get_all("Classifier") or []))

    parsed_wheel = Metadata.from_email(raw_wheel_meta, validate=True)
    assert parsed_wheel.license_expression == "Apache-2.0"
    assert sorted(parsed_wheel.license_files or []) == ["LICENSE", "NOTICE"]

    with tarfile.open(sdist, "r:gz") as archive:
        member = archive.extractfile(f"deid_audit-{version}/PKG-INFO")
        assert member is not None
        raw_sdist_meta = member.read()
    parsed_sdist = Metadata.from_email(raw_sdist_meta, validate=True)
    assert parsed_sdist.license_expression == "Apache-2.0"
    assert sorted(parsed_sdist.license_files or []) == ["LICENSE", "NOTICE"]
    assert not parsed_sdist.requires_dist


def test_action_yml_marketplace_metadata_and_canonical_license() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    name_m = re.search(r'^name:\s*"([^"]+)"', text, flags=re.MULTILINE)
    assert name_m is not None
    action_name = name_m.group(1)
    assert 3 <= len(action_name) <= 100
    assert "github" not in action_name.lower()

    desc_m = re.search(r"^description:\s*>-\n((?:[ ]+[^\n]+\n)+)", text, flags=re.MULTILINE)
    assert desc_m is not None
    description = " ".join(line.strip() for line in desc_m.group(1).splitlines() if line.strip())
    assert 1 <= len(description) <= 125
    assert "synthetic" in description.lower()

    icon_m = re.search(r'^\s+icon:\s*"([^"]+)"', text, flags=re.MULTILINE)
    color_m = re.search(r'^\s+color:\s*"([^"]+)"', text, flags=re.MULTILINE)
    assert icon_m is not None
    assert color_m is not None
    assert icon_m.group(1) == "shield"
    assert color_m.group(1) in {
        "white",
        "black",
        "yellow",
        "blue",
        "green",
        "orange",
        "red",
        "purple",
        "gray-dark",
    }

    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    assert "END OF TERMS AND CONDITIONS" in license_text
    assert "You may choose to offer,\n      and charge a fee for" in license_text
    notice_text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Apache License, Version 2.0" in notice_text


# --- Action package-spec ----------------------------------------------------------------


@pytest.mark.parametrize("spec", ["0.1.0", "deid-audit==0.1.0"])
def test_exact_version_installs_only_a_wheel_from_pypi(spec: str, tmp_path: Path) -> None:
    (command,) = action.build_install_commands(spec, tmp_path)
    assert command[-1] == "deid-audit==0.1.0"
    for flag in ("--isolated", "--only-binary=:all:", "--index-url=https://pypi.org/simple"):
        assert flag in command


def test_empty_spec_installs_the_action_checkout(tmp_path: Path) -> None:
    lock, install = action.build_install_commands("", tmp_path)
    assert "--require-hashes" in lock
    assert install[-1] == str(tmp_path)
    assert {"--no-deps", "--no-build-isolation"} <= set(install)


def test_local_wheel_installs_offline_by_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = tmp_path / "deid_audit-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    (command,) = action.build_install_commands(wheel.name, tmp_path)
    assert "--no-index" in command
    assert Path(command[-1]).is_absolute()
    assert Path(command[-1]).name == wheel.name


@pytest.mark.parametrize(
    "spec",
    [
        "--index-url=https://evil.example.invalid/simple",
        "-r requirements.txt",
        "-rrequirements.txt",
        "-e .",
        ".",
        "./src",
        "git+https://evil.example.invalid/x.git",
        "https://evil.example.invalid/deid_audit-0.1.0-py3-none-any.whl",
        "file:///tmp/deid_audit-0.1.0-py3-none-any.whl",
        "deid-audit @ https://evil.example.invalid/x.whl",
        "other-package==1.0.0",
        "deid-audit",
        "deid-audit>=0.1.0",
        "deid-audit==0.1.0 --pre",
        "deid-audit==0.1.0\n--pre",
        "0.1.0\n",
        "deid-audit==0.1.*",
        "deid-audit[extra]==0.1.0",
        "0.1.0rc1",
        "\u0660.1.0",
        " ",
        "missing/deid_audit-0.1.0-py3-none-any.whl",
        "other-0.1.0-py3-none-any.whl",
        "package.tar.gz",
    ],
)
def test_untrusted_package_specs_never_reach_pip(
    spec: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "other-0.1.0-py3-none-any.whl").write_bytes(b"")
    (tmp_path / "package.tar.gz").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PACKAGE_SPEC", spec)
    monkeypatch.setenv("ACTION_ROOT", str(tmp_path))
    # The autouse guard fails this test if any subprocess is attempted.
    assert action.main(["install"]) == 3
    err = capsys.readouterr().err
    assert "package-spec must be" in err
    assert "evil.example.invalid" not in err


def test_action_passes_inputs_only_through_the_environment() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    run_lines = re.findall(r"^\s+run: (.*)$", text, flags=re.M)
    assert [r for r in run_lines if r != "|"] == [
        'python -I "$ACTION_ROOT/scripts/action_entry.py" install',
        'python -I "$ACTION_ROOT/scripts/action_entry.py" run',
    ]
    assert not any("${{" in r for r in run_lines)
    assert "continue-on-error" not in text


def test_pip_module_planted_in_the_checkout_is_not_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, harness_run_cmd: Any
) -> None:
    (tmp_path / "pip.py").write_text("raise SystemExit(77)\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    # Control: without -I, the audited checkout controls which pip runs.
    assert harness_run_cmd([sys.executable, "-m", "pip", "--version"]).returncode == 77
    assert harness_run_cmd([*action._PIP, "--version"]).returncode == 0


# --- Action audit step ------------------------------------------------------------------


def _inputs(tmp_path: Path, **overrides: str) -> dict[str, str]:
    values = {
        "MODE": "check",
        "OUTPUT_PATH": str(QUICKSTART / "clean_bundle.json"),
        "SOURCE_PATH": "",
        "MANIFEST_PATH": "",
        "PROFILE": "hipaa-safe-harbor-tech-subset-r4",
        "REF_POLICY": "strict_internal",
        "TEMPORAL_POLICY": "none",
        "REFERENCE_YEAR": "2025",
        "FORMAT": "sarif",
        "REPORT_PATH": str(tmp_path / "report.sarif"),
        **overrides,
    }
    return {f"INPUT_{key}": value for key, value in values.items()}


@pytest.mark.parametrize(
    "name",
    ["MODE", "OUTPUT_PATH", "PROFILE", "REF_POLICY", "TEMPORAL_POLICY", "REFERENCE_YEAR"]
    + ["FORMAT", "REPORT_PATH"],
)
def test_option_like_inputs_are_rejected(tmp_path: Path, name: str) -> None:
    with pytest.raises(action.ActionInputError, match="must not start with"):
        action.build_audit_command(_inputs(tmp_path, **{name: "--emit-paths=relative"}))


def test_diff_command_carries_the_manifest(tmp_path: Path) -> None:
    env = _inputs(tmp_path, MODE="diff", SOURCE_PATH="src.json", MANIFEST_PATH="man.json")
    command = action.build_audit_command(env)
    assert command[:4] == ["deid-audit", "diff", "--source", "src.json"]
    assert command[command.index("--manifest") + 1] == "man.json"


@pytest.mark.parametrize(
    ("fixture", "exit_code", "verdict", "ready"),
    [
        ("clean_bundle.json", 0, "PASS", "true"),
        ("leaked_bundle.json", 1, "FAIL", "true"),
        ("unsupported_pdf_bundle.json", 2, "INCONCLUSIVE", "true"),
        ("malformed_bundle.json", 3, "ERROR", "false"),
        ("does_not_exist.json", 3, "ERROR", "false"),
    ],
)
def test_run_step_keeps_the_exit_code_and_gates_sarif_upload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fixture: str,
    exit_code: int,
    verdict: str,
    ready: str,
) -> None:
    def in_process(command: list[str], *, check: bool) -> subprocess.CompletedProcess[str]:
        assert check is False
        assert command[0] == "deid-audit"
        return subprocess.CompletedProcess(command, cli_main(command[1:]))

    monkeypatch.setattr(action.subprocess, "run", in_process)
    outputs = tmp_path / "github_output"
    env = _inputs(tmp_path, OUTPUT_PATH=str(QUICKSTART / fixture))
    for key, value in {**env, "GITHUB_OUTPUT": str(outputs)}.items():
        monkeypatch.setenv(key, value)
    assert action.main(["run"]) == exit_code
    assert outputs.read_text(encoding="utf-8").splitlines() == [
        f"verdict={verdict}",
        f"exit-code={exit_code}",
        f"sarif-ready={ready}",
    ]


def test_invalid_input_still_reports_an_error_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outputs = tmp_path / "github_output"
    env = _inputs(tmp_path, MODE="unknown")
    for key, value in {**env, "GITHUB_OUTPUT": str(outputs)}.items():
        monkeypatch.setenv(key, value)
    assert action.main(["run"]) == 3
    assert "verdict=ERROR" in outputs.read_text(encoding="utf-8")


def test_stale_or_foreign_sarif_is_never_ready(tmp_path: Path) -> None:
    report = tmp_path / "report.sarif"
    argv = ["check", str(QUICKSTART / "leaked_bundle.json"), "--reference-year", "2025"]
    assert cli_main([*argv, "--format", "sarif", "--out", str(report)]) == 1
    assert action.is_sarif_ready(report, 1) is True
    # A leftover file from another run does not match this run's exit code.
    assert action.is_sarif_ready(report, 2) is False
    assert action.is_sarif_ready(report, 3) is False
    good = report.read_text(encoding="utf-8")
    for bad in ("{", "[]", '{"runs": []}', good.replace('"name":"deid-audit"', '"name":"other"')):
        report.write_text(bad, encoding="utf-8")
        assert action.is_sarif_ready(report, 1) is False
    assert action.is_sarif_ready(tmp_path / "missing.sarif", 1) is False
