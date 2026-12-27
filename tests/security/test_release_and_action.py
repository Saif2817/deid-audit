"""Release artifact checks and GitHub Action input trust boundary."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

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
        (b"Version: 0.1.0\n", b"Version: 0.1.1\n", "expected"),
        (b"text/markdown", b"text/plain", "Markdown"),
    ],
)
def test_invalid_wheel_metadata_is_rejected(
    dist: Path, old: bytes, new: bytes, message: str
) -> None:
    wheel = next(dist.glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    meta = next(name for name in members if name.endswith("METADATA"))
    assert old in members[meta]
    members[meta] = members[meta].replace(old, new, 1)
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    with pytest.raises(release.ReleaseError, match=message):
        release.verify_dist(dist, release.read_source_version(ROOT))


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
    for rel in ("action.yml", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        refs = re.findall(r"uses:\s*(\S+)", (ROOT / rel).read_text(encoding="utf-8"))
        assert refs
        for ref in refs:
            assert ref.startswith("./") or re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref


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
