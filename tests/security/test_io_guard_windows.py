"""Security tests for Windows lexical path validation, NTFS object checks, and bounded I/O."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from deid_audit.io_guard import (
    InputBudget,
    enumerate_inputs,
    iter_bounded_ndjson_lines,
    open_verified_readonly,
    read_bounded_json_document,
    validate_lexical_path,
    validate_output_path_no_overlap,
    verify_filesystem_entry,
)
from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import AuditException, ErrorCode
from deid_audit.verdict import CoverageReason


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_path",
    [
        "../secret.json",
        "sub/../../secret.json",
        r"sub\..\..\secret.json",
        "F:relative.json",
        "c:patient.ndjson",
        r"\\server\share\patient.json",
        "//server/share/patient.json",
        r"\\?\C:\patient.json",
        r"\\.\NUL",
        "CON",
        "con",
        "PRN",
        "AUX",
        "NUL.json",
        "com1.ndjson",
        "COM9.txt",
        "LPT1.json",
        "LPT9.txt",
        "sub/NUL.json",
        "patient.json:stream",
        "patient.json:$DATA",
        "F:\\dir\\patient.json:ads",
        "patient.json.",
        "patient.json ",
        "dir./patient.json",
        "dir /patient.json",
        "bad\x00name.json",
        "",
    ],
)
def test_lexical_path_rejects_traversal_and_windows_smuggling(bad_path: str) -> None:
    with pytest.raises(AuditException) as exc_info:
        validate_lexical_path(bad_path)
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_PATH


@pytest.mark.security
@pytest.mark.parametrize(
    "good_path",
    [
        "patient.json",
        "bundle_01.ndjson",
        r"F:\synthetic\cohort\patient_001.json",
        "dir/sub/console.json",
        "dir/sub/auxiliary.json",
        "dir/sub/null_record.json",
    ],
)
def test_lexical_path_accepts_safe_paths(good_path: str) -> None:
    normalized = validate_lexical_path(good_path)
    assert isinstance(normalized, str)
    assert normalized != ""


@pytest.mark.security
def test_enumerate_assigns_deterministic_opaque_aliases(tmp_path: Path) -> None:
    (tmp_path / "zeta_CANARY_PATIENT_X9K2.json").write_text('{"resourceType":"Patient"}', "utf-8")
    (tmp_path / "alpha_record.json").write_text('{"resourceType":"Observation"}', "utf-8")
    limits = ResourceLimits()

    accepted, errors, reasons = enumerate_inputs(tmp_path, limits)
    assert errors == []
    assert reasons == []
    assert [a.alias for a in accepted] == ["input_001", "input_002"]
    assert accepted[0].canonical_path.name == "alpha_record.json"
    assert accepted[1].canonical_path.name == "zeta_CANARY_PATIENT_X9K2.json"
    for item in accepted:
        assert "CANARY" not in item.alias


@pytest.mark.security
def test_real_windows_junction_rejected(tmp_path: Path, harness_run_cmd: Any) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows directory junction test requires win32")
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.json").write_text('{"resourceType":"Patient"}', "utf-8")
    junction = root / "junc"

    res = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(junction), str(outside)])
    assert res.returncode == 0, f"mklink /J failed: {res.stderr}"

    limits = ResourceLimits()
    accepted, errors, reasons = enumerate_inputs(root, limits)
    assert accepted == []
    assert errors
    assert any(
        r in {CoverageReason.SKIPPED_JUNCTION, CoverageReason.SKIPPED_REPARSE_POINT}
        for r in reasons
    )


@pytest.mark.security
def test_real_hard_link_rejected(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    original = outside / "orig.json"
    original.write_text('{"resourceType":"Patient"}', "utf-8")
    linked = root / "linked.json"
    os.link(original, linked)

    limits = ResourceLimits()
    accepted, errors, reasons = enumerate_inputs(root, limits)
    assert accepted == []
    assert any(e.error_code == ErrorCode.ERR_HARD_LINK_REJECTED for e in errors)
    assert CoverageReason.SKIPPED_HARD_LINK in reasons


@pytest.mark.security
def test_real_symlink_or_simulated_lstat_fallback(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    target = outside / "target.json"
    target.write_text('{"resourceType":"Patient"}', "utf-8")
    sym = root / "sym.json"

    created_real_symlink = False
    try:
        os.symlink(target, sym)
        created_real_symlink = True
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise

    if created_real_symlink:
        limits = ResourceLimits()
        accepted, errors, reasons = enumerate_inputs(root, limits)
        assert accepted == []
        assert any(e.error_code == ErrorCode.ERR_SYMLINK_REJECTED for e in errors)
        assert CoverageReason.SKIPPED_SYMLINK in reasons
    else:
        # Clearly labeled simulated lstat test when Windows host lacks symlink privilege (1314).
        fake_file = root / "sim_sym.json"
        fake_file.write_text('{"resourceType":"Patient"}', "utf-8")
        real_lstat = os.lstat

        class _FakeStat:
            st_mode = stat.S_IFLNK | 0o777
            st_file_attributes = 0
            st_nlink = 1
            st_dev = 1
            st_ino = 999
            st_size = 10

        mp = pytest.MonkeyPatch()
        try:
            mp.setattr(
                os,
                "lstat",
                lambda p, *a, **kw: _FakeStat()
                if Path(p) == fake_file
                else real_lstat(p, *a, **kw),
            )
            with pytest.raises(AuditException) as exc_info:
                verify_filesystem_entry(fake_file, root, file_alias="input_001")
            assert exc_info.value.error.error_code == ErrorCode.ERR_SYMLINK_REJECTED
        finally:
            mp.undo()


@pytest.mark.security
def test_non_regular_file_rejected_on_fstat(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    sample = root / "sample.json"
    sample.write_text('{"resourceType":"Patient"}', "utf-8")
    real_fstat = os.fstat

    class _FakeFifoStat:
        st_mode = stat.S_IFIFO | 0o600
        st_nlink = 1
        st_dev = 1
        st_ino = 2
        st_size = 0

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(os, "fstat", lambda fd: _FakeFifoStat())
        with pytest.raises(AuditException) as exc_info:
            open_verified_readonly(sample, root, file_alias="input_001")
        assert exc_info.value.error.error_code == ErrorCode.ERR_NON_REGULAR_FILE
    finally:
        mp.undo()
        assert real_fstat is os.fstat


@pytest.mark.security
def test_case_insensitive_collision_detected(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    f1 = root / "Patient.json"
    f1.write_text('{"resourceType":"Patient"}', "utf-8")
    # Simulate case-insensitive collision on case-insensitive NTFS where two distinct
    # entries cannot coexist naturally on disk.
    real_scandir = os.scandir

    class _FakeEntry:
        def __init__(self, name: str, path: Path) -> None:
            self.name = name
            self.path = str(path)

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            return False

        def is_file(self, *, follow_symlinks: bool = True) -> bool:
            return True

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            return os.lstat(self.path)

    class _FakeScandir:
        def __enter__(self) -> list[_FakeEntry]:
            return [_FakeEntry("Patient.json", f1), _FakeEntry("patient.json", f1)]

        def __exit__(self, *args: object) -> None:
            return None

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(
            os,
            "scandir",
            lambda p=".": _FakeScandir() if Path(p) == root else real_scandir(p),
        )
        _accepted, errors, reasons = enumerate_inputs(root, ResourceLimits())
        assert any(e.error_code == ErrorCode.ERR_CASE_COLLISION for e in errors)
        assert CoverageReason.CASE_COLLISION in reasons
    finally:
        mp.undo()


@pytest.mark.security
def test_output_path_overlap_rejected(tmp_path: Path) -> None:
    root = tmp_path / "inputs"
    root.mkdir()
    inp = root / "patient.json"
    inp.write_text('{"resourceType":"Patient"}', "utf-8")
    accepted, _errors, _reasons = enumerate_inputs(root, ResourceLimits())

    # Same directory
    with pytest.raises(AuditException) as exc_info:
        validate_output_path_no_overlap(root, root, accepted)
    assert exc_info.value.error.error_code == ErrorCode.ERR_IO_PATH_OVERLAP

    # Inside input directory
    with pytest.raises(AuditException) as exc_info:
        validate_output_path_no_overlap(root / "report.json", root, accepted)
    assert exc_info.value.error.error_code == ErrorCode.ERR_IO_PATH_OVERLAP

    # Same file as input via hard link outside root
    alias_out = tmp_path / "alias_report.json"
    os.link(inp, alias_out)
    with pytest.raises(AuditException) as exc_info:
        validate_output_path_no_overlap(alias_out, root, accepted)
    assert exc_info.value.error.error_code == ErrorCode.ERR_IO_PATH_OVERLAP

    # Distinct safe output path succeeds
    validate_output_path_no_overlap(tmp_path / "out" / "report.json", root, accepted)


@pytest.mark.security
def test_runtime_writes_zero_temp_files(tmp_path: Path) -> None:
    root = tmp_path / "inputs"
    root.mkdir()
    (root / "a.json").write_text('{"resourceType":"Patient"}', "utf-8")
    (root / "b.ndjson").write_text('{"resourceType":"Observation"}\n', "utf-8")

    temp_dir = Path(tempfile.gettempdir())
    before_tmp = set(tmp_path.rglob("*"))
    before_os_temp = set(os.listdir(temp_dir))

    limits = ResourceLimits()
    accepted, errors, reasons = enumerate_inputs(root, limits)
    assert errors == []
    assert reasons == []
    budget = InputBudget(limits=limits)
    for item in accepted:
        if item.canonical_path.suffix == ".json":
            data = read_bounded_json_document(item, root, limits, budget)
            assert data
        else:
            lines = list(iter_bounded_ndjson_lines(item, root, limits, budget))
            assert len(lines) == 1

    after_tmp = set(tmp_path.rglob("*"))
    after_os_temp = set(os.listdir(temp_dir))
    assert after_tmp == before_tmp
    assert after_os_temp == before_os_temp
