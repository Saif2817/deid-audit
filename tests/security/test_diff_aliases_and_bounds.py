"""Diff-mode alias attribution, bounded matching work, and --out ancestor safety."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from tests.helpers import diff_objs, error_codes, write_json

from deid_audit.api import DiffConfig, run_diff_outcome
from deid_audit.canary import extract_canaries, scan_nodes_for_canaries
from deid_audit.cli import main as cli_main
from deid_audit.exporters import export_json, export_markdown, export_sarif
from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import validate_file_alias
from deid_audit.verdict import Verdict
from deid_audit.walker import walk_fhir_resource

LEAKY_OUTPUT = {"resourceType": "Patient", "id": "deid-1", "name": [{"family": "Synthetic"}]}


def _mixed_trees(tmp_path: Path) -> tuple[Path, Path]:
    """Source has a malformed first file; output has a finding in its own first file."""
    src, out = tmp_path / "src", tmp_path / "out"
    src.mkdir()
    (src / "SNTL_RAW_SOURCE_NAME.json").write_text("{ broken", encoding="utf-8")
    write_json(src / "z_ok.json", {"resourceType": "Patient", "id": "raw-patient-1"})
    write_json(out / "transformed.json", LEAKY_OUTPUT)
    return src, out


# --- Alias attribution ------------------------------------------------------------------


def test_source_errors_and_output_findings_use_distinct_aliases(tmp_path: Path) -> None:
    src, out = _mixed_trees(tmp_path)
    outcome = run_diff_outcome(DiffConfig(source_path=src, output_path=out, reference_year=2025))
    finding_aliases = {f.file_alias for f in outcome.report.findings}
    error_aliases = {e.file_alias for e in outcome.report.errors}
    assert finding_aliases == {"input_001"}
    assert error_aliases == {"source_001"}


def test_relative_paths_never_attribute_source_errors_to_output_files(tmp_path: Path) -> None:
    src, out = _mixed_trees(tmp_path)
    outcome = run_diff_outcome(
        DiffConfig(source_path=src, output_path=out, reference_year=2025, emit_paths="relative")
    )
    doc = json.loads(export_json(outcome.report, metadata=outcome.metadata))
    assert {f["file_alias"] for f in doc["findings"]} == {"transformed.json"}
    assert {e["file_alias"] for e in doc["errors"]} == {"source_001"}

    sarif = json.loads(export_sarif(outcome.report, metadata=outcome.metadata))
    run = sarif["runs"][0]
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert {n["properties"]["fileAlias"] for n in notes} == {"source_001"}
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]
    }
    assert uris == {"transformed.json"}

    rendered = json.dumps([doc, sarif]) + export_markdown(outcome.report, metadata=outcome.metadata)
    assert "SNTL_RAW_SOURCE_NAME" not in rendered


def test_single_file_and_manifest_aliases_do_not_collide(tmp_path: Path) -> None:
    src = tmp_path / "raw.json"
    src.write_text("{ broken", encoding="utf-8")
    out = write_json(tmp_path / "out.json", LEAKY_OUTPUT)
    report = run_diff_outcome(DiffConfig(source_path=src, output_path=out)).report
    assert {e.file_alias for e in report.errors} == {"source_001"}
    assert {f.file_alias for f in report.findings} == {"input_001"}

    manifest = tmp_path / "manifest.json"
    manifest.write_text("{ broken", encoding="utf-8")
    report = run_diff_outcome(
        DiffConfig(source_path=out, output_path=out, manifest_path=manifest)
    ).report
    assert {e.file_alias for e in report.errors} == {"manifest_001"}


def test_default_check_output_aliases_are_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = write_json(tmp_path / "out.json", LEAKY_OUTPUT)
    assert cli_main(["check", str(out), "--format", "json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert {f["file_alias"] for f in doc["findings"]} == {"input_001"}


@pytest.mark.parametrize("alias", ["input_001", "source_001", "manifest_001", "source_1234"])
def test_closed_alias_vocabulary_accepts(alias: str) -> None:
    assert validate_file_alias(alias) == alias


@pytest.mark.parametrize(
    "alias",
    ["source_01", "source_001x", "SOURCE_001", "output_001", "asource_001", "source_001\n", "x"],
)
def test_closed_alias_vocabulary_rejects(alias: str) -> None:
    with pytest.raises(ValueError, match="file_alias"):
        validate_file_alias(alias)


# --- Bounded work -----------------------------------------------------------------------


def _digit_patients(count: int) -> list[object]:
    return [
        {"resourceType": "Patient", "identifier": [{"value": str(9_000_000_000 + i)}]}
        for i in range(count)
    ]


def test_digit_matching_work_does_not_scale_with_canary_count() -> None:
    limits = ResourceLimits()
    output = {
        "resourceType": "Observation",
        "component": [{"valueString": str(1_000_000_000 + i)} for i in range(50)],
    }
    nodes = walk_fhir_resource(output, limits).nodes
    units = []
    for count in (50, 1000):
        store = extract_canaries(_digit_patients(count), limits)
        assert scan_nodes_for_canaries(nodes, store, limits) == []
        units.append(store.match_units)
    assert units[0] == units[1] > 0


def test_matching_work_charges_every_indexed_length() -> None:
    """Many distinct phrase lengths must not buy unmetered work on very short nodes."""
    limits = ResourceLimits()
    lines = [" ".join(["q"] * (5 + i)) for i in range(100)]
    store = extract_canaries([{"resourceType": "Patient", "address": [{"line": lines}]}], limits)
    output = {"resourceType": "Observation", "note": [{"text": "w"}] * 20}
    scan_nodes_for_canaries(walk_fhir_resource(output, limits).nodes, store, limits)
    assert store.match_units >= 100 * 20


def test_embedded_digit_canary_is_still_found() -> None:
    limits = ResourceLimits()
    store = extract_canaries(_digit_patients(3), limits)
    output = {"resourceType": "Observation", "note": [{"text": "ref 0019000000002 end"}]}
    findings = scan_nodes_for_canaries(walk_fhir_resource(output, limits).nodes, store, limits)
    assert [f.rule_id.value for f in findings] == ["CANARY-EXACT-001"]


def test_matching_work_limit_fails_closed(tmp_path: Path) -> None:
    source = {"resourceType": "Patient", "id": "raw-1", "identifier": [{"value": "9000000001"}]}
    output = {"resourceType": "Observation", "note": [{"text": "1 2 3 4 5 6 7 8 9 0 " * 50}]}
    report = diff_objs(
        tmp_path, source, output, limits=ResourceLimits(max_canary_match_units=100)
    )
    assert report.verdict == Verdict.ERROR
    assert error_codes(report) == {"ERR_CANARY_MATCH_LIMIT"}


@pytest.mark.parametrize("layout", ["ndjson", "bundle"])
def test_source_resource_count_is_bounded(tmp_path: Path, layout: str) -> None:
    patients = [{"resourceType": "Patient", "id": f"raw-{i:04d}"} for i in range(30)]
    src: Path
    if layout == "ndjson":
        src = tmp_path / "src.ndjson"
        src.write_text("\n".join(json.dumps(p) for p in patients), encoding="utf-8")
    else:
        src = write_json(
            tmp_path / "src.json",
            {"resourceType": "Bundle", "entry": [{"resource": p} for p in patients]},
        )
    out = write_json(tmp_path / "out.json", {"resourceType": "Patient", "id": "deid-1"})
    report = run_diff_outcome(
        DiffConfig(source_path=src, output_path=out, limits=ResourceLimits(max_resources=10))
    ).report
    assert report.verdict == Verdict.ERROR
    assert "ERR_RESOURCE_LIMIT" in error_codes(report)


# --- --out through a symlinked ancestor (macOS /tmp and /var) ----------------------------


def _make_dir_link(link: Path, target: Path, run_cmd: Any) -> None:
    if sys.platform == "win32":
        assert run_cmd(["cmd", "/c", "mklink", "/J", str(link), str(target)]).returncode == 0
    else:
        link.symlink_to(target, target_is_directory=True)


def test_out_through_linked_ancestor_is_rejected_and_canonical_path_works(
    tmp_path: Path, harness_run_cmd: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    base = Path(os.path.realpath(tmp_path))
    fhir = write_json(base / "in" / "clean.json", {"resourceType": "Patient", "id": "p1"})
    real = base / "private_tmp"
    real.mkdir()
    link = base / "tmp"
    _make_dir_link(link, real, harness_run_cmd)

    argv = ["check", str(fhir), "--reference-year", "2025", "--out"]
    assert cli_main([*argv, str(link / "report.json")]) == 3
    assert list(real.iterdir()) == []
    assert "REJECTED" in capsys.readouterr().err

    canonical = Path(os.path.realpath(link)) / "report.json"
    assert cli_main([*argv, str(canonical)]) == 0
    assert json.loads(canonical.read_text(encoding="utf-8"))["verdict"] == "PASS"


def test_canonical_path_workaround_keeps_overlap_and_hard_link_checks(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    fhir = write_json(base / "in" / "clean.json", {"resourceType": "Patient", "id": "p1"})
    before = fhir.read_bytes()
    assert cli_main(["check", str(fhir), "--out", str(fhir)]) == 3
    assert fhir.read_bytes() == before

    victim = base / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    alias = base / "report.json"
    os.link(victim, alias)
    assert cli_main(["check", str(fhir), "--out", str(alias)]) == 3
    assert victim.read_text(encoding="utf-8") == "keep"


@pytest.mark.skipif(sys.platform != "darwin", reason="exercises the real macOS /tmp symlink")
def test_macos_tmp_requires_private_tmp(tmp_path: Path) -> None:
    fhir = write_json(
        Path(os.path.realpath(tmp_path)) / "clean.json", {"resourceType": "Patient", "id": "p1"}
    )
    name = f"deid-audit-{os.getpid()}.json"
    argv = ["check", str(fhir), "--reference-year", "2025", "--out"]
    assert cli_main([*argv, f"/tmp/{name}"]) == 3
    canonical = Path("/private/tmp") / name
    try:
        assert cli_main([*argv, str(canonical)]) == 0
    finally:
        canonical.unlink(missing_ok=True)
