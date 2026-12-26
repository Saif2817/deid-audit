"""WP-04 independent adversarial synthetic corpus and verification test suite.

All fixtures under fixtures/synthetic_corpus/ are 100% synthetic. Zero real patient
data is used anywhere. Tests enforce true security/correctness contracts without
weakening assertions for any implementation defects discovered during audit.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from deid_audit.api import (
    CheckConfig,
    DiffConfig,
    run_check_outcome,
    run_diff_outcome,
)
from deid_audit.cli import main as cli_main
from deid_audit.exporters import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    export_json,
    export_markdown,
    export_sarif,
)
from deid_audit.integrity import (
    IndexedResource,
    check_temporal_diff,
    parse_correspondence_manifest,
)
from deid_audit.limits import ResourceLimits
from deid_audit.parser import parse_json_bytes
from deid_audit.sanitizer import (
    LogEvent,
    SafeLogger,
    sanitize_exception,
)
from deid_audit.verdict import CoverageReason, ExplicitExclusion, Verdict

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_ROOT = REPO_ROOT / "fixtures" / "synthetic_corpus"
MANIFEST_PATH = CORPUS_ROOT / "ground_truth_manifest.json"
SENTINEL = "SENTINEL_PHI_Z7Q4"


def _load_manifest() -> dict[str, Any]:
    raw = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return raw


def _resolve_profile(profile_spec: str) -> str:
    candidate = CORPUS_ROOT / profile_spec
    if candidate.exists():
        return str(candidate)
    return profile_spec


def _execute_manifest_case(case: dict[str, Any]) -> Any:
    mode = case["mode"]
    profile = _resolve_profile(case["profile"])
    ref_year = case.get("reference_year")
    ref_policy = case.get("ref_policy", "strict_internal")
    temp_policy = case.get("temporal_policy", "none")
    allow_prefixes = tuple(case.get("allowlisted_url_prefixes", ()))

    if mode == "check":
        cfg = CheckConfig(
            output_path=CORPUS_ROOT / case["output_path"],
            profile=profile,
            ref_policy=ref_policy,
            temporal_policy=temp_policy,
            reference_year=ref_year,
            allowlisted_url_prefixes=allow_prefixes,
        )
        return run_check_outcome(cfg)

    if mode == "diff":
        manifest_path = CORPUS_ROOT / case["manifest_path"] if "manifest_path" in case else None
        raw_bounds = case.get("shift_bounds")
        shift_bounds = (int(raw_bounds[0]), int(raw_bounds[1])) if raw_bounds else None
        d_cfg = DiffConfig(
            source_path=CORPUS_ROOT / case["source_path"],
            output_path=CORPUS_ROOT / case["output_path"],
            profile=profile,
            manifest_path=manifest_path,
            correspondence_mode=case.get("correspondence_mode"),
            ref_policy=ref_policy,
            temporal_policy=temp_policy,
            shift_bounds=shift_bounds,
            reference_year=ref_year,
            allowlisted_url_prefixes=allow_prefixes,
        )
        return run_diff_outcome(d_cfg)

    raise AssertionError(f"Unsupported manifest mode: {mode}")


def _manifest_cases() -> list[dict[str, Any]]:
    cases = _load_manifest()["cases"]
    assert isinstance(cases, list)
    return cases


@pytest.mark.parametrize("case", _manifest_cases(), ids=lambda c: str(c["id"]))
def test_corpus_manifest_case(case: dict[str, Any]) -> None:
    outcome = _execute_manifest_case(case)
    report = outcome.report

    expected_verdict = Verdict(case["expected_verdict"])
    expected_exit = int(case["expected_exit_code"])

    assert report.verdict == expected_verdict, (
        f"Case {case['id']} expected {expected_verdict.value}, got {report.verdict.value} "
        f"(findings={[f.rule_id.value for f in report.findings]}, "
        f"reasons={[r.value for r in report.coverage.unhandled_reasons]}, "
        f"errors={[e.error_code.value for e in report.errors]})"
    )
    assert int(report.exit_code) == expected_exit

    if expected_verdict == Verdict.PASS:
        blocking = [f for f in report.findings if not f.advisory]
        assert blocking == []

    if "expected_blocking_rules" in case:
        observed_rules = {f.rule_id.value for f in report.findings if not f.advisory}
        for req_rule in case["expected_blocking_rules"]:
            assert req_rule in observed_rules, (
                f"Case {case['id']} missing expected rule {req_rule}; got {sorted(observed_rules)}"
            )

    if "expected_reasons" in case:
        observed_reasons = {r.value for r in report.coverage.unhandled_reasons}
        for req_reason in case["expected_reasons"]:
            assert req_reason in observed_reasons

    if "expected_error_codes" in case:
        observed_errs = {e.error_code.value for e in report.errors}
        for req_err in case["expected_error_codes"]:
            assert req_err in observed_errs


def test_cat02_all_17_hipaa_zip3_prefixes_and_permitted_controls(tmp_path: Path) -> None:
    restricted_17 = (
        "036",
        "059",
        "063",
        "102",
        "203",
        "556",
        "692",
        "790",
        "821",
        "823",
        "830",
        "831",
        "878",
        "879",
        "884",
        "890",
        "893",
    )
    for zip3 in restricted_17:
        p = tmp_path / f"pat_{zip3}.json"
        p.write_text(
            json.dumps(
                {
                    "resourceType": "Patient",
                    "id": f"p-{zip3}",
                    "birthDate": "1985",
                    "address": [{"state": "US", "postalCode": zip3}],
                }
            ),
            encoding="utf-8",
        )
        res = run_check_outcome(CheckConfig(output_path=p, reference_year=2025))
        assert res.report.verdict == Verdict.FAIL, f"Restricted ZIP3 {zip3} must FAIL"
        assert any(f.rule_id.value == "HIPAA-ZIP-001" for f in res.report.findings)

    for ok_zip in ("021", "000"):
        p_ok = tmp_path / f"pat_ok_{ok_zip}.json"
        p_ok.write_text(
            json.dumps(
                {
                    "resourceType": "Patient",
                    "id": f"p-{ok_zip}",
                    "birthDate": "1985",
                    "address": [{"state": "MA", "postalCode": ok_zip}],
                }
            ),
            encoding="utf-8",
        )
        res_ok = run_check_outcome(CheckConfig(output_path=p_ok, reference_year=2025))
        assert res_ok.report.verdict == Verdict.PASS


def test_cat03_ma3u_776_bundle_counts_all_31_reference_displays() -> None:
    outcome = run_check_outcome(
        CheckConfig(
            output_path=CORPUS_ROOT / "cat03_ma3u_776_style_bundle.json",
            reference_year=2025,
        )
    )
    assert outcome.report.verdict == Verdict.FAIL
    ref_findings = [f for f in outcome.report.findings if f.rule_id.value == "FHIR-REF-001"]
    assert len(ref_findings) == 31


def test_cat09_oversized_text_attachment_never_passes(tmp_path: Path) -> None:
    oversized_text = b"A" * (1024 * 1024 + 128)
    b64 = base64.b64encode(oversized_text).decode("ascii")
    doc_path = tmp_path / "oversized_b64.json"
    doc_path.write_text(
        json.dumps(
            {
                "resourceType": "DocumentReference",
                "id": "doc-oversized-09c",
                "status": "current",
                "content": [{"attachment": {"contentType": "text/plain", "data": b64}}],
            }
        ),
        encoding="utf-8",
    )
    outcome = run_check_outcome(CheckConfig(output_path=doc_path, reference_year=2025))
    assert outcome.report.verdict != Verdict.PASS
    assert outcome.report.verdict in (Verdict.INCONCLUSIVE, Verdict.ERROR)
    assert CoverageReason.OVERSIZED_ATTACHMENT in outcome.report.coverage.unhandled_reasons


def test_cat10_empty_directory_is_inconclusive(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_corpus"
    empty_dir.mkdir()
    outcome = run_check_outcome(CheckConfig(output_path=empty_dir, reference_year=2025))
    assert outcome.report.verdict == Verdict.INCONCLUSIVE
    assert int(outcome.report.exit_code) == 2
    assert CoverageReason.EMPTY_INPUT in outcome.report.coverage.unhandled_reasons


def test_cat10_directory_with_real_ntfs_junction_is_inconclusive_never_pass(
    tmp_path: Path,
    harness_run_cmd: Any,
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test requires win32")

    in_dir = tmp_path / "in_dir"
    outside = tmp_path / "outside"
    in_dir.mkdir()
    outside.mkdir()
    (in_dir / "clean.json").write_text(
        '{"resourceType":"Patient","id":"p1","birthDate":"1985"}',
        encoding="utf-8",
    )
    (outside / "hidden.json").write_text(
        '{"resourceType":"Patient","id":"p2","name":[{"family":"Leaked"}]}',
        encoding="utf-8",
    )
    junc = in_dir / "junc"
    res = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(junc), str(outside)])
    assert res.returncode == 0, f"mklink /J failed: {res.stderr}"

    outcome = run_check_outcome(CheckConfig(output_path=in_dir, reference_year=2025))
    assert outcome.report.verdict != Verdict.PASS
    assert CoverageReason.SKIPPED_JUNCTION in outcome.report.coverage.unhandled_reasons
    assert outcome.report.verdict == Verdict.INCONCLUSIVE


def test_cli_out_refuses_writing_through_rejected_ntfs_junction(
    tmp_path: Path,
    harness_run_cmd: Any,
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test requires win32")

    in_dir = tmp_path / "in_dir"
    other_dir = tmp_path / "other"
    in_dir.mkdir()
    other_dir.mkdir()
    clean_file = in_dir / "clean.json"
    clean_file.write_text('{"resourceType":"Patient","id":"p1","birthDate":"1985"}', "utf-8")

    junc_out = tmp_path / "junc_out"
    res = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(junc_out), str(other_dir)])
    assert res.returncode == 0, f"mklink /J failed: {res.stderr}"

    target_report = junc_out / "report.json"
    code = cli_main(
        ["check", str(clean_file), "--reference-year", "2025", "--out", str(target_report)]
    )
    assert code == 3
    assert not (other_dir / "report.json").exists()


def test_cat12_external_canonical_allow_unsupported_passes() -> None:
    outcome = run_check_outcome(
        CheckConfig(
            output_path=CORPUS_ROOT / "cat12c_external_canonical.json",
            ref_policy="strict_internal",
            allowlisted_url_prefixes=("https://canonical.example.org/",),
            allow_unsupported=(CoverageReason.EXTERNAL_UNVERIFIABLE,),
            reference_year=2025,
        )
    )
    assert outcome.report.verdict == Verdict.PASS
    assert (
        ExplicitExclusion.OUT_OF_SCOPE_RESOURCE_TYPE
        in outcome.report.coverage.explicit_exclusions
    )


def test_cat13_temporal_diff_leap_year_tz_age89_and_meta_last_updated() -> None:
    limits = ResourceLimits()
    src_obj = parse_json_bytes(
        (CORPUS_ROOT / "cat13b_src.json").read_bytes(), limits, file_alias="input_001"
    )
    out_obj = parse_json_bytes(
        (CORPUS_ROOT / "cat13b_out_uniform.json").read_bytes(), limits, file_alias="input_002"
    )
    man_obj = parse_json_bytes(
        (CORPUS_ROOT / "cat13b_manifest.json").read_bytes(), limits, file_alias="input_003"
    )
    assert isinstance(src_obj, dict)
    assert isinstance(out_obj, dict)
    manifest = parse_correspondence_manifest(man_obj, limits, file_alias="input_003")

    res = check_temporal_diff(
        [IndexedResource(src_obj, "input_001")],
        [IndexedResource(out_obj, "input_002")],
        limits,
        temporal_policy="uniform_shift",
        correspondence_mode="manifest",
        manifest=manifest,
        shift_bounds=(-30, 30),
        reference_year=2025,
    )
    assert res.findings == ()
    assert res.coverage_reasons == ()
    assert ExplicitExclusion.AGE_OVER_89_TOP_CODED in res.explicit_exclusions
    assert ExplicitExclusion.META_LAST_UPDATED_EXCLUDED in res.explicit_exclusions


def test_cat14_sentinel_zero_leak_core_channels(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sentinel_dir = CORPUS_ROOT / "cat14_sentinel"
    channels: list[str] = []

    for fmt in ("json", "sarif", "md"):
        code = cli_main(["check", str(sentinel_dir), "--format", fmt])
        assert code == 3
        cap = capsys.readouterr()
        channels.extend([cap.out, cap.err])

    single_file = sentinel_dir / f"Jane_{SENTINEL}.json"
    outcome = run_check_outcome(CheckConfig(output_path=single_file, reference_year=2025))
    assert outcome.report.verdict == Verdict.FAIL
    channels.extend(
        [
            export_json(outcome.report, ResourceLimits(), metadata=outcome.metadata),
            export_sarif(outcome.report, ResourceLimits(), metadata=outcome.metadata),
            export_markdown(outcome.report, ResourceLimits(), metadata=outcome.metadata),
        ]
    )

    for bad_args in (
        ["check", str(single_file), "--profile", SENTINEL],
        ["check", str(single_file), "--format", SENTINEL],
        [
            "diff",
            "--source",
            str(single_file),
            "--output",
            str(single_file),
            "--shift-bounds",
            SENTINEL,
        ],
    ):
        err_code = cli_main(bad_args)
        assert err_code == 3
        cap = capsys.readouterr()
        channels.extend([cap.out, cap.err])

    rep_out = tmp_path / "cat14_out.json"
    cli_main(["check", str(single_file), "--format", "json", "--out", str(rep_out)])
    cap_file = capsys.readouterr()
    channels.extend([rep_out.read_text(encoding="utf-8"), cap_file.out, cap_file.err])

    log_lines: list[str] = []
    logger = SafeLogger(sink=log_lines.append)
    logger.emit(LogEvent.AUDIT_FAILED, file_alias="input_001")
    channels.extend(log_lines)

    sanitized_err = sanitize_exception(ValueError(f"raw leak {SENTINEL}"), file_alias="input_001")
    channels.append(sanitized_err.render_message())

    combined = "\n".join(channels)
    assert SENTINEL not in combined


def test_cat14_custom_toml_profile_cannot_smuggle_sentinel_into_reports(
    capsys: pytest.CaptureFixture[str],
) -> None:
    custom_toml = CORPUS_ROOT / "cat14_custom_profile.toml"
    target = CORPUS_ROOT / "cat02c_patient_name.json"

    channels: list[str] = []
    for fmt in ("json", "sarif", "md"):
        code = cli_main(["check", str(target), "--profile", str(custom_toml), "--format", fmt])
        assert code == 1
        cap = capsys.readouterr()
        channels.extend([cap.out, cap.err])

    outcome = run_check_outcome(
        CheckConfig(output_path=target, profile=str(custom_toml), reference_year=2025)
    )
    channels.extend(
        [
            export_json(outcome.report, ResourceLimits(), metadata=outcome.metadata),
            export_sarif(outcome.report, ResourceLimits(), metadata=outcome.metadata),
            export_markdown(outcome.report, ResourceLimits(), metadata=outcome.metadata),
        ]
    )

    combined = "\n".join(channels)
    assert SENTINEL not in combined


def test_sarif_210_structural_compliance_all_four_verdicts() -> None:
    samples = [
        (
            Verdict.PASS,
            CheckConfig(output_path=CORPUS_ROOT / "cat01_clean_minimal.json", reference_year=2025),
        ),
        (
            Verdict.FAIL,
            CheckConfig(output_path=CORPUS_ROOT / "cat02c_patient_name.json", reference_year=2025),
        ),
        (
            Verdict.INCONCLUSIVE,
            CheckConfig(
                output_path=CORPUS_ROOT / "cat09a_pdf_attachment.json",
                reference_year=2025,
            ),
        ),
        (
            Verdict.ERROR,
            CheckConfig(output_path=CORPUS_ROOT / "cat08a_truncated.json", reference_year=2025),
        ),
    ]
    for expected_v, cfg in samples:
        outcome = run_check_outcome(cfg)
        assert outcome.report.verdict == expected_v
        sarif_raw = export_sarif(outcome.report, ResourceLimits(), metadata=outcome.metadata)
        sarif = json.loads(sarif_raw)

        assert sarif["version"] == SARIF_VERSION == "2.1.0"
        assert sarif["$schema"] == SARIF_SCHEMA_URI
        run0 = sarif["runs"][0]
        driver_rules = run0["tool"]["driver"]["rules"]
        defined_rule_ids = {r["id"] for r in driver_rules}
        inv = run0["invocations"][0]
        assert inv["properties"]["verdict"] == expected_v.value
        assert inv["executionSuccessful"] is (expected_v != Verdict.ERROR)

        for result in run0["results"]:
            assert result["ruleId"] in defined_rule_ids
            assert result["message"]["text"]
            assert "deidAuditLocationV1" in result["partialFingerprints"]
            phys = result["locations"][0]["physicalLocation"]
            assert phys["artifactLocation"]["uri"].startswith("input_")
            assert "snippet" not in phys.get("region", {})


def test_3x_determinism_check_and_diff() -> None:
    check_cfg = CheckConfig(
        output_path=CORPUS_ROOT / "cat03_ma3u_776_style_bundle.json",
        reference_year=2025,
    )
    diff_cfg = DiffConfig(
        source_path=CORPUS_ROOT / "cat05_source_unicode.json",
        output_path=CORPUS_ROOT / "cat05_output_unicode.json",
        reference_year=2025,
    )
    for label, fn, cfg in (
        ("check", run_check_outcome, check_cfg),
        ("diff", run_diff_outcome, diff_cfg),
    ):
        json_runs: list[str] = []
        sarif_runs: list[str] = []
        for _ in range(3):
            out = fn(cfg)  # type: ignore[arg-type]
            json_runs.append(export_json(out.report, ResourceLimits(), metadata=out.metadata))
            sarif_runs.append(export_sarif(out.report, ResourceLimits(), metadata=out.metadata))
        assert json_runs[0] == json_runs[1] == json_runs[2], f"{label} JSON not deterministic"
        assert sarif_runs[0] == sarif_runs[1] == sarif_runs[2], f"{label} SARIF not deterministic"


def test_section21_corpus_metrics_summary() -> None:
    cases = _manifest_cases()
    clean_total = 0
    clean_fp = 0
    leak_total = 0
    leak_tp = 0
    inc_total = 0
    inc_ok = 0
    err_total = 0
    err_ok = 0

    for case in cases:
        kind = case["case_kind"]
        outcome = _execute_manifest_case(case)
        verdict = outcome.report.verdict
        if kind in ("clean_pass", "terminology_clean"):
            clean_total += 1
            if verdict == Verdict.FAIL:
                clean_fp += 1
        elif kind in ("leak_fail", "terminology_fail"):
            leak_total += 1
            if verdict == Verdict.FAIL:
                leak_tp += 1
        elif kind == "inconclusive":
            inc_total += 1
            if verdict == Verdict.INCONCLUSIVE:
                inc_ok += 1
        elif kind == "malformed_error":
            err_total += 1
            if verdict == Verdict.ERROR:
                err_ok += 1

    assert clean_fp == 0, f"False positives on clean/terminology cases: {clean_fp}/{clean_total}"
    assert err_ok == err_total, f"Malformed error mismatches: {err_ok}/{err_total}"
    assert inc_ok == inc_total, f"Inconclusive mismatches: {inc_ok}/{inc_total}"
    assert leak_tp == leak_total, (
        f"Supported synthetic leak recall < 100%: {leak_tp}/{leak_total}"
    )
