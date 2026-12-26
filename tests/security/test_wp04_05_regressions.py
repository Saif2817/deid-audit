"""WP-04 & WP-05 targeted regression tests for audit fixes and hardening."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from deid_audit.api import CheckConfig, run_check_outcome
from deid_audit.cli import main as cli_main
from deid_audit.exporters import ExportMetadata, export_json, export_markdown, export_sarif
from deid_audit.limits import ResourceLimits
from deid_audit.policy import (
    CUSTOM_PROFILE_ID,
    CUSTOM_PROFILE_VERSION,
    CUSTOM_RULE_SOURCE,
    PolicyProfile,
    PolicyRule,
    RuleScope,
    parse_profile_toml,
)
from deid_audit.sanitizer import (
    AuditException,
    AuditReport,
    ElementSegment,
    ErrorCode,
    Finding,
    FindingCategory,
    RuleId,
    Severity,
    StructuralPath,
)
from deid_audit.verdict import (
    AuditSignals,
    CoverageLedger,
    CoverageReason,
    ExitCode,
    Verdict,
    evaluate_verdict,
)

SENTINEL = "SENTINEL_WP04_LEAK_9X2"


def _make_sample_report(num_findings: int = 1) -> AuditReport:
    findings = tuple(
        Finding(
            rule_id=RuleId.FHIR_REF_001,
            category=FindingCategory.REFERENCE,
            severity=Severity.HIGH,
            file_alias="input_001",
            path=StructuralPath((ElementSegment("Observation"), ElementSegment("display"))),
            line_number=i + 1,
        )
        for i in range(num_findings)
    )
    cov = CoverageLedger(resources_scanned=1, applicable_rules_evaluated=1)
    sig = AuditSignals(
        execution_errors=False,
        confirmed_violations=num_findings > 0,
        incomplete_coverage=False,
        scope_intentionally_limited=False,
    )
    dec = evaluate_verdict(sig, cov)
    return AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=cov,
        findings=findings,
    )


@pytest.mark.security
def test_single_file_sibling_out_allowed_but_same_file_and_parent_rejected(
    tmp_path: Path,
) -> None:
    src_file = tmp_path / "patient.json"
    src_file.write_text('{"resourceType":"Patient","id":"p1","birthDate":"1985"}', encoding="utf-8")

    # Sibling file in the same directory MUST succeed.
    sibling_out = tmp_path / "report.json"
    code = cli_main(["check", str(src_file), "--reference-year", "2025", "--out", str(sibling_out)])
    assert code == int(ExitCode.PASS)
    assert sibling_out.exists()
    data = json.loads(sibling_out.read_text(encoding="utf-8"))
    assert data["verdict"] == "PASS"

    # Writing to the exact same input file MUST fail with exit 3.
    before = src_file.read_text(encoding="utf-8")
    code_same = cli_main(
        ["check", str(src_file), "--reference-year", "2025", "--out", str(src_file)]
    )
    assert code_same == int(ExitCode.ERROR)
    assert src_file.read_text(encoding="utf-8") == before

    # Writing to the parent directory itself MUST fail with exit 3.
    code_dir = cli_main(
        ["check", str(src_file), "--reference-year", "2025", "--out", str(tmp_path)]
    )
    assert code_dir == int(ExitCode.ERROR)


@pytest.mark.security
def test_demo_out_rejects_ntfs_junction(
    tmp_path: Path,
    harness_run_cmd: Any,
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test requires win32")

    real_dir = tmp_path / "real_out"
    real_dir.mkdir()
    junc_dir = tmp_path / "junc_out"
    res = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)])
    assert res.returncode == 0, f"mklink /J failed: {res.stderr}"

    report_path = junc_dir / "demo_report.json"
    code = cli_main(["demo", "--format", "json", "--out", str(report_path)])
    assert code == int(ExitCode.ERROR)
    assert not (real_dir / "demo_report.json").exists()


@pytest.mark.security
def test_input_root_ntfs_junction_still_returns_error(
    tmp_path: Path,
    harness_run_cmd: Any,
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test requires win32")

    real_in = tmp_path / "real_in"
    real_in.mkdir()
    (real_in / "clean.json").write_text(
        '{"resourceType":"Patient","id":"p1","birthDate":"1985"}', encoding="utf-8"
    )
    junc_in = tmp_path / "junc_in"
    res = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(junc_in), str(real_in)])
    assert res.returncode == 0, f"mklink /J failed: {res.stderr}"

    outcome = run_check_outcome(CheckConfig(output_path=junc_in, reference_year=2025))
    assert outcome.report.verdict == Verdict.ERROR
    assert int(outcome.report.exit_code) == 3


@pytest.mark.security
def test_direct_untrusted_export_metadata_and_explain_redact_custom_strings(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    untrusted_rule = PolicyRule(
        rule_id=RuleId.CUSTOM_POLICY_RULE,
        declared_slug="CUSTOM-POLICY-RULE",
        source=f"src {SENTINEL}",
        source_version=f"ver {SENTINEL}",
        scope=RuleScope(("4.0.1",), ("Patient",), ("HumanName",), ("Patient.name",)),
        rationale=f"rat {SENTINEL}",
        expected_behavior=f"exp {SENTINEL}",
        exceptions_and_limitations=f"lim {SENTINEL}",
        positive_fixtures=(f"pos/{SENTINEL}",),
        negative_fixtures=(f"neg/{SENTINEL}",),
        verification_status="experimental",
        category=FindingCategory.NAME,
        severity=Severity.HIGH,
        rule_kind="custom",
    )
    # Even if a caller attempts to forge is_builtin=True with a non-builtin profile_id,
    # exporters MUST redact all untrusted metadata strings.
    forged_profile = PolicyProfile(
        schema_version="1.0",
        profile_id=f"prof_{SENTINEL}",
        profile_version=f"1.0-{SENTINEL}",
        fhir_version="4.0.1",
        title=f"Title {SENTINEL}",
        assurance_notice=f"Notice {SENTINEL}",
        rules=(untrusted_rule,),
        is_builtin=True,
    )
    report = _make_sample_report(1)
    meta = ExportMetadata(profile=forged_profile, mode="check")
    j_out = export_json(report, ResourceLimits(), metadata=meta)
    s_out = export_sarif(report, ResourceLimits(), metadata=meta)
    m_out = export_markdown(report, ResourceLimits(), metadata=meta)
    assert SENTINEL not in j_out
    assert SENTINEL not in s_out
    assert SENTINEL not in m_out
    assert CUSTOM_PROFILE_ID in j_out
    assert CUSTOM_PROFILE_VERSION in m_out

    # Also verify CLI explain redacts custom TOML profile metadata.
    custom_toml = tmp_path / "custom.toml"
    custom_toml.write_text(
        f"""
schema_version = "1.0"
profile_id = "prof_{SENTINEL}"
profile_version = "1.0-{SENTINEL}"
fhir_version = "4.0.1"
title = "Title {SENTINEL}"
assurance_notice = "Notice {SENTINEL}"

[[rules]]
rule_id = "RULE_CUSTOM_CHECK"
source = "Source {SENTINEL}"
source_version = "1.0-{SENTINEL}"
scope_fhir_versions = ["4.0.1"]
scope_resource_types = ["Patient"]
scope_datatypes = ["HumanName"]
scope_element_paths = ["Patient.name"]
rationale = "Rationale {SENTINEL}"
expected_behavior = "Expected {SENTINEL}"
exceptions_and_limitations = "Limits {SENTINEL}"
positive_fixtures = ["pos_{SENTINEL}"]
negative_fixtures = ["neg_{SENTINEL}"]
verification_status = "experimental"
category = "NAME"
severity = "HIGH"
rule_kind = "custom"
disallowed_element = "name"
""",
        encoding="utf-8",
    )
    parsed = parse_profile_toml(custom_toml.read_text(encoding="utf-8"))
    assert parsed.is_builtin is False
    assert parsed.is_trusted_builtin() is False

    code_list = cli_main(["explain", "--profile", str(custom_toml)])
    assert code_list == 0
    cap_list = capsys.readouterr()
    assert SENTINEL not in cap_list.out
    assert CUSTOM_RULE_SOURCE in cap_list.out

    code_rule = cli_main(["explain", "CUSTOM-POLICY-RULE", "--profile", str(custom_toml)])
    assert code_rule == 0
    cap_rule = capsys.readouterr()
    assert SENTINEL not in cap_rule.out
    assert CUSTOM_RULE_SOURCE in cap_rule.out


@pytest.mark.security
def test_single_total_nodes_limit_error_no_duplicate_flood(tmp_path: Path) -> None:
    ndjson_file = tmp_path / "many.ndjson"
    lines = [
        json.dumps(
            {
                "resourceType": "Observation",
                "id": f"obs-{i}",
                "status": "final",
                "code": {"coding": [{"system": "http://loinc.org", "code": "29463-7"}]},
                "effectiveDateTime": "2024",
            },
            separators=(",", ":"),
        )
        for i in range(50)
    ]
    ndjson_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tight_limits = ResourceLimits(max_total_nodes=40)
    outcome = run_check_outcome(
        CheckConfig(
            output_path=ndjson_file,
            ref_policy="off",
            reference_year=2025,
            limits=tight_limits,
        )
    )
    assert outcome.report.verdict == Verdict.ERROR
    node_errs = [
        e for e in outcome.report.errors if e.error_code == ErrorCode.ERR_TOTAL_NODES_LIMIT
    ]
    assert len(node_errs) == 1
    assert CoverageReason.RESOURCE_LIMIT_REACHED in outcome.report.coverage.unhandled_reasons


@pytest.mark.security
def test_exporters_enforce_max_report_bytes_and_max_findings() -> None:
    report = _make_sample_report(2)
    tiny_bytes = ResourceLimits(max_report_bytes=64)
    for fn in (export_json, export_sarif, export_markdown):
        with pytest.raises(AuditException) as exc_info:
            fn(report, tiny_bytes)
        assert exc_info.value.error.error_code == ErrorCode.ERR_REPORT_SIZE_LIMIT

    tiny_findings = ResourceLimits(max_findings=1)
    for fn in (export_json, export_sarif, export_markdown):
        with pytest.raises(AuditException) as exc_info:
            fn(report, tiny_findings)
        assert exc_info.value.error.error_code == ErrorCode.ERR_FINDING_LIMIT


@pytest.mark.security
def test_coding_display_no_false_positive_with_stripped_ref_fix(tmp_path: Path) -> None:
    obs_path = tmp_path / "obs_coding.json"
    obs_path.write_text(
        json.dumps(
            {
                "resourceType": "Condition",
                "id": "cond-1",
                "code": {
                    "coding": [
                        {
                            "system": "http://snomed.info/sct",
                            "code": "49049000",
                            "display": "Parkinson disease",
                        },
                        {
                            "system": "http://snomed.info/sct",
                            "code": "429007001",
                            "display": "May-Thurner syndrome",
                        },
                    ]
                },
                "onsetDateTime": "2024",
            }
        ),
        encoding="utf-8",
    )
    outcome = run_check_outcome(CheckConfig(output_path=obs_path, reference_year=2025))
    assert outcome.report.verdict == Verdict.PASS
    assert outcome.report.findings == ()


@pytest.mark.security
def test_streaming_ndjson_ref_integrity_detects_broken_and_passes_valid(tmp_path: Path) -> None:
    # Valid NDJSON directory
    valid_dir = tmp_path / "valid"
    valid_dir.mkdir()
    (valid_dir / "Patient.ndjson").write_text(
        '{"resourceType":"Patient","id":"p1","birthDate":"1985"}\n', encoding="utf-8"
    )
    (valid_dir / "Observation.ndjson").write_text(
        json.dumps(
            {
                "resourceType": "Observation",
                "id": "o1",
                "status": "final",
                "subject": {"reference": "Patient/p1"},
                "effectiveDateTime": "2024",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    ok_res = run_check_outcome(
        CheckConfig(output_path=valid_dir, ref_policy="strict_internal", reference_year=2025)
    )
    assert ok_res.report.verdict == Verdict.PASS

    # Broken reference NDJSON directory
    broken_dir = tmp_path / "broken"
    broken_dir.mkdir()
    (broken_dir / "Observation.ndjson").write_text(
        json.dumps(
            {
                "resourceType": "Observation",
                "id": "o1",
                "status": "final",
                "subject": {"reference": "Patient/missing-999"},
                "effectiveDateTime": "2024",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    bad_res = run_check_outcome(
        CheckConfig(output_path=broken_dir, ref_policy="strict_internal", reference_year=2025)
    )
    assert bad_res.report.verdict == Verdict.FAIL
    assert any(f.rule_id == RuleId.REF_BROKEN_001 for f in bad_res.report.findings)

    # ref_policy="off" skips ref checking and passes
    off_res = run_check_outcome(
        CheckConfig(output_path=broken_dir, ref_policy="off", reference_year=2025)
    )
    assert off_res.report.verdict == Verdict.PASS
