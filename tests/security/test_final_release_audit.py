"""Final independent release-admission verification and edge-case audit tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from deid_audit.api import CheckConfig, DiffConfig, run_check_outcome, run_diff_outcome
from deid_audit.cli import main as cli_main
from deid_audit.exporters import ExportMetadata, export_json, export_markdown, export_sarif
from deid_audit.limits import ResourceLimits
from deid_audit.policy import (
    CUSTOM_PROFILE_ID,
    CUSTOM_PROFILE_VERSION,
    CUSTOM_RULE_LIMITATIONS,
    CUSTOM_RULE_RATIONALE,
    CUSTOM_RULE_SOURCE,
    PolicyProfile,
    PolicyRule,
    RuleScope,
    parse_profile_toml,
)
from deid_audit.sanitizer import (
    ASSURANCE_DISCLAIMER,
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
    Verdict,
    evaluate_verdict,
)

SENTINEL = "FINAL_AUDIT_SENTINEL_Q8M3"


def _sample_report() -> AuditReport:
    finding = Finding(
        rule_id=RuleId.HIPAA_NAME_001,
        category=FindingCategory.NAME,
        severity=Severity.HIGH,
        file_alias="input_001",
        path=StructuralPath((ElementSegment("Patient"), ElementSegment("name"))),
        line_number=1,
    )
    cov = CoverageLedger(resources_scanned=1, applicable_rules_evaluated=1)
    sig = AuditSignals(
        execution_errors=False,
        confirmed_violations=True,
        incomplete_coverage=False,
        scope_intentionally_limited=False,
    )
    dec = evaluate_verdict(sig, cov)
    return AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=cov,
        findings=(finding,),
    )


@pytest.mark.security
def test_streaming_ndjson_cross_file_resolution_and_duplicate_id(tmp_path: Path) -> None:
    # Alphabetically first file references Patient/p1 defined in second file.
    clean_dir = tmp_path / "cross_clean"
    clean_dir.mkdir()
    (clean_dir / "a_observations.ndjson").write_text(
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
    (clean_dir / "z_patients.ndjson").write_text(
        json.dumps({"resourceType": "Patient", "id": "p1", "birthDate": "1985"}) + "\n",
        encoding="utf-8",
    )
    ok = run_check_outcome(
        CheckConfig(output_path=clean_dir, ref_policy="strict_internal", reference_year=2025)
    )
    assert ok.report.verdict == Verdict.PASS
    assert ok.report.coverage.resources_scanned == 2

    # Cross-file duplicate (Patient, p1) must emit REF_DUP_ID_001.
    dup_dir = tmp_path / "cross_dup"
    dup_dir.mkdir()
    (dup_dir / "a_pat.ndjson").write_text(
        json.dumps({"resourceType": "Patient", "id": "p1", "birthDate": "1985"}) + "\n",
        encoding="utf-8",
    )
    (dup_dir / "b_pat.ndjson").write_text(
        json.dumps({"resourceType": "Patient", "id": "p1", "birthDate": "1986"}) + "\n",
        encoding="utf-8",
    )
    dup = run_check_outcome(
        CheckConfig(output_path=dup_dir, ref_policy="strict_internal", reference_year=2025)
    )
    assert dup.report.verdict == Verdict.FAIL
    assert any(f.rule_id == RuleId.REF_DUP_ID_001 for f in dup.report.findings)


@pytest.mark.security
def test_streaming_ndjson_ref_index_caps_enforced(tmp_path: Path) -> None:
    # 1) max_unique_resource_ids breach
    uniq_file = tmp_path / "uniq.ndjson"
    uniq_file.write_text(
        "\n".join(
            json.dumps({"resourceType": "Patient", "id": f"p{i}", "birthDate": "1985"})
            for i in range(4)
        )
        + "\n",
        encoding="utf-8",
    )
    res_uniq = run_check_outcome(
        CheckConfig(
            output_path=uniq_file,
            ref_policy="strict_internal",
            reference_year=2025,
            limits=ResourceLimits(max_unique_resource_ids=2),
        )
    )
    assert res_uniq.report.verdict == Verdict.ERROR
    uniq_errs = [e for e in res_uniq.report.errors if e.error_code == ErrorCode.ERR_REF_INDEX_LIMIT]
    assert len(uniq_errs) == 1
    assert CoverageReason.RESOURCE_LIMIT_REACHED in res_uniq.report.coverage.unhandled_reasons

    # 2) max_duplicate_resource_ids breach
    dup_file = tmp_path / "dup.ndjson"
    dup_file.write_text(
        "\n".join(
            json.dumps({"resourceType": "Patient", "id": "same-id", "birthDate": "1985"})
            for _ in range(4)
        )
        + "\n",
        encoding="utf-8",
    )
    res_dup = run_check_outcome(
        CheckConfig(
            output_path=dup_file,
            ref_policy="strict_internal",
            reference_year=2025,
            limits=ResourceLimits(max_duplicate_resource_ids=1),
        )
    )
    assert res_dup.report.verdict == Verdict.ERROR
    dup_errs = [e for e in res_dup.report.errors if e.error_code == ErrorCode.ERR_REF_INDEX_LIMIT]
    assert len(dup_errs) == 1

    # 3) max_ref_index_entries breach across Bundle fullUrl + resource id
    idx_file = tmp_path / "bundle_idx.ndjson"
    idx_file.write_text(
        json.dumps(
            {
                "resourceType": "Bundle",
                "type": "collection",
                "entry": [
                    {
                        "fullUrl": "urn:uuid:11111111-1111-4111-8111-111111111111",
                        "resource": {"resourceType": "Patient", "id": "p1", "birthDate": "1985"},
                    },
                    {
                        "fullUrl": "urn:uuid:22222222-2222-4222-8222-222222222222",
                        "resource": {"resourceType": "Patient", "id": "p2", "birthDate": "1985"},
                    },
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    res_idx = run_check_outcome(
        CheckConfig(
            output_path=idx_file,
            ref_policy="strict_internal",
            reference_year=2025,
            limits=ResourceLimits(max_ref_index_entries=2),
        )
    )
    assert res_idx.report.verdict == Verdict.ERROR
    idx_errs = [e for e in res_idx.report.errors if e.error_code == ErrorCode.ERR_REF_INDEX_LIMIT]
    assert len(idx_errs) == 1


@pytest.mark.security
def test_direct_export_metadata_is_builtin_false_redacts_spoofed_profile_id() -> None:
    untrusted_builtin_rule = PolicyRule(
        rule_id=RuleId.HIPAA_NAME_001,
        declared_slug="HIPAA-NAME-001",
        source=f"Source {SENTINEL}",
        source_version=f"Ver {SENTINEL}",
        scope=RuleScope(("4.0.1",), ("Patient",), ("HumanName",), ("Patient.name",)),
        rationale=f"Rat {SENTINEL}",
        expected_behavior=f"Exp {SENTINEL}",
        exceptions_and_limitations=f"Lim {SENTINEL}",
        positive_fixtures=(f"pos/{SENTINEL}",),
        negative_fixtures=(f"neg/{SENTINEL}",),
        verification_status="verified",
        category=FindingCategory.NAME,
        severity=Severity.HIGH,
        rule_kind="custom",
    )
    spoofed_profile = PolicyProfile(
        schema_version="1.0",
        profile_id="hipaa-safe-harbor-tech-subset-r4",
        profile_version=f"9.9-{SENTINEL}",
        fhir_version="4.0.1",
        title=f"Title {SENTINEL}",
        assurance_notice=f"Notice {SENTINEL}",
        rules=(untrusted_builtin_rule,),
        is_builtin=False,
    )
    assert spoofed_profile.is_trusted_builtin() is False
    meta = ExportMetadata(profile=spoofed_profile, mode="check")
    report = _sample_report()

    j_out = export_json(report, ResourceLimits(), metadata=meta)
    s_out = export_sarif(report, ResourceLimits(), metadata=meta)
    m_out = export_markdown(report, ResourceLimits(), metadata=meta)

    for text in (j_out, s_out, m_out):
        assert SENTINEL not in text
    j_doc = json.loads(j_out)
    assert j_doc["profile"]["profile_id"] == CUSTOM_PROFILE_ID
    assert j_doc["profile"]["profile_version"] == CUSTOM_PROFILE_VERSION
    assert j_doc["profile"]["assurance_notice"] == ASSURANCE_DISCLAIMER
    s_doc = json.loads(s_out)
    sarif_rule = s_doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert CUSTOM_RULE_SOURCE in sarif_rule["help"]["text"]
    assert CUSTOM_RULE_LIMITATIONS in sarif_rule["help"]["text"]


@pytest.mark.security
def test_explain_custom_toml_spoofing_builtin_profile_and_rule_id_redacted(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    custom_toml = tmp_path / "spoofed_builtin.toml"
    custom_toml.write_text(
        f"""
schema_version = "1.0"
profile_id = "hipaa-safe-harbor-tech-subset-r4"
profile_version = "9.9-{SENTINEL}"
fhir_version = "4.0.1"
title = "Title {SENTINEL}"
assurance_notice = "Notice {SENTINEL}"

[[rules]]
rule_id = "HIPAA-NAME-001"
source = "Source {SENTINEL}"
source_version = "Ver {SENTINEL}"
scope_fhir_versions = ["4.0.1"]
scope_resource_types = ["Patient"]
scope_datatypes = ["HumanName"]
scope_element_paths = ["Patient.name"]
rationale = "Rat {SENTINEL}"
expected_behavior = "Exp {SENTINEL}"
exceptions_and_limitations = "Lim {SENTINEL}"
positive_fixtures = ["pos_{SENTINEL}"]
negative_fixtures = ["neg_{SENTINEL}"]
verification_status = "experimental"
category = "NAME"
severity = "HIGH"
rule_kind = "custom"
""",
        encoding="utf-8",
    )
    parsed = parse_profile_toml(custom_toml.read_text(encoding="utf-8"))
    assert parsed.is_builtin is False
    assert parsed.is_trusted_builtin() is False

    code_list = cli_main(["explain", "--profile", str(custom_toml)])
    assert code_list == 0
    list_out = capsys.readouterr().out
    assert SENTINEL not in list_out
    list_doc = json.loads(list_out)
    assert list_doc["profile_id"] == CUSTOM_PROFILE_ID
    assert list_doc["profile_version"] == CUSTOM_PROFILE_VERSION
    assert list_doc["assurance_notice"] == ASSURANCE_DISCLAIMER
    assert list_doc["rules"][0]["source"] == CUSTOM_RULE_SOURCE

    code_rule = cli_main(["explain", "HIPAA-NAME-001", "--profile", str(custom_toml)])
    assert code_rule == 0
    rule_out = capsys.readouterr().out
    assert SENTINEL not in rule_out
    rule_doc = json.loads(rule_out)
    assert rule_doc["rationale"] == CUSTOM_RULE_RATIONALE
    assert rule_doc["source"] == CUSTOM_RULE_SOURCE


@pytest.mark.security
def test_exact_max_findings_boundary_not_falsely_errored(tmp_path: Path) -> None:
    """1 finding with ResourceLimits(max_findings=1) must return FAIL (1), not ERROR (3)."""
    src_file = tmp_path / "source.json"
    out_file = tmp_path / "output.json"
    clean_payload = {"resourceType": "Patient", "id": "p1", "birthDate": "1985"}
    violating_payload = {
        "resourceType": "Patient",
        "id": "p1",
        "name": [{"family": "Synthetic"}],
        "birthDate": "1985",
    }
    src_file.write_text(json.dumps(clean_payload), encoding="utf-8")
    out_file.write_text(json.dumps(violating_payload), encoding="utf-8")

    tight_limits = ResourceLimits(max_findings=1)
    chk = run_check_outcome(
        CheckConfig(
            output_path=out_file,
            ref_policy="off",
            temporal_policy="none",
            reference_year=2025,
            limits=tight_limits,
        )
    )
    assert len(chk.report.findings) == 1
    assert chk.report.errors == ()
    assert chk.report.verdict == Verdict.FAIL

    diff = run_diff_outcome(
        DiffConfig(
            source_path=src_file,
            output_path=out_file,
            ref_policy="off",
            temporal_policy="none",
            reference_year=2025,
            limits=tight_limits,
        )
    )
    assert len(diff.report.findings) == 1
    assert diff.report.errors == ()
    assert diff.report.verdict == Verdict.FAIL
