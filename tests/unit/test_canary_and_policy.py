"""Unit tests for WP-02 differential canary engine and declarative TOML policy engine."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from deid_audit.canary import (
    extract_canaries,
    scan_nodes_for_canaries,
    scan_resource_for_canaries,
)
from deid_audit.limits import ResourceLimits
from deid_audit.policy import (
    DEFAULT_RESTRICTED_ZIP3,
    detect_unsupported_fhir_version,
    evaluate_policy_resource,
    load_builtin_profile,
    load_profile,
    parse_profile_toml,
)
from deid_audit.sanitizer import AuditException, ErrorCode, RuleId
from deid_audit.verdict import ConfidenceTier, CoverageReason, FindingClass
from deid_audit.walker import walk_fhir_resource


def _synthetic_source_patient() -> dict[str, object]:
    return {
        "resourceType": "Patient",
        "id": "synth-pat-001",
        "name": [{"family": "Sánford", "given": ["Carolee"]}],
        "identifier": [
            {"system": "http://hl7.org/fhir/sid/us-ssn", "value": "666-77-8888"},
            {"system": "urn:synthetic:mrn", "value": "MRN-99887766"},
        ],
        "telecom": [{"system": "phone", "value": "(555) 234-5678"}],
        "address": [
            {
                "line": ["742 Evergreen Terrace"],
                "city": "Springfield",
                "postalCode": "03601",
            }
        ],
        "birthDate": "1984-07-19",
    }


def test_canary_unicode_diacritic_reversed_name_and_digits() -> None:
    limits = ResourceLimits()
    src = _synthetic_source_patient()
    out = {
        "resourceType": "Observation",
        "id": "obs-out-1",
        "subject": {"reference": "Patient/deid-1", "display": "Sanford, Carolee"},
        "note": [
            {"text": "Call 5552345678 regarding 666 77 8888 or 666-778888."},
            {"text": "DOB recorded as 07/19/1984 in intake."},
        ],
        "extension": [
            {"url": "https://example.invalid/ext", "valueString": "carolee sanford"}
        ],
    }
    findings, scanned = scan_resource_for_canaries([src], out, limits, file_alias="input_001")
    assert scanned == 1
    assert len(findings) >= 4
    classes = {f.finding_class for f in findings}
    assert FindingClass.CONFIRMED_SYNTHETIC_CANARY in classes
    assert FindingClass.CONTEXT_DEPENDENT_IDENTIFIER in classes
    assert all(
        not f.advisory
        for f in findings
        if f.finding_class == FindingClass.CONFIRMED_SYNTHETIC_CANARY
    )
    # Canary values must never appear in rendered messages.
    for f in findings:
        msg = f.render_message()
        assert "Carolee" not in msg
        assert "Sanford" not in msg
        assert "Sánford" not in msg
        assert "666-77-8888" not in msg
        assert "5552345678" not in msg


def test_canary_base64_and_xhtml_survival() -> None:
    limits = ResourceLimits()
    src = _synthetic_source_patient()
    b64 = base64.b64encode(b"Discharge summary for Carolee Sanford, SSN 666-77-8888").decode(
        "ascii"
    )
    out = {
        "resourceType": "DocumentReference",
        "id": "doc-1",
        "text": {
            "status": "generated",
            "div": "<div><p>Patient: <b>Carolee</b>&nbsp;<b>Sanford</b></p></div>",
        },
        "content": [{"attachment": {"contentType": "text/plain", "data": b64}}],
    }
    findings, _ = scan_resource_for_canaries([src], out, limits, file_alias="input_001")
    paths = [f.path.render() for f in findings]
    assert any("text.div" in p for p in paths)
    assert any("attachment.data" in p for p in paths)
    assert all(f.finding_class == FindingClass.CONFIRMED_SYNTHETIC_CANARY for f in findings)


def test_canary_false_positive_control_coding_display() -> None:
    limits = ResourceLimits()
    src_common_names = {
        "resourceType": "Patient",
        "id": "pat-common",
        "name": [{"family": "Park", "given": ["May"]}],
        "identifier": [{"value": "666-12-3456"}],
        "address": [{"city": "Boston"}],
    }
    # Clean clinical terminology MUST NOT trigger blocking FAIL.
    clean_out = {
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
                    "code": "234047000",
                    "display": "May-Thurner syndrome",
                },
            ]
        },
        "note": [{"text": "Referred to Boston clinic for evaluation in May."}],
    }
    findings_clean, _ = scan_resource_for_canaries(
        [src_common_names], clean_out, limits, file_alias="input_001"
    )
    blocking_clean = [f for f in findings_clean if not f.advisory]
    assert blocking_clean == []

    # Actual planted full synthetic name & SSN inside Coding.display MUST be caught!
    planted_out = {
        "resourceType": "Condition",
        "id": "cond-2",
        "code": {
            "coding": [
                {
                    "system": "http://snomed.info/sct",
                    "code": "1234",
                    "display": "May Park custom entry",
                },
                {
                    "system": "http://snomed.info/sct",
                    "code": "5678",
                    "display": "Coded 666-12-3456",
                },
            ]
        },
    }
    findings_planted, _ = scan_resource_for_canaries(
        [src_common_names], planted_out, limits, file_alias="input_001"
    )
    blocking_planted = [f for f in findings_planted if not f.advisory]
    assert len(blocking_planted) == 2
    assert all(f.finding_class == FindingClass.CONFIRMED_SYNTHETIC_CANARY for f in blocking_planted)
    assert all(f.confidence == ConfidenceTier.HIGH for f in blocking_planted)


def test_canary_rare_surname_in_coding_display_is_advisory_only() -> None:
    limits = ResourceLimits()
    src = {
        "resourceType": "Patient",
        "id": "pat-rare",
        "name": [{"family": "Alzheimerton", "given": ["Zephaniah"]}],
    }
    out = {
        "resourceType": "Condition",
        "code": {"coding": [{"system": "http://snomed.info/sct", "display": "Alzheimerton note"}]},
    }
    findings, _ = scan_resource_for_canaries([src], out, limits, file_alias="input_001")
    assert len(findings) == 1
    assert findings[0].finding_class == FindingClass.AMBIGUOUS_PATTERN
    assert findings[0].advisory is True


def test_canary_urn_survival_and_limit_enforcement() -> None:
    limits = ResourceLimits()
    src_bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:11111111-2222-3333-4444-555555555555",
                "resource": {"resourceType": "Patient", "id": "p1"},
            }
        ],
    }
    out_bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:11111111-2222-3333-4444-555555555555",
                "resource": {"resourceType": "Patient", "id": "deid-1"},
            }
        ],
    }
    findings, _ = scan_resource_for_canaries(
        [src_bundle], out_bundle, limits, file_alias="input_001"
    )
    assert any(f.rule_id == RuleId.CANARY_URN_001 for f in findings)

    # Canary store repr must never leak tokens
    store = extract_canaries([_synthetic_source_patient()], limits, file_alias="input_001")
    assert "Carolee" not in repr(store)
    assert "666-77-8888" not in repr(store)

    # Limit enforcement
    tiny_limits = ResourceLimits(max_canary_tokens=2)
    with pytest.raises(AuditException) as exc_info:
        extract_canaries([_synthetic_source_patient()], tiny_limits, file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_CANARY_LIMIT


def test_hipaa_profile_loads_and_exact_17_zip3_prefixes() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    assert profile.fhir_version == "4.0.1"
    assert len(DEFAULT_RESTRICTED_ZIP3) == 17
    zip_rule = profile.rule_by_id(RuleId.HIPAA_ZIP_001)
    assert zip_rule is not None
    assert zip_rule.restricted_zip3 == DEFAULT_RESTRICTED_ZIP3
    assert "NOT HIPAA compliance certification" in profile.assurance_notice

    # Verify every rule satisfies the 8-field provenance contract.
    for rule in profile.rules:
        prov = rule.to_provenance_dict()
        for key in (
            "rule_id",
            "source",
            "source_version",
            "scope",
            "rationale",
            "expected_behavior",
            "exceptions_and_limitations",
            "positive_fixtures",
            "negative_fixtures",
            "verification_status",
        ):
            assert prov[key]


def test_hipaa_name_and_practitioner_not_blanket_banned() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    bad_pat = {"resourceType": "Patient", "name": [{"family": "Doe", "given": ["Jane"]}]}
    f_pat, _, _, _ = evaluate_policy_resource(bad_pat, profile, limits, file_alias="input_001")
    assert any(f.rule_id == RuleId.HIPAA_NAME_001 for f in f_pat)

    prac = {"resourceType": "Practitioner", "name": [{"family": "Smith", "given": ["Alex"]}]}
    f_prac, _, _, _ = evaluate_policy_resource(prac, profile, limits, file_alias="input_001")
    assert not any(f.rule_id == RuleId.HIPAA_NAME_001 for f in f_prac)


def test_hipaa_geo_and_zip_rules() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    for bad_zip in ("036", "893", "02138", "02138-1234"):
        pat = {
            "resourceType": "Patient",
            "address": [{"postalCode": bad_zip, "state": "MA"}],
        }
        findings, _, _, _ = evaluate_policy_resource(pat, profile, limits, file_alias="input_001")
        assert any(f.rule_id == RuleId.HIPAA_ZIP_001 for f in findings), bad_zip

    for ok_zip in ("021", "000"):
        pat_ok = {
            "resourceType": "Patient",
            "address": [{"postalCode": ok_zip, "state": "MA"}],
        }
        findings_ok, _, _, _ = evaluate_policy_resource(
            pat_ok, profile, limits, file_alias="input_001"
        )
        assert not any(f.rule_id == RuleId.HIPAA_ZIP_001 for f in findings_ok), ok_zip

    pat_city = {
        "resourceType": "Patient",
        "address": [{"line": ["1 Main St"], "city": "Boston", "state": "MA"}],
    }
    findings_city, _, _, _ = evaluate_policy_resource(
        pat_city, profile, limits, file_alias="input_001"
    )
    assert any(f.rule_id == RuleId.HIPAA_GEO_001 for f in findings_city)


def test_hipaa_date_and_age89_rules() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    # Sub-year birthDate flagged; meta.lastUpdated excluded.
    pat_subyear = {
        "resourceType": "Patient",
        "meta": {"lastUpdated": "2024-06-15T12:00:00Z"},
        "birthDate": "1985-04-10",
    }
    findings, reasons, _, _ = evaluate_policy_resource(
        pat_subyear, profile, limits, file_alias="input_001"
    )
    assert any(f.rule_id == RuleId.HIPAA_DATE_001 for f in findings)
    assert not any("lastUpdated" in f.path.render() for f in findings)
    assert CoverageReason.MISSING_REFERENCE_YEAR in reasons

    # Year-only age > 89 flagged when explicit reference_year supplied.
    pat_old = {"resourceType": "Patient", "birthDate": "1930"}
    f_old, r_old, _, _ = evaluate_policy_resource(
        pat_old, profile, limits, file_alias="input_001", reference_year=2025
    )
    assert any(f.rule_id == RuleId.HIPAA_AGE89_001 for f in f_old)
    assert not any(f.rule_id == RuleId.HIPAA_DATE_001 for f in f_old)
    assert CoverageReason.MISSING_REFERENCE_YEAR not in r_old

    # Year-only age <= 89 allowed.
    pat_young = {"resourceType": "Patient", "birthDate": "1980"}
    f_young, _, _, _ = evaluate_policy_resource(
        pat_young, profile, limits, file_alias="input_001", reference_year=2025
    )
    assert not any(f.rule_id in (RuleId.HIPAA_AGE89_001, RuleId.HIPAA_DATE_001) for f in f_young)


def test_hipaa_contact_id_media_and_org_identifier_not_blanket_banned() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    pat = {
        "resourceType": "Patient",
        "telecom": [{"system": "phone", "value": "555-0100"}],
        "identifier": [{"value": "MRN-123"}],
        "photo": [{"contentType": "image/jpeg", "data": "AAAA"}],
    }
    findings, _, _, _ = evaluate_policy_resource(pat, profile, limits, file_alias="input_001")
    rids = {f.rule_id for f in findings}
    assert {RuleId.HIPAA_CONTACT_001, RuleId.HIPAA_ID_001, RuleId.HIPAA_MEDIA_001} <= rids

    org = {
        "resourceType": "Organization",
        "id": "org-1",
        "identifier": [{"system": "http://hl7.org/fhir/sid/us-npi", "value": "1234567890"}],
    }
    f_org, _, _, _ = evaluate_policy_resource(org, profile, limits, file_alias="input_001")
    assert not any(f.rule_id == RuleId.HIPAA_ID_001 for f in f_org)


def test_spaced_ssn_and_pattern_rules_and_standard_coding_urls() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    obs_bad = {
        "resourceType": "Observation",
        "note": [
            {"text": "SSN variants: 666 77 8888 and 666-778888"},
            {"text": "Email synth@example.invalid and IP 192.0.2.42 and https://portal.example.invalid/p/1"},
        ],
    }
    findings, _, _, _ = evaluate_policy_resource(obs_bad, profile, limits, file_alias="input_001")
    assert sum(1 for f in findings if f.rule_id == RuleId.HIPAA_PAT_001) == 2

    obs_ok = {
        "resourceType": "Observation",
        "code": {
            "coding": [
                {"system": "http://loinc.org", "code": "29463-7", "display": "Body weight"}
            ]
        },
        "meta": {"profile": ["http://hl7.org/fhir/StructureDefinition/Observation"]},
    }
    findings_ok, _, _, _ = evaluate_policy_resource(obs_ok, profile, limits, file_alias="input_001")
    assert not any(f.rule_id == RuleId.HIPAA_PAT_001 for f in findings_ok)


def test_conservative_fhir_surface_rules_and_data_absent_reason() -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "https://ehr.example.invalid/fhir/Patient/123",
                "resource": {
                    "resourceType": "Observation",
                    "text": {"status": "generated", "div": "<div>hello</div>"},
                    "subject": {"reference": "Patient/1", "display": "Jane Doe"},
                    "extension": [
                        {
                            "url": "http://hl7.org/fhir/StructureDefinition/data-absent-reason",
                            "valueCode": "masked",
                        },
                        {
                            "url": "https://vendor.example.invalid/ext",
                            "valueString": "custom",
                        },
                    ],
                },
            }
        ],
    }
    findings, _, _, _ = evaluate_policy_resource(bundle, profile, limits, file_alias="input_001")
    rids = {f.rule_id for f in findings}
    assert {
        RuleId.FHIR_FULLURL_001,
        RuleId.FHIR_TEXT_001,
        RuleId.FHIR_REF_001,
        RuleId.FHIR_EXT_001,
    } <= rids
    # Only the non-allowlisted extension (index 1) should fire FHIR-EXT-001.
    ext_findings = [f for f in findings if f.rule_id == RuleId.FHIR_EXT_001]
    assert len(ext_findings) == 1
    assert "extension[1]" in ext_findings[0].path.render()


def test_dapl_ballot_profile_rules() -> None:
    profile = load_builtin_profile("hl7-dapl-ballot-subset-r4")
    assert "1.0.0-ballot" in profile.assurance_notice
    assert "NOT a settled normative standard" in profile.assurance_notice
    limits = ResourceLimits()

    obs = {
        "resourceType": "Observation",
        "contained": [{"resourceType": "Patient", "id": "c1"}],
        "text": {"status": "generated", "div": "<div>note</div>"},
        "subject": {"reference": "#c1", "display": "Contained Name"},
        "effectiveDateTime": "2024-03-10",
    }
    findings, _, _, _ = evaluate_policy_resource(obs, profile, limits, file_alias="input_001")
    rids = {f.rule_id for f in findings}
    assert {
        RuleId.DAPL_CONTAINED_001,
        RuleId.FHIR_TEXT_001,
        RuleId.FHIR_REF_001,
        RuleId.HIPAA_DATE_001,
    } <= rids


def test_fhir_r5_version_rejected_and_malformed_profile_errors(tmp_path: Path) -> None:
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    limits = ResourceLimits()

    r5_cap = {"resourceType": "CapabilityStatement", "fhirVersion": "5.0.0"}
    assert detect_unsupported_fhir_version(r5_cap) is True
    _, reasons, errors, count = evaluate_policy_resource(
        r5_cap, profile, limits, file_alias="input_001"
    )
    assert count == 0
    assert CoverageReason.UNSUPPORTED_FHIR_VERSION in reasons
    assert errors[0].error_code == ErrorCode.ERR_UNSUPPORTED_FHIR_VERSION

    r5_enc = {"resourceType": "Encounter", "actualPeriod": {"start": "2024-01-01"}}
    assert detect_unsupported_fhir_version(r5_enc) is True

    # Malformed TOML -> ERR_INVALID_PROFILE
    with pytest.raises(AuditException) as exc_info:
        parse_profile_toml("not valid [toml")
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_PROFILE

    # Missing required provenance field -> ERR_INVALID_PROFILE
    bad_toml = (
        'schema_version = "1.0"\n'
        'profile_id = "bad"\n'
        'profile_version = "0.1.0"\n'
        'fhir_version = "4.0.1"\n'
        'title = "Bad"\n'
        'assurance_notice = "Not certified."\n'
        "[[rules]]\n"
        'rule_id = "HIPAA-NAME-001"\n'
    )
    with pytest.raises(AuditException) as exc_info2:
        parse_profile_toml(bad_toml)
    assert exc_info2.value.error.error_code == ErrorCode.ERR_INVALID_PROFILE

    # Non-R4 profile -> ERR_UNSUPPORTED_FHIR_VERSION
    r5_toml = (
        'schema_version = "1.0"\n'
        'profile_id = "r5"\n'
        'profile_version = "0.1.0"\n'
        'fhir_version = "5.0.0"\n'
        'title = "R5"\n'
        'assurance_notice = "Not certified."\n'
        "[[rules]]\n"
        'rule_id = "HIPAA-NAME-001"\n'
    )
    with pytest.raises(AuditException) as exc_info3:
        parse_profile_toml(r5_toml)
    assert exc_info3.value.error.error_code == ErrorCode.ERR_UNSUPPORTED_FHIR_VERSION

    # Explicit path loading rejects non-.toml extension
    non_toml = tmp_path / "profile.yaml"
    non_toml.write_text("rules: []", encoding="utf-8")
    with pytest.raises(AuditException) as exc_info4:
        load_profile(str(non_toml))
    assert exc_info4.value.error.error_code == ErrorCode.ERR_INVALID_PROFILE


def test_canary_scan_nodes_deduplicates_xhtml() -> None:
    limits = ResourceLimits()
    src = _synthetic_source_patient()
    store = extract_canaries([src], limits, file_alias="input_001")
    out = {
        "resourceType": "Patient",
        "text": {"status": "generated", "div": "<div>Carolee Sanford</div>"},
    }
    walk = walk_fhir_resource(out, limits, file_alias="input_001")
    findings = scan_nodes_for_canaries(walk.nodes, store, limits, file_alias="input_001")
    assert len(findings) == 1
