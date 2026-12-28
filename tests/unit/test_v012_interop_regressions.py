"""Targeted v0.1.2 interoperability regression tests (100% synthetic data only)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.helpers import HIPAA_PROFILE, bundle, check_obj, diff_objs, hipaa_profile_with_rules

from deid_audit.api import CheckConfig, run_check_outcome
from deid_audit.canary import scan_resource_for_canaries
from deid_audit.limits import ResourceLimits
from deid_audit.policy import evaluate_policy_resource, load_builtin_profile
from deid_audit.sanitizer import RuleId
from deid_audit.verdict import FindingClass, Verdict


def _source_patient_boston() -> dict[str, object]:
    return {
        "resourceType": "Patient",
        "id": "src-pat-boston",
        "name": [{"family": "May", "given": ["Jordan"]}],
        "identifier": [{"system": "http://hl7.org/fhir/sid/us-ssn", "value": "666-88-1234"}],
        "telecom": [
            {"system": "phone", "value": "555-014-9900", "use": "home"},
            {"system": "email", "value": "jordan.may@synthetic.invalid", "use": "home"},
        ],
        "birthDate": "1984-07-19",
        "address": [
            {
                "line": ["100 Pine Lane"],
                "city": "Boston",
                "state": "MA",
                "postalCode": "02139",
                "country": "US",
            }
        ],
    }


def _clean_patient_boston() -> dict[str, object]:
    return {
        "resourceType": "Patient",
        "id": "deid-pat-001",
        "birthDate": "1984",
        "address": [{"state": "MA", "postalCode": "021", "country": "US"}],
    }


# --- Finding 1: CANARY-PARTIAL-001 resource-context scoping -------------------------------


def test_patient_and_organization_sharing_city_produces_zero_fps(tmp_path: Path) -> None:
    """Organization/Location business addresses sharing a Patient city must have 0 FPs."""
    src_org = {
        "resourceType": "Organization",
        "id": "src-org-1",
        "name": "Synthetic Regional Medical Center",
        "identifier": [{"system": "http://hl7.org/fhir/sid/us-npi", "value": "1234567890"}],
        "telecom": [{"system": "phone", "value": "555-010-0001", "use": "work"}],
        "address": [
            {
                "line": ["1 Medical Way"],
                "city": "Boston",
                "state": "MA",
                "postalCode": "02115",
                "country": "US",
            }
        ],
    }
    src_loc = {
        "resourceType": "Location",
        "id": "src-loc-1",
        "name": "Synthetic Outpatient Wing",
        "address": {
            "line": ["2 Medical Way"],
            "city": "Boston",
            "state": "MA",
            "postalCode": "02115",
        },
    }
    src_bundle = bundle(_source_patient_boston(), src_org, src_loc)
    out_bundle = bundle(_clean_patient_boston(), src_org, src_loc)

    report = diff_objs(tmp_path, src_bundle, out_bundle)
    assert report.verdict == Verdict.PASS
    assert report.findings == ()

    # Standalone Organization (non-Bundle) and Organization.contact.address.city also pass cleanly.
    org_with_contact = {
        **src_org,
        "contact": [{"address": {"city": "Boston", "state": "MA", "postalCode": "02115"}}],
    }
    standalone_report = diff_objs(
        tmp_path / "standalone", _source_patient_boston(), org_with_contact
    )
    assert standalone_report.verdict == Verdict.PASS
    assert standalone_report.findings == ()

    # Patient.contained Organization preserving facility city also has 0 findings.
    pat_with_contained_org = {
        **_clean_patient_boston(),
        "contained": [src_org],
    }
    contained_findings, _ = scan_resource_for_canaries(
        [_source_patient_boston()],
        pat_with_contained_org,
        ResourceLimits(),
        file_alias="input_001",
    )
    assert contained_findings == []


@pytest.mark.parametrize(
    ("org_patch", "expected_rule"),
    [
        pytest.param(
            {"name": "Jordan May Clinic"}, RuleId.CANARY_EXACT_001, id="full-name-in-name"
        ),
        pytest.param(
            {"name": "Holloway Health System"}, RuleId.CANARY_PARTIAL_001, id="surname-in-name"
        ),
        pytest.param(
            {"address": [{"city": "Jordan May", "state": "MA"}]},
            RuleId.CANARY_EXACT_001,
            id="full-name-in-org-city",
        ),
        pytest.param(
            {"address": [{"city": "Holloway", "state": "MA"}]},
            RuleId.CANARY_PARTIAL_001,
            id="surname-in-org-city",
        ),
        pytest.param(
            {"identifier": [{"system": "http://hl7.org/fhir/sid/us-npi", "value": "666-88-1234"}]},
            RuleId.CANARY_EXACT_001,
            id="ssn-in-org-identifier",
        ),
        pytest.param(
            {"address": [{"city": "666881234", "state": "MA"}]},
            RuleId.CANARY_EXACT_001,
            id="compact-ssn-in-org-city",
        ),
        pytest.param(
            {"telecom": [{"system": "phone", "value": "555-014-9900"}]},
            RuleId.CANARY_EXACT_001,
            id="phone-in-org-telecom",
        ),
        pytest.param(
            {"telecom": [{"system": "email", "value": "jordan.may@synthetic.invalid"}]},
            RuleId.CANARY_EXACT_001,
            id="email-in-org-telecom",
        ),
        pytest.param(
            {"address": [{"line": ["100 Pine Lane"], "city": "Boston", "state": "MA"}]},
            RuleId.CANARY_EXACT_001,
            id="street-in-org-line",
        ),
        pytest.param(
            {"address": [{"city": "100 Pine Lane", "state": "MA"}]},
            RuleId.CANARY_EXACT_001,
            id="street-in-org-city",
        ),
        pytest.param(
            {"address": [{"city": "Boston", "state": "MA", "postalCode": "02139"}]},
            RuleId.CANARY_EXACT_001,
            id="zip5-in-org-postalCode",
        ),
    ],
)
def test_patient_sensitive_tokens_leaked_into_organization_still_fail(
    tmp_path: Path,
    org_patch: dict[str, object],
    expected_rule: RuleId,
) -> None:
    src = {
        **_source_patient_boston(),
        "name": [
            {"family": "Holloway", "given": ["Jordan"]},
            {"family": "May", "given": ["Jordan"]},
        ],
    }
    org_out = {
        "resourceType": "Organization",
        "id": "org-leak-1",
        "name": "Synthetic Regional Medical Center",
        **org_patch,
    }
    report = diff_objs(tmp_path, src, org_out)
    assert report.verdict == Verdict.FAIL
    blocking = [f for f in report.findings if not f.advisory]
    assert any(f.rule_id == expected_rule for f in blocking)


@pytest.mark.parametrize("resource_type", ["Patient", "RelatedPerson", "Person", "Practitioner"])
def test_person_and_identity_resource_city_leaks_still_fail(
    tmp_path: Path, resource_type: str
) -> None:
    src = _source_patient_boston()
    out = {
        "resourceType": resource_type,
        "id": "deid-identity-1",
        "address": [{"city": "Boston", "state": "MA", "postalCode": "000"}],
    }
    report = diff_objs(tmp_path, src, out)
    assert report.verdict == Verdict.FAIL
    assert any(
        f.rule_id == RuleId.CANARY_PARTIAL_001
        and not f.advisory
        and f.path.render() == f"{resource_type}.address[0].city"
        for f in report.findings
    )


def test_multiword_city_shared_with_org_zero_fp_and_patient_leak_fails(tmp_path: Path) -> None:
    """Multi-word city names preserve Organization.address.city and still catch Patient leaks."""
    src_pat = {
        "resourceType": "Patient",
        "id": "src-mw-1",
        "address": [{"city": "San Diego", "state": "CA", "postalCode": "92101"}],
    }
    org_clean = {
        "resourceType": "Organization",
        "id": "org-mw-1",
        "address": [{"city": "San Diego", "state": "CA", "postalCode": "92103"}],
    }
    r_clean = diff_objs(tmp_path / "clean", src_pat, org_clean)
    assert r_clean.verdict == Verdict.PASS
    assert r_clean.findings == ()

    pat_leak = {
        "resourceType": "Patient",
        "id": "pat-mw-out",
        "address": [{"city": "San Diego", "state": "CA", "postalCode": "921"}],
    }
    r_leak = diff_objs(tmp_path / "leak", src_pat, pat_leak)
    assert r_leak.verdict == Verdict.FAIL
    assert any(f.rule_id == RuleId.CANARY_PARTIAL_001 for f in r_leak.findings)


def test_person_source_extraction_and_contained_patient_city_and_note_advisory(
    tmp_path: Path,
) -> None:
    # 1. Source Person resource extracts city canary; output Person retaining city fails.
    src_person = {
        "resourceType": "Person",
        "id": "src-person-1",
        "address": [{"city": "Springfield", "state": "NH"}],
    }
    out_person = {
        "resourceType": "Person",
        "id": "deid-person-1",
        "address": [{"city": "Springfield", "state": "NH"}],
    }
    r_person = diff_objs(tmp_path / "person", src_person, out_person)
    assert r_person.verdict == Verdict.FAIL
    assert any(f.rule_id == RuleId.CANARY_PARTIAL_001 for f in r_person.findings)

    # 2. Patient.contact[0].address.city still fails.
    r_contact = diff_objs(
        tmp_path / "contact",
        _source_patient_boston(),
        {
            "resourceType": "Patient",
            "id": "p-c",
            "birthDate": "1984",
            "contact": [{"address": {"city": "Boston", "state": "MA"}}],
        },
    )
    assert r_contact.verdict == Verdict.FAIL
    assert any(f.rule_id == RuleId.CANARY_PARTIAL_001 for f in r_contact.findings)

    # 3. Patient contained inside Organization still fails on city.
    org_with_contained_pat = {
        "resourceType": "Organization",
        "id": "org-c",
        "contained": [
            {
                "resourceType": "Patient",
                "id": "c-pat",
                "birthDate": "1984",
                "address": [{"city": "Boston", "state": "MA", "postalCode": "021"}],
            }
        ],
    }
    findings_contained, _ = scan_resource_for_canaries(
        [_source_patient_boston()],
        org_with_contained_pat,
        ResourceLimits(),
        file_alias="input_001",
    )
    assert any(
        f.rule_id == RuleId.CANARY_PARTIAL_001
        and not f.advisory
        and f.path.render() == "Organization.contained[0].address[0].city"
        for f in findings_contained
    )

    # 4. City mentioned in clinical note remains advisory CANARY-AMBIGUOUS-001 (never false-FAIL).
    note_out = {
        "resourceType": "Observation",
        "id": "obs-note",
        "status": "final",
        "note": [{"text": "Transferred from Boston clinic."}],
    }
    note_findings, _ = scan_resource_for_canaries(
        [_source_patient_boston()],
        note_out,
        ResourceLimits(),
        file_alias="input_001",
    )
    assert len(note_findings) == 1
    assert note_findings[0].rule_id == RuleId.CANARY_AMBIGUOUS_001
    assert note_findings[0].finding_class == FindingClass.AMBIGUOUS_PATTERN
    assert note_findings[0].advisory is True


# --- Finding 2: HIPAA-PAT-001 Bundle.entry traversal --------------------------------------


def test_bundle_entry_fullurl_and_metadata_scanned_without_duplicate_child_findings(
    tmp_path: Path,
) -> None:
    """Bundle.entry non-resource fields are scanned by HIPAA-PAT-001 with 0 duplicates."""
    profile_pat_only = hipaa_profile_with_rules(tmp_path, keep={"HIPAA-PAT-001"})
    bundle_doc = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Patient/pat-1",
                "request": {"method": "POST", "url": "https://ehr-west.synthetic.invalid/Patient"},
                "response": {
                    "status": "201",
                    "location": "https://ehr-west.synthetic.invalid/Patient/1",
                },
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-1",
                    "birthDate": "1984",
                    "note": [{"text": "SSN 666-77-8888"}],
                },
            },
            {
                "fullUrl": "urn:ssn:666-88-9999",
                "resource": {
                    "resourceType": "Bundle",
                    "type": "collection",
                    "entry": [
                        {
                            "fullUrl": "mailto:nested@synthetic.invalid",
                            "resource": {
                                "resourceType": "Observation",
                                "id": "obs-nested",
                                "status": "final",
                                "note": [{"text": "Email inside@synthetic.invalid"}],
                            },
                        }
                    ],
                },
            },
        ],
    }

    # Custom profile containing HIPAA-PAT-001 ONLY (no FHIR-FULLURL-001) MUST still catch fullUrl.
    r_pat_only = check_obj(tmp_path, bundle_doc, profile=profile_pat_only)
    assert r_pat_only.verdict == Verdict.FAIL
    pat_paths = [f.path.render() for f in r_pat_only.findings]
    expected_pat_paths = [
        "Bundle.entry[0].resource.note[0].text",
        "Bundle.entry[0].fullUrl",
        "Bundle.entry[0].request.url",
        "Bundle.entry[0].response.location",
        "Bundle.entry[1].resource.entry[0].resource.note[0].text",
        "Bundle.entry[1].resource.entry[0].fullUrl",
        "Bundle.entry[1].fullUrl",
    ]
    assert sorted(pat_paths) == sorted(expected_pat_paths)
    assert len(pat_paths) == len(set(pat_paths)) == 7

    # Exact max_findings=7 proves Bundle.entry[].resource was NOT double-counted inside policy.py.
    r_exact = run_check_outcome(
        CheckConfig(
            output_path=tmp_path / "check_input.json",
            profile=profile_pat_only,
            ref_policy="off",
            reference_year=2025,
            limits=ResourceLimits(max_findings=7),
        )
    )
    assert r_exact.report.verdict == Verdict.FAIL
    assert r_exact.report.errors == ()
    assert len(r_exact.report.findings) == 7

    # With built-in HIPAA profile, both FHIR-FULLURL-001 and HIPAA-PAT-001 fire on HTTP fullUrl
    # with zero duplicate (rule_id, path) tuples.
    r_builtin = check_obj(tmp_path, bundle_doc, ref_policy="off")
    pairs = [(f.rule_id.value, f.path.render()) for f in r_builtin.findings]
    assert len(pairs) == len(set(pairs))
    assert ("FHIR-FULLURL-001", "Bundle.entry[0].fullUrl") in pairs
    assert ("HIPAA-PAT-001", "Bundle.entry[0].fullUrl") in pairs
    assert ("HIPAA-PAT-001", "Bundle.entry[1].fullUrl") in pairs


def test_bundle_entry_urn_clean_and_allowlisted_prefix_and_malformed_entry_handled(
    tmp_path: Path,
) -> None:
    """Clean urn:uuid fullUrl passes; allowlisted prefixes and malformed entries work cleanly."""
    clean_bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:11111111-1111-4111-8111-111111111101",
                "resource": {"resourceType": "Patient", "id": "p-clean", "birthDate": "1985"},
            }
        ],
    }
    assert check_obj(tmp_path, clean_bundle).verdict == Verdict.PASS

    # Allowlisted prefix in HIPAA-PAT-001 suppresses HIPAA-PAT-001 on matching fullUrl.
    profile = load_builtin_profile(HIPAA_PROFILE)
    allow_bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "https://canonical.example.org/fhir/Patient/1",
                "resource": {"resourceType": "Patient", "id": "p1", "birthDate": "1985"},
            }
        ],
    }
    f_allow, _, _, _ = evaluate_policy_resource(
        allow_bundle,
        profile,
        ResourceLimits(),
        allowlisted_url_prefixes=("https://canonical.example.org/",),
        reference_year=2025,
    )
    assert not any(f.rule_id == RuleId.HIPAA_PAT_001 for f in f_allow)
    assert any(f.rule_id == RuleId.FHIR_FULLURL_001 for f in f_allow)

    # Malformed non-dict entry.resource string is still scanned by HIPAA-PAT-001.
    malformed_bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:11111111-1111-4111-8111-111111111102",
                "resource": "https://leak.synthetic.invalid/666-77-8888",
            }
        ],
    }
    p_mal = tmp_path / "malformed_entry.json"
    p_mal.write_text(json.dumps(malformed_bundle), encoding="utf-8")
    r_mal = run_check_outcome(
        CheckConfig(output_path=p_mal, ref_policy="off", reference_year=2025)
    )
    assert r_mal.report.verdict == Verdict.FAIL
    assert any(
        f.rule_id == RuleId.HIPAA_PAT_001 and f.path.render() == "Bundle.entry[0].resource"
        for f in r_mal.report.findings
    )
