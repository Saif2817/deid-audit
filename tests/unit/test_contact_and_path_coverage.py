"""Patient.contact[] privacy coverage and fabricated-path regression tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.helpers import (
    HIPAA_PROFILE,
    bundle,
    canonical_paths,
    check_obj,
    diff_objs,
    hipaa_profile_with_rules,
    rule_ids,
    write_json,
)

from deid_audit.cli import main as cli_main
from deid_audit.integrity import IndexedResource, check_referential_integrity
from deid_audit.limits import ResourceLimits
from deid_audit.policy import evaluate_policy_resource, load_builtin_profile
from deid_audit.verdict import Verdict
from deid_audit.walker import KNOWN_FHIR_R4_RESOURCE_TYPES, walk_fhir_resource

SENTINEL_TYPE = "SNTL_RESOURCE_TYPE_55X"


def _patient(**fields: object) -> dict[str, object]:
    return {"resourceType": "Patient", "id": "deid-0001", "birthDate": "1985", **fields}


def _leaky_contact() -> dict[str, object]:
    return {
        "relationship": [{"text": "spouse"}],
        "name": {"family": "Quillfeather", "given": ["Marisol"]},
        "telecom": [{"system": "phone", "value": "555-013-4477"}],
        "address": {
            "line": ["88 Imaginary Crescent"],
            "city": "Fableton",
            "district": "Mythshire",
            "state": "MA",
            "postalCode": "02138",
        },
    }


# --- Patient.contact[] policy coverage -------------------------------------------------


def test_contact_name_telecom_address_and_zip_are_blocking(tmp_path: Path) -> None:
    report = check_obj(tmp_path, _patient(contact=[_leaky_contact()]))
    assert report.verdict == Verdict.FAIL
    assert canonical_paths(report, "HIPAA-NAME-001") == ["Patient.contact.name"]
    assert canonical_paths(report, "HIPAA-CONTACT-001") == ["Patient.contact.telecom.value"]
    assert set(canonical_paths(report, "HIPAA-GEO-001")) == {
        "Patient.contact.address.line",
        "Patient.contact.address.city",
        "Patient.contact.address.district",
    }
    assert canonical_paths(report, "HIPAA-ZIP-001") == ["Patient.contact.address.postalCode"]


def test_every_contact_is_reported_separately(tmp_path: Path) -> None:
    contacts = [
        {"name": {"text": "Marisol Quillfeather"}},
        {"relationship": [{"text": "parent"}]},
        {"name": {"text": "Oberon Quillfeather"}},
    ]
    report = check_obj(tmp_path, _patient(contact=contacts))
    paths = {f.path.render() for f in report.findings if f.rule_id.value == "HIPAA-NAME-001"}
    assert paths == {"Patient.contact[0].name", "Patient.contact[2].name"}


@pytest.mark.parametrize(
    ("postal", "flagged"),
    [("021", False), ("000", False), ("036", True), ("893", True), ("02138-1234", True)],
)
def test_contact_zip3_rules_match_patient_address_rules(
    tmp_path: Path, postal: str, flagged: bool
) -> None:
    report = check_obj(
        tmp_path, _patient(contact=[{"address": {"state": "MA", "postalCode": postal}}])
    )
    assert ("HIPAA-ZIP-001" in rule_ids(report)) is flagged
    assert report.verdict == (Verdict.FAIL if flagged else Verdict.PASS)


@pytest.mark.parametrize(
    "contact",
    [
        None,
        [],
        [{}],
        [{"name": {}}],
        [{"name": None, "telecom": [], "address": {}}],
        [{"relationship": [{"text": "parent"}], "gender": "female"}],
        [{"address": {"state": "MA", "country": "US"}}],
        [{"telecom": [{"system": "phone"}]}],
    ],
)
def test_empty_or_non_identifying_contacts_do_not_fail(tmp_path: Path, contact: object) -> None:
    assert check_obj(tmp_path, _patient(contact=contact)).verdict == Verdict.PASS


@pytest.mark.parametrize(
    "contact",
    [
        {"name": {"text": "Marisol Quillfeather"}},
        ["Marisol Quillfeather"],
        "Marisol Quillfeather",
        [{"name": ["Marisol Quillfeather"]}],
        [{"telecom": {"value": "555-013-4477"}}],
        [{"telecom": ["555-013-4477"]}],
        [{"address": [{"line": ["88 Imaginary Crescent"]}]}],
        [{"address": "88 Imaginary Crescent"}],
    ],
)
def test_malformed_contact_shapes_fail_closed(tmp_path: Path, contact: object) -> None:
    report = check_obj(tmp_path, _patient(contact=contact))
    assert report.verdict == Verdict.FAIL
    assert all(f.path.render().startswith("Patient.contact") for f in report.findings)


@pytest.mark.parametrize("rule_id", ["HIPAA-ZIP-001", "HIPAA-ID-001"])
def test_malformed_contact_fails_closed_under_a_narrow_profile(
    tmp_path: Path, rule_id: str
) -> None:
    profile = hipaa_profile_with_rules(tmp_path, keep={rule_id})
    report = check_obj(tmp_path, _patient(contact=["free text contact"]), profile=profile)
    assert rule_ids(report) == {rule_id}


def test_contact_nested_identifiers_and_organization_reference(tmp_path: Path) -> None:
    report = check_obj(
        tmp_path,
        _patient(
            contact=[
                {
                    "identifier": [{"value": "REL-0042"}],
                    "organization": {
                        "display": "Imaginary Clinic",
                        "identifier": {"value": "1234567890"},
                    },
                }
            ]
        ),
    )
    assert canonical_paths(report, "HIPAA-ID-001") == ["Patient.contact.identifier.value"]
    assert canonical_paths(report, "FHIR-REF-001") == ["Patient.contact.organization.display"]


def test_contact_rules_do_not_ban_organization_contacts(tmp_path: Path) -> None:
    org = {
        "resourceType": "Organization",
        "id": "org-0001",
        "contact": [{"name": {"text": "Billing Desk"}, "telecom": [{"value": "555-010-0000"}]}],
    }
    assert rule_ids(check_obj(tmp_path, org)) == set()


def test_contact_paths_inside_bundle_and_contained(tmp_path: Path) -> None:
    contained = {"resourceType": "Patient", "id": "c1", "contact": [_leaky_contact()]}
    obs = {"resourceType": "Observation", "id": "o1", "contained": [contained]}
    report = check_obj(tmp_path, bundle(_patient(contact=[_leaky_contact()]), obs))
    assert canonical_paths(report, "HIPAA-NAME-001") == [
        "Bundle.entry.resource.contact.name",
        "Bundle.entry.resource.contained.contact.name",
    ]


# --- Patient.contact[] canary harvesting -----------------------------------------------


@pytest.mark.parametrize(
    "leak",
    [
        "Follow-up arranged with Marisol Quillfeather.",
        "Call 5550134477 after discharge.",
        "Home visit at 88 Imaginary Crescent.",
    ],
)
def test_diff_detects_contact_canaries_surviving_in_notes(tmp_path: Path, leak: str) -> None:
    source = _patient(id="src-patient-1", contact=[_leaky_contact()])
    output = {"resourceType": "Observation", "id": "deid-obs-1", "note": [{"text": leak}]}
    report = diff_objs(tmp_path, source, output)
    assert report.verdict == Verdict.FAIL
    assert "CANARY-EXACT-001" in rule_ids(report)


def test_diff_clean_contact_pair_passes(tmp_path: Path) -> None:
    source = _patient(id="src-patient-1", contact=[_leaky_contact()])
    output = _patient(contact=[{"relationship": [{"text": "spouse"}]}])
    report = diff_objs(tmp_path, source, output)
    assert report.verdict == Verdict.PASS
    assert report.findings == ()


def test_contact_findings_are_value_free_in_every_channel(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = write_json(tmp_path / "s" / "Quillfeather_src.json", _patient(contact=[_leaky_contact()]))
    out = write_json(tmp_path / "o" / "Quillfeather_out.json", _patient(contact=[_leaky_contact()]))
    channels: list[str] = []
    for fmt in ("json", "sarif", "md"):
        rep = tmp_path / f"report.{fmt}"
        for argv in (
            ["check", str(out), "--format", fmt],
            ["check", str(out), "--format", fmt, "--out", str(rep)],
            ["diff", "--source", str(src), "--output", str(out), "--format", fmt],
        ):
            assert cli_main([*argv, "--reference-year", "2025"]) == 1
            cap = capsys.readouterr()
            channels.extend([cap.out, cap.err])
        channels.append(rep.read_text(encoding="utf-8"))
    combined = "\n".join(channels)
    for token in ("Quillfeather", "Marisol", "4477", "Imaginary", "Fableton", "Mythshire", "02138"):
        assert token not in combined


# --- Fabricated structural paths --------------------------------------------------------


def test_unknown_resource_root_is_never_reported_as_bundle(tmp_path: Path) -> None:
    obj = {
        "resourceType": SENTINEL_TYPE,
        "id": "x1",
        "note": [{"text": "SSN 666-77-8888"}],
        "subject": {"reference": "Patient/missing-1"},
    }
    report = check_obj(tmp_path, obj)
    rendered = {f.rule_id.value: f.path.render() for f in report.findings}
    assert rendered["HIPAA-PAT-001"] == "<custom_resource>.note[0].text"
    assert rendered["REF-BROKEN-001"] == "<custom_resource>.subject.reference"
    assert SENTINEL_TYPE not in json.dumps(report.to_dict())


def test_policy_and_walker_agree_on_unknown_root_path() -> None:
    obj = {"resourceType": SENTINEL_TYPE, "note": [{"text": "a@synthetic.example"}]}
    limits = ResourceLimits()
    findings, _, _, _ = evaluate_policy_resource(obj, load_builtin_profile(HIPAA_PROFILE), limits)
    walked = {n.path.render() for n in walk_fhir_resource(obj, limits).nodes}
    assert findings
    assert {f.path.render() for f in findings} <= walked


def test_referential_index_uses_placeholder_for_unknown_root() -> None:
    dup = {"resourceType": SENTINEL_TYPE, "id": "same-id"}
    result = check_referential_integrity(
        [IndexedResource(dup, "input_001", 1), IndexedResource(dict(dup), "input_001", 2)],
        ResourceLimits(),
        ref_policy="strict_internal",
    )
    assert [f.path.render() for f in result.findings] == ["<custom_resource>.id"]


@pytest.mark.parametrize(
    "resource_type",
    [
        "Appointment",
        "Binary",
        "CareTeam",
        "Claim",
        "Communication",
        "ExplanationOfBenefit",
        "Media",
        "Person",
        "QuestionnaireResponse",
        "RelatedPerson",
    ],
)
def test_expanded_r4_resource_types_have_real_root_paths(
    tmp_path: Path, resource_type: str
) -> None:
    assert resource_type in KNOWN_FHIR_R4_RESOURCE_TYPES
    obj = {"resourceType": resource_type, "id": "r1", "note": [{"text": "SSN 666-77-8888"}]}
    report = check_obj(tmp_path, obj)
    assert canonical_paths(report, "HIPAA-PAT-001") == [f"{resource_type}.note.text"]
