"""FHIR version guard, real rule accounting, date scope, and narrative bounds."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from tests.helpers import (
    HIPAA_PROFILE,
    bundle,
    canonical_paths,
    check_obj,
    diff_objs,
    error_codes,
    exclusions,
    hipaa_profile_with_rules,
    reasons,
    rule_ids,
)

from deid_audit.integrity import check_temporal_resource_standalone
from deid_audit.limits import ResourceLimits
from deid_audit.policy import (
    detect_unsupported_fhir_version,
    evaluate_policy_resource,
    load_builtin_profile,
)
from deid_audit.verdict import Verdict

# --- FHIR version guard -----------------------------------------------------------------


@pytest.mark.parametrize(
    "version",
    ["0.4.0", "1.0.2", "3.0.1", "3.0.2", "4.1.0", "4.3.0", "4.3.0-snapshot1", "5.0.0", "6.0.0"],
)
def test_declared_unsupported_fhir_version_is_an_error(tmp_path: Path, version: str) -> None:
    report = check_obj(tmp_path, {"resourceType": "CapabilityStatement", "fhirVersion": version})
    assert report.verdict == Verdict.ERROR
    assert error_codes(report) == {"ERR_UNSUPPORTED_FHIR_VERSION"}


@pytest.mark.parametrize(
    "profile",
    [
        "http://hl7.org/fhir/1.0/StructureDefinition/Patient",
        "http://hl7.org/fhir/DSTU2/StructureDefinition/Patient",
        "http://hl7.org/fhir/STU3/StructureDefinition/Patient",
        "https://hl7.org/fhir/3.0/StructureDefinition/Patient",
        "http://hl7.org/fhir/R4B/StructureDefinition/Patient",
        "http://hl7.org/fhir/4.3/StructureDefinition/Patient",
        "http://hl7.org/fhir/R5/StructureDefinition/Patient",
        "http://hl7.org/fhir/5.0/StructureDefinition/Patient",
        "http://hl7.org/fhir/StructureDefinition/Patient|3.0.2",
        "http://hl7.org/fhir/StructureDefinition/Patient|4.3.0",
    ],
)
def test_declared_unsupported_profile_version_is_detected(profile: str) -> None:
    nested = bundle({"resourceType": "Patient", "meta": {"profile": [profile]}})
    assert detect_unsupported_fhir_version(nested) is True


@pytest.mark.parametrize(
    "obj",
    [
        {"resourceType": "Patient", "id": "p1"},
        {"resourceType": "CapabilityStatement"},
        {"resourceType": "CapabilityStatement", "fhirVersion": "4.0.1"},
        {"resourceType": "CapabilityStatement", "fhirVersion": "4.0.0"},
        {
            "resourceType": "Patient",
            "meta": {
                "profile": [
                    "http://hl7.org/fhir/StructureDefinition/Patient",
                    "http://hl7.org/fhir/StructureDefinition/Patient|4.0.1",
                    "http://hl7.org/fhir/R4/StructureDefinition/Patient",
                    # Implementation-guide versions are not FHIR versions.
                    "http://hl7.org/fhir/us/core/StructureDefinition/us-core-patient|3.1.1",
                    "http://hl7.org/fhir/us/core/StructureDefinition/us-core-patient|5.0.1",
                ]
            },
        },
        {
            # Cross-version extensions are legitimate content of an R4 resource.
            "resourceType": "Patient",
            "extension": [
                {"url": "http://hl7.org/fhir/5.0/StructureDefinition/extension-Patient.x"}
            ],
        },
    ],
)
def test_r4_or_undeclared_versions_are_not_rejected(obj: dict[str, object]) -> None:
    assert detect_unsupported_fhir_version(obj) is False


# --- Rule accounting --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("obj", "expected"),
    [
        ({"resourceType": "Observation", "id": "o1"}, 5),
        ({"resourceType": "Organization", "id": "g1"}, 4),
        ({"resourceType": "Patient", "id": "p1"}, 12),
        (bundle({"resourceType": "Observation", "id": "o1"}), 6),
        (bundle({"resourceType": "Patient", "id": "p1"}), 13),
    ],
)
def test_rules_evaluated_counts_only_applicable_rules(
    tmp_path: Path, obj: dict[str, object], expected: int
) -> None:
    report = check_obj(tmp_path, obj)
    assert report.coverage.applicable_rules_evaluated == expected
    assert report.verdict == Verdict.PASS


def test_rule_counts_are_unioned_across_resources(tmp_path: Path) -> None:
    target = tmp_path / "in"
    target.mkdir()
    (target / "a.json").write_text('{"resourceType":"Patient","id":"p1"}', encoding="utf-8")
    (target / "b.json").write_text('{"resourceType":"Coverage","id":"c1"}', encoding="utf-8")
    from deid_audit.api import CheckConfig, run_check

    report = run_check(CheckConfig(output_path=target, reference_year=2025))
    assert report.coverage.applicable_rules_evaluated == 12


def test_age_rule_is_not_counted_without_a_reference_year(tmp_path: Path) -> None:
    patient = {"resourceType": "Patient", "id": "p1", "birthDate": "1985"}
    report = check_obj(tmp_path, patient, reference_year=None)
    assert report.coverage.applicable_rules_evaluated == 11
    assert reasons(report) == {"MISSING_REFERENCE_YEAR"}


def test_zero_applicable_rules_is_inconclusive(tmp_path: Path) -> None:
    profile = hipaa_profile_with_rules(tmp_path, keep={"HIPAA-NAME-001"})
    report = check_obj(tmp_path, {"resourceType": "Observation", "id": "o1"}, profile=profile)
    assert report.verdict == Verdict.INCONCLUSIVE
    assert report.coverage.applicable_rules_evaluated == 0
    assert "NO_APPLICABLE_RULES" in reasons(report)


def test_profile_with_only_inert_rules_is_inconclusive(tmp_path: Path) -> None:
    path = Path(hipaa_profile_with_rules(tmp_path, keep={"HIPAA-NAME-001"}))
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"HIPAA-NAME-001"', '"LOCAL-RULE-WITHOUT-CONDITION"'), "utf-8")
    report = check_obj(tmp_path, {"resourceType": "Patient", "id": "p1"}, profile=str(path))
    assert report.verdict == Verdict.INCONCLUSIVE
    assert report.coverage.applicable_rules_evaluated == 0
    assert "ALL_RULES_DISABLED" in reasons(report)


@pytest.mark.parametrize("wrap", [False, True])
def test_unsupported_resource_type_cannot_pass(tmp_path: Path, wrap: bool) -> None:
    unknown: dict[str, object] = {"resourceType": "NotAnR4Type", "id": "x1"}
    obj = bundle({"resourceType": "Patient", "id": "p1"}, unknown) if wrap else unknown
    report = check_obj(tmp_path, obj)
    assert report.verdict == Verdict.INCONCLUSIVE
    assert reasons(report) == {"UNSUPPORTED_RESOURCE_TYPE"}


def test_unsupported_resource_type_can_be_excluded_explicitly(tmp_path: Path) -> None:
    from deid_audit.verdict import CoverageReason

    report = check_obj(
        tmp_path,
        {"resourceType": "NotAnR4Type", "id": "x1"},
        allow_unsupported=(CoverageReason("UNSUPPORTED_RESOURCE_TYPE"),),
    )
    assert report.verdict == Verdict.PASS
    assert "OUT_OF_SCOPE_RESOURCE_TYPE" in exclusions(report)


def test_recognized_type_without_dedicated_rules_reports_limited_scope(tmp_path: Path) -> None:
    report = check_obj(tmp_path, {"resourceType": "Claim", "id": "c1"})
    assert report.verdict == Verdict.PASS
    assert "OUT_OF_SCOPE_RESOURCE_TYPE" in exclusions(report)
    covered = check_obj(tmp_path, {"resourceType": "Patient", "id": "p1"})
    assert "OUT_OF_SCOPE_RESOURCE_TYPE" not in exclusions(covered)


def test_diff_with_empty_source_is_inconclusive(tmp_path: Path) -> None:
    from deid_audit.api import DiffConfig, run_diff

    (tmp_path / "src").mkdir()
    out = tmp_path / "out"
    out.mkdir()
    (out / "a.json").write_text('{"resourceType":"Patient","id":"p1"}', encoding="utf-8")
    report = run_diff(
        DiffConfig(source_path=tmp_path / "src", output_path=out, reference_year=2025)
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert "EMPTY_INPUT" in reasons(report)
    assert report.coverage.applicable_rules_evaluated == 12


def test_diff_without_any_canary_is_inconclusive(tmp_path: Path) -> None:
    report = diff_objs(
        tmp_path,
        {"resourceType": "Observation", "id": "o1"},
        {"resourceType": "Patient", "id": "p1"},
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert "NO_APPLICABLE_RULES" in reasons(report)


def test_narrowed_date_rule_is_reported_as_excluded_scope() -> None:
    from dataclasses import replace

    from deid_audit.policy import date_precision_scope_is_limited

    profile = load_builtin_profile(HIPAA_PROFILE)
    assert date_precision_scope_is_limited(profile) is False
    narrowed = replace(
        profile,
        rules=tuple(
            replace(r, scope=replace(r.scope, resource_types=("Patient",)))
            if r.rule_id.value == "HIPAA-DATE-001"
            else r
            for r in profile.rules
        ),
    )
    assert date_precision_scope_is_limited(narrowed) is True


# --- Clinical date scope ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("resource_type", "field"),
    [
        ("Immunization", "occurrenceDateTime"),
        ("MedicationRequest", "authoredOn"),
        ("Observation", "issued"),
        ("Condition", "abatementDateTime"),
    ],
)
@pytest.mark.parametrize("profile", [HIPAA_PROFILE, "hl7-dapl-ballot-subset-r4"])
def test_date_rule_covers_every_temporal_path(
    tmp_path: Path, profile: str, resource_type: str, field: str
) -> None:
    leaked = {"resourceType": resource_type, "id": "r1", field: "2024-03-10"}
    report = check_obj(tmp_path, leaked, profile=profile)
    assert canonical_paths(report, "HIPAA-DATE-001") == [f"{resource_type}.{field}"]
    clean = {"resourceType": resource_type, "id": "r1", field: "2024"}
    assert rule_ids(check_obj(tmp_path, clean, profile=profile)) == set()


def test_condition_abatement_period_is_covered(tmp_path: Path) -> None:
    obj = {"resourceType": "Condition", "id": "c1", "abatementPeriod": {"start": "2024-03-10"}}
    assert canonical_paths(check_obj(tmp_path, obj), "HIPAA-DATE-001") == [
        "Condition.abatementPeriod.start"
    ]


def test_non_clinical_dates_are_not_flagged(tmp_path: Path) -> None:
    obj = bundle(
        {"resourceType": "Medication", "id": "m1", "batch": {"expirationDate": "2026-01-31"}},
        {"resourceType": "Immunization", "id": "i1", "expirationDate": "2026-01-31"},
        {"resourceType": "Patient", "id": "p1", "meta": {"lastUpdated": "2024-06-15T12:00:00Z"}},
    )
    assert rule_ids(check_obj(tmp_path, obj)) == set()


def test_declared_date_scope_resource_types_are_honored(tmp_path: Path) -> None:
    path = Path(hipaa_profile_with_rules(tmp_path, keep={"HIPAA-DATE-001"}))
    text = path.read_text(encoding="utf-8")
    narrowed = re.sub(
        r"scope_resource_types = \[[^\]]*\]", 'scope_resource_types = ["Patient"]', text
    )
    assert narrowed != text
    path.write_text(narrowed, encoding="utf-8")
    obj = bundle(
        {"resourceType": "Patient", "id": "p1", "birthDate": "1985-04-10"},
        {"resourceType": "Encounter", "id": "e1", "period": {"start": "2024-03-01"}},
    )
    report = check_obj(tmp_path, obj, profile=str(path))
    assert canonical_paths(report, "HIPAA-DATE-001") == ["Bundle.entry.resource.birthDate"]


def test_builtin_date_scope_matches_the_engine_path_map() -> None:
    from deid_audit.walker import CLINICAL_DATE_FIELDS

    for name in (HIPAA_PROFILE, "hl7-dapl-ballot-subset-r4"):
        rule = next(
            r for r in load_builtin_profile(name).rules if r.rule_id.value == "HIPAA-DATE-001"
        )
        assert set(rule.scope.resource_types) == set(CLINICAL_DATE_FIELDS)
        assert set(rule.scope.element_paths) == {
            f"{rt}.{field}" for rt, fields in CLINICAL_DATE_FIELDS.items() for field in fields
        }


def test_truncate_year_still_flags_timestamps_with_invalid_time() -> None:
    findings, _, error = check_temporal_resource_standalone(
        {"resourceType": "Observation", "id": "o1", "effectiveDateTime": "2024-03-01T99:99:00Z"},
        "input_001",
        None,
        ResourceLimits(),
        temporal_policy="truncate_year",
    )
    assert error is None
    assert [f.rule_id.value for f in findings] == ["TEMP-PRECISION-001"]


def test_evaluate_policy_resource_returns_the_actual_rule_count() -> None:
    profile = load_builtin_profile(HIPAA_PROFILE)
    _, _, _, count = evaluate_policy_resource(
        {"resourceType": "Observation", "id": "o1"}, profile, ResourceLimits()
    )
    assert count == 5


# --- XHTML narrative bounds -------------------------------------------------------------

_SMALL = ResourceLimits(max_b64_bytes=1024)


def _narrative(div: str) -> dict[str, object]:
    return {"resourceType": "Observation", "id": "o1", "text": {"status": "generated", "div": div}}


@pytest.mark.parametrize(
    "padding",
    [
        pytest.param("x " * 700, id="past-extracted-text-boundary"),
        pytest.param("<b></b>" * 800, id="past-raw-markup-boundary"),
    ],
)
def test_oversized_narrative_with_late_phi_never_passes(tmp_path: Path, padding: str) -> None:
    profile = hipaa_profile_with_rules(tmp_path, drop={"FHIR-TEXT-001"})
    div = f"<div>{padding}SSN 666&#45;77&#45;8888</div>"
    report = check_obj(tmp_path, _narrative(div), profile=profile, limits=_SMALL)
    assert report.verdict == Verdict.INCONCLUSIVE
    assert reasons(report) == {"OVERSIZED_NARRATIVE"}


def test_narrative_within_bounds_is_fully_inspected(tmp_path: Path) -> None:
    profile = hipaa_profile_with_rules(tmp_path, drop={"FHIR-TEXT-001"})
    leaked = _narrative(f"<div>{'x ' * 400}SSN 666&#45;77&#45;8888</div>")
    assert rule_ids(check_obj(tmp_path, leaked, profile=profile, limits=_SMALL)) == {
        "HIPAA-PAT-001"
    }
    clean = _narrative(f"<div>{'x ' * 400}</div>")
    assert check_obj(tmp_path, clean, profile=profile, limits=_SMALL).verdict == Verdict.PASS
