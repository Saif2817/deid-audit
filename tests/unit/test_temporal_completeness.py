"""uniform_shift must never silently skip a clinical date it could not verify."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from tests.helpers import (
    bundle,
    diff_objs,
    exclusions,
    hipaa_profile_with_rules,
    reasons,
    rule_ids,
    write_json,
)

from deid_audit.sanitizer import AuditReport
from deid_audit.verdict import Verdict

INCOMPLETE = "TEMPORAL_PAIR_INCOMPLETE"
INVALID = "TEMPORAL_VALUE_INVALID"
UNTRUSTED = "UNTRUSTED_RECORD_CORRESPONDENCE"
_MISSING: Any = object()


def _encounter(side: str, start: object, end: object = _MISSING) -> dict[str, object]:
    period: dict[str, object] = {}
    if start is not _MISSING:
        period["start"] = start
    if end is not _MISSING:
        period["end"] = end
    return {
        "resourceType": "Encounter",
        "id": f"{side}-enc-1",
        "subject": {"reference": f"Patient/{side}-pat-1"},
        "period": period,
    }


def _observation(side: str, effective: object) -> dict[str, object]:
    obs: dict[str, object] = {
        "resourceType": "Observation",
        "id": f"{side}-obs-1",
        "subject": {"reference": f"Patient/{side}-pat-1"},
    }
    if effective is not _MISSING:
        obs["effectiveDateTime"] = effective
    return obs


def _patient(side: str, birth: object = _MISSING) -> dict[str, object]:
    pat: dict[str, object] = {"resourceType": "Patient", "id": f"{side}-pat-1"}
    if birth is not _MISSING:
        pat["birthDate"] = birth
    return pat


def _manifest(tmp_path: Path, *types: str) -> Path:
    short = {"Patient": "pat", "Encounter": "enc", "Observation": "obs"}
    return write_json(
        tmp_path / "manifest.json",
        {
            "entries": [
                {
                    "source_resource_key": f"{rt}/src-{short[rt]}-1",
                    "output_resource_key": f"{rt}/out-{short[rt]}-1",
                    "patient_group_id": "grp-1",
                }
                for rt in types
            ]
        },
    )


def _shift_diff(
    tmp_path: Path,
    source: dict[str, object],
    output: dict[str, object],
    *,
    manifest_types: tuple[str, ...] = ("Patient", "Encounter", "Observation"),
    **overrides: Any,
) -> AuditReport:
    overrides.setdefault("shift_bounds", (-50, 50))
    # Single-resource pairs omit the Patient target; only temporal behavior is under test.
    overrides.setdefault("ref_policy", "off")
    return diff_objs(
        tmp_path,
        source,
        output,
        profile=hipaa_profile_with_rules(tmp_path, drop={"HIPAA-DATE-001"}),
        manifest_path=_manifest(tmp_path, *manifest_types),
        correspondence_mode="manifest",
        temporal_policy="uniform_shift",
        **overrides,
    )


def _pair(
    tmp_path: Path, src_effective: object, out_effective: object, **overrides: Any
) -> AuditReport:
    """One verifiable +14 day Encounter pair plus one Observation pair under test."""
    return _shift_diff(
        tmp_path,
        bundle(
            _patient("src"),
            _encounter("src", "2024-03-01"),
            _observation("src", src_effective),
        ),
        bundle(
            _patient("out"),
            _encounter("out", "2024-03-15"),
            _observation("out", out_effective),
        ),
        **overrides,
    )


def test_fully_verified_shift_passes(tmp_path: Path) -> None:
    report = _pair(tmp_path, "2024-03-02T10:00:00Z", "2024-03-16T10:00:00Z")
    assert report.verdict == Verdict.PASS
    assert reasons(report) == set()


@pytest.mark.parametrize(
    ("src_value", "out_value", "expected_reason"),
    [
        ("2024-03-02", _MISSING, INCOMPLETE),
        ("2024-03-02", "", INCOMPLETE),
        ("2024-03-02", None, INCOMPLETE),
        ("2024-03-02", "2024", INCOMPLETE),
        ("2024-03-02", "2024-03", INCOMPLETE),
        (_MISSING, "2024-03-16", INCOMPLETE),
        ("2024-03", "2024-03-16", INCOMPLETE),
        ("2024-03-02", "2024-02-30", INVALID),
        ("2024-03-02", "2024-13-01", INVALID),
        ("2024-03-02", "not-a-date", INVALID),
        ("2024-03-02", 20240316, INVALID),
        ("2024-03-02T10:00:00Z", "2024-03-16T99:00:00Z", INVALID),
        ("2024-03-02T10:00:00Z", "2024-03-16T10:75:00Z", INVALID),
        ("2024-03-02T10:00:00Z", "2024-03-16T10:00:75Z", INVALID),
        ("2024-03-02T10:00:00Z", "2024-03-16T10:00:00+25:00", INVALID),
        ("2024-03-02T10:00:00Z", "2024-03-16T10:00:00+14:30", INVALID),
        ("2024-03-02T10:00:00Z", "2024-03-16T10:00:00+05:99", INVALID),
        ("2024-02-30", "2024-03-16", INVALID),
    ],
)
def test_unverifiable_date_is_inconclusive_even_when_another_pair_passes(
    tmp_path: Path, src_value: object, out_value: object, expected_reason: str
) -> None:
    report = _pair(tmp_path, src_value, out_value)
    assert report.verdict == Verdict.INCONCLUSIVE
    assert expected_reason in reasons(report)
    assert rule_ids(report) == set()


def test_missing_period_end_is_inconclusive(tmp_path: Path) -> None:
    report = _shift_diff(
        tmp_path,
        _encounter("src", "2024-03-01", "2024-03-02"),
        _encounter("out", "2024-03-15"),
        manifest_types=("Encounter",),
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert INCOMPLETE in reasons(report)


@pytest.mark.parametrize(
    ("src_value", "out_value", "verdict"),
    [
        # +14 days maps February 2024 onto 2024-02-15..2024-03-14.
        ("2024-02", "2024-02", Verdict.PASS),
        ("2024-02", "2024-03", Verdict.PASS),
        ("2024-02", "2024-05", Verdict.FAIL),
        ("2024", "2024", Verdict.PASS),
        ("2024", "2019", Verdict.FAIL),
    ],
)
def test_partial_dates_are_checked_against_the_group_shift(
    tmp_path: Path, src_value: str, out_value: str, verdict: Verdict
) -> None:
    report = _pair(tmp_path, src_value, out_value)
    assert report.verdict == verdict
    assert rule_ids(report) == ({"TEMP-DRIFT-001"} if verdict == Verdict.FAIL else set())


def test_partial_date_without_an_established_shift_is_inconclusive(tmp_path: Path) -> None:
    report = _shift_diff(
        tmp_path,
        _observation("src", "2024-02"),
        _observation("out", "2024-03"),
        manifest_types=("Observation",),
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert INCOMPLETE in reasons(report)


def test_violation_and_incompleteness_are_both_preserved(tmp_path: Path) -> None:
    report = _shift_diff(
        tmp_path,
        bundle(
            _patient("src", "1985-04-10"),
            _encounter("src", "2024-03-01", "2024-03-02"),
            _observation("src", "2024-03-01"),
        ),
        bundle(
            _patient("out", "1985"),
            _encounter("out", "2024-03-15", "2024-03-16"),
            _observation("out", "2024-04-01"),
        ),
    )
    assert report.verdict == Verdict.FAIL
    assert rule_ids(report) == {"TEMP-DRIFT-001"}
    assert INCOMPLETE in reasons(report)
    assert report.signals.confirmed_violations is True
    assert report.signals.incomplete_coverage is True


def test_leap_day_shift_is_verified(tmp_path: Path) -> None:
    report = _shift_diff(
        tmp_path,
        _encounter("src", "2024-02-28", "2024-02-29"),
        _encounter("out", "2024-02-29", "2024-03-01"),
        manifest_types=("Encounter",),
    )
    assert report.verdict == Verdict.PASS


def test_leap_day_shifted_as_if_non_leap_year_is_drift(tmp_path: Path) -> None:
    report = _shift_diff(
        tmp_path,
        _encounter("src", "2024-02-28", "2024-02-29"),
        _encounter("out", "2024-02-29", "2024-03-02"),
        manifest_types=("Encounter",),
    )
    assert rule_ids(report) == {"TEMP-DRIFT-001"}


@pytest.mark.parametrize("out_birth", ["1936", _MISSING])
def test_age_over_89_top_coding_stays_a_permitted_exclusion(
    tmp_path: Path, out_birth: object
) -> None:
    report = _shift_diff(
        tmp_path,
        bundle(_patient("src", "1930-05-01"), _encounter("src", "2024-03-01")),
        bundle(_patient("out", out_birth), _encounter("out", "2024-03-15")),
        manifest_types=("Patient", "Encounter"),
    )
    assert report.verdict == Verdict.PASS
    assert "AGE_OVER_89_TOP_CODED" in exclusions(report)


def test_age_over_89_exclusion_requires_an_actual_top_code(tmp_path: Path) -> None:
    report = _shift_diff(
        tmp_path,
        bundle(_patient("src", "1930-05-01"), _encounter("src", "2024-03-01")),
        bundle(_patient("out", "1930-07-30"), _encounter("out", "2024-03-15")),
        manifest_types=("Patient", "Encounter"),
    )
    assert "AGE_OVER_89_TOP_CODED" not in exclusions(report)
    assert "TEMP-DRIFT-001" in rule_ids(report)


def test_resource_omitted_from_manifest_is_inconclusive(tmp_path: Path) -> None:
    report = _pair(
        tmp_path, "2024-03-02", "2024-03-16", manifest_types=("Patient", "Encounter")
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert UNTRUSTED in reasons(report)


def test_contained_dates_are_not_silently_skipped(tmp_path: Path) -> None:
    def _with_contained(side: str, enc_start: str, contained_date: str) -> dict[str, object]:
        enc = _encounter(side, enc_start)
        enc["contained"] = [
            {"resourceType": "Observation", "id": "c1", "effectiveDateTime": contained_date}
        ]
        return enc

    report = _shift_diff(
        tmp_path,
        _with_contained("src", "2024-03-01", "2024-03-02"),
        _with_contained("out", "2024-03-15", "2024-03-02"),
        manifest_types=("Encounter",),
    )
    assert report.verdict != Verdict.PASS
    assert INCOMPLETE in reasons(report)


def _identical_ids(tmp_path: Path, source: object, output: object) -> AuditReport:
    return diff_objs(
        tmp_path,
        source,
        output,
        profile=hipaa_profile_with_rules(tmp_path, drop={"HIPAA-DATE-001"}),
        correspondence_mode="identical-ids",
        temporal_policy="uniform_shift",
        shift_bounds=(-50, 50),
    )


def test_identical_ids_dropped_record_is_inconclusive(tmp_path: Path) -> None:
    report = _identical_ids(
        tmp_path,
        bundle(
            _patient("src"), _encounter("src", "2024-03-01"), _observation("src", "2024-03-02")
        ),
        bundle(_patient("src"), _encounter("src", "2024-03-15")),
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert INCOMPLETE in reasons(report)


def test_identical_ids_record_without_patient_group_is_inconclusive(tmp_path: Path) -> None:
    def _side(enc_start: str, obs_date: str) -> dict[str, object]:
        obs = _observation("src", obs_date)
        del obs["subject"]
        return bundle(_patient("src"), _encounter("src", enc_start), obs)

    report = _identical_ids(
        tmp_path, _side("2024-03-01", "2024-03-02"), _side("2024-03-15", "2024-05-30")
    )
    assert report.verdict == Verdict.INCONCLUSIVE
    assert UNTRUSTED in reasons(report)
