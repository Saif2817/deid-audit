"""HIPAA date truncation and uniform date shifting stay separate, reported policies."""

from __future__ import annotations

from pathlib import Path

from tests.helpers import HIPAA_PROFILE, check_obj, exclusions, reasons, rule_ids

from deid_audit.api import DiffConfig, run_diff
from deid_audit.policy import load_builtin_profile, load_profile
from deid_audit.verdict import Verdict

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS = REPO_ROOT / "fixtures" / "synthetic_corpus"
QUICKSTART = REPO_ROOT / "examples" / "quickstart"
DATE_RULE_EXCLUDED = "DATE_PRECISION_RULE_EXCLUDED"


def _config(profile: str) -> DiffConfig:
    return DiffConfig(
        source_path=CORPUS / "cat13b_src.json",
        output_path=CORPUS / "cat13b_out_uniform.json",
        manifest_path=CORPUS / "cat13b_manifest.json",
        correspondence_mode="manifest",
        temporal_policy="uniform_shift",
        shift_bounds=(-30, 30),
        reference_year=2025,
        profile=profile,
    )


def test_valid_shift_passes_with_shift_profile_and_reports_excluded_date_rule() -> None:
    report = run_diff(_config(str(CORPUS / "cat13b_shift_profile.toml")))
    assert report.verdict == Verdict.PASS
    assert reasons(report) == set()
    assert DATE_RULE_EXCLUDED in exclusions(report)
    assert report.signals.scope_intentionally_limited is True


def test_valid_shift_intentionally_fails_under_hipaa_truncation_profile() -> None:
    report = run_diff(_config(HIPAA_PROFILE))
    assert report.verdict == Verdict.FAIL
    # The fixture top-codes one birth year to 1935, which the full profile also rejects.
    assert rule_ids(report) == {"HIPAA-DATE-001", "HIPAA-AGE89-001"}
    assert DATE_RULE_EXCLUDED not in exclusions(report)


def _quickstart_shift(profile: str) -> DiffConfig:
    return DiffConfig(
        source_path=QUICKSTART / "paired_source.json",
        output_path=QUICKSTART / "paired_output_shifted.json",
        manifest_path=QUICKSTART / "paired_manifest.json",
        correspondence_mode="manifest",
        temporal_policy="uniform_shift",
        shift_bounds=(-50, 50),
        reference_year=2025,
        profile=profile,
    )


def test_documented_shift_example_passes_only_with_the_shift_profile() -> None:
    shifted = run_diff(_quickstart_shift(str(QUICKSTART / "date_shift_profile.toml")))
    assert shifted.verdict == Verdict.PASS
    # Without the date rule, Encounter and Observation have no type-specific rule left.
    assert exclusions(shifted) == {DATE_RULE_EXCLUDED, "OUT_OF_SCOPE_RESOURCE_TYPE"}
    strict = run_diff(_quickstart_shift(HIPAA_PROFILE))
    assert strict.verdict == Verdict.FAIL
    assert rule_ids(strict) == {"HIPAA-DATE-001"}


def test_example_shift_profile_only_drops_the_date_precision_rule() -> None:
    """The example is a copy, so fail if it drifts from the built-in profile."""
    example = load_profile(str(QUICKSTART / "date_shift_profile.toml"))
    expected = [
        r for r in load_builtin_profile(HIPAA_PROFILE).rules if r.rule_id.value != "HIPAA-DATE-001"
    ]
    assert list(example.rules) == expected


def test_builtin_profile_does_not_report_a_date_rule_exclusion(tmp_path: Path) -> None:
    report = check_obj(tmp_path, {"resourceType": "Patient", "id": "p1"})
    assert DATE_RULE_EXCLUDED not in exclusions(report)
