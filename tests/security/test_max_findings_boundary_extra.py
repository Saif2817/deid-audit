"""Additional boundary tests for max_findings exact-limit and overflow handling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from deid_audit.api import CheckConfig, DiffConfig, run_check_outcome, run_diff_outcome
from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import ErrorCode
from deid_audit.verdict import CoverageReason, ExitCode, Verdict


@pytest.mark.security
def test_max_findings_exact_limit_and_overflow_check_and_diff(tmp_path: Path) -> None:
    """Verify max_findings=1 yields FAIL (1) for 1 finding and ERROR (3) for 2 findings."""
    clean_src = tmp_path / "source.ndjson"
    one_finding_out = tmp_path / "one_finding.ndjson"
    two_finding_out = tmp_path / "two_findings.ndjson"

    clean_src.write_text(
        "\n".join(
            [
                json.dumps({"resourceType": "Patient", "id": "p1", "birthDate": "1985"}),
                json.dumps({"resourceType": "Patient", "id": "p2", "birthDate": "1985"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    one_finding_out.write_text(
        json.dumps(
            {
                "resourceType": "Patient",
                "id": "p1",
                "name": [{"family": "Synthetic"}],
                "birthDate": "1985",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Two separate NDJSON resources, 1 policy finding each -> exercises api.py's
    # cross-resource max_findings truncation in both check and diff.
    two_finding_out.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "resourceType": "Patient",
                        "id": "p1",
                        "name": [{"family": "Synthetic"}],
                        "birthDate": "1985",
                    }
                ),
                json.dumps(
                    {
                        "resourceType": "Patient",
                        "id": "p2",
                        "name": [{"family": "Synthetic"}],
                        "birthDate": "1985",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    tight = ResourceLimits(max_findings=1)

    # --- check: exact limit (1 finding, max_findings=1) -> FAIL (1), no errors ---
    chk_exact = run_check_outcome(
        CheckConfig(
            output_path=one_finding_out,
            ref_policy="off",
            temporal_policy="truncate_year",
            reference_year=2025,
            limits=tight,
        )
    )
    assert len(chk_exact.report.findings) == 1
    assert chk_exact.report.errors == ()
    assert chk_exact.report.verdict == Verdict.FAIL
    assert chk_exact.report.exit_code == ExitCode.FAIL

    # --- check: overflow (2 findings, max_findings=1) -> ERROR (3), 1 kept, 1 ERR_FINDING_LIMIT ---
    chk_over = run_check_outcome(
        CheckConfig(
            output_path=two_finding_out,
            ref_policy="off",
            temporal_policy="truncate_year",
            reference_year=2025,
            limits=tight,
        )
    )
    assert len(chk_over.report.findings) == 1
    assert chk_over.report.signals.confirmed_violations is True
    assert chk_over.report.verdict == Verdict.ERROR
    assert chk_over.report.exit_code == ExitCode.ERROR
    chk_limit_errs = [
        e for e in chk_over.report.errors if e.error_code == ErrorCode.ERR_FINDING_LIMIT
    ]
    assert len(chk_limit_errs) == 1
    assert CoverageReason.RESOURCE_LIMIT_REACHED in chk_over.report.coverage.unhandled_reasons

    # --- diff: exact limit (1 finding, max_findings=1) -> FAIL (1), no errors ---
    diff_exact = run_diff_outcome(
        DiffConfig(
            source_path=clean_src,
            output_path=one_finding_out,
            ref_policy="off",
            temporal_policy="truncate_year",
            reference_year=2025,
            limits=tight,
        )
    )
    assert len(diff_exact.report.findings) == 1
    assert diff_exact.report.errors == ()
    assert diff_exact.report.verdict == Verdict.FAIL
    assert diff_exact.report.exit_code == ExitCode.FAIL

    # --- diff: overflow (2 findings, max_findings=1) -> ERROR (3), 1 kept, 1 ERR_FINDING_LIMIT ---
    diff_over = run_diff_outcome(
        DiffConfig(
            source_path=clean_src,
            output_path=two_finding_out,
            ref_policy="off",
            temporal_policy="truncate_year",
            reference_year=2025,
            limits=tight,
        )
    )
    assert len(diff_over.report.findings) == 1
    assert diff_over.report.signals.confirmed_violations is True
    assert diff_over.report.verdict == Verdict.ERROR
    assert diff_over.report.exit_code == ExitCode.ERROR
    diff_limit_errs = [
        e for e in diff_over.report.errors if e.error_code == ErrorCode.ERR_FINDING_LIMIT
    ]
    assert len(diff_limit_errs) == 1
    assert CoverageReason.RESOURCE_LIMIT_REACHED in diff_over.report.coverage.unhandled_reasons


@pytest.mark.security
def test_max_findings_exact_limit_does_not_abort_ref_finalize(tmp_path: Path) -> None:
    """1 policy finding with max_findings=1 must still run ref_indexer.finalize()."""
    bundle = tmp_path / "bundle_ref_ok.json"
    bundle.write_text(
        json.dumps(
            {
                "resourceType": "Bundle",
                "type": "collection",
                "entry": [
                    {
                        "resource": {
                            "resourceType": "Patient",
                            "id": "p1",
                            "name": [{"family": "Synthetic"}],
                            "birthDate": "1985",
                        }
                    },
                    {
                        "resource": {
                            "resourceType": "Observation",
                            "id": "o1",
                            "status": "final",
                            "subject": {"reference": "Patient/p1"},
                            "effectiveDateTime": "2024",
                        }
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    res_ok = run_check_outcome(
        CheckConfig(
            output_path=bundle,
            ref_policy="strict_internal",
            temporal_policy="none",
            reference_year=2025,
            limits=ResourceLimits(max_findings=1),
        )
    )
    assert len(res_ok.report.findings) == 1
    assert res_ok.report.errors == ()
    assert res_ok.report.verdict == Verdict.FAIL

    # Now add a broken reference -> ref_indexer.finalize() MUST run and trigger ERR_FINDING_LIMIT.
    bundle_bad_ref = tmp_path / "bundle_ref_bad.json"
    bundle_bad_ref.write_text(
        json.dumps(
            {
                "resourceType": "Bundle",
                "type": "collection",
                "entry": [
                    {
                        "resource": {
                            "resourceType": "Patient",
                            "id": "p1",
                            "name": [{"family": "Synthetic"}],
                            "birthDate": "1985",
                        }
                    },
                    {
                        "resource": {
                            "resourceType": "Observation",
                            "id": "o1",
                            "status": "final",
                            "subject": {"reference": "Patient/missing-ref"},
                            "effectiveDateTime": "2024",
                        }
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    res_bad = run_check_outcome(
        CheckConfig(
            output_path=bundle_bad_ref,
            ref_policy="strict_internal",
            temporal_policy="none",
            reference_year=2025,
            limits=ResourceLimits(max_findings=1),
        )
    )
    assert len(res_bad.report.findings) == 1
    assert res_bad.report.verdict == Verdict.ERROR
    limit_errs = [
        e for e in res_bad.report.errors if e.error_code == ErrorCode.ERR_FINDING_LIMIT
    ]
    assert len(limit_errs) == 1
