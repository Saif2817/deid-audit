"""Acceptance tests covering the exhaustive 16-state verdict truth table and domain scenarios."""

from __future__ import annotations

import itertools

import pytest

from deid_audit.verdict import (
    AuditSignals,
    CoverageLedger,
    CoverageReason,
    ExitCode,
    ExplicitExclusion,
    Verdict,
    evaluate_verdict,
)


@pytest.mark.acceptance
@pytest.mark.parametrize(
    ("execution_errors", "confirmed_violations", "incomplete_coverage", "scope_limited"),
    list(itertools.product([False, True], repeat=4)),
)
def test_exhaustive_16_row_verdict_truth_table(
    execution_errors: bool,
    confirmed_violations: bool,
    incomplete_coverage: bool,
    scope_limited: bool,
) -> None:
    exclusions = (ExplicitExclusion.SYNTHETIC_PROFILE_SUBSET,) if scope_limited else ()
    unhandled = (CoverageReason.UNSUPPORTED_ATTACHMENT_MIME,) if incomplete_coverage else ()
    coverage = CoverageLedger(
        resources_scanned=1,
        applicable_rules_evaluated=1,
        unhandled_reasons=unhandled,
        explicit_exclusions=exclusions,
    )
    signals = AuditSignals(
        execution_errors=execution_errors,
        confirmed_violations=confirmed_violations,
        incomplete_coverage=incomplete_coverage,
        scope_intentionally_limited=scope_limited,
    )
    decision = evaluate_verdict(signals, coverage)

    if execution_errors:
        assert decision.verdict == Verdict.ERROR
        assert decision.exit_code == ExitCode.ERROR
    elif confirmed_violations:
        assert decision.verdict == Verdict.FAIL
        assert decision.exit_code == ExitCode.FAIL
    elif incomplete_coverage:
        assert decision.verdict == Verdict.INCONCLUSIVE
        assert decision.exit_code == ExitCode.INCONCLUSIVE
    else:
        assert decision.verdict == Verdict.PASS
        assert decision.exit_code == ExitCode.PASS

    # All orthogonal signals MUST be faithfully preserved.
    assert decision.signals.execution_errors is execution_errors
    assert decision.signals.confirmed_violations is confirmed_violations
    assert decision.signals.incomplete_coverage is incomplete_coverage
    assert decision.signals.scope_intentionally_limited is scope_limited
    assert decision.coverage.explicit_exclusions == exclusions


@pytest.mark.acceptance
def test_domain_scenario_clean_intentionally_limited_scope() -> None:
    cov = CoverageLedger(
        resources_scanned=5,
        applicable_rules_evaluated=3,
        explicit_exclusions=(ExplicitExclusion.EXCLUDED_ATTACHMENT_MIME,),
    )
    dec = evaluate_verdict(AuditSignals(False, False, False, True), cov)
    assert dec.verdict == Verdict.PASS
    assert dec.exit_code == ExitCode.PASS
    assert dec.signals.scope_intentionally_limited is True
    assert dec.coverage.explicit_exclusions == (ExplicitExclusion.EXCLUDED_ATTACHMENT_MIME,)


@pytest.mark.acceptance
def test_domain_scenario_empty_input_and_zero_rules_are_inconclusive() -> None:
    # Empty input (resources_scanned == 0)
    dec_empty = evaluate_verdict(
        AuditSignals(False, False, False, False),
        CoverageLedger(resources_scanned=0, applicable_rules_evaluated=4),
    )
    assert dec_empty.verdict == Verdict.INCONCLUSIVE
    assert dec_empty.exit_code == ExitCode.INCONCLUSIVE
    assert dec_empty.signals.incomplete_coverage is True

    # Zero applicable rules (applicable_rules_evaluated == 0)
    dec_no_rules = evaluate_verdict(
        AuditSignals(False, False, False, False),
        CoverageLedger(resources_scanned=3, applicable_rules_evaluated=0),
    )
    assert dec_no_rules.verdict == Verdict.INCONCLUSIVE
    assert dec_no_rules.signals.incomplete_coverage is True

    # All rules disabled
    dec_disabled = evaluate_verdict(
        AuditSignals(False, False, False, False),
        CoverageLedger(
            resources_scanned=3,
            applicable_rules_evaluated=0,
            unhandled_reasons=(CoverageReason.ALL_RULES_DISABLED,),
        ),
    )
    assert dec_disabled.verdict == Verdict.INCONCLUSIVE


@pytest.mark.acceptance
@pytest.mark.parametrize(
    "reason",
    [
        CoverageReason.UNSUPPORTED_ATTACHMENT_MIME,
        CoverageReason.SKIPPED_SYMLINK,
        CoverageReason.SKIPPED_JUNCTION,
        CoverageReason.SKIPPED_REPARSE_POINT,
        CoverageReason.SKIPPED_HARD_LINK,
    ],
)
def test_domain_scenario_unhandled_coverage_forces_inconclusive(reason: CoverageReason) -> None:
    cov = CoverageLedger(
        resources_scanned=2,
        applicable_rules_evaluated=2,
        unhandled_reasons=(reason,),
    )
    dec = evaluate_verdict(AuditSignals(False, False, False, False), cov)
    assert dec.verdict == Verdict.INCONCLUSIVE
    assert dec.signals.incomplete_coverage is True


@pytest.mark.acceptance
def test_domain_scenario_partial_audit_preserves_violation_under_error() -> None:
    # File 1 had a confirmed violation, File 2 hit a parse/IO error.
    cov = CoverageLedger(
        resources_scanned=1,
        applicable_rules_evaluated=2,
        unhandled_reasons=(CoverageReason.PARTIAL_EXECUTION_ERROR,),
    )
    dec = evaluate_verdict(AuditSignals(True, True, True, False), cov)
    assert dec.verdict == Verdict.ERROR
    assert dec.exit_code == ExitCode.ERROR
    assert dec.signals.confirmed_violations is True
    assert dec.signals.incomplete_coverage is True
