"""Closed verdict enums, coverage ledger, and 16-state truth-table evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum


class Verdict(StrEnum):
    """Top-level audit verdict."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


class ExitCode(IntEnum):
    """Process exit codes mapped strictly from Verdict."""

    PASS = 0
    FAIL = 1
    INCONCLUSIVE = 2
    ERROR = 3


class CoverageReason(StrEnum):
    """Closed vocabulary for incomplete or skipped audit coverage."""

    EMPTY_INPUT = "EMPTY_INPUT"
    NO_APPLICABLE_RULES = "NO_APPLICABLE_RULES"
    ALL_RULES_DISABLED = "ALL_RULES_DISABLED"
    UNSUPPORTED_ATTACHMENT_MIME = "UNSUPPORTED_ATTACHMENT_MIME"
    UNSUPPORTED_BINARY_PAYLOAD = "UNSUPPORTED_BINARY_PAYLOAD"
    OVERSIZED_ATTACHMENT = "OVERSIZED_ATTACHMENT"
    MALFORMED_ATTACHMENT = "MALFORMED_ATTACHMENT"
    EMPTY_ATTACHMENT = "EMPTY_ATTACHMENT"
    SKIPPED_SYMLINK = "SKIPPED_SYMLINK"
    SKIPPED_JUNCTION = "SKIPPED_JUNCTION"
    SKIPPED_REPARSE_POINT = "SKIPPED_REPARSE_POINT"
    SKIPPED_HARD_LINK = "SKIPPED_HARD_LINK"
    SKIPPED_SPECIAL_FILE = "SKIPPED_SPECIAL_FILE"
    CASE_COLLISION = "CASE_COLLISION"
    PARTIAL_EXECUTION_ERROR = "PARTIAL_EXECUTION_ERROR"
    RESOURCE_LIMIT_REACHED = "RESOURCE_LIMIT_REACHED"
    UNTRUSTED_RECORD_CORRESPONDENCE = "UNTRUSTED_RECORD_CORRESPONDENCE"
    EXTERNAL_UNVERIFIABLE = "EXTERNAL_UNVERIFIABLE"
    MISSING_REFERENCE_YEAR = "MISSING_REFERENCE_YEAR"
    UNSUPPORTED_TEMPORAL_MODE = "UNSUPPORTED_TEMPORAL_MODE"
    UNSUPPORTED_FHIR_VERSION = "UNSUPPORTED_FHIR_VERSION"
    UNVERIFIED_REFERENCE = "UNVERIFIED_REFERENCE"
    UNSUPPORTED_RESOURCE_TYPE = "UNSUPPORTED_RESOURCE_TYPE"
    OVERSIZED_NARRATIVE = "OVERSIZED_NARRATIVE"
    TEMPORAL_PAIR_INCOMPLETE = "TEMPORAL_PAIR_INCOMPLETE"
    TEMPORAL_VALUE_INVALID = "TEMPORAL_VALUE_INVALID"


class FindingClass(StrEnum):
    """Five explicit finding classification tiers for differential and policy checks."""

    CONFIRMED_SYNTHETIC_CANARY = "CONFIRMED_SYNTHETIC_CANARY"
    CONTEXT_DEPENDENT_IDENTIFIER = "CONTEXT_DEPENDENT_IDENTIFIER"
    AMBIGUOUS_PATTERN = "AMBIGUOUS_PATTERN"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    UNSUPPORTED_CASE = "UNSUPPORTED_CASE"


class ConfidenceTier(StrEnum):
    """Static confidence tier attached to each finding."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ExplicitExclusion(StrEnum):
    """Closed vocabulary for intentionally excluded audit scopes."""

    OUT_OF_SCOPE_RESOURCE_TYPE = "OUT_OF_SCOPE_RESOURCE_TYPE"
    EXCLUDED_ATTACHMENT_MIME = "EXCLUDED_ATTACHMENT_MIME"
    EXCLUDED_NARRATIVE_SURFACE = "EXCLUDED_NARRATIVE_SURFACE"
    SYNTHETIC_PROFILE_SUBSET = "SYNTHETIC_PROFILE_SUBSET"
    META_LAST_UPDATED_EXCLUDED = "META_LAST_UPDATED_EXCLUDED"
    AGE_OVER_89_TOP_CODED = "AGE_OVER_89_TOP_CODED"
    POLICY_STRIPPED_REFERENCE = "POLICY_STRIPPED_REFERENCE"
    REFERENCE_CHECK_DISABLED = "REFERENCE_CHECK_DISABLED"
    TEMPORAL_CHECK_DISABLED = "TEMPORAL_CHECK_DISABLED"
    DATE_PRECISION_RULE_EXCLUDED = "DATE_PRECISION_RULE_EXCLUDED"


def _require_non_negative_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be a strict int (not bool)")
    if value < 0:
        raise ValueError(f"{name} must be >= 0")


@dataclass(frozen=True, slots=True)
class CoverageLedger:
    """Tracks scanned resources, evaluated rules, unhandled gaps, and explicit exclusions."""

    resources_scanned: int = 0
    applicable_rules_evaluated: int = 0
    unhandled_reasons: tuple[CoverageReason, ...] = ()
    explicit_exclusions: tuple[ExplicitExclusion, ...] = ()

    def __post_init__(self) -> None:
        _require_non_negative_int("resources_scanned", self.resources_scanned)
        _require_non_negative_int("applicable_rules_evaluated", self.applicable_rules_evaluated)
        if not isinstance(self.unhandled_reasons, tuple) or not all(
            isinstance(r, CoverageReason) for r in self.unhandled_reasons
        ):
            raise TypeError("unhandled_reasons must be a tuple of CoverageReason")
        if not isinstance(self.explicit_exclusions, tuple) or not all(
            isinstance(e, ExplicitExclusion) for e in self.explicit_exclusions
        ):
            raise TypeError("explicit_exclusions must be a tuple of ExplicitExclusion")

    def has_incomplete_coverage(self) -> bool:
        return (
            self.resources_scanned == 0
            or self.applicable_rules_evaluated == 0
            or len(self.unhandled_reasons) > 0
        )

    def has_intentional_scope_limit(self) -> bool:
        return len(self.explicit_exclusions) > 0


@dataclass(frozen=True, slots=True)
class AuditSignals:
    """Orthogonal boolean signals feeding the 16-state verdict truth table."""

    execution_errors: bool
    confirmed_violations: bool
    incomplete_coverage: bool
    scope_intentionally_limited: bool

    def __post_init__(self) -> None:
        for field_name in (
            "execution_errors",
            "confirmed_violations",
            "incomplete_coverage",
            "scope_intentionally_limited",
        ):
            if not isinstance(getattr(self, field_name), bool):
                raise TypeError(f"{field_name} must be a bool")


@dataclass(frozen=True, slots=True)
class VerdictDecision:
    """Evaluated verdict preserving all orthogonal signals and coverage ledger."""

    verdict: Verdict
    exit_code: ExitCode
    signals: AuditSignals
    coverage: CoverageLedger


def evaluate_verdict(signals: AuditSignals, coverage: CoverageLedger) -> VerdictDecision:
    """Evaluate the 16-state verdict truth table with vacuous-run enforcement."""
    if not isinstance(signals, AuditSignals):
        raise TypeError("signals must be AuditSignals")
    if not isinstance(coverage, CoverageLedger):
        raise TypeError("coverage must be CoverageLedger")

    effective_incomplete = signals.incomplete_coverage or coverage.has_incomplete_coverage()
    effective_scope_limited = (
        signals.scope_intentionally_limited or coverage.has_intentional_scope_limit()
    )

    final_signals = AuditSignals(
        execution_errors=signals.execution_errors,
        confirmed_violations=signals.confirmed_violations,
        incomplete_coverage=effective_incomplete,
        scope_intentionally_limited=effective_scope_limited,
    )

    if final_signals.execution_errors:
        verdict = Verdict.ERROR
        exit_code = ExitCode.ERROR
    elif final_signals.confirmed_violations:
        verdict = Verdict.FAIL
        exit_code = ExitCode.FAIL
    elif final_signals.incomplete_coverage:
        verdict = Verdict.INCONCLUSIVE
        exit_code = ExitCode.INCONCLUSIVE
    else:
        if final_signals.scope_intentionally_limited and not coverage.explicit_exclusions:
            raise ValueError(
                "PASS with scope_intentionally_limited requires non-empty explicit_exclusions"
            )
        verdict = Verdict.PASS
        exit_code = ExitCode.PASS

    return VerdictDecision(
        verdict=verdict,
        exit_code=exit_code,
        signals=final_signals,
        coverage=coverage,
    )
