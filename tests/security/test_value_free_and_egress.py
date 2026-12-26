"""Security tests for value-free reporting, closed inventory, and 5 negative controls."""

from __future__ import annotations

import contextlib
import json
import socket
from pathlib import Path

import pytest
from tests.conftest import egress_guard_context

from deid_audit.io_guard import enumerate_inputs, read_bounded_json_document
from deid_audit.limits import ResourceLimits
from deid_audit.parser import parse_json_bytes
from deid_audit.sanitizer import (
    ASSURANCE_DISCLAIMER,
    AuditError,
    AuditException,
    AuditReport,
    ElementSegment,
    ErrorCode,
    Finding,
    FindingCategory,
    LogEvent,
    PlaceholderSegment,
    PlaceholderToken,
    RuleId,
    SafeLogger,
    Severity,
    StructuralPath,
    sanitize_exception,
    serialize_report_json,
    validate_file_alias,
)
from deid_audit.verdict import (
    AuditSignals,
    CoverageLedger,
    CoverageReason,
    ExitCode,
    Verdict,
    evaluate_verdict,
)
from deid_audit.walker import walk_fhir_resource

CANARY = "CANARY_PATIENT_X9K2"


@pytest.mark.security
def test_closed_structural_inventory_masks_alphanumeric_custom_key() -> None:
    # Alphanumeric key NOT in closed FHIR R4 inventory MUST become <custom_key>
    obj = {
        "resourceType": "Patient",
        "patientSecretId999": CANARY,
        f"ext_{CANARY}": "val",
    }
    res = walk_fhir_resource(obj, ResourceLimits(), file_alias="input_001")
    rendered = [n.path.render() for n in res.nodes]
    for path_str in rendered:
        assert "patientSecretId999" not in path_str
        assert CANARY not in path_str
    assert any("<custom_key>" in p for p in rendered)

    with pytest.raises(ValueError, match="closed FHIR R4 inventory"):
        ElementSegment("patientSecretId999")


@pytest.mark.security
def test_direct_construction_and_nested_bypass_rejected() -> None:
    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))

    with pytest.raises(ValueError, match="file_alias"):
        validate_file_alias(f"Jane_{CANARY}.json")

    with pytest.raises((ValueError, TypeError)):
        Finding(
            rule_id=CANARY,  # type: ignore[arg-type]
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias="input_001",
            path=safe_path,
        )

    with pytest.raises((ValueError, TypeError)):
        Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias=f"Jane_{CANARY}.json",
            path=safe_path,
        )

    with pytest.raises((ValueError, TypeError)):
        Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias="input_001",
            path="Patient.id",  # type: ignore[arg-type]
        )

    with pytest.raises((ValueError, TypeError)):
        Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias="input_001",
            path=safe_path,
            count=True,  # type: ignore[arg-type]
        )

    with pytest.raises((ValueError, TypeError)):
        AuditError(
            error_code=ErrorCode.ERR_INVALID_JSON,
            file_alias="input_001",
            path={"nested": CANARY},  # type: ignore[arg-type]
        )

    # Disclaimer tampering rejected
    cov = CoverageLedger(resources_scanned=1, applicable_rules_evaluated=1)
    sig = AuditSignals(False, False, False, False)
    with pytest.raises(ValueError, match="ASSURANCE_DISCLAIMER"):
        AuditReport(
            verdict=Verdict.PASS,
            exit_code=ExitCode.PASS,
            signals=sig,
            coverage=cov,
            assurance_disclaimer=f"Guaranteed anonymization {CANARY}",
        )


@pytest.mark.security
def test_end_to_end_sentinel_zero_leak_and_no_hashes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad_file = tmp_path / f"Jane_{CANARY}.json"
    bad_file.write_text(f'{{"resourceType":"Patient","ext_{CANARY}":"{CANARY}', "utf-8")

    limits = ResourceLimits()
    accepted, _errors, _reasons = enumerate_inputs(tmp_path, limits)
    assert len(accepted) == 1
    alias = accepted[0].alias
    assert CANARY not in alias

    raw = read_bounded_json_document(accepted[0], tmp_path, limits)
    collected_errors: list[AuditError] = []
    try:
        parse_json_bytes(raw, limits, file_alias=alias)
    except AuditException as exc:
        collected_errors.append(exc.error)

    log_lines: list[str] = []
    logger = SafeLogger(sink=log_lines.append)
    log_lines_extra = logger.emit(
        LogEvent.PARSE_FAILED,
        file_alias=alias,
        error_code=ErrorCode.ERR_INVALID_JSON,
        path=StructuralPath(
            (ElementSegment("Patient"), PlaceholderSegment(PlaceholderToken.CUSTOM_KEY))
        ),
        line_number=1,
    )
    sanitized_exc = sanitize_exception(ValueError(f"leaked {CANARY}"), file_alias=alias)

    cov = CoverageLedger(resources_scanned=0, applicable_rules_evaluated=1)
    sig = AuditSignals(True, False, True, False)
    dec = evaluate_verdict(sig, cov)
    report = AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=dec.coverage,
        errors=(*collected_errors, sanitized_exc),
    )
    payload = serialize_report_json(report, limits)
    captured = capsys.readouterr()

    combined = "\n".join([payload, *log_lines, log_lines_extra, captured.out, captured.err])
    assert CANARY not in combined
    assert f"Jane_{CANARY}.json" not in combined
    parsed = json.loads(payload)
    assert parsed["assurance_disclaimer"] == ASSURANCE_DISCLAIMER
    assert "hash" not in payload.lower()


# ---------------------------------------------------------------------------
# Minimum 5 explicit negative-control / mutation self-tests
# ---------------------------------------------------------------------------


@pytest.mark.security
def test_negative_control_1_sanitizer_bypass_detected() -> None:
    import deid_audit.sanitizer as sanitizer_mod

    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))

    # Intact sanitizer rejects raw canary in file_alias before serialization.
    with pytest.raises(ValueError, match="file_alias"):
        sanitizer_mod.Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias=f"leaked_{CANARY}.json",
            path=safe_path,
        )

    # Real runtime mutation bypassing validate_file_alias MUST leak canary through
    # serialize_report_json and fail the value-free sentinel assertion.
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(sanitizer_mod, "validate_file_alias", lambda alias: alias)
        bad_finding = sanitizer_mod.Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias=f"leaked_{CANARY}.json",
            path=safe_path,
        )
        rep = sanitizer_mod.AuditReport(
            verdict=Verdict.FAIL,
            exit_code=ExitCode.FAIL,
            signals=AuditSignals(False, True, False, False),
            coverage=CoverageLedger(1, 1),
            findings=(bad_finding,),
        )
        serialized = sanitizer_mod.serialize_report_json(rep)
        with pytest.raises(AssertionError):
            assert CANARY not in serialized
    finally:
        mp.undo()


@pytest.mark.security
def test_negative_control_2_caught_network_attempt_still_fails_guard() -> None:
    def _run_guarded_caught_attempt() -> None:
        with egress_guard_context(), contextlib.suppress(Exception):
            socket.getaddrinfo("example.invalid", 443)

    with pytest.raises(AssertionError, match="Unexpected egress/subprocess attempts"):
        _run_guarded_caught_attempt()


@pytest.mark.security
def test_negative_control_3_depth_guard_bypass_hits_json_loads() -> None:
    import deid_audit.parser as parser_mod

    deep = (("[" * 80) + "1" + ("]" * 80)).encode("utf-8")
    called = False
    real_loads = json.loads

    def _spy(*args: object, **kwargs: object) -> object:
        nonlocal called
        called = True
        return real_loads(*args, **kwargs)  # type: ignore[arg-type]

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(json, "loads", _spy)
        # Intact pre-parse depth guard rejects deep JSON before json.loads.
        with pytest.raises(AuditException) as exc_info:
            parser_mod.parse_json_bytes(
                deep,
                ResourceLimits(max_depth=64),
                file_alias="input_001",
            )
        assert exc_info.value.error.error_code == ErrorCode.ERR_DEPTH_LIMIT
        assert called is False

        # Real runtime mutation disabling check_json_depth MUST hit json.loads spy.
        mp.setattr(parser_mod, "check_json_depth", lambda *_a, **_kw: None)
        parser_mod.parse_json_bytes(
            deep,
            ResourceLimits(max_depth=64),
            file_alias="input_001",
        )
        with pytest.raises(AssertionError):
            assert called is False
    finally:
        mp.undo()


@pytest.mark.security
def test_negative_control_4_unsupported_pdf_cannot_return_pass() -> None:
    import deid_audit.verdict as verdict_mod
    from deid_audit.verdict import VerdictDecision

    pdf_doc = {
        "resourceType": "DocumentReference",
        "content": [
            {
                "attachment": {
                    "contentType": "application/pdf",
                    "data": "JVBERi0xLjQK",
                }
            }
        ],
    }
    walked = walk_fhir_resource(pdf_doc, ResourceLimits(), file_alias="input_001")
    assert CoverageReason.UNSUPPORTED_ATTACHMENT_MIME in walked.coverage_reasons
    cov = CoverageLedger(
        resources_scanned=walked.resources_scanned,
        applicable_rules_evaluated=1,
        unhandled_reasons=walked.coverage_reasons,
    )
    dec = verdict_mod.evaluate_verdict(AuditSignals(False, False, False, False), cov)
    assert dec.verdict == Verdict.INCONCLUSIVE

    # Real runtime mutation forcing evaluate_verdict to drop unsupported coverage
    # MUST fail the INCONCLUSIVE assertion.
    def _bypass_evaluate(signals: AuditSignals, coverage: CoverageLedger) -> VerdictDecision:
        return VerdictDecision(
            verdict=Verdict.PASS,
            exit_code=ExitCode.PASS,
            signals=signals,
            coverage=coverage,
        )

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(verdict_mod, "evaluate_verdict", _bypass_evaluate)
        mutated_dec = verdict_mod.evaluate_verdict(AuditSignals(False, False, False, False), cov)
        with pytest.raises(AssertionError):
            assert mutated_dec.verdict == Verdict.INCONCLUSIVE
    finally:
        mp.undo()


@pytest.mark.security
def test_negative_control_5_float_overflow_cannot_pass_finiteness_check() -> None:
    import math

    import deid_audit.parser as parser_mod

    raw = b'{"v": 1e9999}'
    def _assert_overflow_rejected() -> None:
        observed_code: ErrorCode | None = None
        parsed: object = None
        try:
            parsed = parser_mod.parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
        except AuditException as exc:
            observed_code = exc.error.error_code
        assert observed_code == ErrorCode.ERR_NON_FINITE_NUMBER, (
            f"Expected ERR_NON_FINITE_NUMBER, got {parsed!r}"
        )

    # Intact parse_float guard rejects overflow literal with ERR_NON_FINITE_NUMBER.
    _assert_overflow_rejected()

    # Real runtime mutation replacing _reject_non_finite_float with plain float
    # MUST bypass ERR_NON_FINITE_NUMBER and fail the guard assertion.
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(
            parser_mod,
            "_reject_non_finite_float",
            lambda token, **_kw: float(token),
        )
        with pytest.raises(AssertionError, match="Expected ERR_NON_FINITE_NUMBER"):
            _assert_overflow_rejected()
        mutated = parser_mod.parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    finally:
        mp.undo()

    assert isinstance(mutated, dict)
    assert not math.isfinite(mutated["v"])
