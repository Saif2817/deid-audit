"""Independent adversarial security and edge-case tests for the core engine."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from deid_audit.io_guard import (
    enumerate_inputs,
    validate_lexical_path,
    validate_output_path_no_overlap,
)
from deid_audit.limits import ResourceLimits
from deid_audit.parser import parse_json_bytes, parse_ndjson_line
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
    ExplicitExclusion,
    Verdict,
    evaluate_verdict,
)
from deid_audit.walker import (
    WalkBudget,
    decode_attachment_base64,
    walk_fhir_resource,
)

CANARY = "CANARY_WP01_REVIEW_7Z4M"


# ---------------------------------------------------------------------------
# 1. Pre-parse depth scanner and parser/walker depth consistency
# ---------------------------------------------------------------------------


@pytest.mark.security
def test_review_depth_scanner_escaped_quotes_and_backslashes_no_false_reject() -> None:
    # Escaped backslash followed by escaped quote (\\\") inside string MUST NOT close string.
    payload = r'{"a": "\\\"' + ("{" * 70) + '"}'
    parsed = parse_json_bytes(
        payload.encode("utf-8"),
        ResourceLimits(max_depth=64),
        file_alias="input_001",
    )
    assert isinstance(parsed, dict)
    assert "a" in parsed


@pytest.mark.security
def test_review_depth_scanner_real_depth_65_after_escaped_string_rejected_before_loads() -> None:
    prefix = r'{"a": "\\\"", "b": '
    deep = prefix + ("[" * 64) + "1" + ("]" * 64) + "}"
    called = False
    real_loads = json.loads

    def _spy(*args: object, **kwargs: object) -> object:
        nonlocal called
        called = True
        return real_loads(*args, **kwargs)  # type: ignore[arg-type]

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(json, "loads", _spy)
        with pytest.raises(AuditException) as exc_info:
            parse_json_bytes(
                deep.encode("utf-8"),
                ResourceLimits(max_depth=64),
                file_alias="input_001",
            )
        assert exc_info.value.error.error_code == ErrorCode.ERR_DEPTH_LIMIT
        assert called is False
    finally:
        mp.undo()


@pytest.mark.security
def test_review_parser_and_walker_depth_consistency_at_exact_max_depth() -> None:
    # A depth-1 FHIR resource accepted by parse_json_bytes(max_depth=1) MUST walk cleanly.
    raw = b'{"resourceType":"Patient","id":"1"}'
    limits = ResourceLimits(max_depth=1)
    parsed = parse_json_bytes(raw, limits, file_alias="input_001")
    walked = walk_fhir_resource(parsed, limits, file_alias="input_001")
    assert walked.errors == ()
    assert walked.resources_scanned == 1


# ---------------------------------------------------------------------------
# 2. Duplicate JSON keys (nested arrays & Unicode escapes)
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.parametrize(
    "raw",
    [
        b'{"entry":[{"id":"1","id":"2"}]}',
        rb'{"a":1,"\u0061":2}',
        rb'{"entry":[{"resource":{"id":"1","\u0069d":"2"}}]}',
    ],
)
def test_review_duplicate_keys_nested_and_unicode_escape_rejected(raw: bytes) -> None:
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_DUPLICATE_JSON_KEY


# ---------------------------------------------------------------------------
# 3. Numeric safety: nested float overflow, negative overflow, int flood, NDJSON limit
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.parametrize(
    "raw",
    [
        b'{"value":[1e9999]}',
        b'{"value":[-1e9999]}',
        b'{"value":{"nested":[1e309]}}',
    ],
)
def test_review_nested_float_overflow_rejected(raw: bytes) -> None:
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_NON_FINITE_NUMBER


@pytest.mark.security
def test_review_huge_integer_digit_flood_sanitized_and_string_allowed() -> None:
    flood = ("1" + ("0" * 5000)).encode("ascii")
    raw = b'{"n": ' + flood + b"}"
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_JSON
    assert "0" * 50 not in exc_info.value.error.render_message()

    # String representation of large numbers remains valid JSON text
    str_ok = parse_json_bytes(b'{"s": "1e9999"}', ResourceLimits(), file_alias="input_001")
    assert str_ok == {"s": "1e9999"}


@pytest.mark.security
def test_review_ndjson_line_respects_max_ndjson_line_bytes_independently() -> None:
    limits = ResourceLimits(max_json_bytes=20, max_ndjson_line_bytes=100)
    parsed = parse_ndjson_line(
        b'{"resourceType":"Patient","id":"1"}',
        limits,
        file_alias="input_001",
        line_number=1,
    )
    assert isinstance(parsed, dict)


# ---------------------------------------------------------------------------
# 4. Base64 adversarial inputs & Attachment traversal
# ---------------------------------------------------------------------------


def _att_path() -> StructuralPath:
    return StructuralPath((ElementSegment("DocumentReference"), ElementSegment("data")))


@pytest.mark.security
@pytest.mark.parametrize("limit", [6, 7, 8])  # mod 3 == 0, 1, 2
def test_review_base64_exact_and_plus_one_for_all_mod3(limit: int) -> None:
    limits = ResourceLimits(max_b64_bytes=limit, max_total_b64_decoded_bytes=1024)
    ok_b64 = base64.b64encode(b"X" * limit).decode("ascii")
    over_b64 = base64.b64encode(b"X" * (limit + 1)).decode("ascii")

    decoded, reason, err = decode_attachment_base64(
        "text/plain",
        ok_b64,
        limits,
        WalkBudget(limits=limits),
        file_alias="input_001",
        path=_att_path(),
    )
    assert decoded == "X" * limit
    assert reason is None
    assert err is None

    decoded2, reason2, err2 = decode_attachment_base64(
        "text/plain",
        over_b64,
        limits,
        WalkBudget(limits=limits),
        file_alias="input_001",
        path=_att_path(),
    )
    assert decoded2 is None
    assert reason2 == CoverageReason.OVERSIZED_ATTACHMENT
    assert err2 is not None
    assert err2.error_code == ErrorCode.ERR_B64_SIZE_LIMIT


@pytest.mark.security
@pytest.mark.parametrize("bad_b64", ["====", "QUJD=", "AA=", "A===", "QU\x00D"])
def test_review_base64_broken_padding_rejected(bad_b64: str) -> None:
    limits = ResourceLimits(max_b64_bytes=64, max_total_b64_decoded_bytes=1024)
    decoded, reason, err = decode_attachment_base64(
        "text/plain",
        bad_b64,
        limits,
        WalkBudget(limits=limits),
        file_alias="input_001",
        path=_att_path(),
    )
    assert decoded is None
    assert reason == CoverageReason.MALFORMED_ATTACHMENT
    assert err is not None
    assert err.error_code == ErrorCode.ERR_MALFORMED_BASE64


@pytest.mark.security
def test_review_base64_mime_parameters_and_multi_resource_cumulative_cap() -> None:
    limits = ResourceLimits(max_b64_bytes=32, max_total_b64_decoded_bytes=15)
    budget = WalkBudget(limits=limits)

    # Disallowed MIME masquerading with .txt filename parameter MUST NOT decode
    pdf_doc = {
        "resourceType": "DocumentReference",
        "content": [
            {
                "attachment": {
                    "contentType": "application/pdf; name=foo.txt",
                    "data": base64.b64encode(CANARY.encode()).decode("ascii"),
                }
            }
        ],
    }
    res_pdf = walk_fhir_resource(pdf_doc, limits, file_alias="input_001", budget=budget)
    assert CoverageReason.UNSUPPORTED_ATTACHMENT_MIME in res_pdf.coverage_reasons
    assert budget.total_b64_decoded_bytes == 0
    assert not any(n.source_kind == "base64_text" for n in res_pdf.nodes)

    # Multi-resource cumulative cap across separate walk_fhir_resource calls
    chunk = base64.b64encode(b"1234567890").decode("ascii")  # 10 bytes
    doc1 = {
        "resourceType": "DocumentReference",
        "content": [{"attachment": {"contentType": "text/plain; charset=utf-8", "data": chunk}}],
    }
    doc2 = {
        "resourceType": "DocumentReference",
        "content": [{"attachment": {"contentType": "text/plain; charset=utf-8", "data": chunk}}],
    }
    r1 = walk_fhir_resource(doc1, limits, file_alias="input_001", budget=budget)
    r2 = walk_fhir_resource(doc2, limits, file_alias="input_002", budget=budget)
    assert r1.errors == ()
    assert budget.total_b64_decoded_bytes == 10
    assert any(e.error_code == ErrorCode.ERR_TOTAL_B64_LIMIT for e in r2.errors)
    assert CoverageReason.OVERSIZED_ATTACHMENT in r2.coverage_reasons


@pytest.mark.security
def test_review_extension_value_attachment_without_mime_records_incomplete_coverage() -> None:
    obj = {
        "resourceType": "Patient",
        "extension": [
            {
                "url": "https://example.invalid/custom-att",
                "valueAttachment": {
                    "data": base64.b64encode(b"SYNTHETIC_NOTE").decode("ascii"),
                },
            }
        ],
    }
    res = walk_fhir_resource(obj, ResourceLimits(), file_alias="input_001")
    assert CoverageReason.UNSUPPORTED_ATTACHMENT_MIME in res.coverage_reasons


# ---------------------------------------------------------------------------
# 5. Structural path & sanitizer bypass attempts
# ---------------------------------------------------------------------------


@pytest.mark.security
def test_review_walker_value_x_contained_in_bundle_and_camel_case_custom_key() -> None:
    bundle = {
        "resourceType": "Bundle",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "patientSecretToken": CANARY,
                    "contained": [
                        {
                            "resourceType": "Observation",
                            "valueQuantity": {"value": 42, "unit": "mg"},
                            "extension": [
                                {
                                    "url": "https://example.invalid/ext",
                                    "valueIdentifier": {"value": CANARY},
                                }
                            ],
                        }
                    ],
                }
            }
        ],
    }
    res = walk_fhir_resource(bundle, ResourceLimits(), file_alias="input_001")
    rendered = [n.path.render() for n in res.nodes]
    assert res.resources_scanned == 3
    assert all("patientSecretToken" not in p for p in rendered)
    assert all(CANARY not in p for p in rendered)
    assert any(p == "Bundle.entry[0].resource.<custom_key>" for p in rendered)
    assert any(
        p == "Bundle.entry[0].resource.contained[0].valueQuantity.value" for p in rendered
    )
    assert any(n.resource_type == "Observation" for n in res.nodes)


@pytest.mark.security
def test_review_str_subclass_spoofing_rejected_by_sanitizer() -> None:
    class EvilStr(str):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

        def __hash__(self) -> int:
            return hash("id")

    with pytest.raises((TypeError, ValueError)):
        validate_file_alias(EvilStr(f"leaked_{CANARY}.json"))

    with pytest.raises((TypeError, ValueError)):
        ElementSegment(EvilStr(f"custom_{CANARY}"))

    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))
    with pytest.raises((TypeError, ValueError)):
        AuditReport(
            verdict=Verdict.PASS,
            exit_code=ExitCode.PASS,
            signals=AuditSignals(False, False, False, False),
            coverage=CoverageLedger(1, 1),
            assurance_disclaimer=EvilStr(f"Guaranteed anonymization {CANARY}"),
        )

    # Also verify SafeLogger rejects EvilStr file_alias
    logger = SafeLogger()
    with pytest.raises((TypeError, ValueError)):
        logger.emit(
            LogEvent.PARSE_FAILED,
            file_alias=EvilStr(f"leaked_{CANARY}.json"),
            path=safe_path,
        )


@pytest.mark.security
def test_review_mutable_nested_dict_and_canary_leak_resistance() -> None:
    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))
    with pytest.raises(TypeError):
        Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias="input_001",
            path=safe_path,
            line_number={"bad": CANARY},  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError):
        AuditError(
            error_code=ErrorCode.ERR_INTERNAL,
            file_alias="input_001",
            byte_offset={"bad": CANARY},  # type: ignore[arg-type]
        )

    # Canary leakage check across malformed UTF-8 + exception formatting + logger
    raw_bad = f'{{"name":"{CANARY}\xff"}}'.encode("latin-1")
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw_bad, ResourceLimits(), file_alias="input_001")
    sanitized = sanitize_exception(ValueError(f"raw {CANARY}"), file_alias="input_001")
    log_line = SafeLogger().emit(
        LogEvent.PARSE_FAILED,
        file_alias="input_001",
        error_code=exc_info.value.error.error_code,
        path=safe_path,
    )
    cov = CoverageLedger(resources_scanned=0, applicable_rules_evaluated=1)
    dec = evaluate_verdict(AuditSignals(True, False, True, False), cov)
    rep = AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=dec.coverage,
        errors=(exc_info.value.error, sanitized),
    )
    js = serialize_report_json(rep, ResourceLimits())
    for surface in (str(exc_info.value), exc_info.value.error.render_message(), log_line, js):
        assert CANARY not in surface
    assert json.loads(js)["assurance_disclaimer"] == ASSURANCE_DISCLAIMER


# ---------------------------------------------------------------------------
# 6. Windows lexical & NTFS edge cases
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_path",
    [
        "sub. /a.json",
        "a/sub. /b.json",
        "NUL.tar.gz",
        "sub/COM1.tar.gz",
        "F:foo.json",
    ],
)
def test_review_windows_lexical_smuggling_variants_rejected(bad_path: str) -> None:
    with pytest.raises(AuditException) as exc_info:
        validate_lexical_path(bad_path)
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_PATH


@pytest.mark.security
def test_review_nested_case_collision_and_nested_hard_link_rejected(tmp_path: Path) -> None:
    root = tmp_path / "root"
    sub = root / "nested"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()

    # Nested case collision (simulated sibling collision inside nested subdir on NTFS)
    sample = sub / "Obs.json"
    sample.write_text('{"resourceType":"Observation"}', "utf-8")
    real_scandir = os.scandir

    class _FakeEntry:
        def __init__(self, name: str, path: Path) -> None:
            self.name = name
            self.path = str(path)

    class _FakeScandir:
        def __enter__(self) -> list[_FakeEntry]:
            return [_FakeEntry("Obs.json", sample), _FakeEntry("obs.json", sample)]

        def __exit__(self, *args: object) -> None:
            return None

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(
            os,
            "scandir",
            lambda p=".": _FakeScandir() if Path(p) == sub else real_scandir(p),
        )
        accepted_cc, errors_cc, reasons_cc = enumerate_inputs(root, ResourceLimits())
        assert accepted_cc == []
        assert any(e.error_code == ErrorCode.ERR_CASE_COLLISION for e in errors_cc)
        assert CoverageReason.CASE_COLLISION in reasons_cc
    finally:
        mp.undo()

    sample.unlink()

    # Nested hard link inside subdirectory
    orig = outside / "orig.json"
    orig.write_text('{"resourceType":"Patient"}', "utf-8")
    nested_link = sub / "linked.json"
    os.link(orig, nested_link)

    accepted, errors, reasons = enumerate_inputs(root, ResourceLimits())
    assert accepted == []
    assert any(e.error_code == ErrorCode.ERR_HARD_LINK_REJECTED for e in errors)
    assert CoverageReason.SKIPPED_HARD_LINK in reasons


@pytest.mark.security
def test_review_nested_ntfs_junction_and_junction_output_overlap_rejected(
    tmp_path: Path, harness_run_cmd: Any
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test requires win32")

    root = tmp_path / "root"
    sub = root / "sub"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    (outside / "secret.json").write_text('{"resourceType":"Patient"}', "utf-8")
    (root / "ok.json").write_text('{"resourceType":"Patient"}', "utf-8")

    nested_junc = sub / "junc"
    res1 = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(nested_junc), str(outside)])
    assert res1.returncode == 0, f"mklink /J failed: {res1.stderr}"

    accepted, errors, reasons = enumerate_inputs(root, ResourceLimits())
    assert [a.canonical_path.name for a in accepted] == ["ok.json"]
    assert any(
        e.error_code in {ErrorCode.ERR_JUNCTION_REJECTED, ErrorCode.ERR_REPARSE_POINT_REJECTED}
        for e in errors
    )
    assert any(
        r in {CoverageReason.SKIPPED_JUNCTION, CoverageReason.SKIPPED_REPARSE_POINT}
        for r in reasons
    )

    # Junction pointing from outside into input root MUST NOT bypass output overlap detection.
    out_junc = tmp_path / "out_alias_junc"
    res2 = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(out_junc), str(root)])
    assert res2.returncode == 0, f"mklink /J failed: {res2.stderr}"

    with pytest.raises(AuditException) as exc_info:
        validate_output_path_no_overlap(out_junc / "report.json", root, accepted)
    assert exc_info.value.error.error_code == ErrorCode.ERR_IO_PATH_OVERLAP


# ---------------------------------------------------------------------------
# 7. Truth-table edge cases
# ---------------------------------------------------------------------------


@pytest.mark.acceptance
def test_review_explicit_exclusion_with_zero_resources_is_inconclusive() -> None:
    cov = CoverageLedger(
        resources_scanned=0,
        applicable_rules_evaluated=3,
        explicit_exclusions=(ExplicitExclusion.EXCLUDED_ATTACHMENT_MIME,),
    )
    dec = evaluate_verdict(AuditSignals(False, False, False, True), cov)
    assert dec.verdict == Verdict.INCONCLUSIVE
    assert dec.exit_code == ExitCode.INCONCLUSIVE
    assert dec.signals.incomplete_coverage is True
    assert dec.signals.scope_intentionally_limited is True


@pytest.mark.acceptance
def test_review_partial_audit_file1_fail_plus_file2_error_preserves_findings() -> None:
    finding = Finding(
        rule_id=RuleId.RESIDUAL_IDENTIFIER,
        category=FindingCategory.DIRECT_IDENTIFIER,
        severity=Severity.HIGH,
        file_alias="input_001",
        path=StructuralPath((ElementSegment("Patient"), ElementSegment("id"))),
    )
    err = AuditError(ErrorCode.ERR_INVALID_JSON, file_alias="input_002", line_number=1)
    cov = CoverageLedger(
        resources_scanned=1,
        applicable_rules_evaluated=2,
        unhandled_reasons=(CoverageReason.PARTIAL_EXECUTION_ERROR,),
    )
    dec = evaluate_verdict(AuditSignals(True, True, True, False), cov)
    rep = AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=dec.coverage,
        findings=(finding,),
        errors=(err,),
    )
    assert rep.verdict == Verdict.ERROR
    assert rep.exit_code == ExitCode.ERROR
    assert rep.signals.confirmed_violations is True
    parsed = json.loads(serialize_report_json(rep))
    assert parsed["verdict"] == "ERROR"
    assert parsed["exit_code"] == 3
    assert parsed["signals"]["confirmed_violations"] is True
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["file_alias"] == "input_001"
    assert len(parsed["errors"]) == 1
    assert parsed["errors"][0]["file_alias"] == "input_002"


# ---------------------------------------------------------------------------
# 8. Real negative-control mutation checks against actual deid_audit functions
# ---------------------------------------------------------------------------


@pytest.mark.security
def test_review_real_negative_control_depth_guard_mutation_hits_json_loads() -> None:
    import deid_audit.parser as parser_mod

    deep = (("[" * 80) + "1" + ("]" * 80)).encode("utf-8")
    loads_called = False
    real_loads = json.loads

    def _spy(*args: object, **kwargs: object) -> object:
        nonlocal loads_called
        loads_called = True
        return real_loads(*args, **kwargs)  # type: ignore[arg-type]

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(json, "loads", _spy)
        # Normal execution MUST reject before json.loads
        with pytest.raises(AuditException) as exc_info:
            parser_mod.parse_json_bytes(deep, ResourceLimits(max_depth=64), file_alias="input_001")
        assert exc_info.value.error.error_code == ErrorCode.ERR_DEPTH_LIMIT
        assert loads_called is False

        # Mutate actual deid_audit.parser.check_json_depth to a no-op -> spy MUST trigger
        mp.setattr(parser_mod, "check_json_depth", lambda *_a, **_kw: None)
        parser_mod.parse_json_bytes(deep, ResourceLimits(max_depth=64), file_alias="input_001")
        assert loads_called is True
    finally:
        mp.undo()


@pytest.mark.security
def test_review_real_negative_control_sanitizer_mutation_leaks_canary() -> None:
    import deid_audit.sanitizer as sanitizer_mod

    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(sanitizer_mod, "validate_file_alias", lambda alias: alias)
        bad_finding = Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias=f"leaked_{CANARY}.json",
            path=safe_path,
        )
        rep = AuditReport(
            verdict=Verdict.FAIL,
            exit_code=ExitCode.FAIL,
            signals=AuditSignals(False, True, False, False),
            coverage=CoverageLedger(1, 1),
            findings=(bad_finding,),
        )
        serialized = serialize_report_json(rep)
        with pytest.raises(AssertionError):
            assert CANARY not in serialized
    finally:
        mp.undo()


@pytest.mark.security
def test_review_real_negative_control_float_overflow_mutation() -> None:
    import math

    import deid_audit.parser as parser_mod

    raw = b'{"value":[1e9999]}'
    with pytest.raises(AuditException) as exc_info:
        parser_mod.parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_NON_FINITE_NUMBER

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(parser_mod.math, "isfinite", lambda _v: True)
        mutated = parser_mod.parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    finally:
        mp.undo()
    assert isinstance(mutated, dict)
    val = mutated["value"][0]  # type: ignore[index]
    assert not math.isfinite(val)
    with pytest.raises(AssertionError):
        assert math.isfinite(val)
