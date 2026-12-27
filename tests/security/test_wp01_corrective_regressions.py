"""Targeted regression tests for core parser, path, and reporting fixes."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from deid_audit.io_guard import validate_lexical_path, validate_output_path_no_overlap
from deid_audit.limits import ResourceLimits
from deid_audit.parser import parse_json_bytes, parse_ndjson_line
from deid_audit.sanitizer import (
    AuditError,
    AuditException,
    AuditReport,
    ElementSegment,
    ErrorCode,
    Finding,
    FindingCategory,
    IndexSegment,
    RuleId,
    Severity,
    StructuralPath,
    serialize_report_json,
)
from deid_audit.verdict import (
    AuditSignals,
    CoverageLedger,
    ExitCode,
    ExplicitExclusion,
    Verdict,
)
from deid_audit.walker import walk_fhir_resource


@pytest.mark.security
@pytest.mark.parametrize(
    "valid_path",
    [
        ".",
        "./patient.json",
        "./sub/./bundle.ndjson",
        Path("."),
        Path("./patient.json"),
    ],
)
def test_lexical_path_allows_standalone_dot_segment(valid_path: str | Path) -> None:
    result = validate_lexical_path(valid_path)
    assert isinstance(result, str)
    assert result != ""


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_path",
    [
        "..",
        "...",
        "./../secret.json",
        "sub./patient.json",
        "sub. /patient.json",
        "patient.json.",
        "patient.json ",
    ],
)
def test_lexical_path_still_rejects_dotdot_and_trailing_dot_or_space(bad_path: str) -> None:
    with pytest.raises(AuditException) as exc_info:
        validate_lexical_path(bad_path)
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_PATH


@pytest.mark.security
def test_audit_report_serializes_normalized_signals_and_checks_findings_consistency() -> None:
    # Un-normalized caller signals (incomplete_coverage=False, scope_intentionally_limited=False)
    # MUST be normalized in serialized JSON when resources_scanned == 0 and exclusions are set.
    cov = CoverageLedger(
        resources_scanned=0,
        applicable_rules_evaluated=1,
        explicit_exclusions=(ExplicitExclusion.EXCLUDED_ATTACHMENT_MIME,),
    )
    raw_signals = AuditSignals(
        execution_errors=False,
        confirmed_violations=False,
        incomplete_coverage=False,
        scope_intentionally_limited=False,
    )
    rep = AuditReport(
        verdict=Verdict.INCONCLUSIVE,
        exit_code=ExitCode.INCONCLUSIVE,
        signals=raw_signals,
        coverage=cov,
    )
    parsed = json.loads(serialize_report_json(rep))
    assert parsed["verdict"] == "INCONCLUSIVE"
    assert parsed["signals"]["incomplete_coverage"] is True
    assert parsed["signals"]["scope_intentionally_limited"] is True

    # Non-empty findings with confirmed_violations=False MUST be rejected.
    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))
    finding = Finding(
        rule_id=RuleId.RESIDUAL_IDENTIFIER,
        category=FindingCategory.DIRECT_IDENTIFIER,
        severity=Severity.HIGH,
        file_alias="input_001",
        path=safe_path,
    )
    with pytest.raises(ValueError, match="confirmed_violations"):
        AuditReport(
            verdict=Verdict.ERROR,
            exit_code=ExitCode.ERROR,
            signals=AuditSignals(True, False, False, False),
            coverage=CoverageLedger(1, 1),
            findings=(finding,),
        )


@pytest.mark.security
def test_int_and_str_subclass_spoofing_rejected_across_sanitizer_boundaries() -> None:
    class EvilInt(int):
        pass

    class EvilStr(str):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

        def __hash__(self) -> int:
            return hash("id")

    with pytest.raises(TypeError):
        IndexSegment(EvilInt(0))

    safe_path = StructuralPath((ElementSegment("Patient"), ElementSegment("id")))
    with pytest.raises(TypeError):
        Finding(
            rule_id=RuleId.RESIDUAL_IDENTIFIER,
            category=FindingCategory.DIRECT_IDENTIFIER,
            severity=Severity.HIGH,
            file_alias="input_001",
            path=safe_path,
            count=EvilInt(1),
        )

    with pytest.raises(TypeError):
        AuditError(
            error_code=ErrorCode.ERR_INTERNAL,
            file_alias="input_001",
            line_number=EvilInt(1),
        )

    # Also verify serialization re-checks mutated segment names.
    seg = ElementSegment("Patient")
    bad_rep = AuditReport(
        verdict=Verdict.ERROR,
        exit_code=ExitCode.ERROR,
        signals=AuditSignals(True, False, False, False),
        coverage=CoverageLedger(1, 1),
        errors=(
            AuditError(
                error_code=ErrorCode.ERR_INTERNAL,
                file_alias="input_001",
                path=StructuralPath((seg,)),
            ),
        ),
    )
    object.__setattr__(seg, "name", EvilStr("leaked_canary"))
    with pytest.raises(TypeError):
        serialize_report_json(bad_rep)


@pytest.mark.security
def test_output_path_ancestor_junction_rejected_even_outside_input_root(
    tmp_path: Path, harness_run_cmd: Any
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test requires win32")

    input_root = tmp_path / "inputs"
    other_dir = tmp_path / "other"
    input_root.mkdir()
    other_dir.mkdir()
    out_junc = tmp_path / "out_junc"

    res = harness_run_cmd(["cmd", "/c", "mklink", "/J", str(out_junc), str(other_dir)])
    assert res.returncode == 0, f"mklink /J failed: {res.stderr}"

    with pytest.raises(AuditException) as exc_info:
        validate_output_path_no_overlap(out_junc / "nested" / "report.json", input_root, ())
    assert exc_info.value.error.error_code in {
        ErrorCode.ERR_JUNCTION_REJECTED,
        ErrorCode.ERR_REPARSE_POINT_REJECTED,
    }


@pytest.mark.security
def test_parser_and_walker_depth_match_for_nested_containers() -> None:
    raw_depth_2 = b'{"resourceType":"Patient","name":[{"family":"Synthetic"}]}'
    # Container depth is 3: root dict (1) -> name list (2) -> name[0] dict (3)
    limits_2 = ResourceLimits(max_depth=2)
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw_depth_2, limits_2, file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_DEPTH_LIMIT

    limits_3 = ResourceLimits(max_depth=3)
    parsed = parse_json_bytes(raw_depth_2, limits_3, file_alias="input_001")
    walked = walk_fhir_resource(parsed, limits_3, file_alias="input_001")
    assert walked.errors == ()
    assert walked.resources_scanned == 1

    # Walking the same depth-3 object directly with max_depth=2 MUST report ERR_DEPTH_LIMIT.
    walked_too_deep = walk_fhir_resource(parsed, limits_2, file_alias="input_001")
    assert any(e.error_code == ErrorCode.ERR_DEPTH_LIMIT for e in walked_too_deep.errors)


@pytest.mark.security
def test_ndjson_line_size_limit_error_code_independent_of_max_json_bytes() -> None:
    limits = ResourceLimits(max_json_bytes=20, max_ndjson_line_bytes=40)
    ok_line = b'{"resourceType":"Patient","id":"1"}'  # 35 bytes
    assert 20 < len(ok_line) <= 40

    parsed = parse_ndjson_line(ok_line, limits, file_alias="input_001", line_number=1)
    assert isinstance(parsed, dict)

    with pytest.raises(AuditException) as json_exc:
        parse_json_bytes(ok_line, limits, file_alias="input_001")
    assert json_exc.value.error.error_code == ErrorCode.ERR_JSON_SIZE_LIMIT

    too_long_line = b'{"resourceType":"Patient","id":"1234567890"}'  # 44 bytes
    with pytest.raises(AuditException) as ndjson_exc:
        parse_ndjson_line(too_long_line, limits, file_alias="input_001", line_number=2)
    assert ndjson_exc.value.error.error_code == ErrorCode.ERR_NDJSON_LINE_LIMIT
