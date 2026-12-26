"""Security tests for ResourceLimits, bounded reads, and hardened JSON/NDJSON parsing."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from deid_audit.io_guard import (
    InputBudget,
    enumerate_inputs,
    iter_bounded_ndjson_lines,
    read_bounded_json_document,
)
from deid_audit.limits import (
    HARD_MAX_B64_BYTES,
    HARD_MAX_DEPTH,
    HARD_MAX_FILES,
    HARD_MAX_FINDINGS,
    HARD_MAX_JSON_BYTES,
    HARD_MAX_NDJSON_LINE_BYTES,
    HARD_MAX_NODES_PER_RESOURCE,
    HARD_MAX_REPORT_BYTES,
    HARD_MAX_RESOURCES,
    HARD_MAX_TOTAL_B64_DECODED_BYTES,
    HARD_MAX_TOTAL_BYTES,
    HARD_MAX_TOTAL_NODES,
    ResourceLimits,
)
from deid_audit.parser import check_json_depth, parse_json_bytes, parse_ndjson_line
from deid_audit.sanitizer import AuditException, ErrorCode


@pytest.mark.security
@pytest.mark.parametrize(
    ("field", "hard_max"),
    [
        ("max_json_bytes", HARD_MAX_JSON_BYTES),
        ("max_ndjson_line_bytes", HARD_MAX_NDJSON_LINE_BYTES),
        ("max_depth", HARD_MAX_DEPTH),
        ("max_b64_bytes", HARD_MAX_B64_BYTES),
        ("max_total_b64_decoded_bytes", HARD_MAX_TOTAL_B64_DECODED_BYTES),
        ("max_files", HARD_MAX_FILES),
        ("max_total_bytes", HARD_MAX_TOTAL_BYTES),
        ("max_resources", HARD_MAX_RESOURCES),
        ("max_nodes_per_resource", HARD_MAX_NODES_PER_RESOURCE),
        ("max_total_nodes", HARD_MAX_TOTAL_NODES),
        ("max_findings", HARD_MAX_FINDINGS),
        ("max_report_bytes", HARD_MAX_REPORT_BYTES),
    ],
)
def test_resource_limits_validation(field: str, hard_max: int) -> None:
    # Reject zero, negative, and above hard max
    for bad_int in (0, -1, hard_max + 1):
        with pytest.raises(ValueError, match="must be in range"):
            ResourceLimits(**{field: bad_int})
    # Reject bool and non-int
    for bad_type in (True, False, 1.5, "10"):
        with pytest.raises(TypeError):
            ResourceLimits(**{field: bad_type})  # type: ignore[arg-type]
    # Accept exact hard max
    limits = ResourceLimits(**{field: hard_max})
    assert getattr(limits, field) == hard_max


@pytest.mark.security
def test_resource_limits_has_no_max_file_bytes() -> None:
    assert not hasattr(ResourceLimits(), "max_file_bytes")


@pytest.mark.security
def test_oversized_json_document_rejected(tmp_path: Path) -> None:
    f = tmp_path / "big.json"
    f.write_text('{"a":"' + ("x" * 200) + '"}', "utf-8")
    limits = ResourceLimits(max_json_bytes=64, max_total_bytes=1024)
    accepted, errors, _reasons = enumerate_inputs(tmp_path, limits)
    assert errors == []
    with pytest.raises(AuditException) as exc_info:
        read_bounded_json_document(accepted[0], tmp_path, limits, InputBudget(limits=limits))
    assert exc_info.value.error.error_code == ErrorCode.ERR_JSON_SIZE_LIMIT


@pytest.mark.security
def test_oversized_ndjson_line_rejected(tmp_path: Path) -> None:
    f = tmp_path / "big.ndjson"
    f.write_text('{"ok":1}\n' + ('{"a":"' + ("x" * 200) + '"}\n'), "utf-8")
    limits = ResourceLimits(max_ndjson_line_bytes=64, max_total_bytes=1024)
    accepted, errors, _reasons = enumerate_inputs(tmp_path, limits)
    assert errors == []
    gen = iter_bounded_ndjson_lines(accepted[0], tmp_path, limits, InputBudget(limits=limits))
    first = next(gen)
    assert first[0] == 1
    with pytest.raises(AuditException) as exc_info:
        next(gen)
    assert exc_info.value.error.error_code == ErrorCode.ERR_NDJSON_LINE_LIMIT


@pytest.mark.security
def test_cumulative_total_bytes_limit_enforced(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text(
        '{"resourceType":"Patient","id":"' + ("1" * 40) + '"}', "utf-8"
    )
    (tmp_path / "b.json").write_text(
        '{"resourceType":"Patient","id":"' + ("2" * 40) + '"}', "utf-8"
    )
    limits = ResourceLimits(max_json_bytes=200, max_total_bytes=100)
    accepted, errors, _reasons = enumerate_inputs(tmp_path, limits)
    assert errors == []
    budget = InputBudget(limits=limits)
    read_bounded_json_document(accepted[0], tmp_path, limits, budget)
    with pytest.raises(AuditException) as exc_info:
        read_bounded_json_document(accepted[1], tmp_path, limits, budget)
    assert exc_info.value.error.error_code == ErrorCode.ERR_TOTAL_BYTES_LIMIT


@pytest.mark.security
def test_depth_80_rejected_before_json_loads() -> None:
    deep = ("[" * 80) + "1" + ("]" * 80)
    limits = ResourceLimits(max_depth=64)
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
            parse_json_bytes(deep.encode("utf-8"), limits, file_alias="input_001")
        assert exc_info.value.error.error_code == ErrorCode.ERR_DEPTH_LIMIT
        assert called is False
    finally:
        mp.undo()


@pytest.mark.security
def test_depth_guard_ignores_brackets_inside_strings() -> None:
    payload = '{"note": "' + ("[" * 100) + r'\"' + ("]" * 100) + '"}'
    check_json_depth(payload, 64, file_alias="input_001")


@pytest.mark.security
def test_duplicate_json_keys_rejected() -> None:
    raw = b'{"resourceType":"Patient","id":"a","id":"b"}'
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_DUPLICATE_JSON_KEY


@pytest.mark.security
def test_invalid_utf8_rejected_without_echo() -> None:
    raw = b'{"name":"CANARY_PATIENT_X9K2\xff"}'
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_UTF8
    assert "CANARY_PATIENT_X9K2" not in str(exc_info.value)
    assert "CANARY_PATIENT_X9K2" not in exc_info.value.error.render_message()


@pytest.mark.security
@pytest.mark.parametrize(
    "raw",
    [
        b'{"v": NaN}',
        b'{"v": Infinity}',
        b'{"v": -Infinity}',
        b'{"v": 1e9999}',
        b'{"v": -1e9999}',
    ],
)
def test_non_finite_numbers_and_float_overflow_rejected(raw: bytes) -> None:
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_NON_FINITE_NUMBER


@pytest.mark.security
def test_huge_integer_string_overflow_rejected() -> None:
    limit = getattr(sys, "get_int_max_str_digits", lambda: 4300)()
    raw = ('{"n": ' + ("9" * (limit + 100)) + "}").encode("ascii")
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_JSON


@pytest.mark.security
def test_malformed_json_emits_zero_raw_snippet() -> None:
    canary = "CANARY_PATIENT_X9K2"
    raw = f'{{"resourceType": "Patient", "name": "{canary}"'.encode()
    with pytest.raises(AuditException) as exc_info:
        parse_json_bytes(raw, ResourceLimits(), file_alias="input_001")
    assert exc_info.value.error.error_code == ErrorCode.ERR_INVALID_JSON
    assert canary not in str(exc_info.value)
    assert canary not in exc_info.value.error.render_message()


@pytest.mark.security
def test_parse_ndjson_line_enforces_line_limit() -> None:
    limits = ResourceLimits(max_ndjson_line_bytes=20)
    with pytest.raises(AuditException) as exc_info:
        parse_ndjson_line(
            b'{"a":"' + b"x" * 30 + b'"}', limits, file_alias="input_001", line_number=3
        )
    assert exc_info.value.error.error_code == ErrorCode.ERR_NDJSON_LINE_LIMIT
    assert exc_info.value.error.line_number == 3
