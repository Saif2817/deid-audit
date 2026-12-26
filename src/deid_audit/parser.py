"""Hardened JSON and NDJSON parser with pre-parse depth guard and sanitized errors."""

from __future__ import annotations

import json
import math

from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import NONE_FILE_ALIAS, AuditError, AuditException, ErrorCode


def check_json_depth(
    text: str,
    max_depth: int,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
) -> None:
    """Linear character state-machine depth guard executed before json.loads()."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth <= 0:
        raise ValueError("max_depth must be a positive strict int")

    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise AuditException(
                    AuditError(
                        ErrorCode.ERR_DEPTH_LIMIT,
                        file_alias=file_alias,
                        line_number=line_number,
                    )
                )
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)


def _reject_non_finite_float(
    token: str,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise AuditException(
            AuditError(
                ErrorCode.ERR_NON_FINITE_NUMBER,
                file_alias=file_alias,
                line_number=line_number,
            )
        )
    return value


def _parse_bounded_json_bytes(
    raw_bytes: bytes,
    limits: ResourceLimits,
    *,
    max_bytes: int,
    size_error_code: ErrorCode,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
) -> object:
    """Decode strict UTF-8, enforce byte/depth limits, and parse hardened JSON."""
    if len(raw_bytes) > max_bytes:
        raise AuditException(
            AuditError(
                size_error_code,
                file_alias=file_alias,
                line_number=line_number,
            )
        )

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise AuditException(
            AuditError(
                ErrorCode.ERR_INVALID_UTF8,
                file_alias=file_alias,
                line_number=line_number,
                byte_offset=exc.start,
            )
        ) from None

    check_json_depth(text, limits.max_depth, file_alias=file_alias, line_number=line_number)

    def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise AuditException(
                    AuditError(
                        ErrorCode.ERR_DUPLICATE_JSON_KEY,
                        file_alias=file_alias,
                        line_number=line_number,
                    )
                )
            result[key] = value
        return result

    def _reject_constant(_token: str) -> object:
        raise AuditException(
            AuditError(
                ErrorCode.ERR_NON_FINITE_NUMBER,
                file_alias=file_alias,
                line_number=line_number,
            )
        )

    def _parse_finite_float(token: str) -> float:
        return _reject_non_finite_float(
            token,
            file_alias=file_alias,
            line_number=line_number,
        )

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except AuditException:
        raise
    except json.JSONDecodeError as exc:
        raise AuditException(
            AuditError(
                ErrorCode.ERR_INVALID_JSON,
                file_alias=file_alias,
                line_number=line_number if line_number is not None else exc.lineno,
                byte_offset=exc.pos,
            )
        ) from None
    except ValueError:
        # Includes Python 3.11+ sys.int_max_str_digits overflow
        raise AuditException(
            AuditError(
                ErrorCode.ERR_INVALID_JSON,
                file_alias=file_alias,
                line_number=line_number,
            )
        ) from None
    except RecursionError:
        raise AuditException(
            AuditError(
                ErrorCode.ERR_DEPTH_LIMIT,
                file_alias=file_alias,
                line_number=line_number,
            )
        ) from None
    except MemoryError:
        raise AuditException(
            AuditError(
                ErrorCode.ERR_INTERNAL,
                file_alias=file_alias,
                line_number=line_number,
            )
        ) from None


def parse_json_bytes(
    raw_bytes: bytes,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
) -> object:
    """Decode strict UTF-8, enforce max_json_bytes/depth limits, and parse hardened JSON."""
    return _parse_bounded_json_bytes(
        raw_bytes,
        limits,
        max_bytes=limits.max_json_bytes,
        size_error_code=ErrorCode.ERR_JSON_SIZE_LIMIT,
        file_alias=file_alias,
        line_number=line_number,
    )


def parse_ndjson_line(
    line_bytes: bytes,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int,
) -> object:
    """Enforce max_ndjson_line_bytes independently and parse a single hardened JSON line."""
    return _parse_bounded_json_bytes(
        line_bytes,
        limits,
        max_bytes=limits.max_ndjson_line_bytes,
        size_error_code=ErrorCode.ERR_NDJSON_LINE_LIMIT,
        file_alias=file_alias,
        line_number=line_number,
    )
