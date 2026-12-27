"""Windows filesystem validation and bounded read-only input guards."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import NONE_FILE_ALIAS, AuditError, AuditException, ErrorCode
from deid_audit.verdict import CoverageReason

RESERVED_WINDOWS_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_REPARSE_POINT_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_NDJSON_CHUNK_BYTES = 65_536


@dataclass(frozen=True, slots=True)
class AcceptedInput:
    """Accepted input file mapped to a deterministic opaque alias."""

    alias: str
    canonical_path: Path
    size_bytes: int
    dev: int
    ino: int


@dataclass(slots=True)
class InputBudget:
    """Cumulative read budget tracker across an audit run."""

    limits: ResourceLimits
    total_bytes: int = 0
    files_opened: int = 0


def _invalid_path(file_alias: str = NONE_FILE_ALIAS) -> AuditException:
    return AuditException(AuditError(ErrorCode.ERR_INVALID_PATH, file_alias=file_alias))


def validate_lexical_path(raw_path: str | os.PathLike[str]) -> str:
    """Validate path lexically before any OS filesystem I/O."""
    text = os.fspath(raw_path)
    if not isinstance(text, str) or text == "" or "\x00" in text:
        raise _invalid_path()

    # Reject UNC/network and Win32 device prefixes (\\server\share, //server/share, \\?\, \\.\)
    if text.startswith(("\\\\", "//")):
        raise _invalid_path()

    # Handle drive prefix if present
    has_drive = len(text) >= 2 and text[0].isalpha() and text[1] == ":"
    remainder = text
    if has_drive:
        if len(text) == 2 or text[2] not in ("\\", "/"):
            # Drive-relative path like F:rel.json
            raise _invalid_path()
        remainder = text[3:]

    # Reject Alternate Data Streams (any colon outside valid index-1 drive letter)
    if ":" in remainder:
        raise _invalid_path()

    segments = remainder.replace("\\", "/").split("/")
    for seg in segments:
        if seg in ("", "."):
            continue
        if seg == "..":
            raise _invalid_path()
        if seg.endswith((".", " ")):
            raise _invalid_path()
        stem = seg.split(".", 1)[0].upper()
        if stem in RESERVED_WINDOWS_NAMES:
            raise _invalid_path()

    return text


def _classify_reparse_or_link(
    st: os.stat_result,
    target: Path,
) -> tuple[ErrorCode, CoverageReason] | None:
    if stat.S_ISLNK(st.st_mode):
        return (ErrorCode.ERR_SYMLINK_REJECTED, CoverageReason.SKIPPED_SYMLINK)

    is_junction_fn = getattr(os.path, "isjunction", None)
    if callable(is_junction_fn) and bool(is_junction_fn(target)):
        return (ErrorCode.ERR_JUNCTION_REJECTED, CoverageReason.SKIPPED_JUNCTION)

    file_attrs = int(getattr(st, "st_file_attributes", 0))
    if file_attrs & _REPARSE_POINT_ATTR:
        reparse_tag = int(getattr(st, "st_reparse_tag", 0))
        if reparse_tag == _IO_REPARSE_TAG_SYMLINK:
            return (ErrorCode.ERR_SYMLINK_REJECTED, CoverageReason.SKIPPED_SYMLINK)
        if reparse_tag == _IO_REPARSE_TAG_MOUNT_POINT:
            return (ErrorCode.ERR_JUNCTION_REJECTED, CoverageReason.SKIPPED_JUNCTION)
        return (ErrorCode.ERR_REPARSE_POINT_REJECTED, CoverageReason.SKIPPED_REPARSE_POINT)

    return None


def verify_filesystem_entry(
    path: Path,
    root: Path,
    *,
    file_alias: str = NONE_FILE_ALIAS,
) -> os.stat_result:
    """Verify path components under root reject symlinks, junctions, and reparse points."""
    validate_lexical_path(str(root))
    validate_lexical_path(str(path))

    root_abs = Path(os.path.abspath(str(root)))
    path_abs = Path(os.path.abspath(str(path)))

    try:
        rel = path_abs.relative_to(root_abs)
    except ValueError as exc:
        raise AuditException(AuditError(ErrorCode.ERR_INVALID_PATH, file_alias=file_alias)) from exc

    try:
        current = root_abs
        st = os.lstat(current)
        issue = _classify_reparse_or_link(st, current)
        if issue is not None:
            raise AuditException(AuditError(issue[0], file_alias=file_alias))

        for part in rel.parts:
            current = current / part
            st = os.lstat(current)
            issue = _classify_reparse_or_link(st, current)
            if issue is not None:
                raise AuditException(AuditError(issue[0], file_alias=file_alias))
        return st
    except AuditException:
        raise
    except OSError as exc:
        raise AuditException(AuditError(ErrorCode.ERR_IO_READ, file_alias=file_alias)) from exc


def open_verified_readonly(
    path: Path,
    root: Path,
    *,
    file_alias: str = NONE_FILE_ALIAS,
) -> tuple[int, os.stat_result]:
    """Open file read-only and verify regular file and nlink==1 on the open descriptor."""
    lstat_res = verify_filesystem_entry(path, root, file_alias=file_alias)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise AuditException(AuditError(ErrorCode.ERR_IO_READ, file_alias=file_alias)) from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise AuditException(
                AuditError(ErrorCode.ERR_NON_REGULAR_FILE, file_alias=file_alias)
            )
        if fst.st_nlink != 1:
            raise AuditException(
                AuditError(ErrorCode.ERR_HARD_LINK_REJECTED, file_alias=file_alias)
            )
        if (fst.st_dev, fst.st_ino) != (lstat_res.st_dev, lstat_res.st_ino):
            raise AuditException(
                AuditError(ErrorCode.ERR_SYMLINK_REJECTED, file_alias=file_alias)
            )
    except BaseException:
        os.close(fd)
        raise

    return fd, fst


def _check_no_reparse_in_path_and_ancestors(target: Path) -> None:
    """Reject symlinks, directory junctions, or reparse points on target or any ancestor."""
    current = Path(os.path.abspath(str(target)))
    while True:
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise AuditException(AuditError(ErrorCode.ERR_IO_READ)) from exc
        else:
            issue = _classify_reparse_or_link(st, current)
            if issue is not None:
                raise AuditException(AuditError(issue[0]))
        parent = current.parent
        if parent == current:
            break
        current = parent


def _paths_overlap_commonpath(candidate: str, root: str) -> bool:
    try:
        return os.path.commonpath([candidate, root]) == root
    except ValueError:
        # Different drives cannot overlap.
        return False


def validate_standalone_output_path(output_path: Path) -> Path:
    """Validate a report output path lexically and reject symlinks/junctions/reparse points."""
    validate_lexical_path(str(output_path))
    out_abs_raw = Path(os.path.abspath(str(output_path)))
    _check_no_reparse_in_path_and_ancestors(out_abs_raw)
    try:
        st = os.lstat(out_abs_raw)
    except FileNotFoundError:
        return out_abs_raw
    except OSError as exc:
        raise AuditException(AuditError(ErrorCode.ERR_IO_READ)) from exc
    if stat.S_ISDIR(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise AuditException(AuditError(ErrorCode.ERR_NON_REGULAR_FILE))
    if st.st_nlink != 1:
        raise AuditException(AuditError(ErrorCode.ERR_HARD_LINK_REJECTED))
    return out_abs_raw


def validate_output_path_no_overlap(
    output_path: Path,
    input_root: Path,
    accepted_files: Sequence[AcceptedInput] = (),
    *,
    input_is_file: bool = False,
) -> None:
    """Reject output paths that equal, reside within, traverse reparse points, or alias inputs.

    When input_is_file is True, input_root is the enclosing parent directory of a
    single-file input: sibling output files in the same directory are permitted
    while writing to the parent directory itself, the same file (via path,
    realpath, samestat, or (st_dev, st_ino)), or through any reparse ancestor
    is still rejected.
    """
    validate_lexical_path(str(output_path))
    validate_lexical_path(str(input_root))

    out_abs_raw = os.path.abspath(str(output_path))
    root_abs_raw = os.path.abspath(str(input_root))
    out_abs = os.path.normcase(out_abs_raw)
    root_abs = os.path.normcase(root_abs_raw)
    out_real = os.path.normcase(os.path.realpath(out_abs_raw, strict=False))
    root_real = os.path.normcase(os.path.realpath(root_abs_raw, strict=False))

    if input_is_file:
        if out_abs == root_abs or out_real == root_real:
            raise AuditException(AuditError(ErrorCode.ERR_IO_PATH_OVERLAP))
    else:
        if _paths_overlap_commonpath(out_abs, root_abs):
            raise AuditException(AuditError(ErrorCode.ERR_IO_PATH_OVERLAP))
        if _paths_overlap_commonpath(out_real, root_real):
            raise AuditException(AuditError(ErrorCode.ERR_IO_PATH_OVERLAP))

    for item in accepted_files:
        item_real = os.path.normcase(os.path.realpath(str(item.canonical_path), strict=False))
        if out_real == item_real:
            raise AuditException(
                AuditError(ErrorCode.ERR_IO_PATH_OVERLAP, file_alias=item.alias)
            )

    try:
        out_stat: os.stat_result | None = os.lstat(output_path)
    except FileNotFoundError:
        out_stat = None
    except OSError as exc:
        raise AuditException(AuditError(ErrorCode.ERR_IO_READ)) from exc

    if out_stat is not None:
        try:
            root_stat = os.lstat(input_root)
            if os.path.samestat(out_stat, root_stat):
                raise AuditException(AuditError(ErrorCode.ERR_IO_PATH_OVERLAP))
        except OSError:
            pass

        for item in accepted_files:
            if (out_stat.st_dev, out_stat.st_ino) == (item.dev, item.ino):
                raise AuditException(
                    AuditError(ErrorCode.ERR_IO_PATH_OVERLAP, file_alias=item.alias)
                )

    _check_no_reparse_in_path_and_ancestors(Path(out_abs_raw))


def enumerate_inputs(
    root: Path,
    limits: ResourceLimits,
    *,
    output_path: Path | None = None,
    file_extensions: frozenset[str] = frozenset({".json", ".ndjson"}),
    alias_prefix: str = "input",
) -> tuple[list[AcceptedInput], list[AuditError], list[CoverageReason]]:
    """Enumerate verified regular input files under root with deterministic opaque aliases."""
    validate_lexical_path(str(root))
    errors: list[AuditError] = []
    reasons: list[CoverageReason] = []
    candidates: list[tuple[Path, os.stat_result]] = []
    norm_exts = frozenset(ext.lower() for ext in file_extensions)

    root_abs = Path(os.path.abspath(str(root)))
    try:
        root_st = os.lstat(root_abs)
    except OSError:
        errors.append(AuditError(ErrorCode.ERR_IO_READ))
        return [], errors, reasons

    root_issue = _classify_reparse_or_link(root_st, root_abs)
    if root_issue is not None:
        errors.append(AuditError(root_issue[0]))
        reasons.append(root_issue[1])
        return [], errors, reasons

    if not stat.S_ISDIR(root_st.st_mode):
        errors.append(AuditError(ErrorCode.ERR_INVALID_PATH))
        return [], errors, reasons

    stack: list[Path] = [root_abs]
    while stack:
        current_dir = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                entries = list(it)
        except OSError:
            errors.append(AuditError(ErrorCode.ERR_IO_READ))
            continue

        # Detect case-insensitive collisions among sibling names
        seen_names: dict[str, int] = {}
        for entry in entries:
            key = os.path.normcase(entry.name).casefold()
            seen_names[key] = seen_names.get(key, 0) + 1
        colliding_keys = {k for k, count in seen_names.items() if count > 1}
        if colliding_keys:
            errors.append(AuditError(ErrorCode.ERR_CASE_COLLISION))
            reasons.append(CoverageReason.CASE_COLLISION)

        for entry in sorted(entries, key=lambda e: os.path.normcase(e.name).casefold()):
            key = os.path.normcase(entry.name).casefold()
            if key in colliding_keys:
                continue

            entry_path = current_dir / entry.name
            try:
                validate_lexical_path(str(entry_path))
            except AuditException as exc:
                errors.append(exc.error)
                continue

            try:
                st = os.lstat(entry_path)
            except OSError:
                errors.append(AuditError(ErrorCode.ERR_IO_READ))
                continue

            issue = _classify_reparse_or_link(st, entry_path)
            if issue is not None:
                errors.append(AuditError(issue[0]))
                reasons.append(issue[1])
                continue

            if stat.S_ISDIR(st.st_mode):
                stack.append(entry_path)
                continue

            if not stat.S_ISREG(st.st_mode):
                errors.append(AuditError(ErrorCode.ERR_NON_REGULAR_FILE))
                reasons.append(CoverageReason.SKIPPED_SPECIAL_FILE)
                continue

            if entry_path.suffix.lower() not in norm_exts:
                continue

            if st.st_nlink != 1:
                errors.append(AuditError(ErrorCode.ERR_HARD_LINK_REJECTED))
                reasons.append(CoverageReason.SKIPPED_HARD_LINK)
                continue

            candidates.append((entry_path, st))

    candidates.sort(key=lambda pair: os.path.normcase(str(pair[0])).casefold())
    accepted: list[AcceptedInput] = []
    for idx, (cand_path, st) in enumerate(candidates, start=1):
        if idx > limits.max_files:
            errors.append(AuditError(ErrorCode.ERR_FILE_LIMIT))
            reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            break
        accepted.append(
            AcceptedInput(
                alias=f"{alias_prefix}_{idx:03d}",
                canonical_path=cand_path,
                size_bytes=st.st_size,
                dev=st.st_dev,
                ino=st.st_ino,
            )
        )

    if output_path is not None:
        validate_output_path_no_overlap(output_path, root_abs, accepted)

    # Deduplicate reasons while preserving deterministic order
    unique_reasons = list(dict.fromkeys(reasons))
    return accepted, errors, unique_reasons


def read_bounded_json_document(
    item: AcceptedInput,
    root: Path,
    limits: ResourceLimits,
    budget: InputBudget | None = None,
) -> bytes:
    """Bounded whole-document JSON read enforcing max_json_bytes and max_total_bytes."""
    effective_budget = budget if budget is not None else InputBudget(limits=limits)
    fd, _fst = open_verified_readonly(item.canonical_path, root, file_alias=item.alias)
    chunks: list[bytes] = []
    doc_bytes = 0
    try:
        effective_budget.files_opened += 1
        while True:
            remaining = limits.max_json_bytes + 1 - doc_bytes
            chunk = os.read(fd, min(_NDJSON_CHUNK_BYTES, remaining))
            if not chunk:
                break
            doc_bytes += len(chunk)
            if doc_bytes > limits.max_json_bytes:
                raise AuditException(
                    AuditError(ErrorCode.ERR_JSON_SIZE_LIMIT, file_alias=item.alias)
                )
            if effective_budget.total_bytes + len(chunk) > limits.max_total_bytes:
                raise AuditException(
                    AuditError(ErrorCode.ERR_TOTAL_BYTES_LIMIT, file_alias=item.alias)
                )
            effective_budget.total_bytes += len(chunk)
            chunks.append(chunk)
    except AuditException:
        raise
    except OSError as exc:
        raise AuditException(AuditError(ErrorCode.ERR_IO_READ, file_alias=item.alias)) from exc
    finally:
        os.close(fd)

    return b"".join(chunks)


def iter_bounded_ndjson_lines(
    item: AcceptedInput,
    root: Path,
    limits: ResourceLimits,
    budget: InputBudget | None = None,
) -> Iterator[tuple[int, bytes]]:
    """Line-by-line NDJSON reader enforcing max_ndjson_line_bytes and max_total_bytes."""
    effective_budget = budget if budget is not None else InputBudget(limits=limits)
    fd, _fst = open_verified_readonly(item.canonical_path, root, file_alias=item.alias)
    pending = bytearray()
    line_number = 0
    try:
        effective_budget.files_opened += 1
        while True:
            try:
                chunk = os.read(fd, _NDJSON_CHUNK_BYTES)
            except OSError as exc:
                raise AuditException(
                    AuditError(
                        ErrorCode.ERR_IO_READ,
                        file_alias=item.alias,
                        line_number=line_number,
                    )
                ) from exc

            if not chunk:
                break

            if effective_budget.total_bytes + len(chunk) > limits.max_total_bytes:
                raise AuditException(
                    AuditError(
                        ErrorCode.ERR_TOTAL_BYTES_LIMIT,
                        file_alias=item.alias,
                        line_number=line_number + 1,
                    )
                )
            effective_budget.total_bytes += len(chunk)
            pending.extend(chunk)

            while True:
                nl = pending.find(b"\n")
                if nl < 0:
                    # Allow up to +2 bytes for a trailing \r\n split across chunk boundaries
                    if len(pending) > limits.max_ndjson_line_bytes + 1:
                        raise AuditException(
                            AuditError(
                                ErrorCode.ERR_NDJSON_LINE_LIMIT,
                                file_alias=item.alias,
                                line_number=line_number + 1,
                            )
                        )
                    break

                line_number += 1
                raw_line = bytes(pending[:nl])
                del pending[: nl + 1]
                if raw_line.endswith(b"\r"):
                    raw_line = raw_line[:-1]
                if len(raw_line) > limits.max_ndjson_line_bytes:
                    raise AuditException(
                        AuditError(
                            ErrorCode.ERR_NDJSON_LINE_LIMIT,
                            file_alias=item.alias,
                            line_number=line_number,
                        )
                    )
                if raw_line:
                    yield (line_number, raw_line)

        if pending:
            line_number += 1
            raw_line = bytes(pending)
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            if len(raw_line) > limits.max_ndjson_line_bytes:
                raise AuditException(
                    AuditError(
                        ErrorCode.ERR_NDJSON_LINE_LIMIT,
                        file_alias=item.alias,
                        line_number=line_number,
                    )
                )
            if raw_line:
                yield (line_number, raw_line)
    finally:
        os.close(fd)
