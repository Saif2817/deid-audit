"""Public Python API for deid-audit checks, diffs, and bundled synthetic demo runs."""

from __future__ import annotations

import os
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from deid_audit.canary import extract_canaries, scan_nodes_for_canaries
from deid_audit.exporters import ExportMetadata
from deid_audit.integrity import (
    CorrespondenceManifest,
    CorrespondenceMode,
    IndexedResource,
    RefPolicy,
    StreamingRefIndex,
    TemporalPolicy,
    check_referential_integrity,
    check_temporal_diff,
    check_temporal_resource_standalone,
    parse_correspondence_manifest,
)
from deid_audit.io_guard import (
    AcceptedInput,
    InputBudget,
    enumerate_inputs,
    iter_bounded_ndjson_lines,
    open_verified_readonly,
    read_bounded_json_document,
    validate_lexical_path,
    validate_output_path_no_overlap,
    validate_standalone_output_path,
)
from deid_audit.limits import ResourceLimits
from deid_audit.parser import parse_json_bytes, parse_ndjson_line
from deid_audit.policy import (
    BUILTIN_PROFILE_NAMES,
    PolicyProfile,
    RuleCoverage,
    date_precision_scope_is_limited,
    evaluate_policy_resource,
    load_builtin_profile,
    load_profile,
    profile_has_executable_rules,
)
from deid_audit.sanitizer import (
    NONE_FILE_ALIAS,
    AuditError,
    AuditException,
    AuditReport,
    ErrorCode,
    Finding,
    sanitize_exception,
)
from deid_audit.verdict import (
    AuditSignals,
    CoverageLedger,
    CoverageReason,
    ExplicitExclusion,
    evaluate_verdict,
)
from deid_audit.walker import WalkBudget, walk_fhir_resource

_SUPPRESSIBLE_COVERAGE_REASONS: dict[CoverageReason, ExplicitExclusion] = {
    CoverageReason.UNSUPPORTED_ATTACHMENT_MIME: ExplicitExclusion.EXCLUDED_ATTACHMENT_MIME,
    CoverageReason.UNSUPPORTED_BINARY_PAYLOAD: ExplicitExclusion.EXCLUDED_ATTACHMENT_MIME,
    CoverageReason.EXTERNAL_UNVERIFIABLE: ExplicitExclusion.OUT_OF_SCOPE_RESOURCE_TYPE,
    CoverageReason.MISSING_REFERENCE_YEAR: ExplicitExclusion.SYNTHETIC_PROFILE_SUBSET,
    CoverageReason.UNSUPPORTED_RESOURCE_TYPE: ExplicitExclusion.OUT_OF_SCOPE_RESOURCE_TYPE,
}


@dataclass(frozen=True, slots=True)
class CheckConfig:
    """Typed frozen configuration for standalone output policy & integrity audit."""

    output_path: Path
    profile: str = BUILTIN_PROFILE_NAMES[0]
    ref_policy: RefPolicy = "strict_internal"
    temporal_policy: TemporalPolicy = "none"
    reference_year: int | None = None
    allow_unsupported: tuple[CoverageReason, ...] = ()
    allowlisted_url_prefixes: tuple[str, ...] = ()
    emit_paths: str = "opaque"
    report_output_path: Path | None = None
    limits: ResourceLimits = ResourceLimits()


@dataclass(frozen=True, slots=True)
class DiffConfig:
    """Typed frozen configuration for paired source-vs-output differential audit."""

    source_path: Path
    output_path: Path
    profile: str = BUILTIN_PROFILE_NAMES[0]
    manifest_path: Path | None = None
    correspondence_mode: CorrespondenceMode | None = None
    ref_policy: RefPolicy = "strict_internal"
    temporal_policy: TemporalPolicy = "none"
    shift_bounds: tuple[int, int] | None = None
    reference_year: int | None = None
    allow_unsupported: tuple[CoverageReason, ...] = ()
    allowlisted_url_prefixes: tuple[str, ...] = ()
    emit_paths: str = "opaque"
    report_output_path: Path | None = None
    limits: ResourceLimits = ResourceLimits()


@dataclass(frozen=True, slots=True)
class AuditOutcome:
    """AuditReport paired with safe ExportMetadata for JSON/SARIF/Markdown rendering."""

    report: AuditReport
    metadata: ExportMetadata


def _error_report(
    error: AuditError,
    *,
    reasons: tuple[CoverageReason, ...] = (CoverageReason.PARTIAL_EXECUTION_ERROR,),
    mode: str = "check",
    profile: PolicyProfile | None = None,
) -> AuditOutcome:
    cov = CoverageLedger(
        resources_scanned=0,
        applicable_rules_evaluated=0,
        unhandled_reasons=reasons,
    )
    sig = AuditSignals(
        execution_errors=True,
        confirmed_violations=False,
        incomplete_coverage=True,
        scope_intentionally_limited=False,
    )
    dec = evaluate_verdict(sig, cov)
    rep = AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=cov,
        errors=(error,),
    )
    return AuditOutcome(report=rep, metadata=ExportMetadata(profile=profile, mode=mode))


_SKIPPED_ENTRY_REASON_BY_ERROR: dict[ErrorCode, CoverageReason] = {
    ErrorCode.ERR_SYMLINK_REJECTED: CoverageReason.SKIPPED_SYMLINK,
    ErrorCode.ERR_JUNCTION_REJECTED: CoverageReason.SKIPPED_JUNCTION,
    ErrorCode.ERR_REPARSE_POINT_REJECTED: CoverageReason.SKIPPED_REPARSE_POINT,
    ErrorCode.ERR_HARD_LINK_REJECTED: CoverageReason.SKIPPED_HARD_LINK,
}

_EARLY_STOP_ERROR_CODES: frozenset[ErrorCode] = frozenset(
    {
        ErrorCode.ERR_TOTAL_NODES_LIMIT,
        ErrorCode.ERR_RESOURCE_LIMIT,
        ErrorCode.ERR_FINDING_LIMIT,
    }
)


def _load_target_inputs(
    target: Path,
    limits: ResourceLimits,
    *,
    report_output_path: Path | None = None,
    alias_prefix: str = "input",
) -> tuple[
    Path,
    list[AcceptedInput],
    list[AuditError],
    list[CoverageReason],
    dict[str, str],
    bool,
]:
    """Enumerate either a single .json/.ndjson file or a directory of them safely.

    Returns (root_path, accepted_inputs, errors, reasons, rel_map, input_is_file).
    """
    validate_lexical_path(str(target))
    target_abs = Path(os.path.abspath(str(target)))
    try:
        st = os.lstat(target_abs)
    except OSError:
        return (
            target_abs,
            [],
            [AuditError(ErrorCode.ERR_IO_READ)],
            [CoverageReason.PARTIAL_EXECUTION_ERROR],
            {},
            False,
        )

    import stat

    if stat.S_ISDIR(st.st_mode):
        accepted, raw_errors, reasons = enumerate_inputs(
            target_abs,
            limits,
            output_path=report_output_path,
            alias_prefix=alias_prefix,
        )
        # If the input root itself was NOT rejected as a link/reparse point,
        # treat internal skipped symlinks/junctions/reparse points/hard links
        # strictly as incomplete coverage (INCONCLUSIVE, exit 2) rather than
        # escalating to execution_errors (ERROR, exit 3).
        root_attrs = int(getattr(st, "st_file_attributes", 0))
        root_is_link_or_reparse = (
            stat.S_ISLNK(st.st_mode)
            or bool(root_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
            or bool(getattr(os.path, "isjunction", lambda _p: False)(target_abs))
        )
        if not root_is_link_or_reparse:
            reason_set = set(reasons)
            errors = [
                err
                for err in raw_errors
                if _SKIPPED_ENTRY_REASON_BY_ERROR.get(err.error_code) not in reason_set
            ]
        else:
            errors = raw_errors
        rel_map: dict[str, str] = {}
        for item in accepted:
            try:
                rel_map[item.alias] = item.canonical_path.relative_to(target_abs).as_posix()
            except ValueError:
                rel_map[item.alias] = item.alias
        return target_abs, accepted, errors, reasons, rel_map, False

    # Single-file path: validate under parent directory without mutating parent.
    parent = target_abs.parent
    if target_abs.suffix.lower() not in (".json", ".ndjson"):
        return (
            parent,
            [],
            [AuditError(ErrorCode.ERR_INVALID_PATH)],
            [CoverageReason.EMPTY_INPUT],
            {},
            True,
        )
    # Use open_verified_readonly to enforce symlink/junction/reparse/nlink checks.
    alias = f"{alias_prefix}_001"
    fd, fst = open_verified_readonly(target_abs, parent, file_alias=alias)
    os.close(fd)
    single = AcceptedInput(
        alias=alias,
        canonical_path=target_abs,
        size_bytes=fst.st_size,
        dev=fst.st_dev,
        ino=fst.st_ino,
    )
    if report_output_path is not None:
        validate_output_path_no_overlap(
            report_output_path,
            parent,
            [single],
            input_is_file=True,
        )
    rel_map = {alias: target_abs.name}
    return parent, [single], [], [], rel_map, True


def _count_resources(document: dict[str, object]) -> int:
    """Count a document's top-level and nested resources, at least one per document."""
    count = 0
    stack: list[object] = [document]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            count += "resourceType" in current
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return max(count, 1)


def _parse_all_inputs(
    root: Path,
    accepted: list[AcceptedInput],
    limits: ResourceLimits,
    budget: InputBudget,
    *,
    bound_resources: bool = False,
) -> tuple[list[IndexedResource], list[AuditError], list[CoverageReason]]:
    """Parse every accepted input into memory.

    bound_resources enforces max_resources while parsing. It is used for the source side
    of a diff, which never passes through the resource-counting walker.
    """
    items: list[IndexedResource] = []
    errors: list[AuditError] = []
    reasons: list[CoverageReason] = []
    resource_count = 0

    def _retain(item: IndexedResource) -> None:
        nonlocal resource_count
        if bound_resources:
            resource_count += _count_resources(item.resource)
            if resource_count > limits.max_resources:
                raise AuditException(
                    AuditError(
                        ErrorCode.ERR_RESOURCE_LIMIT,
                        file_alias=item.file_alias,
                        line_number=item.line_number,
                    )
                )
        items.append(item)

    for entry in accepted:
        suffix = entry.canonical_path.suffix.lower()
        try:
            if suffix == ".ndjson":
                for line_no, raw_line in iter_bounded_ndjson_lines(entry, root, limits, budget):
                    parsed = parse_ndjson_line(
                        raw_line, limits, file_alias=entry.alias, line_number=line_no
                    )
                    if not isinstance(parsed, dict):
                        errors.append(
                            AuditError(
                                ErrorCode.ERR_INVALID_JSON,
                                file_alias=entry.alias,
                                line_number=line_no,
                            )
                        )
                        reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)
                        continue
                    _retain(
                        IndexedResource(
                            resource=parsed,
                            file_alias=entry.alias,
                            line_number=line_no,
                        )
                    )
            else:
                raw_doc = read_bounded_json_document(entry, root, limits, budget)
                parsed = parse_json_bytes(raw_doc, limits, file_alias=entry.alias)
                if not isinstance(parsed, dict):
                    errors.append(
                        AuditError(ErrorCode.ERR_INVALID_JSON, file_alias=entry.alias)
                    )
                    reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)
                    continue
                _retain(IndexedResource(resource=parsed, file_alias=entry.alias))
        except AuditException as exc:
            errors.append(exc.error)
            if exc.error.error_code in (
                ErrorCode.ERR_JSON_SIZE_LIMIT,
                ErrorCode.ERR_NDJSON_LINE_LIMIT,
                ErrorCode.ERR_TOTAL_BYTES_LIMIT,
                ErrorCode.ERR_DEPTH_LIMIT,
                ErrorCode.ERR_RESOURCE_LIMIT,
            ):
                reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
                if exc.error.error_code == ErrorCode.ERR_RESOURCE_LIMIT:
                    break
            else:
                reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)
    return items, errors, reasons


def _load_manifest_file(
    manifest_path: Path,
    limits: ResourceLimits,
) -> CorrespondenceManifest:
    validate_lexical_path(str(manifest_path))
    m_abs = Path(os.path.abspath(str(manifest_path)))
    if m_abs.suffix.lower() != ".json":
        raise AuditException(AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST))
    alias = "manifest_001"
    fd, fst = open_verified_readonly(m_abs, m_abs.parent, file_alias=alias)
    os.close(fd)
    item = AcceptedInput(
        alias=alias,
        canonical_path=m_abs,
        size_bytes=fst.st_size,
        dev=fst.st_dev,
        ino=fst.st_ino,
    )
    raw = read_bounded_json_document(item, m_abs.parent, limits)
    parsed = parse_json_bytes(raw, limits, file_alias=alias)
    return parse_correspondence_manifest(parsed, limits, file_alias=alias)


def _apply_allow_unsupported(
    reasons: list[CoverageReason],
    exclusions: list[ExplicitExclusion],
    allow_unsupported: tuple[CoverageReason, ...],
) -> tuple[tuple[CoverageReason, ...], tuple[ExplicitExclusion, ...]]:
    allow_set = {r for r in allow_unsupported if r in _SUPPRESSIBLE_COVERAGE_REASONS}
    kept: list[CoverageReason] = []
    out_excl: list[ExplicitExclusion] = list(exclusions)
    for r in reasons:
        if r in allow_set:
            out_excl.append(_SUPPRESSIBLE_COVERAGE_REASONS[r])
        else:
            kept.append(r)
    return (
        tuple(dict.fromkeys(kept)),
        tuple(dict.fromkeys(out_excl)),
    )


def _record_rule_coverage(
    profile: PolicyProfile,
    coverage: RuleCoverage,
    resources_scanned: int,
    reasons: list[CoverageReason],
    exclusions: list[ExplicitExclusion],
) -> int:
    """Report vacuous or limited rule scope and return the evaluated policy rule count."""
    if coverage.saw_type_without_dedicated_rules:
        exclusions.append(ExplicitExclusion.OUT_OF_SCOPE_RESOURCE_TYPE)
    count = len(coverage.evaluated_rules)
    if count == 0 and resources_scanned > 0:
        reasons.append(
            CoverageReason.NO_APPLICABLE_RULES
            if profile_has_executable_rules(profile)
            else CoverageReason.ALL_RULES_DISABLED
        )
    return count


def _assemble_outcome(
    *,
    mode: str,
    profile: PolicyProfile,
    resources_scanned: int,
    rules_evaluated: int,
    findings: list[Finding],
    reasons: list[CoverageReason],
    exclusions: list[ExplicitExclusion],
    errors: list[AuditError],
    allow_unsupported: tuple[CoverageReason, ...],
    emit_paths: str,
    rel_map: dict[str, str],
) -> AuditOutcome:
    final_reasons, final_excl = _apply_allow_unsupported(reasons, exclusions, allow_unsupported)
    if resources_scanned == 0 and CoverageReason.EMPTY_INPUT not in final_reasons:
        final_reasons = (*final_reasons, CoverageReason.EMPTY_INPUT)

    cov = CoverageLedger(
        resources_scanned=resources_scanned,
        applicable_rules_evaluated=rules_evaluated,
        unhandled_reasons=final_reasons,
        explicit_exclusions=final_excl,
    )
    has_blocking = any(not f.advisory for f in findings)
    signals = AuditSignals(
        execution_errors=len(errors) > 0,
        confirmed_violations=has_blocking,
        incomplete_coverage=cov.has_incomplete_coverage(),
        scope_intentionally_limited=cov.has_intentional_scope_limit(),
    )
    dec = evaluate_verdict(signals, cov)
    rep = AuditReport(
        verdict=dec.verdict,
        exit_code=dec.exit_code,
        signals=dec.signals,
        coverage=cov,
        findings=tuple(findings),
        errors=tuple(errors),
    )
    meta = ExportMetadata(
        profile=profile,
        mode=mode,
        emit_paths=emit_paths,
        relative_path_map=rel_map if emit_paths == "relative" else None,
    )
    return AuditOutcome(report=rep, metadata=meta)


def run_check_outcome(config: CheckConfig) -> AuditOutcome:
    """Execute a standalone check returning both AuditReport and ExportMetadata."""
    if config.emit_paths not in ("opaque", "relative"):
        return _error_report(AuditError(ErrorCode.ERR_INVALID_CONFIG), mode="check")
    try:
        profile = load_profile(config.profile, config.limits)
    except AuditException as exc:
        return _error_report(exc.error, mode="check")
    except Exception as exc:
        return _error_report(sanitize_exception(exc), mode="check")

    try:
        root, accepted, io_errors, io_reasons, rel_map, _in_is_file = _load_target_inputs(
            config.output_path,
            config.limits,
            report_output_path=config.report_output_path,
        )
    except AuditException as exc:
        return _error_report(exc.error, mode="check", profile=profile)
    except Exception as exc:
        return _error_report(sanitize_exception(exc), mode="check", profile=profile)

    errors: list[AuditError] = list(io_errors)
    reasons: list[CoverageReason] = list(io_reasons)
    exclusions: list[ExplicitExclusion] = []
    findings: list[Finding] = []
    budget = InputBudget(limits=config.limits)
    walk_budget = WalkBudget(limits=config.limits)

    temporal_policy_str: str = config.temporal_policy
    if temporal_policy_str == "none":
        exclusions.append(ExplicitExclusion.TEMPORAL_CHECK_DISABLED)
    elif temporal_policy_str == "uniform_shift":
        reasons.append(CoverageReason.UNSUPPORTED_TEMPORAL_MODE)
    elif temporal_policy_str not in ("truncate_year", "redact"):
        return _error_report(
            AuditError(ErrorCode.ERR_INVALID_CONFIG),
            mode="check",
            profile=profile,
        )

    try:
        ref_indexer = StreamingRefIndex(
            config.limits,
            ref_policy=config.ref_policy,
            allowlisted_url_prefixes=config.allowlisted_url_prefixes,
        )
    except AuditException as exc:
        return _error_report(exc.error, mode="check", profile=profile)

    resources_scanned = 0
    rule_coverage = RuleCoverage()
    saw_meta_last_updated = False
    stop_early = False

    def _process_resource(
        parsed: dict[str, object],
        file_alias: str,
        line_number: int | None,
    ) -> bool:
        """Process one resource; return True if an early-stop limit was hit."""
        nonlocal resources_scanned, saw_meta_last_updated
        wres = walk_fhir_resource(
            parsed,
            config.limits,
            file_alias=file_alias,
            budget=walk_budget,
            line_number=line_number,
        )
        resources_scanned += wres.resources_scanned
        reasons.extend(wres.coverage_reasons)
        errors.extend(wres.errors)
        if any(err.error_code in _EARLY_STOP_ERROR_CODES for err in wres.errors):
            return True

        p_findings, pol_reasons, pol_errors, _ = evaluate_policy_resource(
            parsed,
            profile,
            config.limits,
            file_alias=file_alias,
            line_number=line_number,
            reference_year=config.reference_year,
            allowlisted_url_prefixes=config.allowlisted_url_prefixes,
            walked_nodes=wres.nodes,
            coverage=rule_coverage,
        )
        findings.extend(p_findings)
        reasons.extend(pol_reasons)
        errors.extend(pol_errors)
        if any(err.error_code in _EARLY_STOP_ERROR_CODES for err in pol_errors):
            return True
        if len(findings) > config.limits.max_findings:
            findings[:] = findings[: config.limits.max_findings]
            if not any(e.error_code == ErrorCode.ERR_FINDING_LIMIT for e in errors):
                errors.append(AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=file_alias))
            reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            return True

        # Referential check retains ONLY compact ref metadata (or ZERO state if ref_policy=="off").
        ref_indexer.observe_resource_obj(parsed, file_alias, line_number)

        # Standalone temporal check streams per resource without buffering parsed dicts.
        if config.temporal_policy in ("truncate_year", "redact"):
            t_findings, saw_meta, t_err = check_temporal_resource_standalone(
                parsed,
                file_alias,
                line_number,
                config.limits,
                temporal_policy=config.temporal_policy,
                existing_findings_count=len(findings),
            )
            findings.extend(t_findings)
            if saw_meta:
                saw_meta_last_updated = True
            if t_err is not None:
                errors.append(t_err)
                reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
                return True
        return False

    # Stream inputs one resource/line at a time so parsed dicts are released immediately.
    try:
        for entry in accepted:
            if stop_early:
                break
            suffix = entry.canonical_path.suffix.lower()
            try:
                if suffix == ".ndjson":
                    for line_no, raw_line in iter_bounded_ndjson_lines(
                        entry, root, config.limits, budget
                    ):
                        parsed = parse_ndjson_line(
                            raw_line,
                            config.limits,
                            file_alias=entry.alias,
                            line_number=line_no,
                        )
                        if not isinstance(parsed, dict):
                            errors.append(
                                AuditError(
                                    ErrorCode.ERR_INVALID_JSON,
                                    file_alias=entry.alias,
                                    line_number=line_no,
                                )
                            )
                            reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)
                            continue
                        if _process_resource(parsed, entry.alias, line_no):
                            stop_early = True
                            break
                else:
                    raw_doc = read_bounded_json_document(entry, root, config.limits, budget)
                    parsed = parse_json_bytes(raw_doc, config.limits, file_alias=entry.alias)
                    if not isinstance(parsed, dict):
                        errors.append(
                            AuditError(ErrorCode.ERR_INVALID_JSON, file_alias=entry.alias)
                        )
                        reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)
                        continue
                    if _process_resource(parsed, entry.alias, None):
                        stop_early = True
                        break
            except AuditException as exc:
                errors.append(exc.error)
                if exc.error.error_code in (
                    ErrorCode.ERR_JSON_SIZE_LIMIT,
                    ErrorCode.ERR_NDJSON_LINE_LIMIT,
                    ErrorCode.ERR_TOTAL_BYTES_LIMIT,
                    ErrorCode.ERR_DEPTH_LIMIT,
                    ErrorCode.ERR_RESOURCE_LIMIT,
                    ErrorCode.ERR_TOTAL_NODES_LIMIT,
                    ErrorCode.ERR_FINDING_LIMIT,
                ):
                    reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
                    if exc.error.error_code in _EARLY_STOP_ERROR_CODES:
                        stop_early = True
                        break
                else:
                    reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)

        if not stop_early:
            ref_res = ref_indexer.finalize()
            findings.extend(ref_res.findings)
            reasons.extend(ref_res.coverage_reasons)
            exclusions.extend(ref_res.explicit_exclusions)
            errors.extend(ref_res.errors)
        elif config.ref_policy == "off":
            exclusions.append(ExplicitExclusion.REFERENCE_CHECK_DISABLED)

        if saw_meta_last_updated:
            exclusions.append(ExplicitExclusion.META_LAST_UPDATED_EXCLUDED)
    except AuditException as exc:
        errors.append(exc.error)
        reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
    except Exception as exc:
        errors.append(sanitize_exception(exc))
        reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)

    if len(findings) > config.limits.max_findings:
        findings = findings[: config.limits.max_findings]
        if not any(e.error_code == ErrorCode.ERR_FINDING_LIMIT for e in errors):
            errors.append(AuditError(ErrorCode.ERR_FINDING_LIMIT))
        reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)

    rules_evaluated = _record_rule_coverage(
        profile, rule_coverage, resources_scanned, reasons, exclusions
    )
    return _assemble_outcome(
        mode="check",
        profile=profile,
        resources_scanned=resources_scanned,
        rules_evaluated=rules_evaluated,
        findings=findings,
        reasons=reasons,
        exclusions=exclusions,
        errors=errors,
        allow_unsupported=config.allow_unsupported,
        emit_paths=config.emit_paths,
        rel_map=rel_map,
    )


def run_check(config: CheckConfig) -> AuditReport:
    """Public API: execute standalone policy and integrity audit returning AuditReport."""
    return run_check_outcome(config).report


def _execute_diff_core(
    *,
    source_items: list[IndexedResource],
    output_items: list[IndexedResource],
    profile: PolicyProfile,
    limits: ResourceLimits,
    manifest: CorrespondenceManifest | None,
    correspondence_mode: CorrespondenceMode | None,
    ref_policy: RefPolicy,
    temporal_policy: TemporalPolicy,
    shift_bounds: tuple[int, int] | None,
    reference_year: int | None,
    allow_unsupported: tuple[CoverageReason, ...],
    allowlisted_url_prefixes: tuple[str, ...],
    emit_paths: str,
    rel_map: dict[str, str],
    initial_errors: list[AuditError],
    initial_reasons: list[CoverageReason],
    mode: str = "diff",
) -> AuditOutcome:
    errors: list[AuditError] = list(initial_errors)
    reasons: list[CoverageReason] = list(initial_reasons)
    exclusions: list[ExplicitExclusion] = []
    findings: list[Finding] = []
    walk_budget = WalkBudget(limits=limits)
    resources_scanned = 0
    rule_coverage = RuleCoverage()
    canary_rules_evaluated = 0
    stop_early = False

    if temporal_policy == "uniform_shift" and date_precision_scope_is_limited(profile):
        exclusions.append(ExplicitExclusion.DATE_PRECISION_RULE_EXCLUDED)

    try:
        canary_store = extract_canaries(
            (i.resource for i in source_items),
            limits,
            file_alias=NONE_FILE_ALIAS,
        )
        # A comparison against nothing must not pass on the strength of policy rules alone.
        if not source_items:
            reasons.append(CoverageReason.EMPTY_INPUT)
        elif canary_store.token_count == 0:
            reasons.append(CoverageReason.NO_APPLICABLE_RULES)
        else:
            canary_rules_evaluated = 1  # the differential canary rule set

        for item in output_items:
            wres = walk_fhir_resource(
                item.resource,
                limits,
                file_alias=item.file_alias,
                budget=walk_budget,
                line_number=item.line_number,
            )
            resources_scanned += wres.resources_scanned
            reasons.extend(wres.coverage_reasons)
            errors.extend(wres.errors)
            if any(err.error_code in _EARLY_STOP_ERROR_CODES for err in wres.errors):
                stop_early = True
                break

            c_findings = scan_nodes_for_canaries(
                wres.nodes,
                canary_store,
                limits,
                file_alias=item.file_alias,
                line_number=item.line_number,
            )
            findings.extend(c_findings)

            p_findings, pol_reasons, pol_errors, _ = evaluate_policy_resource(
                item.resource,
                profile,
                limits,
                file_alias=item.file_alias,
                line_number=item.line_number,
                reference_year=reference_year,
                allowlisted_url_prefixes=allowlisted_url_prefixes,
                walked_nodes=wres.nodes,
                coverage=rule_coverage,
            )
            findings.extend(p_findings)
            reasons.extend(pol_reasons)
            errors.extend(pol_errors)
            if any(err.error_code in _EARLY_STOP_ERROR_CODES for err in pol_errors):
                stop_early = True
                break
            if len(findings) > limits.max_findings:
                findings = findings[: limits.max_findings]
                if not any(e.error_code == ErrorCode.ERR_FINDING_LIMIT for e in errors):
                    errors.append(
                        AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=item.file_alias)
                    )
                reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
                stop_early = True
                break

        if not stop_early:
            ref_res = check_referential_integrity(
                output_items,
                limits,
                ref_policy=ref_policy,
                allowlisted_url_prefixes=allowlisted_url_prefixes,
            )
            findings.extend(ref_res.findings)
            reasons.extend(ref_res.coverage_reasons)
            exclusions.extend(ref_res.explicit_exclusions)
            errors.extend(ref_res.errors)

            temp_res = check_temporal_diff(
                source_items,
                output_items,
                limits,
                temporal_policy=temporal_policy,
                correspondence_mode=correspondence_mode,
                manifest=manifest,
                shift_bounds=shift_bounds,
                reference_year=reference_year,
            )
            findings.extend(temp_res.findings)
            reasons.extend(temp_res.coverage_reasons)
            exclusions.extend(temp_res.explicit_exclusions)
            errors.extend(temp_res.errors)
        elif ref_policy == "off":
            exclusions.append(ExplicitExclusion.REFERENCE_CHECK_DISABLED)
    except AuditException as exc:
        errors.append(exc.error)
        reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
    except Exception as exc:
        errors.append(sanitize_exception(exc))
        reasons.append(CoverageReason.PARTIAL_EXECUTION_ERROR)

    if len(findings) > limits.max_findings:
        findings = findings[: limits.max_findings]
        if not any(e.error_code == ErrorCode.ERR_FINDING_LIMIT for e in errors):
            errors.append(AuditError(ErrorCode.ERR_FINDING_LIMIT))
        reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)

    policy_rules_evaluated = _record_rule_coverage(
        profile, rule_coverage, resources_scanned, reasons, exclusions
    )
    return _assemble_outcome(
        mode=mode,
        profile=profile,
        resources_scanned=resources_scanned,
        rules_evaluated=policy_rules_evaluated + canary_rules_evaluated,
        findings=findings,
        reasons=reasons,
        exclusions=exclusions,
        errors=errors,
        allow_unsupported=allow_unsupported,
        emit_paths=emit_paths,
        rel_map=rel_map,
    )


def run_diff_outcome(config: DiffConfig) -> AuditOutcome:
    """Execute a paired diff audit returning both AuditReport and ExportMetadata."""
    if config.emit_paths not in ("opaque", "relative"):
        return _error_report(AuditError(ErrorCode.ERR_INVALID_CONFIG), mode="diff")
    try:
        profile = load_profile(config.profile, config.limits)
    except AuditException as exc:
        return _error_report(exc.error, mode="diff")
    except Exception as exc:
        return _error_report(sanitize_exception(exc), mode="diff")

    manifest: CorrespondenceManifest | None = None
    if config.manifest_path is not None:
        try:
            manifest = _load_manifest_file(config.manifest_path, config.limits)
        except AuditException as exc:
            return _error_report(exc.error, mode="diff", profile=profile)
        except Exception:
            return _error_report(
                AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST),
                mode="diff",
                profile=profile,
            )

    try:
        src_root, src_accepted, src_err, src_rsn, _src_rel, src_is_file = _load_target_inputs(
            config.source_path, config.limits, alias_prefix="source"
        )
        out_root, out_accepted, out_err, out_rsn, out_rel, _out_is_file = _load_target_inputs(
            config.output_path,
            config.limits,
            report_output_path=config.report_output_path,
        )
        # Ensure report output does not overlap source input either.
        if config.report_output_path is not None:
            validate_output_path_no_overlap(
                config.report_output_path,
                src_root,
                src_accepted,
                input_is_file=src_is_file,
            )
    except AuditException as exc:
        return _error_report(exc.error, mode="diff", profile=profile)
    except Exception as exc:
        return _error_report(sanitize_exception(exc), mode="diff", profile=profile)

    budget = InputBudget(limits=config.limits)
    src_items, sp_err, sp_rsn = _parse_all_inputs(
        src_root, src_accepted, config.limits, budget, bound_resources=True
    )
    out_items, op_err, op_rsn = _parse_all_inputs(out_root, out_accepted, config.limits, budget)

    return _execute_diff_core(
        source_items=src_items,
        output_items=out_items,
        profile=profile,
        limits=config.limits,
        manifest=manifest,
        correspondence_mode=config.correspondence_mode,
        ref_policy=config.ref_policy,
        temporal_policy=config.temporal_policy,
        shift_bounds=config.shift_bounds,
        reference_year=config.reference_year,
        allow_unsupported=config.allow_unsupported,
        allowlisted_url_prefixes=config.allowlisted_url_prefixes,
        emit_paths=config.emit_paths,
        rel_map=out_rel,
        initial_errors=[*src_err, *out_err, *sp_err, *op_err],
        initial_reasons=[*src_rsn, *out_rsn, *sp_rsn, *op_rsn],
        mode="diff",
    )


def run_diff(config: DiffConfig) -> AuditReport:
    """Public API: execute paired source-vs-output differential audit returning AuditReport."""
    return run_diff_outcome(config).report


def run_demo_outcome(
    limits: ResourceLimits | None = None,
    *,
    report_output_path: Path | None = None,
) -> AuditOutcome:
    """Run bundled 100% synthetic demo offline (diff + policy + integrity + temporal)."""
    effective_limits = limits if limits is not None else ResourceLimits()
    profile = load_builtin_profile("hipaa-safe-harbor-tech-subset-r4")
    if report_output_path is not None:
        try:
            validate_standalone_output_path(report_output_path)
        except AuditException as exc:
            return _error_report(exc.error, mode="demo", profile=profile)
    demo_pkg = resources.files("deid_audit.demo_data")

    src_obj = parse_json_bytes(
        demo_pkg.joinpath("source_bundle.json").read_bytes(),
        effective_limits,
        file_alias="input_001",
    )
    out_obj = parse_json_bytes(
        demo_pkg.joinpath("output_bundle.json").read_bytes(),
        effective_limits,
        file_alias="input_002",
    )
    man_obj = parse_json_bytes(
        demo_pkg.joinpath("manifest.json").read_bytes(),
        effective_limits,
        file_alias="input_003",
    )
    manifest = parse_correspondence_manifest(man_obj, effective_limits, file_alias="input_003")

    if not isinstance(src_obj, dict) or not isinstance(out_obj, dict):
        return _error_report(
            AuditError(ErrorCode.ERR_INTERNAL), mode="demo", profile=profile
        )

    return _execute_diff_core(
        source_items=[IndexedResource(resource=src_obj, file_alias="input_001")],
        output_items=[IndexedResource(resource=out_obj, file_alias="input_002")],
        profile=profile,
        limits=effective_limits,
        manifest=manifest,
        correspondence_mode="manifest",
        ref_policy="strict_internal",
        temporal_policy="uniform_shift",
        shift_bounds=(-50, 50),
        reference_year=2025,
        allow_unsupported=(),
        allowlisted_url_prefixes=(),
        emit_paths="opaque",
        rel_map={},
        initial_errors=[],
        initial_reasons=[],
        mode="demo",
    )


__all__ = [
    "AuditOutcome",
    "CheckConfig",
    "DiffConfig",
    "run_check",
    "run_check_outcome",
    "run_demo_outcome",
    "run_diff",
    "run_diff_outcome",
]
