"""Value-free multi-format exporters: Canonical JSON, OASIS SARIF 2.1.0, and Markdown."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from deid_audit.limits import ResourceLimits
from deid_audit.policy import (
    CUSTOM_PROFILE_ID,
    CUSTOM_PROFILE_VERSION,
    CUSTOM_RULE_LIMITATIONS,
    CUSTOM_RULE_SOURCE,
    CUSTOM_RULE_SOURCE_VERSION,
    SUPPORTED_FHIR_VERSION,
    SUPPORTED_PROFILE_SCHEMA_VERSION,
    PolicyProfile,
)
from deid_audit.sanitizer import (
    ASSURANCE_DISCLAIMER,
    AuditError,
    AuditException,
    AuditReport,
    ErrorCode,
    Finding,
    RuleId,
    get_error_template,
    get_finding_template,
)
from deid_audit.verdict import Verdict, evaluate_verdict

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "deid-audit"
TOOL_VERSION = "0.1.0"


@dataclass(frozen=True, slots=True)
class ExportMetadata:
    """Optional value-free metadata attached when exporting reports."""

    profile: PolicyProfile | None = None
    mode: str = "check"
    emit_paths: str = "opaque"
    relative_path_map: dict[str, str] | None = None


def _resolve_artifact_uri(file_alias: str, metadata: ExportMetadata | None) -> str:
    if (
        metadata is not None
        and metadata.emit_paths == "relative"
        and metadata.relative_path_map is not None
        and file_alias in metadata.relative_path_map
    ):
        return metadata.relative_path_map[file_alias]
    return file_alias


def _summary_counts(report: AuditReport) -> dict[str, int]:
    blocking = sum(1 for f in report.findings if not f.advisory)
    advisory = sum(1 for f in report.findings if f.advisory)
    by_class: dict[str, int] = {}
    for f in report.findings:
        key = f.finding_class.value
        by_class[key] = by_class.get(key, 0) + 1
    return {
        "advisory_findings": advisory,
        "blocking_findings": blocking,
        "confirmed_synthetic_canaries": by_class.get("CONFIRMED_SYNTHETIC_CANARY", 0),
        "context_dependent_identifiers": by_class.get("CONTEXT_DEPENDENT_IDENTIFIER", 0),
        "errors": len(report.errors),
        "policy_violations": by_class.get("POLICY_VIOLATION", 0),
        "total_findings": len(report.findings),
    }


def _profile_summary(metadata: ExportMetadata | None) -> dict[str, object] | None:
    if metadata is None or metadata.profile is None:
        return None
    p = metadata.profile
    if not p.is_trusted_builtin():
        return {
            "assurance_notice": ASSURANCE_DISCLAIMER,
            "fhir_version": SUPPORTED_FHIR_VERSION,
            "profile_id": CUSTOM_PROFILE_ID,
            "profile_version": CUSTOM_PROFILE_VERSION,
            "rule_count": len(p.rules),
            "schema_version": SUPPORTED_PROFILE_SCHEMA_VERSION,
        }
    return {
        "assurance_notice": p.assurance_notice,
        "fhir_version": p.fhir_version,
        "profile_id": p.profile_id,
        "profile_version": p.profile_version,
        "rule_count": len(p.rules),
        "schema_version": p.schema_version,
    }


def export_json(
    report: AuditReport,
    limits: ResourceLimits | None = None,
    *,
    metadata: ExportMetadata | None = None,
) -> str:
    """Export canonical value-free JSON conforming to the WP-03 report contract."""
    if type(report) is not AuditReport:
        raise TypeError("report must be an AuditReport")
    effective_limits = limits if limits is not None else ResourceLimits()
    if len(report.findings) > effective_limits.max_findings:
        raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT))

    expected = evaluate_verdict(report.signals, report.coverage)
    findings_payload: list[dict[str, object]] = []
    for f in report.findings:
        fd = f.to_dict()
        fd["file_alias"] = _resolve_artifact_uri(f.file_alias, metadata)
        findings_payload.append(fd)

    errors_payload: list[dict[str, object]] = []
    for err in report.errors:
        ed = err.to_dict()
        ed["file_alias"] = _resolve_artifact_uri(err.file_alias, metadata)
        errors_payload.append(ed)

    payload: dict[str, object] = {
        "assurance_disclaimer": ASSURANCE_DISCLAIMER,
        "audit_signals": {
            "confirmed_violations": expected.signals.confirmed_violations,
            "execution_errors": expected.signals.execution_errors,
            "incomplete_coverage": expected.signals.incomplete_coverage,
            "scope_intentionally_limited": expected.signals.scope_intentionally_limited,
        },
        "coverage": {
            "applicable_rules_evaluated": report.coverage.applicable_rules_evaluated,
            "explicit_exclusions": [e.value for e in report.coverage.explicit_exclusions],
            "resources_scanned": report.coverage.resources_scanned,
            "unhandled_reasons": [r.value for r in report.coverage.unhandled_reasons],
        },
        "errors": errors_payload,
        "exit_code": int(report.exit_code),
        "findings": findings_payload,
        "mode": metadata.mode if metadata is not None else "check",
        "profile": _profile_summary(metadata),
        "summary_counts": _summary_counts(report),
        "verdict": report.verdict.value,
    }

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    )
    if len(encoded.encode("utf-8")) > effective_limits.max_report_bytes:
        raise AuditException(AuditError(ErrorCode.ERR_REPORT_SIZE_LIMIT))
    return encoded


def _sarif_level(finding: Finding) -> str:
    if finding.advisory:
        return "note"
    if finding.severity.value == "HIGH":
        return "error"
    return "warning"


def _partial_fingerprint(finding: Finding) -> str:
    """Deterministic fingerprint derived strictly from (rule_id, file_alias, structural_path)."""
    material = f"{finding.rule_id.value}|{finding.file_alias}|{finding.path.render()}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _build_sarif_rules(
    report: AuditReport,
    metadata: ExportMetadata | None,
) -> list[dict[str, object]]:
    seen_ids: dict[RuleId, dict[str, object]] = {}
    if metadata is not None and metadata.profile is not None:
        trusted_builtin = metadata.profile.is_trusted_builtin()
        for pr in metadata.profile.rules:
            if pr.rule_id in seen_ids:
                continue
            template_text = get_finding_template(pr.rule_id)
            if not trusted_builtin or pr.rule_id == RuleId.CUSTOM_POLICY_RULE:
                seen_ids[pr.rule_id] = {
                    "fullDescription": {"text": template_text},
                    "help": {
                        "text": (
                            f"Source: {CUSTOM_RULE_SOURCE} ({CUSTOM_RULE_SOURCE_VERSION}). "
                            f"Limitations: {CUSTOM_RULE_LIMITATIONS}"
                        )
                    },
                    "id": pr.rule_id.value,
                    "shortDescription": {"text": template_text},
                }
            else:
                seen_ids[pr.rule_id] = {
                    "fullDescription": {"text": pr.expected_behavior},
                    "help": {
                        "text": (
                            f"Source: {pr.source} ({pr.source_version}). "
                            f"Limitations: {pr.exceptions_and_limitations}"
                        )
                    },
                    "id": pr.rule_id.value,
                    "shortDescription": {"text": template_text},
                }

    for f in report.findings:
        if f.rule_id not in seen_ids:
            text = get_finding_template(f.rule_id)
            seen_ids[f.rule_id] = {
                "fullDescription": {"text": text},
                "id": f.rule_id.value,
                "shortDescription": {"text": text},
            }

    return [seen_ids[k] for k in sorted(seen_ids, key=lambda r: r.value)]


def export_sarif(
    report: AuditReport,
    limits: ResourceLimits | None = None,
    *,
    metadata: ExportMetadata | None = None,
) -> str:
    """Export value-free OASIS SARIF 2.1.0 JSON (zero network fetch, no region.snippet)."""
    if type(report) is not AuditReport:
        raise TypeError("report must be an AuditReport")
    effective_limits = limits if limits is not None else ResourceLimits()
    if len(report.findings) > effective_limits.max_findings:
        raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT))
    expected = evaluate_verdict(report.signals, report.coverage)

    results: list[dict[str, object]] = []
    for f in report.findings:
        phys: dict[str, object] = {
            "artifactLocation": {"uri": _resolve_artifact_uri(f.file_alias, metadata)},
        }
        # region.snippet is STRICTLY OMITTED to preserve the value-free invariant.
        if f.line_number is not None and f.line_number >= 1:
            phys["region"] = {"startLine": f.line_number}

        results.append(
            {
                "level": _sarif_level(f),
                "locations": [{"physicalLocation": phys}],
                "message": {"text": get_finding_template(f.rule_id)},
                "partialFingerprints": {
                    "deidAuditLocationV1": _partial_fingerprint(f),
                },
                "properties": {
                    "advisory": f.advisory,
                    "category": f.category.value,
                    "confidence": f.confidence.value,
                    "count": f.count,
                    "findingClass": f.finding_class.value,
                    "structuralPath": f.path.render(),
                },
                "ruleId": f.rule_id.value,
            }
        )

    notifications: list[dict[str, object]] = []
    for err in report.errors:
        notif: dict[str, object] = {
            "descriptor": {"id": err.error_code.value},
            "level": "error",
            "message": {"text": get_error_template(err.error_code)},
            "properties": {
                "fileAlias": _resolve_artifact_uri(err.file_alias, metadata),
                "lineNumber": err.line_number,
                "structuralPath": err.path.render() if err.path is not None else None,
            },
        }
        notifications.append(notif)

    sarif_doc: dict[str, object] = {
        "$schema": SARIF_SCHEMA_URI,
        "runs": [
            {
                "invocations": [
                    {
                        "executionSuccessful": report.verdict != Verdict.ERROR,
                        "exitCode": int(report.exit_code),
                        "properties": {
                            "assurance_disclaimer": ASSURANCE_DISCLAIMER,
                            "audit_signals": {
                                "confirmed_violations": expected.signals.confirmed_violations,
                                "execution_errors": expected.signals.execution_errors,
                                "incomplete_coverage": expected.signals.incomplete_coverage,
                                "scope_intentionally_limited": (
                                    expected.signals.scope_intentionally_limited
                                ),
                            },
                            "coverage": {
                                "applicable_rules_evaluated": (
                                    report.coverage.applicable_rules_evaluated
                                ),
                                "explicit_exclusions": [
                                    e.value for e in report.coverage.explicit_exclusions
                                ],
                                "resources_scanned": report.coverage.resources_scanned,
                                "unhandled_reasons": [
                                    r.value for r in report.coverage.unhandled_reasons
                                ],
                            },
                            "profile": _profile_summary(metadata),
                            "summary_counts": _summary_counts(report),
                            "verdict": report.verdict.value,
                        },
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": results,
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "rules": _build_sarif_rules(report, metadata),
                        "version": TOOL_VERSION,
                    }
                },
            }
        ],
        "version": SARIF_VERSION,
    }

    encoded = json.dumps(
        sarif_doc,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    )
    if len(encoded.encode("utf-8")) > effective_limits.max_report_bytes:
        raise AuditException(AuditError(ErrorCode.ERR_REPORT_SIZE_LIMIT))
    return encoded


def export_markdown(
    report: AuditReport,
    limits: ResourceLimits | None = None,
    *,
    metadata: ExportMetadata | None = None,
) -> str:
    """Export concise value-free Markdown summary report."""
    if type(report) is not AuditReport:
        raise TypeError("report must be an AuditReport")
    effective_limits = limits if limits is not None else ResourceLimits()
    if len(report.findings) > effective_limits.max_findings:
        raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT))
    expected = evaluate_verdict(report.signals, report.coverage)
    counts = _summary_counts(report)

    lines: list[str] = [
        "# deid-audit Report",
        "",
        f"> {ASSURANCE_DISCLAIMER}",
        "",
        f"- **Verdict:** `{report.verdict.value}` (exit code `{int(report.exit_code)}`)",
    ]
    if metadata is not None and metadata.profile is not None:
        prof = metadata.profile
        safe_id = prof.safe_profile_id()
        safe_ver = prof.safe_profile_version()
        safe_fhir = prof.fhir_version if prof.is_trusted_builtin() else SUPPORTED_FHIR_VERSION
        lines.append(f"- **Profile:** `{safe_id}` v`{safe_ver}` (FHIR `{safe_fhir}`)")
    lines.extend(
        [
            f"- **Resources Scanned:** {report.coverage.resources_scanned}",
            f"- **Rules Evaluated:** {report.coverage.applicable_rules_evaluated}",
            f"- **Blocking Findings:** {counts['blocking_findings']}",
            f"- **Advisory Findings:** {counts['advisory_findings']}",
            f"- **Execution Errors:** {counts['errors']}",
            f"- **Incomplete Coverage:** {expected.signals.incomplete_coverage}",
            f"- **Scope Intentionally Limited:** {expected.signals.scope_intentionally_limited}",
        ]
    )
    if report.coverage.unhandled_reasons:
        unh = ", ".join(f"`{r.value}`" for r in report.coverage.unhandled_reasons)
        lines.append(f"- **Unhandled Reasons:** {unh}")
    if report.coverage.explicit_exclusions:
        exc = ", ".join(f"`{e.value}`" for e in report.coverage.explicit_exclusions)
        lines.append(f"- **Explicit Exclusions:** {exc}")

    lines.extend(["", "## Findings", ""])
    if report.findings:
        lines.append(
            "| Rule ID | Class | Severity | Advisory | File Alias | Structural Path | Line |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for f in report.findings:
            uri = _resolve_artifact_uri(f.file_alias, metadata)
            line_str = str(f.line_number) if f.line_number is not None else "-"
            adv_str = "yes" if f.advisory else "no"
            lines.append(
                f"| `{f.rule_id.value}` | `{f.finding_class.value}` | `{f.severity.value}` "
                f"| {adv_str} | `{uri}` | `{f.path.render()}` | {line_str} |"
            )
    else:
        lines.append("No findings emitted.")

    lines.extend(["", "## Errors", ""])
    if report.errors:
        lines.append("| Error Code | File Alias | Structural Path | Line | Message |")
        lines.append("| --- | --- | --- | --- | --- |")
        for err in report.errors:
            uri = _resolve_artifact_uri(err.file_alias, metadata)
            path_str = f"`{err.path.render()}`" if err.path is not None else "-"
            line_str = str(err.line_number) if err.line_number is not None else "-"
            lines.append(
                f"| `{err.error_code.value}` | `{uri}` | {path_str} | {line_str} "
                f"| {get_error_template(err.error_code)} |"
            )
    else:
        lines.append("No execution errors.")

    text = "\n".join(lines) + "\n"
    if len(text.encode("utf-8")) > effective_limits.max_report_bytes:
        raise AuditException(AuditError(ErrorCode.ERR_REPORT_SIZE_LIMIT))
    return text


__all__ = [
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "TOOL_NAME",
    "TOOL_VERSION",
    "ExportMetadata",
    "export_json",
    "export_markdown",
    "export_sarif",
]
