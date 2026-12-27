"""Structural value-free reporting, closed paths, safe logging, and exception sanitization."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from deid_audit.limits import ResourceLimits
from deid_audit.verdict import (
    AuditSignals,
    ConfidenceTier,
    CoverageLedger,
    ExitCode,
    FindingClass,
    Verdict,
    evaluate_verdict,
)

ASSURANCE_DISCLAIMER = (
    "deid-audit is an independent, offline-first FHIR privacy regression testing, "
    "policy verification, and residual-identifier detection tool. It does not "
    "certify regulatory compliance or guarantee complete anonymization."
)

NONE_FILE_ALIAS = "<none>"
# Closed alias vocabulary: audited files are input_NNN; in diff mode the untransformed
# source and the correspondence manifest get their own prefixes so they never collide.
FILE_ALIAS_PATTERN = re.compile(r"^(?:input|source|manifest)_[0-9]{3,}$")


class ErrorCode(StrEnum):
    """Static error codes emitted in value-free reports and logs."""

    ERR_INVALID_PATH = "ERR_INVALID_PATH"
    ERR_SYMLINK_REJECTED = "ERR_SYMLINK_REJECTED"
    ERR_JUNCTION_REJECTED = "ERR_JUNCTION_REJECTED"
    ERR_REPARSE_POINT_REJECTED = "ERR_REPARSE_POINT_REJECTED"
    ERR_HARD_LINK_REJECTED = "ERR_HARD_LINK_REJECTED"
    ERR_NON_REGULAR_FILE = "ERR_NON_REGULAR_FILE"
    ERR_CASE_COLLISION = "ERR_CASE_COLLISION"
    ERR_IO_PATH_OVERLAP = "ERR_IO_PATH_OVERLAP"
    ERR_FILE_LIMIT = "ERR_FILE_LIMIT"
    ERR_JSON_SIZE_LIMIT = "ERR_JSON_SIZE_LIMIT"
    ERR_NDJSON_LINE_LIMIT = "ERR_NDJSON_LINE_LIMIT"
    ERR_TOTAL_BYTES_LIMIT = "ERR_TOTAL_BYTES_LIMIT"
    ERR_INVALID_UTF8 = "ERR_INVALID_UTF8"
    ERR_DEPTH_LIMIT = "ERR_DEPTH_LIMIT"
    ERR_DUPLICATE_JSON_KEY = "ERR_DUPLICATE_JSON_KEY"
    ERR_NON_FINITE_NUMBER = "ERR_NON_FINITE_NUMBER"
    ERR_INVALID_JSON = "ERR_INVALID_JSON"
    ERR_RESOURCE_LIMIT = "ERR_RESOURCE_LIMIT"
    ERR_NODE_LIMIT = "ERR_NODE_LIMIT"
    ERR_TOTAL_NODES_LIMIT = "ERR_TOTAL_NODES_LIMIT"
    ERR_MALFORMED_BASE64 = "ERR_MALFORMED_BASE64"
    ERR_B64_SIZE_LIMIT = "ERR_B64_SIZE_LIMIT"
    ERR_TOTAL_B64_LIMIT = "ERR_TOTAL_B64_LIMIT"
    ERR_FINDING_LIMIT = "ERR_FINDING_LIMIT"
    ERR_REPORT_SIZE_LIMIT = "ERR_REPORT_SIZE_LIMIT"
    ERR_INVALID_CONFIG = "ERR_INVALID_CONFIG"
    ERR_IO_READ = "ERR_IO_READ"
    ERR_INTERNAL = "ERR_INTERNAL"
    ERR_CANARY_LIMIT = "ERR_CANARY_LIMIT"
    ERR_CANARY_MATCH_LIMIT = "ERR_CANARY_MATCH_LIMIT"
    ERR_REF_INDEX_LIMIT = "ERR_REF_INDEX_LIMIT"
    ERR_INVALID_PROFILE = "ERR_INVALID_PROFILE"
    ERR_UNSUPPORTED_FHIR_VERSION = "ERR_UNSUPPORTED_FHIR_VERSION"
    ERR_CLI_ARGUMENT = "ERR_CLI_ARGUMENT"
    ERR_CORRESPONDENCE_MANIFEST = "ERR_CORRESPONDENCE_MANIFEST"


class RuleId(StrEnum):
    """Static rule identifiers."""

    RESIDUAL_IDENTIFIER = "RESIDUAL_IDENTIFIER"
    NARRATIVE_UNSANITIZED = "NARRATIVE_UNSANITIZED"
    EXTENSION_RESIDUAL = "EXTENSION_RESIDUAL"
    ATTACHMENT_TEXT_RESIDUAL = "ATTACHMENT_TEXT_RESIDUAL"
    CONTAINED_RESOURCE_RESIDUAL = "CONTAINED_RESOURCE_RESIDUAL"
    HIPAA_NAME_001 = "HIPAA-NAME-001"
    HIPAA_GEO_001 = "HIPAA-GEO-001"
    HIPAA_ZIP_001 = "HIPAA-ZIP-001"
    HIPAA_DATE_001 = "HIPAA-DATE-001"
    HIPAA_AGE89_001 = "HIPAA-AGE89-001"
    HIPAA_CONTACT_001 = "HIPAA-CONTACT-001"
    HIPAA_ID_001 = "HIPAA-ID-001"
    HIPAA_MEDIA_001 = "HIPAA-MEDIA-001"
    HIPAA_PAT_001 = "HIPAA-PAT-001"
    FHIR_REF_001 = "FHIR-REF-001"
    FHIR_TEXT_001 = "FHIR-TEXT-001"
    FHIR_EXT_001 = "FHIR-EXT-001"
    FHIR_FULLURL_001 = "FHIR-FULLURL-001"
    DAPL_CONTAINED_001 = "DAPL-CONTAINED-001"
    CANARY_EXACT_001 = "CANARY-EXACT-001"
    CANARY_PARTIAL_001 = "CANARY-PARTIAL-001"
    CANARY_AMBIGUOUS_001 = "CANARY-AMBIGUOUS-001"
    CANARY_URN_001 = "CANARY-URN-001"
    REF_BROKEN_001 = "REF-BROKEN-001"
    REF_ABS_001 = "REF-ABS-001"
    REF_CONTAINED_001 = "REF-CONTAINED-001"
    REF_HISTORY_001 = "REF-HISTORY-001"
    REF_URN_ORPHAN_001 = "REF-URN-ORPHAN-001"
    REF_DUP_ID_001 = "REF-DUP-ID-001"
    TEMP_DRIFT_001 = "TEMP-DRIFT-001"
    TEMP_BOUNDS_001 = "TEMP-BOUNDS-001"
    TEMP_PRECISION_001 = "TEMP-PRECISION-001"
    TEMP_REDACTED_001 = "TEMP-REDACTED-001"
    CUSTOM_POLICY_RULE = "CUSTOM-POLICY-RULE"


class FindingCategory(StrEnum):
    """Static finding categories."""

    DIRECT_IDENTIFIER = "DIRECT_IDENTIFIER"
    QUASI_IDENTIFIER = "QUASI_IDENTIFIER"
    NARRATIVE = "NARRATIVE"
    ATTACHMENT = "ATTACHMENT"
    EXTENSION = "EXTENSION"
    NAME = "NAME"
    GEOGRAPHIC = "GEOGRAPHIC"
    CONTACT = "CONTACT"
    MEDIA = "MEDIA"
    TEMPORAL = "TEMPORAL"
    REFERENCE = "REFERENCE"
    SYNTHETIC_CANARY = "SYNTHETIC_CANARY"
    POLICY = "POLICY"


class Severity(StrEnum):
    """Static finding severities."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class LogEvent(StrEnum):
    """Static structured log event names."""

    FILE_ACCEPTED = "FILE_ACCEPTED"
    FILE_REJECTED = "FILE_REJECTED"
    PARSE_FAILED = "PARSE_FAILED"
    RESOURCE_WALKED = "RESOURCE_WALKED"
    ATTACHMENT_SKIPPED = "ATTACHMENT_SKIPPED"
    AUDIT_COMPLETED = "AUDIT_COMPLETED"
    AUDIT_FAILED = "AUDIT_FAILED"


class PlaceholderToken(StrEnum):
    """Static placeholders for unrecognised structural keys or URLs."""

    CUSTOM_KEY = "<custom_key>"
    UNALLOWLISTED_EXTENSION_URL = "<unallowlisted_extension_url>"
    CUSTOM_RESOURCE = "<custom_resource>"


_ERROR_TEMPLATES: dict[ErrorCode, str] = {
    ErrorCode.ERR_INVALID_PATH: "Rejected path failing lexical safety validation.",
    ErrorCode.ERR_SYMLINK_REJECTED: "Rejected symbolic link input entry.",
    ErrorCode.ERR_JUNCTION_REJECTED: "Rejected directory junction input entry.",
    ErrorCode.ERR_REPARSE_POINT_REJECTED: "Rejected filesystem reparse point entry.",
    ErrorCode.ERR_HARD_LINK_REJECTED: "Rejected hard-linked input file (link count > 1).",
    ErrorCode.ERR_NON_REGULAR_FILE: "Rejected non-regular filesystem object.",
    ErrorCode.ERR_CASE_COLLISION: "Detected case-insensitive path collision.",
    ErrorCode.ERR_IO_PATH_OVERLAP: "Rejected overlapping input and output paths.",
    ErrorCode.ERR_FILE_LIMIT: "Exceeded maximum permitted input file count.",
    ErrorCode.ERR_JSON_SIZE_LIMIT: "Input JSON document exceeded byte limit.",
    ErrorCode.ERR_NDJSON_LINE_LIMIT: "Input NDJSON line exceeded byte limit.",
    ErrorCode.ERR_TOTAL_BYTES_LIMIT: "Cumulative input bytes exceeded run limit.",
    ErrorCode.ERR_INVALID_UTF8: "Input bytes are not valid UTF-8.",
    ErrorCode.ERR_DEPTH_LIMIT: "JSON nesting depth exceeded configured limit.",
    ErrorCode.ERR_DUPLICATE_JSON_KEY: "Duplicate key detected in JSON object.",
    ErrorCode.ERR_NON_FINITE_NUMBER: "Non-finite numeric literal or overflow rejected.",
    ErrorCode.ERR_INVALID_JSON: "Malformed JSON input could not be parsed.",
    ErrorCode.ERR_RESOURCE_LIMIT: "Cumulative resource count exceeded run limit.",
    ErrorCode.ERR_NODE_LIMIT: "Per-resource traversed node count exceeded limit.",
    ErrorCode.ERR_TOTAL_NODES_LIMIT: "Cumulative traversed node count exceeded run limit.",
    ErrorCode.ERR_MALFORMED_BASE64: "Attachment Base64 payload is malformed.",
    ErrorCode.ERR_B64_SIZE_LIMIT: "Attachment Base64 payload exceeded size limit.",
    ErrorCode.ERR_TOTAL_B64_LIMIT: "Cumulative decoded Base64 bytes exceeded run limit.",
    ErrorCode.ERR_FINDING_LIMIT: "Finding count exceeded configured limit.",
    ErrorCode.ERR_REPORT_SIZE_LIMIT: "Serialized report exceeded byte limit.",
    ErrorCode.ERR_INVALID_CONFIG: "Configuration failed validation.",
    ErrorCode.ERR_IO_READ: "Read operation failed on input descriptor.",
    ErrorCode.ERR_INTERNAL: "Unexpected internal execution error.",
    ErrorCode.ERR_CANARY_LIMIT: "Extracted synthetic canary token count exceeded run limit.",
    ErrorCode.ERR_CANARY_MATCH_LIMIT: "Synthetic canary matching work exceeded run limit.",
    ErrorCode.ERR_REF_INDEX_LIMIT: "Referential integrity index exceeded configured limit.",
    ErrorCode.ERR_INVALID_PROFILE: "Declarative TOML policy profile failed validation.",
    ErrorCode.ERR_UNSUPPORTED_FHIR_VERSION: (
        "Input contains unsupported FHIR version markers for the selected R4 profile."
    ),
    ErrorCode.ERR_CLI_ARGUMENT: "Invalid or malformed CLI argument rejected.",
    ErrorCode.ERR_CORRESPONDENCE_MANIFEST: (
        "Record correspondence manifest is invalid or exceeded entry limit."
    ),
}

_FINDING_TEMPLATES: dict[RuleId, str] = {
    RuleId.RESIDUAL_IDENTIFIER: "Residual identifier pattern detected at structural location.",
    RuleId.NARRATIVE_UNSANITIZED: "Potential residual content detected in narrative surface.",
    RuleId.EXTENSION_RESIDUAL: "Potential residual content detected in extension element.",
    RuleId.ATTACHMENT_TEXT_RESIDUAL: "Potential residual content detected in text attachment.",
    RuleId.CONTAINED_RESOURCE_RESIDUAL: (
        "Potential residual content detected in contained resource."
    ),
    RuleId.HIPAA_NAME_001: "Disallowed HumanName element present on covered subject resource.",
    RuleId.HIPAA_GEO_001: "Disallowed sub-state address element present on covered resource.",
    RuleId.HIPAA_ZIP_001: (
        "Disallowed full or restricted 3-digit postal code prefix on covered resource."
    ),
    RuleId.HIPAA_DATE_001: "Disallowed sub-year date or timestamp precision on patient record.",
    RuleId.HIPAA_AGE89_001: (
        "Patient birthDate indicates age over 89 relative to reference year."
    ),
    RuleId.HIPAA_CONTACT_001: "Disallowed ContactPoint value present on covered resource.",
    RuleId.HIPAA_ID_001: "Disallowed direct person or account Identifier value present.",
    RuleId.HIPAA_MEDIA_001: "Disallowed photo or embedded attachment media on patient record.",
    RuleId.HIPAA_PAT_001: (
        "High-precision direct identifier pattern detected in string element."
    ),
    RuleId.FHIR_REF_001: "Non-empty Reference.display string present.",
    RuleId.FHIR_TEXT_001: "Non-empty XHTML narrative text.div element present.",
    RuleId.FHIR_EXT_001: "Non-allowlisted FHIR extension present on clinical resource.",
    RuleId.FHIR_FULLURL_001: "Bundle.entry.fullUrl exposes HTTP/HTTPS host origin or server URL.",
    RuleId.DAPL_CONTAINED_001: "Nested contained resource present under DAPL ballot subset.",
    RuleId.CANARY_EXACT_001: (
        "Confirmed synthetic canary token survived transformation at structural location."
    ),
    RuleId.CANARY_PARTIAL_001: (
        "Context-dependent partial synthetic identifier survived at structural location."
    ),
    RuleId.CANARY_AMBIGUOUS_001: (
        "Ambiguous token overlap observed in clinical/low-specificity context (advisory)."
    ),
    RuleId.CANARY_URN_001: "Raw source URN identifier survived unchanged after remapping.",
    RuleId.REF_BROKEN_001: "Internal relative FHIR reference could not be resolved.",
    RuleId.REF_ABS_001: "Non-allowlisted absolute URL reference detected.",
    RuleId.REF_CONTAINED_001: "Contained fragment reference does not match enclosing resource.",
    RuleId.REF_HISTORY_001: "Versioned FHIR reference retaining _history segment detected.",
    RuleId.REF_URN_ORPHAN_001: "URN reference does not match any Bundle.entry.fullUrl.",
    RuleId.REF_DUP_ID_001: "Duplicate (resourceType, id) entry detected during indexing.",
    RuleId.TEMP_DRIFT_001: "Inconsistent per-patient temporal shift delta across linked resources.",
    RuleId.TEMP_BOUNDS_001: "Temporal shift delta falls outside configured shift bounds.",
    RuleId.TEMP_PRECISION_001: "Sub-year date precision violates truncate_year temporal policy.",
    RuleId.TEMP_REDACTED_001: "Clinical date element retained under redact temporal policy.",
    RuleId.CUSTOM_POLICY_RULE: "Declarative custom policy rule condition matched element.",
}


def get_error_template(error_code: ErrorCode) -> str:
    """Return the static value-free template for a closed ErrorCode."""
    if type(error_code) is not ErrorCode:
        raise TypeError("error_code must be an ErrorCode enum")
    return _ERROR_TEMPLATES[error_code]


def get_finding_template(rule_id: RuleId) -> str:
    """Return the static value-free template for a closed RuleId."""
    if type(rule_id) is not RuleId:
        raise TypeError("rule_id must be a RuleId enum")
    return _FINDING_TEMPLATES[rule_id]

_CLOSED_INVENTORY_CACHE: frozenset[str] | None = None


def _get_closed_inventory() -> frozenset[str]:
    global _CLOSED_INVENTORY_CACHE
    if _CLOSED_INVENTORY_CACHE is None:
        from deid_audit.walker import KNOWN_FHIR_R4_ELEMENTS, KNOWN_FHIR_R4_RESOURCE_TYPES

        _CLOSED_INVENTORY_CACHE = KNOWN_FHIR_R4_RESOURCE_TYPES | KNOWN_FHIR_R4_ELEMENTS
    return _CLOSED_INVENTORY_CACHE


def _check_optional_non_negative_int(name: str, value: object) -> None:
    if value is None:
        return
    if type(value) is not int:
        raise TypeError(f"{name} must be a strict int or None")
    if value < 0:
        raise ValueError(f"{name} must be >= 0")


def _check_positive_int(name: str, value: object) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be a strict int")
    if value <= 0:
        raise ValueError(f"{name} must be >= 1")


def validate_file_alias(alias: str) -> str:
    """Validate opaque alias (`input_NNN`, `source_NNN`, `manifest_NNN`, or `<none>`)."""
    if type(alias) is not str:
        raise TypeError("file_alias must be a strict str")
    if alias == NONE_FILE_ALIAS or FILE_ALIAS_PATTERN.fullmatch(alias):
        return alias
    raise ValueError("file_alias must match ^(input|source|manifest)_[0-9]{3,}$ or <none>")


@dataclass(frozen=True, slots=True)
class ElementSegment:
    """Validated FHIR R4 structural element or resource segment."""

    name: str

    def __post_init__(self) -> None:
        if type(self.name) is not str:
            raise TypeError("ElementSegment.name must be a strict str")
        if self.name not in _get_closed_inventory():
            raise ValueError("ElementSegment.name is not in the closed FHIR R4 inventory")


@dataclass(frozen=True, slots=True)
class IndexSegment:
    """Validated non-negative integer array index segment."""

    index: int

    def __post_init__(self) -> None:
        if type(self.index) is not int:
            raise TypeError("IndexSegment.index must be a strict int")
        if self.index < 0:
            raise ValueError("IndexSegment.index must be >= 0")


@dataclass(frozen=True, slots=True)
class PlaceholderSegment:
    """Static placeholder segment replacing untrusted keys or URLs."""

    token: PlaceholderToken

    def __post_init__(self) -> None:
        if type(self.token) is not PlaceholderToken:
            raise TypeError("PlaceholderSegment.token must be a PlaceholderToken enum")


PathSegment = ElementSegment | IndexSegment | PlaceholderSegment


@dataclass(frozen=True, slots=True)
class StructuralPath:
    """Value-free structural path built strictly from typed validated segments."""

    segments: tuple[PathSegment, ...]

    def __post_init__(self) -> None:
        if type(self.segments) is not tuple or not self.segments:
            raise ValueError("StructuralPath.segments must be a non-empty tuple")
        for seg in self.segments:
            if type(seg) not in (ElementSegment, IndexSegment, PlaceholderSegment):
                raise TypeError("StructuralPath segment must be a validated PathSegment")
            seg.__post_init__()

    def render(self) -> str:
        self.__post_init__()
        parts: list[str] = []
        for seg in self.segments:
            if type(seg) is IndexSegment:
                if parts:
                    parts[-1] = f"{parts[-1]}[{seg.index}]"
                else:
                    parts.append(f"[{seg.index}]")
            elif type(seg) is ElementSegment:
                parts.append(seg.name)
            elif type(seg) is PlaceholderSegment:
                parts.append(seg.token.value)
        return ".".join(parts)

    def child_element(self, name: str) -> StructuralPath:
        return StructuralPath((*self.segments, ElementSegment(name)))

    def child_index(self, index: int) -> StructuralPath:
        return StructuralPath((*self.segments, IndexSegment(index)))

    def child_placeholder(self, token: PlaceholderToken) -> StructuralPath:
        return StructuralPath((*self.segments, PlaceholderSegment(token)))


@dataclass(frozen=True, slots=True)
class AuditError:
    """Value-free execution error record."""

    error_code: ErrorCode
    file_alias: str = NONE_FILE_ALIAS
    path: StructuralPath | None = None
    line_number: int | None = None
    byte_offset: int | None = None

    def __post_init__(self) -> None:
        if type(self.error_code) is not ErrorCode:
            raise TypeError("error_code must be an ErrorCode enum")
        validate_file_alias(self.file_alias)
        if self.path is not None and type(self.path) is not StructuralPath:
            raise TypeError("path must be a StructuralPath or None")
        _check_optional_non_negative_int("line_number", self.line_number)
        _check_optional_non_negative_int("byte_offset", self.byte_offset)

    def render_message(self) -> str:
        base = _ERROR_TEMPLATES[self.error_code]
        parts = [f"[{self.error_code.value}]", f"file={self.file_alias}", base]
        if self.path is not None:
            parts.append(f"path={self.path.render()}")
        if self.line_number is not None:
            parts.append(f"line={self.line_number}")
        if self.byte_offset is not None:
            parts.append(f"offset={self.byte_offset}")
        return " ".join(parts)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "byte_offset": self.byte_offset,
            "error_code": self.error_code.value,
            "file_alias": self.file_alias,
            "line_number": self.line_number,
            "message": _ERROR_TEMPLATES[self.error_code],
            "path": self.path.render() if self.path is not None else None,
        }


class AuditException(Exception):
    """Exception carrying strictly a sanitized AuditError (never raw payload)."""

    def __init__(self, error: AuditError) -> None:
        if type(error) is not AuditError:
            raise TypeError("AuditException requires a validated AuditError")
        self.error = error
        super().__init__(error.render_message())


@dataclass(frozen=True, slots=True)
class Finding:
    """Value-free residual-identifier or policy finding record."""

    rule_id: RuleId
    category: FindingCategory
    severity: Severity
    file_alias: str
    path: StructuralPath
    line_number: int | None = None
    count: int = 1
    finding_class: FindingClass = FindingClass.POLICY_VIOLATION
    confidence: ConfidenceTier = ConfidenceTier.HIGH
    advisory: bool = False

    def __post_init__(self) -> None:
        if type(self.rule_id) is not RuleId:
            raise TypeError("rule_id must be a RuleId enum")
        if type(self.category) is not FindingCategory:
            raise TypeError("category must be a FindingCategory enum")
        if type(self.severity) is not Severity:
            raise TypeError("severity must be a Severity enum")
        validate_file_alias(self.file_alias)
        if type(self.path) is not StructuralPath:
            raise TypeError("path must be a StructuralPath")
        _check_optional_non_negative_int("line_number", self.line_number)
        _check_positive_int("count", self.count)
        if type(self.finding_class) is not FindingClass:
            raise TypeError("finding_class must be a FindingClass enum")
        if type(self.confidence) is not ConfidenceTier:
            raise TypeError("confidence must be a ConfidenceTier enum")
        if type(self.advisory) is not bool:
            raise TypeError("advisory must be a strict bool")

    def render_message(self) -> str:
        base = _FINDING_TEMPLATES[self.rule_id]
        parts = [
            f"[{self.rule_id.value}]",
            f"severity={self.severity.value}",
            f"class={self.finding_class.value}",
            f"confidence={self.confidence.value}",
            f"file={self.file_alias}",
            f"path={self.path.render()}",
            f"count={self.count}",
            base,
        ]
        if self.advisory:
            parts.append("advisory=true")
        if self.line_number is not None:
            parts.append(f"line={self.line_number}")
        return " ".join(parts)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "advisory": self.advisory,
            "category": self.category.value,
            "confidence": self.confidence.value,
            "count": self.count,
            "file_alias": self.file_alias,
            "finding_class": self.finding_class.value,
            "line_number": self.line_number,
            "message": _FINDING_TEMPLATES[self.rule_id],
            "path": self.path.render(),
            "rule_id": self.rule_id.value,
            "severity": self.severity.value,
        }


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Complete value-free audit report."""

    verdict: Verdict
    exit_code: ExitCode
    signals: AuditSignals
    coverage: CoverageLedger
    findings: tuple[Finding, ...] = ()
    errors: tuple[AuditError, ...] = ()
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER

    def __post_init__(self) -> None:
        if type(self.verdict) is not Verdict:
            raise TypeError("verdict must be a Verdict enum")
        if type(self.exit_code) is not ExitCode:
            raise TypeError("exit_code must be an ExitCode enum")
        if type(self.signals) is not AuditSignals:
            raise TypeError("signals must be AuditSignals")
        if type(self.coverage) is not CoverageLedger:
            raise TypeError("coverage must be CoverageLedger")
        if type(self.findings) is not tuple or not all(
            type(f) is Finding for f in self.findings
        ):
            raise TypeError("findings must be a tuple of Finding")
        if type(self.errors) is not tuple or not all(
            type(e) is AuditError for e in self.errors
        ):
            raise TypeError("errors must be a tuple of AuditError")
        if type(self.assurance_disclaimer) is not str:
            raise TypeError("assurance_disclaimer must be a strict str")
        if self.assurance_disclaimer != ASSURANCE_DISCLAIMER:
            raise ValueError("assurance_disclaimer must match static ASSURANCE_DISCLAIMER")
        for field_name in (
            "execution_errors",
            "confirmed_violations",
            "incomplete_coverage",
            "scope_intentionally_limited",
        ):
            if type(getattr(self.signals, field_name)) is not bool:
                raise TypeError(f"signals.{field_name} must be a strict bool")
        blocking_findings = [f for f in self.findings if not f.advisory]
        if blocking_findings and not self.signals.confirmed_violations:
            raise ValueError("non-empty findings requires signals.confirmed_violations=True")

        expected = evaluate_verdict(self.signals, self.coverage)
        if self.verdict != expected.verdict or self.exit_code != expected.exit_code:
            raise ValueError("verdict/exit_code inconsistent with signals and coverage")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        expected = evaluate_verdict(self.signals, self.coverage)
        return {
            "assurance_disclaimer": ASSURANCE_DISCLAIMER,
            "coverage": {
                "applicable_rules_evaluated": self.coverage.applicable_rules_evaluated,
                "explicit_exclusions": [e.value for e in self.coverage.explicit_exclusions],
                "resources_scanned": self.coverage.resources_scanned,
                "unhandled_reasons": [r.value for r in self.coverage.unhandled_reasons],
            },
            "errors": [err.to_dict() for err in self.errors],
            "exit_code": int(self.exit_code),
            "findings": [finding.to_dict() for finding in self.findings],
            "signals": {
                "confirmed_violations": expected.signals.confirmed_violations,
                "execution_errors": expected.signals.execution_errors,
                "incomplete_coverage": expected.signals.incomplete_coverage,
                "scope_intentionally_limited": expected.signals.scope_intentionally_limited,
            },
            "verdict": self.verdict.value,
        }


def serialize_report_json(report: AuditReport, limits: ResourceLimits | None = None) -> str:
    """Deterministically serialize an AuditReport to canonical value-free JSON."""
    if type(report) is not AuditReport:
        raise TypeError("report must be an AuditReport")
    effective_limits = limits if limits is not None else ResourceLimits()
    if type(effective_limits) is not ResourceLimits:
        raise TypeError("limits must be ResourceLimits or None")
    if len(report.findings) > effective_limits.max_findings:
        raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT))

    encoded = json.dumps(
        report.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    )
    if len(encoded.encode("utf-8")) > effective_limits.max_report_bytes:
        raise AuditException(AuditError(ErrorCode.ERR_REPORT_SIZE_LIMIT))
    return encoded


def sanitize_exception(
    exc: BaseException,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    path: StructuralPath | None = None,
) -> AuditError:
    """Convert any exception into a sanitized AuditError without leaking raw text."""
    validate_file_alias(file_alias)
    if path is not None and type(path) is not StructuralPath:
        raise TypeError("path must be a StructuralPath or None")

    if isinstance(exc, AuditException):
        return exc.error
    if isinstance(exc, UnicodeDecodeError):
        return AuditError(ErrorCode.ERR_INVALID_UTF8, file_alias=file_alias, path=path)
    if isinstance(exc, json.JSONDecodeError):
        return AuditError(
            ErrorCode.ERR_INVALID_JSON,
            file_alias=file_alias,
            path=path,
            line_number=exc.lineno,
            byte_offset=exc.pos,
        )
    if isinstance(exc, RecursionError):
        return AuditError(ErrorCode.ERR_DEPTH_LIMIT, file_alias=file_alias, path=path)
    if isinstance(exc, OSError):
        return AuditError(ErrorCode.ERR_IO_READ, file_alias=file_alias, path=path)
    return AuditError(ErrorCode.ERR_INTERNAL, file_alias=file_alias, path=path)


class SafeLogger:
    """Structured logger accepting only closed enums, validated aliases, paths, and ints."""

    def __init__(
        self,
        sink: Callable[[str], None] | logging.Logger | None = None,
    ) -> None:
        self._sink = sink

    def emit(
        self,
        event: LogEvent,
        *,
        file_alias: str = NONE_FILE_ALIAS,
        error_code: ErrorCode | None = None,
        path: StructuralPath | None = None,
        count: int | None = None,
        line_number: int | None = None,
    ) -> str:
        if type(event) is not LogEvent:
            raise TypeError("event must be a LogEvent enum")
        validate_file_alias(file_alias)
        if error_code is not None and type(error_code) is not ErrorCode:
            raise TypeError("error_code must be an ErrorCode enum or None")
        if path is not None and type(path) is not StructuralPath:
            raise TypeError("path must be a StructuralPath or None")
        _check_optional_non_negative_int("count", count)
        _check_optional_non_negative_int("line_number", line_number)

        payload: dict[str, object] = {
            "count": count,
            "error_code": error_code.value if error_code is not None else None,
            "event": event.value,
            "file_alias": file_alias,
            "line_number": line_number,
            "path": path.render() if path is not None else None,
        }
        line = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            ensure_ascii=True,
        )
        if isinstance(self._sink, logging.Logger):
            self._sink.info("%s", line)
        elif self._sink is not None:
            self._sink(line)
        return line
