"""Iterative FHIR R4 walker, closed structural inventory, safe XHTML, and safe Base64."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from html.parser import HTMLParser

from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import (
    NONE_FILE_ALIAS,
    AuditError,
    ElementSegment,
    ErrorCode,
    IndexSegment,
    PlaceholderSegment,
    PlaceholderToken,
    StructuralPath,
)
from deid_audit.verdict import CoverageReason

ALLOWED_ATTACHMENT_MIMES: frozenset[str] = frozenset(
    {
        "text/plain",
        "text/html",
        "text/xml",
        "application/xhtml+xml",
        "text/csv",
        "application/json",
    }
)

ALLOWLISTED_EXTENSION_URLS: frozenset[str] = frozenset()

# FHIR R4 resource types with a real structural root path. Recognition only means the
# type name may appear in a report path; it does not imply dedicated privacy rules.
KNOWN_FHIR_R4_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "Account",
        "AllergyIntolerance",
        "Appointment",
        "Binary",
        "Bundle",
        "CapabilityStatement",
        "CarePlan",
        "CareTeam",
        "Claim",
        "Communication",
        "Composition",
        "Condition",
        "Coverage",
        "DiagnosticReport",
        "DocumentReference",
        "Encounter",
        "ExplanationOfBenefit",
        "Goal",
        "Immunization",
        "Location",
        "Media",
        "Medication",
        "MedicationRequest",
        "MedicationStatement",
        "Observation",
        "Organization",
        "Patient",
        "Person",
        "Practitioner",
        "PractitionerRole",
        "Procedure",
        "QuestionnaireResponse",
        "RelatedPerson",
        "ServiceRequest",
        "Specimen",
    }
)

# Clinical date elements shared by HIPAA-DATE-001 and the temporal checks, so the two
# engines cannot drift apart. meta.lastUpdated is intentionally excluded.
CLINICAL_DATE_FIELDS: dict[str, tuple[str, ...]] = {
    "Patient": ("birthDate", "deceasedDateTime", "deceasedDate"),
    "Encounter": ("period",),
    "Observation": ("effectiveDateTime", "effectiveInstant", "effectivePeriod", "issued"),
    "Condition": (
        "onsetDateTime",
        "onsetPeriod",
        "abatementDateTime",
        "abatementPeriod",
        "recordedDate",
    ),
    "Procedure": ("performedDateTime", "performedPeriod"),
    "DiagnosticReport": ("effectiveDateTime", "effectivePeriod", "issued"),
    "Immunization": ("occurrenceDateTime",),
    "MedicationRequest": ("authoredOn",),
}

KNOWN_FHIR_R4_ELEMENTS: frozenset[str] = frozenset(
    {
        # Common metadata & narrative
        "resourceType",
        "id",
        "meta",
        "implicitRules",
        "language",
        "text",
        "status",
        "div",
        "contained",
        "extension",
        "modifierExtension",
        "url",
        # Bundle
        "type",
        "timestamp",
        "total",
        "link",
        "relation",
        "entry",
        "fullUrl",
        "resource",
        "search",
        "request",
        "response",
        # Core identity / contact / clinical elements
        "identifier",
        "use",
        "system",
        "value",
        "period",
        "assigner",
        "active",
        "name",
        "family",
        "given",
        "prefix",
        "suffix",
        "telecom",
        "rank",
        "gender",
        "birthDate",
        "deceasedBoolean",
        "deceasedDateTime",
        "address",
        "line",
        "city",
        "district",
        "state",
        "postalCode",
        "country",
        "maritalStatus",
        "multipleBirthBoolean",
        "multipleBirthInteger",
        "photo",
        "contact",
        "relationship",
        "organization",
        "communication",
        "preferred",
        "generalPractitioner",
        "managingOrganization",
        "patient",
        "subject",
        "encounter",
        "performer",
        "author",
        "recorder",
        "asserter",
        "requester",
        "beneficiary",
        "subscriber",
        "payor",
        "participant",
        "individual",
        "reference",
        "display",
        "code",
        "coding",
        "version",
        "userSelected",
        "category",
        "class",
        "priority",
        "intent",
        "severity",
        "clinicalStatus",
        "verificationStatus",
        "onsetDateTime",
        "onsetString",
        "abatementDateTime",
        "abatementString",
        "recordedDate",
        "effectiveDateTime",
        "effectiveInstant",
        "effectivePeriod",
        "issued",
        "date",
        "authoredOn",
        "performedDateTime",
        "performedPeriod",
        "occurrenceDateTime",
        "onsetPeriod",
        "abatementPeriod",
        "deceasedDate",
        "subscriberId",
        "fhirVersion",
        "start",
        "end",
        "note",
        "time",
        "authorReference",
        "authorString",
        "description",
        "title",
        "conclusion",
        "content",
        "attachment",
        "contentType",
        "data",
        "size",
        "hash",
        "creation",
        "bodySite",
        "component",
        "interpretation",
        "referenceRange",
        "low",
        "high",
        "unit",
        "comparator",
        "reasonCode",
        "reasonReference",
        "dosageInstruction",
        "medicationCodeableConcept",
        "medicationReference",
        "reaction",
        "manifestation",
        "presentedForm",
        "result",
        "specimen",
        "location",
        "serviceProvider",
        "hospitalization",
        "diagnosis",
        "activity",
        "detail",
        "goal",
        "careTeam",
        "qualification",
        "specialty",
        "practitioner",
        "partOf",
        "alias",
        "target",
        # Meta sub-elements
        "versionId",
        "lastUpdated",
        "source",
        "profile",
        "security",
        "tag",
        # Polymorphic value[x]
        "valueBase64Binary",
        "valueBoolean",
        "valueCanonical",
        "valueCode",
        "valueDate",
        "valueDateTime",
        "valueDecimal",
        "valueId",
        "valueInstant",
        "valueInteger",
        "valueMarkdown",
        "valueOid",
        "valuePositiveInt",
        "valueString",
        "valueTime",
        "valueUnsignedInt",
        "valueUri",
        "valueUrl",
        "valueUuid",
        "valueAddress",
        "valueAge",
        "valueAnnotation",
        "valueAttachment",
        "valueCodeableConcept",
        "valueCoding",
        "valueContactPoint",
        "valueCount",
        "valueDistance",
        "valueDuration",
        "valueHumanName",
        "valueIdentifier",
        "valueMoney",
        "valuePeriod",
        "valueQuantity",
        "valueRange",
        "valueRatio",
        "valueReference",
        "valueSampledData",
        "valueSignature",
        "valueTiming",
        "valueDosage",
        "valueMeta",
    }
)

_ASCII_WS_DELETE = str.maketrans("", "", " \t\r\n")
_BLOCK_TAGS = frozenset(
    {"p", "div", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6"}
)


@dataclass(frozen=True, slots=True)
class WalkedNode:
    """Single traversed leaf node (raw value is for in-memory inspection only)."""

    path: StructuralPath
    resource_type: str
    value: str | int | float | bool | None
    source_kind: str


@dataclass(slots=True)
class WalkBudget:
    """Cumulative traversal and Base64 decode budget tracker across a run."""

    limits: ResourceLimits
    resources_scanned: int = 0
    total_nodes: int = 0
    total_b64_decoded_bytes: int = 0


@dataclass(frozen=True, slots=True)
class WalkResult:
    """Result of walking one parsed FHIR JSON value."""

    nodes: tuple[WalkedNode, ...]
    resources_scanned: int
    coverage_reasons: tuple[CoverageReason, ...]
    errors: tuple[AuditError, ...]


def resource_root_path(resource_type: object) -> StructuralPath:
    """Return the structural root for a resource, masking unrecognized type names."""
    if isinstance(resource_type, str) and resource_type in KNOWN_FHIR_R4_RESOURCE_TYPES:
        return StructuralPath((ElementSegment(resource_type),))
    return StructuralPath((PlaceholderSegment(PlaceholderToken.CUSTOM_RESOURCE),))


class _SafeXHTMLParser(HTMLParser):
    def __init__(self, max_length: int) -> None:
        super().__init__(convert_charrefs=True)
        self._max_length = max_length
        self._chunks: list[str] = []
        self._length = 0
        self.truncated = False

    def _append(self, text: str) -> None:
        remaining = self._max_length - self._length
        piece = text[:remaining]
        if text[remaining:].strip():
            self.truncated = True
        if not piece:
            return
        self._chunks.append(piece)
        self._length += len(piece)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _BLOCK_TAGS and self._length > 0:
            self._append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in _BLOCK_TAGS and self._length > 0:
            self._append(" ")

    def handle_data(self, data: str) -> None:
        self._append(data)

    def get_text(self) -> str:
        return "".join(self._chunks).strip()


def extract_xhtml_text(raw_html: str, max_length: int) -> tuple[str, bool]:
    """Strip tags via stdlib HTMLParser and report whether any content was left out."""
    if not isinstance(raw_html, str):
        raise TypeError("raw_html must be a str")
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length <= 0:
        raise ValueError("max_length must be a positive strict int")

    bounded_input = raw_html[: max(max_length * 4, max_length)]
    parser = _SafeXHTMLParser(max_length=max_length)
    parser.feed(bounded_input)
    parser.close()
    return parser.get_text(), parser.truncated or len(raw_html) > len(bounded_input)


def strip_xhtml_text(raw_html: str, max_length: int) -> str:
    """Return bounded narrative text; use extract_xhtml_text to detect truncation."""
    return extract_xhtml_text(raw_html, max_length)[0]


def decode_attachment_base64(
    content_type: str | None,
    raw_data: str,
    limits: ResourceLimits,
    budget: WalkBudget,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    path: StructuralPath,
) -> tuple[str | None, CoverageReason | None, AuditError | None]:
    """Decode allowlisted text Attachment.data Base64 with strict bounds and validation."""
    base_mime = (
        content_type.split(";", 1)[0].strip().lower() if isinstance(content_type, str) else ""
    )
    if base_mime not in ALLOWED_ATTACHMENT_MIMES:
        return (None, CoverageReason.UNSUPPORTED_ATTACHMENT_MIME, None)

    max_encoded_len = 4 * ((limits.max_b64_bytes + 2) // 3)
    # Reject whitespace-flood payloads before scanning/stripping
    if len(raw_data) > 2 * max_encoded_len:
        return (
            None,
            CoverageReason.OVERSIZED_ATTACHMENT,
            AuditError(ErrorCode.ERR_B64_SIZE_LIMIT, file_alias=file_alias, path=path),
        )

    normalized = raw_data.translate(_ASCII_WS_DELETE)
    if normalized == "":
        return ("", CoverageReason.EMPTY_ATTACHMENT, None)

    if len(normalized) > max_encoded_len:
        return (
            None,
            CoverageReason.OVERSIZED_ATTACHMENT,
            AuditError(ErrorCode.ERR_B64_SIZE_LIMIT, file_alias=file_alias, path=path),
        )

    if len(normalized) % 4 != 0:
        return (
            None,
            CoverageReason.MALFORMED_ATTACHMENT,
            AuditError(ErrorCode.ERR_MALFORMED_BASE64, file_alias=file_alias, path=path),
        )

    try:
        raw_ascii = normalized.encode("ascii")
        decoded_bytes = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return (
            None,
            CoverageReason.MALFORMED_ATTACHMENT,
            AuditError(ErrorCode.ERR_MALFORMED_BASE64, file_alias=file_alias, path=path),
        )

    if len(decoded_bytes) > limits.max_b64_bytes:
        return (
            None,
            CoverageReason.OVERSIZED_ATTACHMENT,
            AuditError(ErrorCode.ERR_B64_SIZE_LIMIT, file_alias=file_alias, path=path),
        )

    if budget.total_b64_decoded_bytes + len(decoded_bytes) > limits.max_total_b64_decoded_bytes:
        return (
            None,
            CoverageReason.OVERSIZED_ATTACHMENT,
            AuditError(ErrorCode.ERR_TOTAL_B64_LIMIT, file_alias=file_alias, path=path),
        )

    try:
        decoded_text = decoded_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return (None, CoverageReason.UNSUPPORTED_BINARY_PAYLOAD, None)

    budget.total_b64_decoded_bytes += len(decoded_bytes)
    return (decoded_text, None, None)


def walk_fhir_resource(
    obj: object,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    budget: WalkBudget | None = None,
    line_number: int | None = None,
) -> WalkResult:
    """Iteratively traverse a parsed FHIR R4 JSON object with closed structural paths."""
    effective_budget = budget if budget is not None else WalkBudget(limits=limits)
    nodes: list[WalkedNode] = []
    reasons: list[CoverageReason] = []
    errors: list[AuditError] = []
    resources_in_call = 0

    if isinstance(obj, dict):
        root_path = resource_root_path(obj.get("resourceType"))
    else:
        root_path = resource_root_path(None)
    root_rt = root_path.render()

    # Stack tuple: (value, path, resource_type, depth, per_resource_node_counter_box, parent_key)
    root_counter = [0]
    root_depth = 1 if isinstance(obj, (dict, list)) else 0
    stack: list[tuple[object, StructuralPath, str, int, list[int], str | None]] = [
        (obj, root_path, root_rt, root_depth, root_counter, None)
    ]

    if isinstance(obj, dict) and "resourceType" in obj:
        if effective_budget.resources_scanned + 1 > limits.max_resources:
            errors.append(
                AuditError(
                    ErrorCode.ERR_RESOURCE_LIMIT,
                    file_alias=file_alias,
                    path=root_path,
                    line_number=line_number,
                )
            )
            reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            return WalkResult((), 0, tuple(reasons), tuple(errors))
        effective_budget.resources_scanned += 1
        resources_in_call += 1

    while stack:
        current, path, res_type, depth, res_counter, parent_key = stack.pop()

        if depth > limits.max_depth:
            errors.append(
                AuditError(
                    ErrorCode.ERR_DEPTH_LIMIT,
                    file_alias=file_alias,
                    path=path,
                    line_number=line_number,
                )
            )
            reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            break

        effective_budget.total_nodes += 1
        if effective_budget.total_nodes > limits.max_total_nodes:
            errors.append(
                AuditError(
                    ErrorCode.ERR_TOTAL_NODES_LIMIT,
                    file_alias=file_alias,
                    path=path,
                    line_number=line_number,
                )
            )
            reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            break

        res_counter[0] += 1
        if res_counter[0] > limits.max_nodes_per_resource:
            errors.append(
                AuditError(
                    ErrorCode.ERR_NODE_LIMIT,
                    file_alias=file_alias,
                    path=path,
                    line_number=line_number,
                )
            )
            reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            break

        if isinstance(current, dict):
            # Detect nested resources (contained[], Bundle.entry[].resource)
            nested_counter = res_counter
            nested_rt = res_type
            if depth > 1 and "resourceType" in current:
                if effective_budget.resources_scanned + 1 > limits.max_resources:
                    errors.append(
                        AuditError(
                            ErrorCode.ERR_RESOURCE_LIMIT,
                            file_alias=file_alias,
                            path=path,
                            line_number=line_number,
                        )
                    )
                    reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
                    break
                raw_nested_rt = current.get("resourceType")
                nested_rt = (
                    raw_nested_rt
                    if (
                        isinstance(raw_nested_rt, str)
                        and raw_nested_rt in KNOWN_FHIR_R4_RESOURCE_TYPES
                    )
                    else PlaceholderToken.CUSTOM_RESOURCE.value
                )
                effective_budget.resources_scanned += 1
                resources_in_call += 1
                nested_counter = [0]

            # Handle safe Attachment Base64 decoding when dict represents an Attachment with data
            if (
                "data" in current
                and isinstance(current["data"], str)
                and (
                    parent_key in ("attachment", "photo", "presentedForm", "valueAttachment")
                    or "contentType" in current
                )
            ):
                ct = current.get("contentType")
                ct_str = ct if isinstance(ct, str) else None
                data_path = path.child_element("data")
                decoded_text, cov_reason, dec_err = decode_attachment_base64(
                    ct_str,
                    current["data"],
                    limits,
                    effective_budget,
                    file_alias=file_alias,
                    path=data_path,
                )
                if cov_reason is not None:
                    reasons.append(cov_reason)
                if dec_err is not None:
                    errors.append(dec_err)
                if decoded_text is not None:
                    nodes.append(
                        WalkedNode(
                            path=data_path,
                            resource_type=nested_rt,
                            value=decoded_text,
                            source_kind="base64_text",
                        )
                    )

            # Push children in reverse order for deterministic forward traversal
            for key, val in reversed(list(current.items())):
                if key in KNOWN_FHIR_R4_ELEMENTS:
                    child_path = path.child_element(key)
                else:
                    child_path = path.child_placeholder(PlaceholderToken.CUSTOM_KEY)

                # Mask unallowlisted extension URLs structurally
                if (
                    key == "url"
                    and parent_key in ("extension", "modifierExtension")
                    and isinstance(val, str)
                    and val not in ALLOWLISTED_EXTENSION_URLS
                ):
                    masked_path = child_path.child_placeholder(
                        PlaceholderToken.UNALLOWLISTED_EXTENSION_URL
                    )
                    nodes.append(
                        WalkedNode(
                            path=masked_path,
                            resource_type=nested_rt,
                            value=val,
                            source_kind="json",
                        )
                    )
                    continue

                # Safe XHTML narrative extraction for text.div
                if key == "div" and parent_key == "text" and isinstance(val, str):
                    extracted, truncated = extract_xhtml_text(val, limits.max_b64_bytes)
                    if truncated:
                        reasons.append(CoverageReason.OVERSIZED_NARRATIVE)
                    nodes.append(
                        WalkedNode(
                            path=child_path,
                            resource_type=nested_rt,
                            value=extracted,
                            source_kind="xhtml_text",
                        )
                    )

                child_depth = depth + 1 if isinstance(val, (dict, list)) else depth
                stack.append((val, child_path, nested_rt, child_depth, nested_counter, key))

        elif isinstance(current, list):
            for idx in range(len(current) - 1, -1, -1):
                child_path = path.child_index(idx)
                elem = current[idx]
                child_depth = depth + 1 if isinstance(elem, (dict, list)) else depth
                stack.append((elem, child_path, res_type, child_depth, res_counter, parent_key))

        elif isinstance(current, (str, int, float, bool)) or current is None:
            nodes.append(
                WalkedNode(
                    path=path,
                    resource_type=res_type,
                    value=current,
                    source_kind="json",
                )
            )

    unique_reasons = tuple(dict.fromkeys(reasons))
    return WalkResult(
        nodes=tuple(nodes),
        resources_scanned=resources_in_call,
        coverage_reasons=unique_reasons,
        errors=tuple(errors),
    )


__all__ = [
    "ALLOWED_ATTACHMENT_MIMES",
    "ALLOWLISTED_EXTENSION_URLS",
    "CLINICAL_DATE_FIELDS",
    "KNOWN_FHIR_R4_ELEMENTS",
    "KNOWN_FHIR_R4_RESOURCE_TYPES",
    "ElementSegment",
    "IndexSegment",
    "PlaceholderSegment",
    "PlaceholderToken",
    "StructuralPath",
    "WalkBudget",
    "WalkResult",
    "WalkedNode",
    "decode_attachment_base64",
    "extract_xhtml_text",
    "resource_root_path",
    "strip_xhtml_text",
    "walk_fhir_resource",
]
