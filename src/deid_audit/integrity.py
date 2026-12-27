"""Policy-aware referential integrity and explicit-correspondence temporal verification."""

from __future__ import annotations

import calendar
import datetime as dt
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import (
    NONE_FILE_ALIAS,
    AuditError,
    AuditException,
    ErrorCode,
    Finding,
    FindingCategory,
    PlaceholderToken,
    RuleId,
    Severity,
    StructuralPath,
)
from deid_audit.verdict import ConfidenceTier, CoverageReason, ExplicitExclusion, FindingClass
from deid_audit.walker import (
    CLINICAL_DATE_FIELDS,
    KNOWN_FHIR_R4_ELEMENTS,
    resource_root_path,
)

RefPolicy = Literal["strict_internal", "allow_policy_stripped", "off"]
TemporalPolicy = Literal["none", "truncate_year", "uniform_shift", "redact"]
CorrespondenceMode = Literal["manifest", "identical-ids"]

DATA_ABSENT_REASON_URL = "http://hl7.org/fhir/StructureDefinition/data-absent-reason"

_REL_REF_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9]*)/([A-Za-z0-9\-.]{1,64})(?:/_history/([A-Za-z0-9\-.]{1,64}))?$"
)
_URN_REF_RE = re.compile(r"^urn:(?:uuid|oid):[^\s]+$", re.IGNORECASE)
_ABS_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_YEAR_ONLY_RE = re.compile(r"^(\d{4})$")
_SUBYEAR_MONTH_RE = re.compile(r"^(\d{4})-(\d{2})$")
_SUBYEAR_SHAPE_RE = re.compile(r"^\d{4}-\d{2}")
_FULL_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_DATETIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:\d{2})?$"
)

# (resource, structural path, file alias, NDJSON line number)
_KeyedRecord = tuple[dict[str, object], StructuralPath, str, int | None]


@dataclass(frozen=True, slots=True)
class _PartialDatePair:
    """Year- or month-precision date pair awaiting the group's established shift."""

    source: dt.date
    output: dt.date
    precision: str
    group_id: str
    path: StructuralPath
    file_alias: str
    line_number: int | None


@dataclass(frozen=True, slots=True)
class IndexedResource:
    """In-memory resource record bound to an opaque alias and optional NDJSON line number."""

    resource: dict[str, object]
    file_alias: str
    line_number: int | None = None


@dataclass(frozen=True, slots=True)
class CorrespondenceEntry:
    """Explicit source-to-output record mapping for uniform_shift temporal checks."""

    source_key: str
    output_key: str
    patient_group_id: str


@dataclass(frozen=True, slots=True)
class CorrespondenceManifest:
    """Validated explicit correspondence manifest loaded from JSON."""

    entries: tuple[CorrespondenceEntry, ...]

    def source_to_output(self) -> dict[str, CorrespondenceEntry]:
        return {e.source_key: e for e in self.entries}


@dataclass(frozen=True, slots=True)
class IntegrityResult:
    """Result returned by referential or temporal verification."""

    findings: tuple[Finding, ...]
    coverage_reasons: tuple[CoverageReason, ...]
    explicit_exclusions: tuple[ExplicitExclusion, ...]
    errors: tuple[AuditError, ...]


def _child_path(base: StructuralPath, key: str) -> StructuralPath:
    if key in KNOWN_FHIR_R4_ELEMENTS:
        return base.child_element(key)
    return base.child_placeholder(PlaceholderToken.CUSTOM_KEY)


def _has_data_absent_reason(ref_obj: dict[str, object]) -> bool:
    exts = ref_obj.get("extension")
    if not isinstance(exts, list):
        return False
    return any(isinstance(ext, dict) and ext.get("url") == DATA_ABSENT_REASON_URL for ext in exts)


def _resource_key(res: dict[str, object]) -> str | None:
    rt = res.get("resourceType")
    rid = res.get("id")
    if isinstance(rt, str) and rt and isinstance(rid, str) and rid:
        return f"{rt}/{rid}"
    return None


def _iter_top_and_bundle_resources(
    items: Sequence[IndexedResource],
) -> Iterable[tuple[dict[str, object], StructuralPath, str, int | None, str | None]]:
    """Yield (resource_dict, structural_path, file_alias, line_number, fullUrl)."""
    for item in items:
        res = item.resource
        rt = res.get("resourceType")
        if rt == "Bundle":
            root = resource_root_path(rt)
            entries = res.get("entry")
            if isinstance(entries, list):
                for idx, entry in enumerate(entries):
                    if not isinstance(entry, dict):
                        continue
                    furl = entry.get("fullUrl")
                    furl_str = furl.strip() if isinstance(furl, str) and furl.strip() else None
                    child = entry.get("resource")
                    if isinstance(child, dict):
                        c_path = root.child_element("entry").child_index(idx).child_element(
                            "resource"
                        )
                        yield (child, c_path, item.file_alias, item.line_number, furl_str)
        elif isinstance(rt, str):
            yield (res, resource_root_path(rt), item.file_alias, item.line_number, None)


class StreamingRefIndex:
    """Bounded streaming referential integrity verifier retaining only compact ref metadata.

    When ref_policy == "off", ZERO per-resource state is retained across lines.
    """

    def __init__(
        self,
        limits: ResourceLimits,
        *,
        ref_policy: RefPolicy = "strict_internal",
        allowlisted_url_prefixes: tuple[str, ...] = (),
        disallow_history: bool = True,
    ) -> None:
        if ref_policy not in ("off", "strict_internal", "allow_policy_stripped"):
            raise AuditException(AuditError(ErrorCode.ERR_INVALID_CONFIG))
        self.limits = limits
        self.ref_policy = ref_policy
        self.disallow_history = disallow_history
        self._norm_prefixes = tuple(p.casefold() for p in allowlisted_url_prefixes if p)
        self._resource_index: set[tuple[str, str]] = set()
        self._full_url_index: set[str] = set()
        self._pending_refs: list[tuple[str, StructuralPath, str, int | None, bool]] = []
        self._path_cache: dict[tuple[object, ...], StructuralPath] = {}
        self._duplicate_ids = 0
        self._total_index_entries = 0
        self._seen_ext_unverifiable = False
        self._seen_policy_stripped = False
        self._findings: list[Finding] = []
        self._reasons: list[CoverageReason] = []
        self._exclusions: list[ExplicitExclusion] = []
        self._errors: list[AuditError] = []
        self._halted = False
        if ref_policy == "off":
            self._exclusions.append(ExplicitExclusion.REFERENCE_CHECK_DISABLED)

    def _charge_index(self, alias: str, line_no: int | None) -> None:
        self._total_index_entries += 1
        if self._total_index_entries > self.limits.max_ref_index_entries:
            raise AuditException(
                AuditError(ErrorCode.ERR_REF_INDEX_LIMIT, file_alias=alias, line_number=line_no)
            )

    def _emit_finding(
        self,
        rule_id: RuleId,
        alias: str,
        path: StructuralPath,
        line_no: int | None,
        *,
        severity: Severity = Severity.HIGH,
        advisory: bool = False,
    ) -> None:
        if len(self._findings) >= self.limits.max_findings:
            raise AuditException(
                AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=alias, line_number=line_no)
            )
        self._findings.append(
            Finding(
                rule_id=rule_id,
                category=FindingCategory.REFERENCE,
                severity=severity,
                file_alias=alias,
                path=path,
                line_number=line_no,
                finding_class=(
                    FindingClass.AMBIGUOUS_PATTERN if advisory else FindingClass.POLICY_VIOLATION
                ),
                confidence=ConfidenceTier.LOW if advisory else ConfidenceTier.HIGH,
                advisory=advisory,
            )
        )

    def _intern_path(self, path: StructuralPath) -> StructuralPath:
        # Avoid unbounded cache growth while deduplicating common structural paths.
        if len(self._path_cache) < 4096:
            cached = self._path_cache.get(path.segments)
            if cached is not None:
                return cached
            self._path_cache[path.segments] = path
        return path

    def observe_resource_obj(
        self,
        resource: dict[str, object],
        file_alias: str,
        line_number: int | None = None,
    ) -> None:
        """Index one top-level FHIR resource or Bundle without retaining the dict."""
        if self.ref_policy == "off" or self._halted:
            return
        try:
            rt = resource.get("resourceType")
            if rt == "Bundle":
                root = resource_root_path(rt)
                entries = resource.get("entry")
                if isinstance(entries, list):
                    for idx, entry in enumerate(entries):
                        if not isinstance(entry, dict):
                            continue
                        furl = entry.get("fullUrl")
                        furl_str = (
                            furl.strip() if isinstance(furl, str) and furl.strip() else None
                        )
                        child = entry.get("resource")
                        if isinstance(child, dict):
                            c_path = (
                                root.child_element("entry").child_index(idx).child_element("resource")
                            )
                            self._observe_single(child, c_path, file_alias, line_number, furl_str)
            elif isinstance(rt, str):
                root_path = self._intern_path(resource_root_path(rt))
                self._observe_single(resource, root_path, file_alias, line_number, None)
        except AuditException as exc:
            self._errors.append(exc.error)
            self._reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)
            self._halted = True

    def _observe_single(
        self,
        res: dict[str, object],
        root_path: StructuralPath,
        alias: str,
        line_no: int | None,
        full_url: str | None,
    ) -> None:
        rt = res.get("resourceType")
        rid = res.get("id")
        if isinstance(rt, str) and isinstance(rid, str) and rid.strip():
            key = (rt, rid.strip())
            if key in self._resource_index:
                self._duplicate_ids += 1
                if self._duplicate_ids > self.limits.max_duplicate_resource_ids:
                    raise AuditException(
                        AuditError(
                            ErrorCode.ERR_REF_INDEX_LIMIT,
                            file_alias=alias,
                            line_number=line_no,
                        )
                    )
                if self.ref_policy == "strict_internal":
                    self._emit_finding(
                        RuleId.REF_DUP_ID_001,
                        alias,
                        self._intern_path(root_path.child_element("id")),
                        line_no,
                        severity=Severity.MEDIUM,
                    )
            else:
                if len(self._resource_index) + 1 > self.limits.max_unique_resource_ids:
                    raise AuditException(
                        AuditError(
                            ErrorCode.ERR_REF_INDEX_LIMIT,
                            file_alias=alias,
                            line_number=line_no,
                        )
                    )
                self._charge_index(alias, line_no)
                self._resource_index.add(key)

        if full_url is not None:
            norm_url = full_url.casefold()
            if norm_url not in self._full_url_index:
                self._charge_index(alias, line_no)
                self._full_url_index.add(norm_url)

        contained_ids: set[str] = set()
        contained = res.get("contained")
        if isinstance(contained, list):
            for c_res in contained:
                if isinstance(c_res, dict):
                    cid = c_res.get("id")
                    if isinstance(cid, str) and cid.strip():
                        contained_ids.add(cid.strip())

        stack: list[tuple[object, StructuralPath]] = [(res, root_path)]
        while stack:
            cur, cur_path = stack.pop()
            if isinstance(cur, dict):
                if "reference" in cur and isinstance(cur["reference"], str):
                    ref_val = cur["reference"].strip()
                    ref_path = self._intern_path(cur_path.child_element("reference"))
                    has_dar = (
                        self.ref_policy == "allow_policy_stripped"
                        and _has_data_absent_reason(cur)
                    )
                    if not ref_val:
                        if has_dar:
                            self._seen_policy_stripped = True
                    elif ref_val.startswith("#"):
                        # Resolve fragment references immediately against enclosing contained_ids.
                        frag = ref_val[1:]
                        if not frag or frag not in contained_ids:
                            self._emit_finding(
                                RuleId.REF_CONTAINED_001, alias, ref_path, line_no
                            )
                    else:
                        self._pending_refs.append((ref_val, ref_path, alias, line_no, has_dar))
                elif (
                    self.ref_policy == "allow_policy_stripped"
                    and "extension" in cur
                    and _has_data_absent_reason(cur)
                ):
                    self._seen_policy_stripped = True

                for k, v in cur.items():
                    if isinstance(v, (dict, list)):
                        stack.append((v, _child_path(cur_path, k)))
            elif isinstance(cur, list):
                for idx, elem in enumerate(cur):
                    if isinstance(elem, (dict, list)):
                        stack.append((elem, cur_path.child_index(idx)))

    def finalize(self) -> IntegrityResult:
        """Resolve all collected compact outgoing references against the completed indexes."""
        if self.ref_policy == "off":
            return IntegrityResult(
                findings=(),
                coverage_reasons=(),
                explicit_exclusions=(ExplicitExclusion.REFERENCE_CHECK_DISABLED,),
                errors=(),
            )
        if not self._halted:
            try:
                for ref_val, ref_path, alias, line_no, has_dar in self._pending_refs:
                    if _URN_REF_RE.match(ref_val):
                        if ref_val.casefold() not in self._full_url_index:
                            self._emit_finding(
                                RuleId.REF_URN_ORPHAN_001, alias, ref_path, line_no
                            )
                    elif _ABS_URL_RE.match(ref_val):
                        low_ref = ref_val.casefold()
                        if self._norm_prefixes and low_ref.startswith(self._norm_prefixes):
                            self._seen_ext_unverifiable = True
                        elif low_ref not in self._full_url_index:
                            self._emit_finding(RuleId.REF_ABS_001, alias, ref_path, line_no)
                    else:
                        m = _REL_REF_RE.match(ref_val)
                        if m is not None:
                            target_rt, target_id, history_ver = (
                                m.group(1),
                                m.group(2),
                                m.group(3),
                            )
                            if history_ver is not None and self.disallow_history:
                                self._emit_finding(
                                    RuleId.REF_HISTORY_001,
                                    alias,
                                    ref_path,
                                    line_no,
                                    severity=Severity.MEDIUM,
                                )
                            if (target_rt, target_id) not in self._resource_index:
                                if has_dar:
                                    self._seen_policy_stripped = True
                                else:
                                    self._emit_finding(
                                        RuleId.REF_BROKEN_001, alias, ref_path, line_no
                                    )
                        elif self.ref_policy == "strict_internal":
                            self._emit_finding(RuleId.REF_BROKEN_001, alias, ref_path, line_no)
            except AuditException as exc:
                self._errors.append(exc.error)
                self._reasons.append(CoverageReason.RESOURCE_LIMIT_REACHED)

        if self._seen_ext_unverifiable:
            self._reasons.append(CoverageReason.EXTERNAL_UNVERIFIABLE)
        if self._seen_policy_stripped:
            self._exclusions.append(ExplicitExclusion.POLICY_STRIPPED_REFERENCE)

        return IntegrityResult(
            findings=tuple(self._findings),
            coverage_reasons=tuple(dict.fromkeys(self._reasons)),
            explicit_exclusions=tuple(dict.fromkeys(self._exclusions)),
            errors=tuple(self._errors),
        )


def check_referential_integrity(
    items: Sequence[IndexedResource],
    limits: ResourceLimits,
    *,
    ref_policy: RefPolicy = "strict_internal",
    allowlisted_url_prefixes: tuple[str, ...] = (),
    disallow_history: bool = True,
) -> IntegrityResult:
    """Two-pass bounded in-memory referential integrity check across Bundles/NDJSON."""
    indexer = StreamingRefIndex(
        limits,
        ref_policy=ref_policy,
        allowlisted_url_prefixes=allowlisted_url_prefixes,
        disallow_history=disallow_history,
    )
    for item in items:
        indexer.observe_resource_obj(item.resource, item.file_alias, item.line_number)
    return indexer.finalize()


def parse_correspondence_manifest(
    obj: object,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
) -> CorrespondenceManifest:
    """Strictly parse an explicit source-to-output record correspondence manifest."""
    if not isinstance(obj, dict):
        raise AuditException(
            AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST, file_alias=file_alias)
        )
    raw_entries = obj.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise AuditException(
            AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST, file_alias=file_alias)
        )
    if len(raw_entries) > limits.max_correspondence_entries:
        raise AuditException(
            AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST, file_alias=file_alias)
        )

    entries: list[CorrespondenceEntry] = []
    seen_src: set[str] = set()
    seen_out: set[str] = set()
    for item in raw_entries:
        if not isinstance(item, dict):
            raise AuditException(
                AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST, file_alias=file_alias)
            )
        src_k = item.get("source_resource_key")
        out_k = item.get("output_resource_key")
        grp_id = item.get("patient_group_id")
        if (
            type(src_k) is not str
            or not src_k.strip()
            or type(out_k) is not str
            or not out_k.strip()
            or type(grp_id) is not str
            or not grp_id.strip()
        ):
            raise AuditException(
                AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST, file_alias=file_alias)
            )
        src_c, out_c, grp_c = src_k.strip(), out_k.strip(), grp_id.strip()
        if src_c in seen_src or out_c in seen_out:
            # Ambiguous duplicate mapping rejected.
            raise AuditException(
                AuditError(ErrorCode.ERR_CORRESPONDENCE_MANIFEST, file_alias=file_alias)
            )
        seen_src.add(src_c)
        seen_out.add(out_c)
        entries.append(
            CorrespondenceEntry(source_key=src_c, output_key=out_c, patient_group_id=grp_c)
        )
    return CorrespondenceManifest(entries=tuple(entries))


def _valid_time_and_offset(match: re.Match[str]) -> bool:
    """Check hour, minute, second, and UTC offset ranges of a matched dateTime."""
    hour, minute, second = int(match.group(4)), int(match.group(5)), int(match.group(6) or 0)
    # FHIR permits :60 for leap seconds.
    if hour > 23 or minute > 59 or second > 60:
        return False
    offset = match.group(7)
    if offset and offset != "Z":
        off_h, off_m = int(offset[1:3]), int(offset[4:6])
        # FHIR limits offsets to 14:00.
        return off_m <= 59 and (off_h < 14 or (off_h == 14 and off_m == 0))
    return True


def _parse_fhir_calendar_date(raw: str) -> tuple[dt.date | None, str]:
    """Parse FHIR date/dateTime preserving local calendar date without UTC-shift distortion.

    Returns (first_day_or_none, precision) where precision is one of
    {"year", "month", "day", "invalid"}. For partial dates the date is the first
    day of the stated year or month; for "invalid" it is None.
    """
    text = raw.strip()
    precision = "invalid"
    parts: tuple[int, int, int] | None = None
    if (m := _YEAR_ONLY_RE.fullmatch(text)) is not None:
        parts, precision = (int(m.group(1)), 1, 1), "year"
    elif (m := _SUBYEAR_MONTH_RE.fullmatch(text)) is not None:
        parts, precision = (int(m.group(1)), int(m.group(2)), 1), "month"
    elif (m := _FULL_DATE_RE.fullmatch(text)) is not None or (
        (m := _DATETIME_RE.fullmatch(text)) is not None and _valid_time_and_offset(m)
    ):
        parts, precision = (int(m.group(1)), int(m.group(2)), int(m.group(3))), "day"
    if parts is None:
        return (None, "invalid")
    try:
        return (dt.date(*parts), precision)
    except ValueError:
        return (None, "invalid")


def _last_day_ordinal(first: dt.date, precision: str) -> int:
    """Return the ordinal of the last day covered by a partial date."""
    if precision == "year":
        return dt.date(first.year, 12, 31).toordinal()
    return first.replace(day=calendar.monthrange(first.year, first.month)[1]).toordinal()


def _clinical_date_values(
    res: dict[str, object],
    base_path: StructuralPath,
) -> list[tuple[str, StructuralPath, object]]:
    """Return (field_key, structural_path, raw_value) for every populated clinical date.

    Values of the wrong JSON type are returned as-is so callers can report them.
    """
    rt = res.get("resourceType")
    if not isinstance(rt, str) or rt not in CLINICAL_DATE_FIELDS:
        return []
    out: list[tuple[str, StructuralPath, object]] = []
    for field_name in CLINICAL_DATE_FIELDS[rt]:
        val = res.get(field_name)
        path = base_path.child_element(field_name)
        slots: list[tuple[str, StructuralPath, object]] = [(field_name, path, val)]
        if isinstance(val, dict):
            slots = [
                (f"{field_name}.{pkey}", path.child_element(pkey), val.get(pkey))
                for pkey in ("start", "end")
            ]
        for key, slot_path, raw in slots:
            value = raw.strip() if isinstance(raw, str) else raw
            if value is not None and value != "":
                out.append((key, slot_path, value))
    return out


def _extract_clinical_dates(
    res: dict[str, object],
    base_path: StructuralPath,
) -> list[tuple[str, StructuralPath, str]]:
    """Return string-valued clinical dates only (see _clinical_date_values)."""
    return [
        (key, path, raw)
        for key, path, raw in _clinical_date_values(res, base_path)
        if isinstance(raw, str)
    ]


def _has_nested_clinical_dates(res: dict[str, object]) -> bool:
    """Detect clinical dates in contained resources or nested Bundles.

    Those resources have no independent record correspondence, so uniform_shift
    cannot verify them.
    """
    stack: list[dict[str, object]] = [res]
    while stack:
        current = stack.pop()
        contained = current.get("contained")
        children = list(contained) if isinstance(contained, list) else []
        if current.get("resourceType") == "Bundle":
            entries = current.get("entry")
            if isinstance(entries, list):
                children.extend(e.get("resource") for e in entries if isinstance(e, dict))
        for child in children:
            if isinstance(child, dict):
                if _clinical_date_values(child, resource_root_path(None)):
                    return True
                stack.append(child)
    return False


def _violates_year_truncation(raw_date: str) -> bool:
    """Return True for any sub-year precision, including malformed sub-year values."""
    _d, precision = _parse_fhir_calendar_date(raw_date)
    return precision in ("month", "day") or (
        precision == "invalid" and _SUBYEAR_SHAPE_RE.match(raw_date) is not None
    )


def _parse_date_value(raw: object) -> tuple[dt.date | None, str]:
    """Parse a raw clinical date value, classifying absent and wrongly typed values."""
    if raw is None:
        return (None, "missing")
    if not isinstance(raw, str):
        return (None, "invalid")
    return _parse_fhir_calendar_date(raw)


def _infer_patient_group_identical(res: dict[str, object]) -> str | None:
    """Derive patient group ID strictly from explicit FHIR references under identical-ids mode."""
    rt = res.get("resourceType")
    rid = res.get("id")
    if rt == "Patient" and isinstance(rid, str) and rid.strip():
        return f"Patient/{rid.strip()}"
    for ref_field in ("subject", "patient"):
        ref_obj = res.get(ref_field)
        if isinstance(ref_obj, dict):
            ref_val = ref_obj.get("reference")
            if isinstance(ref_val, str) and ref_val.strip().startswith("Patient/"):
                return ref_val.strip()
    return None


def check_temporal_resource_standalone(
    resource: dict[str, object],
    file_alias: str,
    line_number: int | None,
    limits: ResourceLimits,
    *,
    temporal_policy: TemporalPolicy,
    existing_findings_count: int = 0,
) -> tuple[list[Finding], bool, AuditError | None]:
    """Evaluate standalone temporal policy on one resource or Bundle without buffering."""
    if temporal_policy not in ("truncate_year", "redact"):
        return ([], False, None)
    findings: list[Finding] = []
    saw_meta = False
    for res, root_path, alias, line_no, _furl in _iter_top_and_bundle_resources(
        (IndexedResource(resource=resource, file_alias=file_alias, line_number=line_number),)
    ):
        meta = res.get("meta")
        if isinstance(meta, dict) and isinstance(meta.get("lastUpdated"), str):
            saw_meta = True
        for _fk, path, raw_date in _extract_clinical_dates(res, root_path):
            emit_rule: RuleId | None = None
            if temporal_policy == "redact":
                emit_rule = RuleId.TEMP_REDACTED_001
            elif temporal_policy == "truncate_year" and _violates_year_truncation(raw_date):
                emit_rule = RuleId.TEMP_PRECISION_001
            if emit_rule is not None:
                if existing_findings_count + len(findings) >= limits.max_findings:
                    return (
                        findings,
                        saw_meta,
                        AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=alias),
                    )
                findings.append(
                    Finding(
                        rule_id=emit_rule,
                        category=FindingCategory.TEMPORAL,
                        severity=Severity.HIGH,
                        file_alias=alias,
                        path=path,
                        line_number=line_no,
                    )
                )
    return (findings, saw_meta, None)


def check_temporal_standalone(
    items: Sequence[IndexedResource],
    limits: ResourceLimits,
    *,
    temporal_policy: TemporalPolicy = "none",
) -> IntegrityResult:
    """Verify standalone temporal policies (truncate_year, redact, none)."""
    if temporal_policy == "none":
        return IntegrityResult((), (), (ExplicitExclusion.TEMPORAL_CHECK_DISABLED,), ())
    if temporal_policy == "uniform_shift":
        # Standalone check cannot verify uniform_shift without source + correspondence.
        return IntegrityResult(
            (), (CoverageReason.UNSUPPORTED_TEMPORAL_MODE,), (), ()
        )
    if temporal_policy not in ("truncate_year", "redact"):
        raise AuditException(AuditError(ErrorCode.ERR_INVALID_CONFIG))

    findings: list[Finding] = []
    saw_meta_last_updated = False
    for res, root_path, alias, line_no, _furl in _iter_top_and_bundle_resources(items):
        meta = res.get("meta")
        if isinstance(meta, dict) and isinstance(meta.get("lastUpdated"), str):
            saw_meta_last_updated = True
        for _fk, path, raw_date in _extract_clinical_dates(res, root_path):
            if temporal_policy == "redact":
                if len(findings) >= limits.max_findings:
                    return IntegrityResult(
                        tuple(findings),
                        (CoverageReason.RESOURCE_LIMIT_REACHED,),
                        (),
                        (AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=alias),),
                    )
                findings.append(
                    Finding(
                        rule_id=RuleId.TEMP_REDACTED_001,
                        category=FindingCategory.TEMPORAL,
                        severity=Severity.HIGH,
                        file_alias=alias,
                        path=path,
                        line_number=line_no,
                    )
                )
            elif temporal_policy == "truncate_year" and _violates_year_truncation(raw_date):
                if len(findings) >= limits.max_findings:
                    return IntegrityResult(
                        tuple(findings),
                        (CoverageReason.RESOURCE_LIMIT_REACHED,),
                        (),
                        (AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=alias),),
                    )
                findings.append(
                    Finding(
                        rule_id=RuleId.TEMP_PRECISION_001,
                        category=FindingCategory.TEMPORAL,
                        severity=Severity.HIGH,
                        file_alias=alias,
                        path=path,
                        line_number=line_no,
                    )
                )

    exclusions = (
        (ExplicitExclusion.META_LAST_UPDATED_EXCLUDED,) if saw_meta_last_updated else ()
    )
    return IntegrityResult(tuple(findings), (), exclusions, ())


def check_temporal_diff(
    source_items: Sequence[IndexedResource],
    output_items: Sequence[IndexedResource],
    limits: ResourceLimits,
    *,
    temporal_policy: TemporalPolicy = "none",
    correspondence_mode: CorrespondenceMode | None = None,
    manifest: CorrespondenceManifest | None = None,
    shift_bounds: tuple[int, int] | None = None,
    reference_year: int | None = None,
) -> IntegrityResult:
    """Verify temporal transformation consistency in diff mode with strict correspondence."""
    if temporal_policy == "none":
        return IntegrityResult((), (), (ExplicitExclusion.TEMPORAL_CHECK_DISABLED,), ())
    if temporal_policy in ("truncate_year", "redact"):
        return check_temporal_standalone(output_items, limits, temporal_policy=temporal_policy)
    if temporal_policy != "uniform_shift":
        raise AuditException(AuditError(ErrorCode.ERR_INVALID_CONFIG))

    if shift_bounds is not None and (
        type(shift_bounds[0]) is not int
        or type(shift_bounds[1]) is not int
        or shift_bounds[0] > shift_bounds[1]
    ):
        raise AuditException(AuditError(ErrorCode.ERR_INVALID_CONFIG))

    # Strict record correspondence: never infer from file/line order.
    if correspondence_mode == "manifest":
        if manifest is None:
            return IntegrityResult(
                (), (CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE,), (), ()
            )
    elif correspondence_mode == "identical-ids":
        pass
    elif manifest is not None:
        correspondence_mode = "manifest"
    else:
        return IntegrityResult(
            (), (CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE,), (), ()
        )

    # Index source & output resources strictly by explicit ResourceType/id key. Dated
    # records that cannot be keyed or paired are reported below, never skipped silently.
    reasons: list[CoverageReason] = []
    src_map: dict[str, _KeyedRecord] = {}
    out_map: dict[str, _KeyedRecord] = {}
    for items, target in ((source_items, src_map), (output_items, out_map)):
        for res, path, alias, line_no, _furl in _iter_top_and_bundle_resources(items):
            if _has_nested_clinical_dates(res):
                reasons.append(CoverageReason.TEMPORAL_PAIR_INCOMPLETE)
            rk = _resource_key(res)
            if rk is None:
                if _clinical_date_values(res, path):
                    reasons.append(CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE)
                continue
            if rk in target:
                return IntegrityResult(
                    (), (CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE,), (), ()
                )
            target[rk] = (res, path, alias, line_no)

    pairs: list[tuple[str, str, str]] = []
    if correspondence_mode == "manifest" and manifest is not None:
        for entry in manifest.entries:
            if entry.source_key not in src_map or entry.output_key not in out_map:
                return IntegrityResult(
                    (), (CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE,), (), ()
                )
            pairs.append((entry.source_key, entry.output_key, entry.patient_group_id))
    else:
        # identical-ids mode: only match resources carrying exact identical (resourceType, id).
        for rk, (src_res, src_path, _sa, _sl) in src_map.items():
            if rk not in out_map:
                if _clinical_date_values(src_res, src_path):
                    reasons.append(CoverageReason.TEMPORAL_PAIR_INCOMPLETE)
                continue
            grp = _infer_patient_group_identical(src_res)
            if grp is not None:
                pairs.append((rk, rk, grp))

    paired_src = {src_key for src_key, _out_key, _grp in pairs}
    paired_out = {out_key for _src_key, out_key, _grp in pairs}
    for records, paired in ((src_map, paired_src), (out_map, paired_out)):
        if any(
            rk not in paired and _clinical_date_values(record[0], record[1])
            for rk, record in records.items()
        ):
            reasons.append(CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE)

    findings: list[Finding] = []
    exclusions: list[ExplicitExclusion] = []
    group_deltas: dict[str, int] = {}
    partial_pairs: list[_PartialDatePair] = []
    checked_any_date = False

    def _emit(rule_id: RuleId, path: StructuralPath, alias: str, line_no: int | None) -> None:
        if len(findings) >= limits.max_findings:
            raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=alias))
        findings.append(
            Finding(
                rule_id=rule_id,
                category=FindingCategory.TEMPORAL,
                severity=Severity.HIGH,
                file_alias=alias,
                path=path,
                line_number=line_no,
            )
        )

    try:
        for src_key, out_key, group_id in pairs:
            src_res, _src_path, _src_alias, _src_line = src_map[src_key]
            out_res, out_path, out_alias, out_line = out_map[out_key]

            meta = out_res.get("meta")
            if isinstance(meta, dict) and isinstance(meta.get("lastUpdated"), str):
                exclusions.append(ExplicitExclusion.META_LAST_UPDATED_EXCLUDED)

            src_dates = {k: (p, raw) for k, p, raw in _clinical_date_values(src_res, out_path)}
            out_dates = {k: (p, raw) for k, p, raw in _clinical_date_values(out_res, out_path)}

            for key in dict.fromkeys((*src_dates, *out_dates)):
                field_path = (src_dates.get(key) or out_dates[key])[0]
                src_raw = src_dates[key][1] if key in src_dates else None
                out_raw = out_dates[key][1] if key in out_dates else None
                src_d, src_prec = _parse_date_value(src_raw)
                out_d, out_prec = _parse_date_value(out_raw)

                # Exception: Patient.birthDate for age > 89, removed or aggregated to a year.
                if (
                    key == "birthDate"
                    and src_d is not None
                    and reference_year is not None
                    and reference_year - src_d.year > 89
                    and out_prec in ("missing", "year")
                ):
                    exclusions.append(ExplicitExclusion.AGE_OVER_89_TOP_CODED)
                    continue

                if "missing" in (src_prec, out_prec):
                    reasons.append(CoverageReason.TEMPORAL_PAIR_INCOMPLETE)
                    continue
                if src_d is None or out_d is None:
                    reasons.append(CoverageReason.TEMPORAL_VALUE_INVALID)
                    continue
                if src_prec != out_prec:
                    reasons.append(CoverageReason.TEMPORAL_PAIR_INCOMPLETE)
                    continue
                if src_prec != "day":
                    partial_pairs.append(
                        _PartialDatePair(
                            src_d, out_d, src_prec, group_id, field_path, out_alias, out_line
                        )
                    )
                    continue

                checked_any_date = True
                delta_days = (out_d - src_d).days
                if shift_bounds is not None and not (
                    shift_bounds[0] <= delta_days <= shift_bounds[1]
                ):
                    _emit(RuleId.TEMP_BOUNDS_001, field_path, out_alias, out_line)
                if group_deltas.setdefault(group_id, delta_days) != delta_days:
                    _emit(RuleId.TEMP_DRIFT_001, field_path, out_alias, out_line)

        # A partial date has no exact shift. Once full dates establish the group's shift,
        # the shifted source period must overlap the output period.
        for pair in partial_pairs:
            delta = group_deltas.get(pair.group_id)
            if delta is None:
                reasons.append(CoverageReason.TEMPORAL_PAIR_INCOMPLETE)
                continue
            if (
                pair.source.toordinal() + delta > _last_day_ordinal(pair.output, pair.precision)
                or _last_day_ordinal(pair.source, pair.precision) + delta
                < pair.output.toordinal()
            ):
                _emit(RuleId.TEMP_DRIFT_001, pair.path, pair.file_alias, pair.line_number)
    except AuditException as exc:
        return IntegrityResult(
            findings=tuple(findings),
            coverage_reasons=tuple(
                dict.fromkeys((*reasons, CoverageReason.RESOURCE_LIMIT_REACHED))
            ),
            explicit_exclusions=tuple(dict.fromkeys(exclusions)),
            errors=(exc.error,),
        )

    if not checked_any_date:
        reasons.append(CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE)
    return IntegrityResult(
        findings=tuple(findings),
        coverage_reasons=tuple(dict.fromkeys(reasons)),
        explicit_exclusions=tuple(dict.fromkeys(exclusions)),
        errors=(),
    )


__all__ = [
    "DATA_ABSENT_REASON_URL",
    "CorrespondenceEntry",
    "CorrespondenceManifest",
    "CorrespondenceMode",
    "IndexedResource",
    "IntegrityResult",
    "RefPolicy",
    "StreamingRefIndex",
    "TemporalPolicy",
    "check_referential_integrity",
    "check_temporal_diff",
    "check_temporal_resource_standalone",
    "check_temporal_standalone",
    "parse_correspondence_manifest",
]
