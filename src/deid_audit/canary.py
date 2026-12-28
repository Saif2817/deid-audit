"""Paired synthetic differential canary engine with strict false-positive control.

All extracted canary tokens live strictly in volatile RAM and MUST never be
serialized to disk, logs, findings, exceptions, or reports.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import unquote

from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import (
    NONE_FILE_ALIAS,
    AuditError,
    AuditException,
    ElementSegment,
    ErrorCode,
    Finding,
    FindingCategory,
    RuleId,
    Severity,
    StructuralPath,
)
from deid_audit.verdict import ConfidenceTier, FindingClass
from deid_audit.walker import WalkedNode, walk_fhir_resource

_WORD_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_DIGIT_GROUP_RE = re.compile(r"(?:\d[\s\-\.\(\)/]*){7,}")
_UUID_URN_RE = re.compile(r"^urn:(?:uuid|oid):[^\s]+$", re.IGNORECASE)

_MIN_PARTIAL_NAME_LEN = 4
_MIN_HIGH_SPEC_DIGITS = 7

# Common English / calendar / clinical tokens that must never trigger standalone
# CONFIRMED_SYNTHETIC_CANARY false positives inside clinical text or Coding.display.
_COMMON_AMBIGUOUS_TOKENS: frozenset[str] = frozenset(
    {
        "may",
        "park",
        "march",
        "april",
        "june",
        "july",
        "august",
        "brown",
        "white",
        "black",
        "green",
        "gray",
        "grey",
        "young",
        "king",
        "hill",
        "wood",
        "stone",
        "ward",
        "hall",
        "cole",
        "bell",
        "rose",
        "reed",
        "long",
        "west",
        "east",
        "north",
        "south",
        "page",
        "case",
        "care",
        "pain",
        "plan",
        "test",
        "unit",
        "home",
        "work",
        "city",
        "male",
        "high",
        "mild",
        "none",
        "oral",
        "left",
        "rate",
        "time",
        "date",
        "year",
        "days",
        "week",
        "mass",
        "node",
        "cell",
        "gene",
        "type",
        "form",
        "line",
        "mark",
        "grant",
        "baker",
        "cook",
        "mason",
        "cooper",
        "turner",
        "clark",
        "smith",
        "jones",
        "miller",
        "taylor",
        "moore",
        "martin",
        "lewis",
        "heart",
        "blood",
        "renal",
        "liver",
        "colon",
        "chest",
        "brain",
        "fever",
        "acute",
        "disease",
        "syndrome",
        "disorder",
        "normal",
        "patient",
        "history",
        "status",
        "active",
        "final",
        "daily",
        "level",
        "stage",
        "grade",
    }
)

_IDENTITY_RESOURCE_TYPES: frozenset[str] = frozenset(
    {"Patient", "RelatedPerson", "Person", "Practitioner"}
)
_DIRECT_ID_RESOURCE_TYPES: frozenset[str] = frozenset(
    {"Patient", "RelatedPerson", "Person", "Practitioner", "Coverage", "Account"}
)
_FACILITY_ADDRESS_RESOURCE_TYPES: frozenset[str] = frozenset({"Organization", "Location"})

_TERMINOLOGY_ELEMENTS: frozenset[str] = frozenset({"coding", "code"})
_FREE_TEXT_CONTEXT_ELEMENTS: frozenset[str] = frozenset(
    {
        "display",
        "div",
        "note",
        "text",
        "data",
        "extension",
        "modifierExtension",
        "description",
        "conclusion",
        "title",
        "valueString",
        "valueMarkdown",
        "contained",
        "onsetString",
        "abatementString",
        "authorString",
    }
)
_IDENTITY_LOCUS_ELEMENTS: frozenset[str] = frozenset(
    {"name", "family", "given", "telecom", "address", "line", "postalCode", "identifier", "fullUrl"}
)


class _TokenKind(StrEnum):
    FULL_NAME = "FULL_NAME"
    PARTIAL_NAME = "PARTIAL_NAME"
    IDENTIFIER = "IDENTIFIER"
    CONTACT = "CONTACT"
    ADDRESS_LINE = "ADDRESS_LINE"
    CITY = "CITY"
    POSTAL_CODE = "POSTAL_CODE"
    DATE = "DATE"
    RAW_URN = "RAW_URN"
    RESOURCE_ID = "RESOURCE_ID"


def _normalize_text(value: str) -> str:
    """Apply NFKC -> NFKD diacritic strip -> casefold -> collapse whitespace."""
    nfkc = unicodedata.normalize("NFKC", value)
    nfkd = unicodedata.normalize("NFKD", nfkc)
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")
    folded = stripped.casefold()
    return " ".join(_WORD_TOKEN_RE.findall(folded))


def _digits_only(value: str) -> str:
    nfkc = unicodedata.normalize("NFKC", value)
    return "".join(ch for ch in nfkc if ch.isdigit())


def _percent_decode_variants(value: str, *, max_passes: int = 2) -> tuple[str, ...]:
    """Return original string and up to max_passes bounded URL percent-decoded variants."""
    if "%" not in value:
        return (value,)
    variants: list[str] = [value]
    current = value
    for _ in range(max_passes):
        decoded = unquote(current, errors="replace")
        if decoded == current:
            break
        variants.append(decoded)
        current = decoded
    return tuple(variants)


def _date_variants(iso_date: str) -> tuple[str, ...]:
    """Generate normalized representations for a YYYY-MM-DD date string."""
    match = _ISO_DATE_RE.search(iso_date)
    if match is None:
        return ()
    year, month, day = match.group(1), match.group(2), match.group(3)
    m_int = str(int(month))
    d_int = str(int(day))
    raw_forms = (
        f"{year}-{month}-{day}",
        f"{year}/{month}/{day}",
        f"{year}{month}{day}",
        f"{month}/{day}/{year}",
        f"{day}/{month}/{year}",
        f"{m_int}/{d_int}/{year}",
        f"{d_int}/{m_int}/{year}",
    )
    return tuple(dict.fromkeys(_normalize_text(f) for f in raw_forms if f))


def _path_elements(path: StructuralPath) -> tuple[str, ...]:
    return tuple(seg.name for seg in path.segments if type(seg) is ElementSegment)


def _is_terminology_locus(path: StructuralPath) -> bool:
    elems = _path_elements(path)
    if not elems:
        return False
    last = elems[-1]
    if last in ("system", "code") and "coding" in elems:
        return True
    return last == "display" and "coding" in elems


def _is_reference_display_locus(path: StructuralPath) -> bool:
    elems = _path_elements(path)
    return bool(elems) and elems[-1] == "display" and "coding" not in elems


def _is_free_text_or_hidden_locus(path: StructuralPath) -> bool:
    elems = _path_elements(path)
    return any(e in _FREE_TEXT_CONTEXT_ELEMENTS for e in elems)


def _is_identity_locus(path: StructuralPath) -> bool:
    elems = _path_elements(path)
    return any(e in _IDENTITY_LOCUS_ELEMENTS for e in elems)


@dataclass(slots=True)
class CanaryStore:
    """Volatile in-memory index of normalized synthetic canary tokens.

    Never serialize or log the contents of this object.
    """

    max_tokens: int
    token_count: int = 0
    max_match_units: int = ResourceLimits().max_canary_match_units
    match_units: int = 0
    _high_spec_phrases: dict[tuple[str, ...], _TokenKind] = field(default_factory=dict)
    _high_spec_by_len: dict[int, set[tuple[str, ...]]] = field(default_factory=dict)
    _high_spec_single: dict[str, _TokenKind] = field(default_factory=dict)
    _partial_names: set[str] = field(default_factory=set)
    # Phrases and digit strings are indexed by length so matching one output node costs
    # one set lookup per window and distinct length, not one comparison per canary.
    _cities_by_len: dict[int, set[tuple[str, ...]]] = field(default_factory=dict)
    _dates_by_len: dict[int, set[tuple[str, ...]]] = field(default_factory=dict)
    _digits_by_len: dict[int, set[str]] = field(default_factory=dict)
    _raw_urns: set[str] = field(default_factory=set)
    _resource_ids: set[str] = field(default_factory=set)

    def __repr__(self) -> str:
        # Value-free repr to prevent accidental token leakage in tracebacks/debuggers.
        return f"CanaryStore(token_count={self.token_count}, max_tokens={self.max_tokens})"

    def _charge_work(self, units: int, file_alias: str) -> None:
        self.match_units += units
        if self.match_units > self.max_match_units:
            raise AuditException(
                AuditError(ErrorCode.ERR_CANARY_MATCH_LIMIT, file_alias=file_alias)
            )

    def has_phrase(
        self,
        words: tuple[str, ...],
        by_len: dict[int, set[tuple[str, ...]]],
        file_alias: str,
    ) -> bool:
        """Return True when any indexed phrase appears as consecutive words.

        Work is charged as one unit per indexed length, plus one per window and one per
        32 elements in each window.
        """
        self._charge_work(len(by_len), file_alias)
        for length, phrases in by_len.items():
            windows = len(words) - length + 1
            if windows <= 0:
                continue
            self._charge_work(windows * (1 + length // 32), file_alias)
            if any(words[i : i + length] in phrases for i in range(windows)):
                return True
        return False

    def has_digits(self, digits: str, file_alias: str) -> bool:
        """Return True when any indexed digit canary appears inside a digit string."""
        self._charge_work(len(self._digits_by_len), file_alias)
        for length, sequences in self._digits_by_len.items():
            windows = len(digits) - length + 1
            if windows <= 0:
                continue
            self._charge_work(windows * (1 + length // 32), file_alias)
            if any(digits[i : i + length] in sequences for i in range(windows)):
                return True
        return False

    def _charge(self, file_alias: str) -> None:
        if self.token_count + 1 > self.max_tokens:
            raise AuditException(AuditError(ErrorCode.ERR_CANARY_LIMIT, file_alias=file_alias))
        self.token_count += 1

    def add_phrase(
        self,
        raw: str,
        kind: _TokenKind,
        *,
        file_alias: str = NONE_FILE_ALIAS,
    ) -> None:
        norm = _normalize_text(raw)
        if not norm:
            return
        words = tuple(norm.split(" "))
        if kind == _TokenKind.FULL_NAME:
            if len(words) >= 2 and words not in self._high_spec_phrases:
                self._charge(file_alias)
                self._high_spec_phrases[words] = kind
                self._high_spec_by_len.setdefault(len(words), set()).add(words)
        elif kind == _TokenKind.ADDRESS_LINE:
            if len(norm) >= 8 and words not in self._high_spec_phrases:
                self._charge(file_alias)
                self._high_spec_phrases[words] = kind
                self._high_spec_by_len.setdefault(len(words), set()).add(words)
        elif kind in (_TokenKind.IDENTIFIER, _TokenKind.CONTACT, _TokenKind.POSTAL_CODE):
            if len(words) == 1:
                w = words[0]
                if len(w) >= 5 and w not in self._high_spec_single:
                    self._charge(file_alias)
                    self._high_spec_single[w] = kind
            elif words not in self._high_spec_phrases:
                self._charge(file_alias)
                self._high_spec_phrases[words] = kind
                self._high_spec_by_len.setdefault(len(words), set()).add(words)
        elif kind == _TokenKind.PARTIAL_NAME:
            w = words[0]
            if len(words) == 1 and len(w) >= _MIN_PARTIAL_NAME_LEN and w not in self._partial_names:
                self._charge(file_alias)
                self._partial_names.add(w)
        elif kind == _TokenKind.CITY:
            bucket = self._cities_by_len.setdefault(len(words), set())
            if len(norm) >= _MIN_PARTIAL_NAME_LEN and words not in bucket:
                self._charge(file_alias)
                bucket.add(words)
        elif kind == _TokenKind.DATE:
            bucket = self._dates_by_len.setdefault(len(words), set())
            if words not in bucket:
                self._charge(file_alias)
                bucket.add(words)
        elif kind == _TokenKind.RESOURCE_ID:
            w = raw.strip().casefold()
            if len(w) >= 4 and w not in self._resource_ids:
                self._charge(file_alias)
                self._resource_ids.add(w)

    def add_digits(self, raw: str, *, file_alias: str = NONE_FILE_ALIAS) -> None:
        digits = _digits_only(raw)
        if len(digits) < _MIN_HIGH_SPEC_DIGITS:
            return
        bucket = self._digits_by_len.setdefault(len(digits), set())
        if digits not in bucket:
            self._charge(file_alias)
            bucket.add(digits)

    def add_raw_urn(self, raw: str, *, file_alias: str = NONE_FILE_ALIAS) -> None:
        cleaned = raw.strip().casefold()
        if _UUID_URN_RE.match(cleaned) and cleaned not in self._raw_urns:
            self._charge(file_alias)
            self._raw_urns.add(cleaned)


def _extract_from_human_name(
    name_obj: object,
    store: CanaryStore,
    *,
    file_alias: str,
) -> None:
    if not isinstance(name_obj, dict):
        return
    family = name_obj.get("family")
    given_raw = name_obj.get("given")
    text = name_obj.get("text")

    family_str = family if isinstance(family, str) else ""
    given_list = (
        [g for g in given_raw if isinstance(g, str) and g.strip()]
        if isinstance(given_raw, list)
        else []
    )

    if family_str.strip():
        store.add_phrase(family_str, _TokenKind.PARTIAL_NAME, file_alias=file_alias)
    for g in given_list:
        store.add_phrase(g, _TokenKind.PARTIAL_NAME, file_alias=file_alias)
        if family_str.strip():
            store.add_phrase(f"{g} {family_str}", _TokenKind.FULL_NAME, file_alias=file_alias)
            store.add_phrase(f"{family_str}, {g}", _TokenKind.FULL_NAME, file_alias=file_alias)

    if len(given_list) >= 2 and family_str.strip():
        joined = " ".join(given_list)
        store.add_phrase(f"{joined} {family_str}", _TokenKind.FULL_NAME, file_alias=file_alias)
        store.add_phrase(f"{family_str}, {joined}", _TokenKind.FULL_NAME, file_alias=file_alias)

    if isinstance(text, str) and text.strip():
        words = _normalize_text(text).split(" ")
        if len(words) >= 2:
            store.add_phrase(text, _TokenKind.FULL_NAME, file_alias=file_alias)
            if "," in text:
                parts = [p.strip() for p in text.split(",", 1)]
                if len(parts) == 2 and parts[0] and parts[1]:
                    store.add_phrase(
                        f"{parts[1]} {parts[0]}", _TokenKind.FULL_NAME, file_alias=file_alias
                    )


def _extract_from_address(
    addr_obj: object,
    store: CanaryStore,
    *,
    file_alias: str,
) -> None:
    if not isinstance(addr_obj, dict):
        return
    lines = addr_obj.get("line")
    if isinstance(lines, list):
        for line in lines:
            if isinstance(line, str) and line.strip():
                store.add_phrase(line, _TokenKind.ADDRESS_LINE, file_alias=file_alias)
                store.add_digits(line, file_alias=file_alias)
    city = addr_obj.get("city")
    if isinstance(city, str) and city.strip():
        store.add_phrase(city, _TokenKind.CITY, file_alias=file_alias)
    postal = addr_obj.get("postalCode")
    if isinstance(postal, str) and postal.strip():
        digits = _digits_only(postal)
        if len(digits) >= 5:
            store.add_phrase(postal, _TokenKind.POSTAL_CODE, file_alias=file_alias)
        if len(digits) >= _MIN_HIGH_SPEC_DIGITS:
            store.add_digits(postal, file_alias=file_alias)
    text = addr_obj.get("text")
    if isinstance(text, str) and text.strip():
        store.add_phrase(text, _TokenKind.ADDRESS_LINE, file_alias=file_alias)


def _extract_from_contact_points(telecom: object, store: CanaryStore, *, file_alias: str) -> None:
    for cp in telecom if isinstance(telecom, list) else [telecom]:
        val = cp.get("value") if isinstance(cp, dict) else None
        if isinstance(val, str) and val.strip():
            store.add_phrase(val, _TokenKind.CONTACT, file_alias=file_alias)
            store.add_digits(val, file_alias=file_alias)


def _extract_from_identifiers(identifiers: object, store: CanaryStore, *, file_alias: str) -> None:
    for ident in identifiers if isinstance(identifiers, list) else [identifiers]:
        val = ident.get("value") if isinstance(ident, dict) else None
        if isinstance(val, str) and val.strip():
            if any(ch.isdigit() for ch in val) or len(_normalize_text(val)) >= 6:
                store.add_phrase(val, _TokenKind.IDENTIFIER, file_alias=file_alias)
            store.add_digits(val, file_alias=file_alias)


def _extract_from_person(person: dict[str, object], store: CanaryStore, *, file_alias: str) -> None:
    """Harvest name, telecom, and address from an identity resource or Patient.contact."""
    names = person.get("name")
    for name_obj in names if isinstance(names, list) else [names]:
        _extract_from_human_name(name_obj, store, file_alias=file_alias)
    _extract_from_contact_points(person.get("telecom"), store, file_alias=file_alias)
    addresses = person.get("address")
    for addr in addresses if isinstance(addresses, list) else [addresses]:
        _extract_from_address(addr, store, file_alias=file_alias)


def _extract_dates_recursive(
    obj: object,
    store: CanaryStore,
    *,
    file_alias: str,
) -> None:
    """Extract YYYY-MM-DD dates from standard date/dateTime fields in a resource."""
    stack: list[tuple[object, str | None]] = [(obj, None)]
    date_keys = {
        "birthDate",
        "deceasedDateTime",
        "deceasedDate",
        "onsetDateTime",
        "abatementDateTime",
        "recordedDate",
        "effectiveDateTime",
        "effectiveInstant",
        "performedDateTime",
        "occurrenceDateTime",
        "issued",
        "date",
        "authoredOn",
        "start",
        "end",
    }
    while stack:
        current, key = stack.pop()
        if isinstance(current, dict):
            for k, v in current.items():
                if k == "meta":
                    continue
                stack.append((v, k))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, key))
        elif isinstance(current, str) and key in date_keys:
            for variant in _date_variants(current):
                store.add_phrase(variant, _TokenKind.DATE, file_alias=file_alias)


def extract_canaries(
    resources: Iterable[object],
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
) -> CanaryStore:
    """Extract volatile normalized synthetic canary tokens from source FHIR R4 resources."""
    store = CanaryStore(
        max_tokens=limits.max_canary_tokens,
        max_match_units=limits.max_canary_match_units,
    )
    stack: list[object] = list(resources)

    while stack:
        obj = stack.pop()
        if not isinstance(obj, dict):
            continue

        rt = obj.get("resourceType")
        if rt == "Bundle":
            entries = obj.get("entry")
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    full_url = entry.get("fullUrl")
                    if isinstance(full_url, str) and _UUID_URN_RE.match(full_url.strip()):
                        store.add_raw_urn(full_url, file_alias=file_alias)
                    res = entry.get("resource")
                    if isinstance(res, dict):
                        stack.append(res)
            continue

        contained = obj.get("contained")
        if isinstance(contained, list):
            for c_res in contained:
                if isinstance(c_res, dict):
                    stack.append(c_res)

        if not isinstance(rt, str):
            continue

        if rt in _IDENTITY_RESOURCE_TYPES:
            rid = obj.get("id")
            if isinstance(rid, str) and rid.strip():
                store.add_phrase(rid, _TokenKind.RESOURCE_ID, file_alias=file_alias)
                store.add_digits(rid, file_alias=file_alias)

            _extract_from_person(obj, store, file_alias=file_alias)
            if rt == "Patient":
                contacts = obj.get("contact")
                for contact in contacts if isinstance(contacts, list) else [contacts]:
                    if isinstance(contact, dict):
                        _extract_from_person(contact, store, file_alias=file_alias)
                        _extract_from_identifiers(
                            contact.get("identifier"), store, file_alias=file_alias
                        )

        if rt in _DIRECT_ID_RESOURCE_TYPES:
            _extract_from_identifiers(obj.get("identifier"), store, file_alias=file_alias)

            sub_id = obj.get("subscriberId")
            if isinstance(sub_id, str) and sub_id.strip():
                store.add_phrase(sub_id, _TokenKind.IDENTIFIER, file_alias=file_alias)
                store.add_digits(sub_id, file_alias=file_alias)

        _extract_dates_recursive(obj, store, file_alias=file_alias)

        # Also harvest Reference.display strings from source as candidate name/id canaries.
        ref_stack: list[tuple[object, str | None]] = [(obj, None)]
        while ref_stack:
            cur, parent_k = ref_stack.pop()
            if isinstance(cur, dict):
                if "reference" in cur and isinstance(cur.get("display"), str):
                    disp = cur["display"].strip()
                    if disp:
                        words = _normalize_text(disp).split(" ")
                        if len(words) >= 2:
                            store.add_phrase(disp, _TokenKind.FULL_NAME, file_alias=file_alias)
                        elif len(words) == 1 and len(words[0]) >= _MIN_PARTIAL_NAME_LEN:
                            store.add_phrase(
                                words[0], _TokenKind.PARTIAL_NAME, file_alias=file_alias
                            )
                for k, v in cur.items():
                    if k != "contained" and k != "coding":
                        ref_stack.append((v, k))
            elif isinstance(cur, list):
                for item in cur:
                    ref_stack.append((item, parent_k))

    return store


def _match_node_variant(
    raw: str,
    node: WalkedNode,
    store: CanaryStore,
    *,
    check_urn_survival: bool,
    file_alias: str,
) -> tuple[RuleId, FindingClass, ConfidenceTier, Severity, bool, FindingCategory] | None:
    """Return finding descriptor tuple for a single candidate text variant, or None."""
    if not raw.strip():
        return None

    elems = _path_elements(node.path)
    last_elem = elems[-1] if elems else ""
    in_terminology = _is_terminology_locus(node.path)
    in_ref_display = _is_reference_display_locus(node.path)
    in_free_text = _is_free_text_or_hidden_locus(node.path)
    in_identity = _is_identity_locus(node.path)

    # 1. Raw source URN survival in fullUrl or reference.
    if check_urn_survival and last_elem in ("fullUrl", "reference"):
        cleaned_urn = raw.strip().casefold()
        if cleaned_urn in store._raw_urns:
            return (
                RuleId.CANARY_URN_001,
                FindingClass.CONFIRMED_SYNTHETIC_CANARY,
                ConfidenceTier.HIGH,
                Severity.HIGH,
                False,
                FindingCategory.SYNTHETIC_CANARY,
            )

    # 2. High-specificity digit sequences (SSN, phone, numeric MRN) — ANY locus incl. Coding.display
    if store._digits_by_len:
        for grp in _DIGIT_GROUP_RE.finditer(raw):
            digits = _digits_only(grp.group(0))
            if len(digits) < _MIN_HIGH_SPEC_DIGITS:
                continue
            # Match the whole group or any canary embedded in a longer digit run.
            if store.has_digits(digits, file_alias):
                return (
                    RuleId.CANARY_EXACT_001,
                    FindingClass.CONFIRMED_SYNTHETIC_CANARY,
                    ConfidenceTier.HIGH,
                    Severity.HIGH,
                    False,
                    _category_for_node(node),
                )

    # Normalize text once into word tokens for boundary-safe matching.
    norm = _normalize_text(raw)
    if not norm:
        return None
    words = tuple(norm.split(" "))

    # 3. High-specificity multi-word phrases (full names, reversed names, street lines)
    #    Matched in ANY locus including Coding.display!
    if store.has_phrase(words, store._high_spec_by_len, file_alias):
        return (
            RuleId.CANARY_EXACT_001,
            FindingClass.CONFIRMED_SYNTHETIC_CANARY,
            ConfidenceTier.HIGH,
            Severity.HIGH,
            False,
            _category_for_node(node),
        )

    # 4. High-specificity single tokens (identifiers, emails, postal codes)
    for w in words:
        if w in store._high_spec_single:
            if w in _COMMON_AMBIGUOUS_TOKENS and in_terminology:
                continue
            return (
                RuleId.CANARY_EXACT_001,
                FindingClass.CONFIRMED_SYNTHETIC_CANARY,
                ConfidenceTier.HIGH,
                Severity.HIGH,
                False,
                _category_for_node(node),
            )

    # 5. Exact resource ID survival in identity/reference/narrative loci
    if (
        last_elem in ("id", "fullUrl", "reference")
        and not in_terminology
        and raw.strip().casefold() in store._resource_ids
    ):
        return (
            RuleId.CANARY_PARTIAL_001,
            FindingClass.CONTEXT_DEPENDENT_IDENTIFIER,
            ConfidenceTier.MEDIUM,
            Severity.MEDIUM,
            True,
            FindingCategory.SYNTHETIC_CANARY,
        )

    # 6. Date variant survival (check phrase windows for MM/DD/YYYY -> "mm dd yyyy")
    #    Avoid matching pure YYYY-MM-DD in Coding.system/code.
    if (
        last_elem != "lastUpdated"
        and not in_terminology
        and store.has_phrase(words, store._dates_by_len, file_alias)
    ):
        blocking = in_ref_display or in_free_text or in_identity
        return (
            RuleId.CANARY_PARTIAL_001,
            FindingClass.CONTEXT_DEPENDENT_IDENTIFIER,
            ConfidenceTier.MEDIUM,
            Severity.MEDIUM,
            not blocking,
            FindingCategory.TEMPORAL,
        )

    # 7. Single partial name tokens — strict false-positive control
    for w in words:
        if w not in store._partial_names:
            continue
        if len(w) < _MIN_PARTIAL_NAME_LEN:
            continue
        if w in _COMMON_AMBIGUOUS_TOKENS:
            # Never auto-FAIL common/month/surname tokens like "May" or "Park".
            if in_identity and last_elem in ("family", "given"):
                return (
                    RuleId.CANARY_PARTIAL_001,
                    FindingClass.CONTEXT_DEPENDENT_IDENTIFIER,
                    ConfidenceTier.MEDIUM,
                    Severity.MEDIUM,
                    False,
                    FindingCategory.NAME,
                )
            if in_terminology:
                continue
            return (
                RuleId.CANARY_AMBIGUOUS_001,
                FindingClass.AMBIGUOUS_PATTERN,
                ConfidenceTier.LOW,
                Severity.LOW,
                True,
                FindingCategory.SYNTHETIC_CANARY,
            )
        if in_terminology:
            # Rare single surname inside Coding.display -> advisory AMBIGUOUS_PATTERN only.
            return (
                RuleId.CANARY_AMBIGUOUS_001,
                FindingClass.AMBIGUOUS_PATTERN,
                ConfidenceTier.LOW,
                Severity.LOW,
                True,
                FindingCategory.SYNTHETIC_CANARY,
            )
        if in_ref_display or in_free_text or in_identity:
            return (
                RuleId.CANARY_PARTIAL_001,
                FindingClass.CONTEXT_DEPENDENT_IDENTIFIER,
                ConfidenceTier.MEDIUM,
                Severity.HIGH if (in_ref_display or in_identity) else Severity.MEDIUM,
                False,
                _category_for_node(node),
            )

    # 8. Isolated city names — never false-FAIL in clinical terminology, general notes,
    #    or facility/organization business addresses (Organization, Location).
    if not in_terminology and store.has_phrase(words, store._cities_by_len, file_alias):
        if last_elem == "city" and in_identity:
            if node.resource_type in _IDENTITY_RESOURCE_TYPES:
                return (
                    RuleId.CANARY_PARTIAL_001,
                    FindingClass.CONTEXT_DEPENDENT_IDENTIFIER,
                    ConfidenceTier.MEDIUM,
                    Severity.MEDIUM,
                    False,
                    FindingCategory.GEOGRAPHIC,
                )
            if node.resource_type in _FACILITY_ADDRESS_RESOURCE_TYPES:
                return None
        return (
            RuleId.CANARY_AMBIGUOUS_001,
            FindingClass.AMBIGUOUS_PATTERN,
            ConfidenceTier.LOW,
            Severity.LOW,
            True,
            FindingCategory.GEOGRAPHIC,
        )

    return None


def _category_for_node(node: WalkedNode) -> FindingCategory:
    if node.source_kind == "xhtml_text":
        return FindingCategory.NARRATIVE
    if node.source_kind == "base64_text":
        return FindingCategory.ATTACHMENT
    elems = _path_elements(node.path)
    if "extension" in elems or "modifierExtension" in elems:
        return FindingCategory.EXTENSION
    return FindingCategory.SYNTHETIC_CANARY


_CLASS_PRIORITY: dict[FindingClass, int] = {
    FindingClass.CONFIRMED_SYNTHETIC_CANARY: 3,
    FindingClass.CONTEXT_DEPENDENT_IDENTIFIER: 2,
    FindingClass.POLICY_VIOLATION: 2,
    FindingClass.AMBIGUOUS_PATTERN: 1,
    FindingClass.UNSUPPORTED_CASE: 1,
}


def _match_node(
    node: WalkedNode,
    store: CanaryStore,
    *,
    check_urn_survival: bool,
    file_alias: str,
) -> tuple[RuleId, FindingClass, ConfidenceTier, Severity, bool, FindingCategory] | None:
    """Match a WalkedNode across its raw value and bounded percent-decoded variants."""
    if not isinstance(node.value, str):
        return None
    raw = node.value
    if not raw.strip():
        return None
    best: tuple[RuleId, FindingClass, ConfidenceTier, Severity, bool, FindingCategory] | None = None
    for variant in _percent_decode_variants(raw, max_passes=2):
        match = _match_node_variant(
            variant,
            node,
            store,
            check_urn_survival=check_urn_survival,
            file_alias=file_alias,
        )
        if match is None:
            continue
        if best is None or _CLASS_PRIORITY[match[1]] > _CLASS_PRIORITY[best[1]]:
            best = match
        if match[1] == FindingClass.CONFIRMED_SYNTHETIC_CANARY:
            return match
    return best


def scan_nodes_for_canaries(
    nodes: Iterable[WalkedNode],
    store: CanaryStore,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
    check_urn_survival: bool = True,
) -> list[Finding]:
    """Scan walked output nodes for surviving synthetic canaries with deduplication.

    When multiple representations exist for the same structural path (for example,
    stripped XHTML text alongside raw HTML for text.div), retain the highest-priority
    classification so raw markup tags cannot produce duplicate lower-tier findings.
    """
    by_path: dict[tuple[str, str], Finding] = {}
    order: list[tuple[str, str]] = []

    for node in nodes:
        match = _match_node(
            node, store, check_urn_survival=check_urn_survival, file_alias=file_alias
        )
        if match is None:
            continue
        rule_id, f_class, confidence, severity, advisory, category = match
        rendered = node.path.render()
        dedup_key = (file_alias, rendered)
        existing = by_path.get(dedup_key)
        if existing is not None:
            if _CLASS_PRIORITY[f_class] <= _CLASS_PRIORITY[existing.finding_class]:
                continue
        else:
            if len(by_path) >= limits.max_findings:
                raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=file_alias))
            order.append(dedup_key)
        by_path[dedup_key] = Finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            file_alias=file_alias,
            path=node.path,
            line_number=line_number,
            count=1,
            finding_class=f_class,
            confidence=confidence,
            advisory=advisory,
        )
    return [by_path[key] for key in order]


def scan_resource_for_canaries(
    source_resources: Iterable[object],
    output_resource: object,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
    check_urn_survival: bool = True,
) -> tuple[list[Finding], int]:
    """Convenience helper: extract canaries from source and scan one walked output resource."""
    store = extract_canaries(source_resources, limits, file_alias=file_alias)
    walk = walk_fhir_resource(
        output_resource,
        limits,
        file_alias=file_alias,
        line_number=line_number,
    )
    findings = scan_nodes_for_canaries(
        walk.nodes,
        store,
        limits,
        file_alias=file_alias,
        line_number=line_number,
        check_urn_survival=check_urn_survival,
    )
    return findings, walk.resources_scanned


__all__ = [
    "CanaryStore",
    "extract_canaries",
    "scan_nodes_for_canaries",
    "scan_resource_for_canaries",
]
