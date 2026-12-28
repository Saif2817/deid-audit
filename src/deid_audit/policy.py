"""Declarative TOML policy engine, built-in profiles, and FHIR R4 version guard."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from deid_audit.io_guard import open_verified_readonly, validate_lexical_path
from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import (
    ASSURANCE_DISCLAIMER,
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
from deid_audit.verdict import ConfidenceTier, CoverageReason, FindingClass
from deid_audit.walker import (
    CLINICAL_DATE_FIELDS,
    KNOWN_FHIR_R4_ELEMENTS,
    KNOWN_FHIR_R4_RESOURCE_TYPES,
    WalkedNode,
    resource_root_path,
)

SUPPORTED_FHIR_VERSION = "4.0.1"
SUPPORTED_PROFILE_SCHEMA_VERSION = "1.0"

CUSTOM_PROFILE_ID = "<custom_profile>"
CUSTOM_PROFILE_VERSION = "<custom>"
CUSTOM_RULE_SOURCE = "<custom_source>"
CUSTOM_RULE_SOURCE_VERSION = "<custom>"
CUSTOM_RULE_RATIONALE = "Custom declarative policy rule."
CUSTOM_RULE_EXPECTED_BEHAVIOR = "Custom declarative policy rule condition matched element."
CUSTOM_RULE_LIMITATIONS = "Custom policy rule metadata redacted for value-free reporting."
CUSTOM_RULE_FIXTURE_PLACEHOLDER = "<custom_fixture>"

BUILTIN_PROFILE_NAMES: tuple[str, ...] = (
    "hipaa-safe-harbor-tech-subset-r4",
    "hl7-dapl-ballot-subset-r4",
)

# Closed set of FHIR R4 Reference-typed element names used to detect stripped
# Reference.display objects even when Reference.reference has been removed.
_FHIR_REFERENCE_ELEMENTS: frozenset[str] = frozenset(
    {
        "subject",
        "patient",
        "encounter",
        "performer",
        "author",
        "requester",
        "individual",
        "beneficiary",
        "payor",
        "custodian",
        "managingOrganization",
        "generalPractitioner",
        "recorder",
        "asserter",
        "result",
        "basedOn",
        "partOf",
        "focus",
        "context",
        "recipient",
        "sender",
        "actor",
        "agent",
        "target",
        "source",
        "location",
        "serviceProvider",
        "organization",
        "practitioner",
        "careManager",
        "reasonReference",
        "supportingInformation",
        "specimen",
        "device",
        "medicationReference",
        "valueReference",
    }
)

DEFAULT_RESTRICTED_ZIP3: frozenset[str] = frozenset(
    {
        "036",
        "059",
        "063",
        "102",
        "203",
        "556",
        "692",
        "790",
        "821",
        "823",
        "830",
        "831",
        "878",
        "879",
        "884",
        "890",
        "893",
    }
)

DEFAULT_ALLOWLISTED_EXTENSION_URLS: frozenset[str] = frozenset(
    {"http://hl7.org/fhir/StructureDefinition/data-absent-reason"}
)

ALLOWLISTED_CODING_SYSTEM_PREFIXES: tuple[str, ...] = (
    "http://hl7.org/fhir/",
    "https://hl7.org/fhir/",
    "http://terminology.hl7.org/",
    "http://loinc.org",
    "https://loinc.org",
    "http://snomed.info/sct",
    "https://snomed.info/sct",
    "http://unitsofmeasure.org",
    "https://unitsofmeasure.org",
    "http://www.nlm.nih.gov/research/umls/rxnorm",
    "http://www.ama-assn.org/go/cpt",
    "http://hl7.org/fhir/sid/icd-10",
    "http://hl7.org/fhir/sid/icd-9",
    "http://www.cms.gov/",
    "urn:oid:",
    "urn:iso:",
)

_VERIFICATION_STATUSES: frozenset[str] = frozenset({"verified", "experimental", "deprecated"})
_RULE_KINDS: frozenset[str] = frozenset({"statutory", "heuristic", "draft_standard", "custom"})
_CUSTOM_SLUG_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{2,63}$")

_YEAR_ONLY_RE = re.compile(r"^\d{4}$")
_SUBYEAR_DATE_RE = re.compile(r"^\d{4}-\d{2}(?:-\d{2}(?:[T\s].*)?)?$")
_ZIP3_RE = re.compile(r"^\d{3}$")

# High-precision direct-identifier regexes (HIPAA-PAT-001).
_SSN_RE = re.compile(
    r"(?<!\d)(?:\d{3}-\d{2}-\d{4}|\d{3}\s\d{2}\s\d{4}|\d{3}-\d{6})(?!\d)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)

_RULE_ID_MAP: dict[str, RuleId] = {r.value: r for r in RuleId}
_CATEGORY_MAP: dict[str, FindingCategory] = {c.value: c for c in FindingCategory}
_SEVERITY_MAP: dict[str, Severity] = {s.value: s for s in Severity}

# Elements that exist only in FHIR R5, checked before R4 rule evaluation.
_R5_MARKER_KEYS: frozenset[str] = frozenset({"actualPeriod", "codeableReference"})
_R4_VERSION_RE = re.compile(r"^4\.0(?:\.\d+)?$")
# Explicit FHIR version declared by a core canonical URL (casefolded input), either as a
# path segment (hl7.org/fhir/5.0/..., hl7.org/fhir/STU3/...) or a |version suffix.
# Implementation-guide canonicals carry their own versions and are not matched.
_CORE_URL_VERSION_RE = re.compile(
    r"hl7\.org/fhir/(\d+\.\d+[^/|]*|dstu\d?|stu3|r4b|r5|r6)(?=[/|]|$)"
)
_CORE_CANONICAL_SUFFIX_RE = re.compile(r"hl7\.org/fhir/structuredefinition/[^/|]+\|(.+)$")


@dataclass(frozen=True, slots=True)
class RuleScope:
    """Declared scope metadata for a declarative policy rule."""

    fhir_versions: tuple[str, ...]
    resource_types: tuple[str, ...]
    datatypes: tuple[str, ...]
    element_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """Validated declarative policy rule carrying the 8-field provenance contract."""

    rule_id: RuleId
    declared_slug: str
    source: str
    source_version: str
    scope: RuleScope
    rationale: str
    expected_behavior: str
    exceptions_and_limitations: str
    positive_fixtures: tuple[str, ...]
    negative_fixtures: tuple[str, ...]
    verification_status: str
    category: FindingCategory
    severity: Severity
    rule_kind: str = "heuristic"
    restricted_zip3: frozenset[str] = DEFAULT_RESTRICTED_ZIP3
    allowlisted_extension_urls: frozenset[str] = DEFAULT_ALLOWLISTED_EXTENSION_URLS
    disallowed_element: str | None = None

    def to_provenance_dict(self, *, is_builtin: bool = True) -> dict[str, object]:
        if is_builtin is not True or self.rule_id == RuleId.CUSTOM_POLICY_RULE:
            return {
                "category": self.category.value,
                "exceptions_and_limitations": CUSTOM_RULE_LIMITATIONS,
                "expected_behavior": CUSTOM_RULE_EXPECTED_BEHAVIOR,
                "negative_fixtures": [CUSTOM_RULE_FIXTURE_PLACEHOLDER],
                "positive_fixtures": [CUSTOM_RULE_FIXTURE_PLACEHOLDER],
                "rationale": CUSTOM_RULE_RATIONALE,
                "rule_id": self.rule_id.value,
                "rule_kind": self.rule_kind,
                "scope": {
                    "datatypes": ["<custom>"],
                    "element_paths": ["<custom>"],
                    "fhir_versions": [SUPPORTED_FHIR_VERSION],
                    "resource_types": ["<custom>"],
                },
                "severity": self.severity.value,
                "source": CUSTOM_RULE_SOURCE,
                "source_version": CUSTOM_RULE_SOURCE_VERSION,
                "verification_status": self.verification_status,
            }
        return {
            "category": self.category.value,
            "exceptions_and_limitations": self.exceptions_and_limitations,
            "expected_behavior": self.expected_behavior,
            "negative_fixtures": list(self.negative_fixtures),
            "positive_fixtures": list(self.positive_fixtures),
            "rationale": self.rationale,
            "rule_id": self.rule_id.value,
            "rule_kind": self.rule_kind,
            "scope": {
                "datatypes": list(self.scope.datatypes),
                "element_paths": list(self.scope.element_paths),
                "fhir_versions": list(self.scope.fhir_versions),
                "resource_types": list(self.scope.resource_types),
            },
            "severity": self.severity.value,
            "source": self.source,
            "source_version": self.source_version,
            "verification_status": self.verification_status,
        }


@dataclass(frozen=True, slots=True)
class PolicyProfile:
    """Validated declarative TOML policy profile."""

    schema_version: str
    profile_id: str
    profile_version: str
    fhir_version: str
    title: str
    assurance_notice: str
    rules: tuple[PolicyRule, ...]
    is_builtin: bool = False

    def is_trusted_builtin(self) -> bool:
        return (
            type(self.is_builtin) is bool
            and self.is_builtin is True
            and type(self.profile_id) is str
            and self.profile_id in BUILTIN_PROFILE_NAMES
        )

    def safe_profile_id(self) -> str:
        return self.profile_id if self.is_trusted_builtin() else CUSTOM_PROFILE_ID

    def safe_profile_version(self) -> str:
        return self.profile_version if self.is_trusted_builtin() else CUSTOM_PROFILE_VERSION

    def safe_assurance_notice(self) -> str:
        return self.assurance_notice if self.is_trusted_builtin() else ASSURANCE_DISCLAIMER

    def rule_by_id(self, rule_id: RuleId) -> PolicyRule | None:
        for rule in self.rules:
            if rule.rule_id == rule_id:
                return rule
        return None


def _invalid_profile() -> AuditException:
    return AuditException(AuditError(ErrorCode.ERR_INVALID_PROFILE))


def _require_non_empty_str(table: dict[str, object], key: str) -> str:
    value = table.get(key)
    if type(value) is not str or not value.strip():
        raise _invalid_profile()
    return value.strip()


def _require_str_tuple(
    table: dict[str, object],
    key: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    value = table.get(key)
    if not isinstance(value, list) or not all(type(item) is str and item.strip() for item in value):
        raise _invalid_profile()
    if not allow_empty and not value:
        raise _invalid_profile()
    return tuple(item.strip() for item in value)


def _parse_rule(raw_rule: object) -> PolicyRule:
    if not isinstance(raw_rule, dict):
        raise _invalid_profile()

    raw_slug = _require_non_empty_str(raw_rule, "rule_id")
    if raw_slug in _RULE_ID_MAP:
        rule_id = _RULE_ID_MAP[raw_slug]
    elif _CUSTOM_SLUG_RE.fullmatch(raw_slug):
        rule_id = RuleId.CUSTOM_POLICY_RULE
    else:
        raise _invalid_profile()

    source = _require_non_empty_str(raw_rule, "source")
    source_version = _require_non_empty_str(raw_rule, "source_version")
    scope = RuleScope(
        fhir_versions=_require_str_tuple(raw_rule, "scope_fhir_versions"),
        resource_types=_require_str_tuple(raw_rule, "scope_resource_types"),
        datatypes=_require_str_tuple(raw_rule, "scope_datatypes"),
        element_paths=_require_str_tuple(raw_rule, "scope_element_paths"),
    )
    rationale = _require_non_empty_str(raw_rule, "rationale")
    expected_behavior = _require_non_empty_str(raw_rule, "expected_behavior")
    exceptions = _require_non_empty_str(raw_rule, "exceptions_and_limitations")
    pos_fixtures = _require_str_tuple(raw_rule, "positive_fixtures")
    neg_fixtures = _require_str_tuple(raw_rule, "negative_fixtures")
    ver_status = _require_non_empty_str(raw_rule, "verification_status")
    if ver_status not in _VERIFICATION_STATUSES:
        raise _invalid_profile()

    cat_str = _require_non_empty_str(raw_rule, "category")
    sev_str = _require_non_empty_str(raw_rule, "severity")
    if cat_str not in _CATEGORY_MAP or sev_str not in _SEVERITY_MAP:
        raise _invalid_profile()

    rule_kind = raw_rule.get("rule_kind", "heuristic")
    if type(rule_kind) is not str or rule_kind not in _RULE_KINDS:
        raise _invalid_profile()

    restricted_zip3 = DEFAULT_RESTRICTED_ZIP3
    if "restricted_zip3" in raw_rule:
        raw_zips = _require_str_tuple(raw_rule, "restricted_zip3", allow_empty=True)
        for z in raw_zips:
            if not _ZIP3_RE.fullmatch(z):
                raise _invalid_profile()
        restricted_zip3 = frozenset(raw_zips)

    allow_exts = DEFAULT_ALLOWLISTED_EXTENSION_URLS
    if "allowlisted_extension_urls" in raw_rule:
        allow_exts = frozenset(
            _require_str_tuple(raw_rule, "allowlisted_extension_urls", allow_empty=True)
        )

    disallowed_element: str | None = None
    if "disallowed_element" in raw_rule:
        raw_de = _require_non_empty_str(raw_rule, "disallowed_element")
        if raw_de not in KNOWN_FHIR_R4_ELEMENTS:
            raise _invalid_profile()
        disallowed_element = raw_de

    return PolicyRule(
        rule_id=rule_id,
        declared_slug=raw_slug if rule_id != RuleId.CUSTOM_POLICY_RULE else "CUSTOM-POLICY-RULE",
        source=source,
        source_version=source_version,
        scope=scope,
        rationale=rationale,
        expected_behavior=expected_behavior,
        exceptions_and_limitations=exceptions,
        positive_fixtures=pos_fixtures,
        negative_fixtures=neg_fixtures,
        verification_status=ver_status,
        category=_CATEGORY_MAP[cat_str],
        severity=_SEVERITY_MAP[sev_str],
        rule_kind=rule_kind,
        restricted_zip3=restricted_zip3,
        allowlisted_extension_urls=allow_exts,
        disallowed_element=disallowed_element,
    )


def parse_profile_toml(toml_text: str, *, is_builtin: bool = False) -> PolicyProfile:
    """Strictly parse and validate a declarative TOML policy profile via stdlib tomllib."""
    if type(toml_text) is not str:
        raise _invalid_profile()
    try:
        data = tomllib.loads(toml_text)
    except (tomllib.TOMLDecodeError, ValueError):
        raise _invalid_profile() from None

    if not isinstance(data, dict):
        raise _invalid_profile()

    schema_version = _require_non_empty_str(data, "schema_version")
    if schema_version != SUPPORTED_PROFILE_SCHEMA_VERSION:
        raise _invalid_profile()
    profile_id = _require_non_empty_str(data, "profile_id")
    profile_version = _require_non_empty_str(data, "profile_version")
    fhir_version = _require_non_empty_str(data, "fhir_version")
    if fhir_version != SUPPORTED_FHIR_VERSION:
        raise AuditException(AuditError(ErrorCode.ERR_UNSUPPORTED_FHIR_VERSION))
    title = _require_non_empty_str(data, "title")
    assurance_notice = _require_non_empty_str(data, "assurance_notice")

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise _invalid_profile()

    rules = tuple(_parse_rule(r) for r in raw_rules)
    return PolicyProfile(
        schema_version=schema_version,
        profile_id=profile_id,
        profile_version=profile_version,
        fhir_version=fhir_version,
        title=title,
        assurance_notice=assurance_notice,
        rules=rules,
        is_builtin=is_builtin is True and profile_id in BUILTIN_PROFILE_NAMES,
    )


def load_builtin_profile(name: str) -> PolicyProfile:
    """Load a bundled declarative TOML profile by name."""
    if type(name) is not str or name not in BUILTIN_PROFILE_NAMES:
        raise _invalid_profile()
    profile_file = resources.files("deid_audit.profiles").joinpath(f"{name}.toml")
    try:
        text = profile_file.read_text(encoding="utf-8")
    except OSError:
        raise _invalid_profile() from None
    return parse_profile_toml(text, is_builtin=True)


def load_profile(name_or_path: str, limits: ResourceLimits | None = None) -> PolicyProfile:
    """Load either a built-in profile name or an explicit validated TOML file path.

    Never auto-discovers configuration files in the current working directory.
    """
    if type(name_or_path) is not str or not name_or_path.strip():
        raise _invalid_profile()
    cleaned = name_or_path.strip()
    if cleaned in BUILTIN_PROFILE_NAMES:
        return load_builtin_profile(cleaned)

    effective_limits = limits if limits is not None else ResourceLimits()
    try:
        validate_lexical_path(cleaned)
    except AuditException:
        raise _invalid_profile() from None

    target = Path(os.path.abspath(cleaned))
    if target.suffix.lower() != ".toml":
        raise _invalid_profile()
    try:
        fd, _fst = open_verified_readonly(target, target.parent)
    except AuditException:
        raise _invalid_profile() from None

    chunks: list[bytes] = []
    total = 0
    try:
        max_bytes = min(effective_limits.max_json_bytes, 1 * 1024 * 1024)
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _invalid_profile()
            chunks.append(chunk)
    except AuditException:
        raise
    except OSError:
        raise _invalid_profile() from None
    finally:
        os.close(fd)

    try:
        text = b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _invalid_profile() from None
    return parse_profile_toml(text)


def _is_unsupported_version(declared: object) -> bool:
    """Return True for a non-empty declared FHIR version outside the 4.0.x family."""
    return (
        isinstance(declared, str)
        and declared.strip() != ""
        and _R4_VERSION_RE.fullmatch(declared.strip()) is None
    )


def _profile_declares_unsupported_version(canonical: str) -> bool:
    folded = canonical.strip().casefold()
    match = _CORE_URL_VERSION_RE.search(folded) or _CORE_CANONICAL_SUFFIX_RE.search(folded)
    return match is not None and _is_unsupported_version(match.group(1))


def detect_unsupported_fhir_version(obj: object) -> bool:
    """Detect explicitly declared non-R4 FHIR versions and R5-only elements.

    Resources without any version declaration are not rejected.
    """
    stack: list[object] = [obj]
    while stack:
        current = stack.pop()
        if not isinstance(current, dict):
            continue

        if "resourceType" in current and _is_unsupported_version(current.get("fhirVersion")):
            return True

        meta = current.get("meta")
        if isinstance(meta, dict):
            profiles = meta.get("profile")
            if isinstance(profiles, list):
                for p in profiles:
                    if isinstance(p, str) and _profile_declares_unsupported_version(p):
                        return True

        for key in _R5_MARKER_KEYS:
            if key in current:
                return True

        for val in current.values():
            if isinstance(val, dict):
                stack.append(val)
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict):
                        stack.append(item)
    return False


def _is_non_empty_value(val: object) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return val.strip() != ""
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return True


def _iter_elements(value: object, path: StructuralPath) -> Iterator[tuple[object, StructuralPath]]:
    """Yield populated elements, tolerating a bare value where FHIR expects an array."""
    if isinstance(value, list):
        for idx, item in enumerate(value):
            if _is_non_empty_value(item):
                yield (item, path.child_index(idx))
    elif _is_non_empty_value(value):
        yield (value, path)


def _is_allowlisted_coding_url(url: str, extra_prefixes: tuple[str, ...] = ()) -> bool:
    low = url.strip().casefold()
    if any(low.startswith(prefix) for prefix in ALLOWLISTED_CODING_SYSTEM_PREFIXES):
        return True
    return bool(extra_prefixes) and any(low.startswith(prefix) for prefix in extra_prefixes)


def _child_path(base: StructuralPath, key: str) -> StructuralPath:
    if key in KNOWN_FHIR_R4_ELEMENTS:
        return base.child_element(key)
    return base.child_placeholder(PlaceholderToken.CUSTOM_KEY)


# Rules the engine applies to every resource regardless of type.
_GENERIC_RULE_IDS: frozenset[RuleId] = frozenset(
    {
        RuleId.HIPAA_PAT_001,
        RuleId.FHIR_REF_001,
        RuleId.FHIR_TEXT_001,
        RuleId.FHIR_EXT_001,
        RuleId.DAPL_CONTAINED_001,
    }
)
# Rules the engine applies only to resource types listed in scope_resource_types.
_TYPE_SCOPED_RULE_IDS: frozenset[RuleId] = frozenset(
    {
        RuleId.HIPAA_NAME_001,
        RuleId.HIPAA_GEO_001,
        RuleId.HIPAA_ZIP_001,
        RuleId.HIPAA_CONTACT_001,
        RuleId.HIPAA_ID_001,
        RuleId.HIPAA_MEDIA_001,
    }
)
# Every built-in RuleId with a policy-engine implementation.
_ENGINE_RULE_IDS: frozenset[RuleId] = (
    _GENERIC_RULE_IDS
    | _TYPE_SCOPED_RULE_IDS
    | {RuleId.HIPAA_DATE_001, RuleId.HIPAA_AGE89_001, RuleId.FHIR_FULLURL_001}
)


def _date_rule_applies(rule: PolicyRule, resource_type: str) -> bool:
    return resource_type in CLINICAL_DATE_FIELDS and (
        resource_type in rule.scope.resource_types or "*" in rule.scope.resource_types
    )


@dataclass(slots=True)
class RuleCoverage:
    """Records which profile rules actually ran, unioned across evaluated resources."""

    evaluated_rules: set[int] = field(default_factory=set)
    saw_type_without_dedicated_rules: bool = False


class _RulePlan:
    """Decides which rules of a profile the engine evaluates for a resource type.

    Rules are identified by position because custom rules share one RuleId. A repeated
    built-in RuleId is counted once: the engine only evaluates its first definition.
    """

    def __init__(self, profile: PolicyProfile, reference_year: int | None) -> None:
        self._has_reference_year = reference_year is not None
        self._rules: list[tuple[int, PolicyRule]] = []
        seen: set[RuleId] = set()
        for index, rule in enumerate(profile.rules):
            if rule.rule_id == RuleId.CUSTOM_POLICY_RULE:
                if rule.disallowed_element:
                    self._rules.append((index, rule))
            elif rule.rule_id not in seen:
                seen.add(rule.rule_id)
                self._rules.append((index, rule))
        self._has_dedicated_rules = any(self._is_dedicated(rule) for _i, rule in self._rules)
        self._cache: dict[str, tuple[frozenset[int], bool]] = {}

    @staticmethod
    def _is_dedicated(rule: PolicyRule) -> bool:
        return rule.rule_id not in _GENERIC_RULE_IDS and "*" not in rule.scope.resource_types

    def _applies(self, rule: PolicyRule, resource_type: str) -> bool:
        rid = rule.rule_id
        if rid in _GENERIC_RULE_IDS:
            return True
        if rid in _TYPE_SCOPED_RULE_IDS:
            return resource_type in rule.scope.resource_types
        if rid == RuleId.HIPAA_DATE_001:
            return _date_rule_applies(rule, resource_type)
        if rid == RuleId.HIPAA_AGE89_001:
            return resource_type == "Patient" and self._has_reference_year
        if rid == RuleId.FHIR_FULLURL_001:
            return resource_type == "Bundle"
        if rid == RuleId.CUSTOM_POLICY_RULE:
            return bool({"*", resource_type} & set(rule.scope.resource_types))
        # Any other RuleId has no policy-engine implementation.
        return False

    def record(self, resource_type: str, coverage: RuleCoverage) -> None:
        """Record the rules evaluated for one recognized or unrecognized resource."""
        known = resource_type if resource_type in KNOWN_FHIR_R4_RESOURCE_TYPES else ""
        cached = self._cache.get(known)
        if cached is None:
            applied = [(i, rule) for i, rule in self._rules if self._applies(rule, known)]
            lacks_dedicated = (
                self._has_dedicated_rules
                and known not in ("", "Bundle")
                and not any(self._is_dedicated(rule) for _i, rule in applied)
            )
            cached = (frozenset(i for i, _rule in applied), lacks_dedicated)
            self._cache[known] = cached
        coverage.evaluated_rules |= cached[0]
        coverage.saw_type_without_dedicated_rules |= cached[1]


def date_precision_scope_is_limited(profile: PolicyProfile) -> bool:
    """Return True when HIPAA-DATE-001 is absent or skips some clinical date types."""
    rule = next((r for r in profile.rules if r.rule_id == RuleId.HIPAA_DATE_001), None)
    return rule is None or not all(_date_rule_applies(rule, rt) for rt in CLINICAL_DATE_FIELDS)


def profile_has_executable_rules(profile: PolicyProfile) -> bool:
    """Return False when no rule in the profile can ever be evaluated by the engine."""
    return any(
        rule.rule_id in _ENGINE_RULE_IDS
        or (rule.rule_id == RuleId.CUSTOM_POLICY_RULE and bool(rule.disallowed_element))
        for rule in profile.rules
    )


def _check_date_precision(
    value: object,
    path: StructuralPath,
    *,
    file_alias: str,
    line_number: int | None,
    rule: PolicyRule,
) -> list[Finding]:
    found: list[Finding] = []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return found
        if _SUBYEAR_DATE_RE.match(stripped) and not _YEAR_ONLY_RE.match(stripped):
            found.append(
                Finding(
                    rule_id=RuleId.HIPAA_DATE_001,
                    category=rule.category,
                    severity=rule.severity,
                    file_alias=file_alias,
                    path=path,
                    line_number=line_number,
                    finding_class=FindingClass.POLICY_VIOLATION,
                    confidence=ConfidenceTier.HIGH,
                    advisory=False,
                )
            )
    elif isinstance(value, dict):
        for pkey in ("start", "end"):
            pv = value.get(pkey)
            if isinstance(pv, str) and _SUBYEAR_DATE_RE.match(pv.strip()):
                found.append(
                    Finding(
                        rule_id=RuleId.HIPAA_DATE_001,
                        category=rule.category,
                        severity=rule.severity,
                        file_alias=file_alias,
                        path=path.child_element(pkey),
                        line_number=line_number,
                        finding_class=FindingClass.POLICY_VIOLATION,
                        confidence=ConfidenceTier.HIGH,
                        advisory=False,
                    )
                )
    return found


def evaluate_policy_resource(
    obj: object,
    profile: PolicyProfile,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    line_number: int | None = None,
    reference_year: int | None = None,
    allowlisted_url_prefixes: tuple[str, ...] = (),
    walked_nodes: Iterable[WalkedNode] | None = None,
    coverage: RuleCoverage | None = None,
) -> tuple[list[Finding], list[CoverageReason], list[AuditError], int]:
    """Evaluate a declarative PolicyProfile against a parsed FHIR R4 resource or Bundle.

    Returns (findings, coverage_reasons, errors, rules_evaluated_count), where the count
    covers only rules applicable to the resource types found in obj. Pass coverage to
    accumulate the evaluated rules across several calls.
    """
    if reference_year is not None and (type(reference_year) is not int or reference_year < 1900):
        raise AuditException(AuditError(ErrorCode.ERR_INVALID_CONFIG, file_alias=file_alias))

    if detect_unsupported_fhir_version(obj):
        return (
            [],
            [CoverageReason.UNSUPPORTED_FHIR_VERSION],
            [AuditError(ErrorCode.ERR_UNSUPPORTED_FHIR_VERSION, file_alias=file_alias)],
            0,
        )

    findings: list[Finding] = []
    reasons: list[CoverageReason] = []
    errors: list[AuditError] = []
    seen_findings: set[tuple[RuleId, str, str]] = set()
    rule_plan = _RulePlan(profile, reference_year)
    local_coverage = RuleCoverage()
    norm_allow_prefixes = tuple(p.strip().casefold() for p in allowlisted_url_prefixes if p.strip())

    def _emit(
        rule: PolicyRule,
        path: StructuralPath,
        *,
        rule_id_override: RuleId | None = None,
        advisory: bool = False,
        f_class: FindingClass = FindingClass.POLICY_VIOLATION,
        confidence: ConfidenceTier = ConfidenceTier.HIGH,
    ) -> None:
        rid = rule_id_override if rule_id_override is not None else rule.rule_id
        dedup_key = (rid, file_alias, path.render())
        if dedup_key in seen_findings:
            return
        seen_findings.add(dedup_key)
        if len(findings) >= limits.max_findings:
            raise AuditException(AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=file_alias))
        findings.append(
            Finding(
                rule_id=rid,
                category=rule.category,
                severity=rule.severity,
                file_alias=file_alias,
                path=path,
                line_number=line_number,
                count=1,
                finding_class=f_class,
                confidence=confidence,
                advisory=advisory,
            )
        )

    rule_name = profile.rule_by_id(RuleId.HIPAA_NAME_001)
    rule_geo = profile.rule_by_id(RuleId.HIPAA_GEO_001)
    rule_zip = profile.rule_by_id(RuleId.HIPAA_ZIP_001)
    rule_date = profile.rule_by_id(RuleId.HIPAA_DATE_001)
    rule_age89 = profile.rule_by_id(RuleId.HIPAA_AGE89_001)
    rule_contact = profile.rule_by_id(RuleId.HIPAA_CONTACT_001)
    rule_id_r = profile.rule_by_id(RuleId.HIPAA_ID_001)
    rule_media = profile.rule_by_id(RuleId.HIPAA_MEDIA_001)
    rule_pat = profile.rule_by_id(RuleId.HIPAA_PAT_001)
    rule_ref = profile.rule_by_id(RuleId.FHIR_REF_001)
    rule_text = profile.rule_by_id(RuleId.FHIR_TEXT_001)
    rule_ext = profile.rule_by_id(RuleId.FHIR_EXT_001)
    rule_fullurl = profile.rule_by_id(RuleId.FHIR_FULLURL_001)
    rule_contained = profile.rule_by_id(RuleId.DAPL_CONTAINED_001)
    custom_rules = [
        r for r in profile.rules if r.rule_id == RuleId.CUSTOM_POLICY_RULE and r.disallowed_element
    ]

    # Track whether HIPAA-AGE89-001 saw a birthDate without reference_year.
    missing_ref_year_noted = False

    def _check_addresses(value: object, path: StructuralPath, rt: str) -> None:
        geo = rule_geo if rule_geo and rt in rule_geo.scope.resource_types else None
        zip_rule = rule_zip if rule_zip and rt in rule_zip.scope.resource_types else None
        fallback = geo if geo is not None else zip_rule
        if fallback is None:
            return
        for addr, addr_path in _iter_elements(value, path):
            if not isinstance(addr, dict):
                _emit(fallback, addr_path)
                continue
            if geo is not None:
                for field_name in ("line", "city", "district", "text"):
                    if _is_non_empty_value(addr.get(field_name)):
                        _emit(geo, addr_path.child_element(field_name))
            postal = addr.get("postalCode")
            if zip_rule is not None and _is_non_empty_value(postal):
                p = postal.strip() if isinstance(postal, str) else ""
                if not _ZIP3_RE.fullmatch(p) or p in zip_rule.restricted_zip3:
                    _emit(zip_rule, addr_path.child_element("postalCode"))

    def _check_values(rule: PolicyRule, value: object, path: StructuralPath) -> None:
        """Flag each ContactPoint or Identifier whose value is populated or malformed."""
        for item, item_path in _iter_elements(value, path):
            if not isinstance(item, dict):
                _emit(rule, item_path)
            elif _is_non_empty_value(item.get("value")):
                _emit(rule, item_path.child_element("value"))

    def _check_person_fields(res: dict[str, object], base_path: StructuralPath, rt: str) -> None:
        """Check name, address, telecom, and identifier on a resource or Patient.contact."""
        if (
            rule_name is not None
            and rt in rule_name.scope.resource_types
            and _is_non_empty_value(res.get("name"))
        ):
            _emit(rule_name, base_path.child_element("name"))
        _check_addresses(res.get("address"), base_path.child_element("address"), rt)
        if rule_contact is not None and rt in rule_contact.scope.resource_types:
            _check_values(rule_contact, res.get("telecom"), base_path.child_element("telecom"))
        if rule_id_r is not None and rt in rule_id_r.scope.resource_types:
            _check_values(rule_id_r, res.get("identifier"), base_path.child_element("identifier"))

    def _inspect_resource(res: dict[str, object], base_path: StructuralPath) -> None:
        nonlocal missing_ref_year_noted
        raw_rt = res.get("resourceType")
        rt = raw_rt if isinstance(raw_rt, str) else ""
        rule_plan.record(rt, local_coverage)
        if rt not in KNOWN_FHIR_R4_RESOURCE_TYPES:
            reasons.append(CoverageReason.UNSUPPORTED_RESOURCE_TYPE)

        # Bundle.entry.fullUrl check
        if rt == "Bundle":
            entries = res.get("entry")
            if isinstance(entries, list):
                for idx, entry in enumerate(entries):
                    if not isinstance(entry, dict):
                        continue
                    entry_path = base_path.child_element("entry").child_index(idx)
                    if rule_fullurl is not None:
                        furl = entry.get("fullUrl")
                        if isinstance(furl, str) and furl.strip().casefold().startswith(
                            ("http://", "https://")
                        ):
                            _emit(rule_fullurl, entry_path.child_element("fullUrl"))
                    child_res = entry.get("resource")
                    if isinstance(child_res, dict):
                        _inspect_resource(child_res, entry_path.child_element("resource"))

        # Contained resources
        contained = res.get("contained")
        if isinstance(contained, list) and contained:
            if rule_contained is not None:
                _emit(rule_contained, base_path.child_element("contained"))
            for idx, c_res in enumerate(contained):
                if isinstance(c_res, dict):
                    _inspect_resource(
                        c_res, base_path.child_element("contained").child_index(idx)
                    )

        # HIPAA-NAME-001, HIPAA-GEO-001, HIPAA-ZIP-001, HIPAA-CONTACT-001, HIPAA-ID-001
        _check_person_fields(res, base_path, rt)
        if rt == "Patient":
            # Patient.contact[] holds relatives, employers, and household members.
            for contact, contact_path in _iter_elements(
                res.get("contact"), base_path.child_element("contact")
            ):
                if isinstance(contact, dict):
                    _check_person_fields(contact, contact_path, rt)
                    continue
                # Malformed contact: its content cannot be classified, so fail closed.
                for contact_rule in (rule_name, rule_contact, rule_geo, rule_zip, rule_id_r):
                    if contact_rule is not None and rt in contact_rule.scope.resource_types:
                        _emit(contact_rule, contact_path)
                        break
        if (
            rule_id_r is not None
            and rt == "Coverage"
            and rt in rule_id_r.scope.resource_types
            and _is_non_empty_value(res.get("subscriberId"))
        ):
            _emit(rule_id_r, base_path.child_element("subscriberId"))

        # HIPAA-MEDIA-001
        if rule_media is not None and rt in rule_media.scope.resource_types:
            photos = res.get("photo")
            if isinstance(photos, list) and photos:
                for idx, photo in enumerate(photos):
                    photo_path = base_path.child_element("photo").child_index(idx)
                    if isinstance(photo, dict) and _is_non_empty_value(photo.get("data")):
                        _emit(rule_media, photo_path.child_element("data"))
                    else:
                        _emit(rule_media, photo_path)

        # HIPAA-DATE-001 (explicitly excluding meta.lastUpdated)
        if rule_date is not None and _date_rule_applies(rule_date, rt):
            for elem in CLINICAL_DATE_FIELDS[rt]:
                if elem in res:
                    date_findings = _check_date_precision(
                        res[elem],
                        base_path.child_element(elem),
                        file_alias=file_alias,
                        line_number=line_number,
                        rule=rule_date,
                    )
                    for df in date_findings:
                        dedup_key = (df.rule_id, file_alias, df.path.render())
                        if dedup_key not in seen_findings:
                            seen_findings.add(dedup_key)
                            if len(findings) >= limits.max_findings:
                                raise AuditException(
                                    AuditError(ErrorCode.ERR_FINDING_LIMIT, file_alias=file_alias)
                                )
                            findings.append(df)

        # HIPAA-AGE89-001
        if rule_age89 is not None and rt == "Patient":
            bdate = res.get("birthDate")
            if isinstance(bdate, str) and len(bdate.strip()) >= 4 and bdate.strip()[:4].isdigit():
                if reference_year is None:
                    if not missing_ref_year_noted:
                        reasons.append(CoverageReason.MISSING_REFERENCE_YEAR)
                        missing_ref_year_noted = True
                else:
                    birth_year = int(bdate.strip()[:4])
                    if reference_year - birth_year > 89:
                        _emit(rule_age89, base_path.child_element("birthDate"))

        # Custom TOML rules with disallowed_element
        for c_rule in custom_rules:
            if (
                c_rule.disallowed_element
                and (
                    "*" in c_rule.scope.resource_types
                    or rt in c_rule.scope.resource_types
                )
                and _is_non_empty_value(res.get(c_rule.disallowed_element))
            ):
                _emit(c_rule, base_path.child_element(c_rule.disallowed_element))

        # Recursive structural scan for Reference.display, text.div, extensions, HIPAA-PAT-001
        # (does not descend into Bundle.entry[].resource or contained[] again).
        stack: list[tuple[object, StructuralPath, str | None, str | None, bool]] = [
            (res, base_path, None, None, False)
        ]
        while stack:
            cur, cur_path, parent_k, grandparent_k, in_bundle_entry = stack.pop()
            if isinstance(cur, dict):
                # Reference.display (exclude Coding.display; also catch stripped References)
                is_reference_obj = (
                    "reference" in cur
                    or "type" in cur
                    or parent_k in _FHIR_REFERENCE_ELEMENTS
                )
                has_coding_markers = "system" in cur or "code" in cur
                if (
                    rule_ref is not None
                    and "display" in cur
                    and parent_k != "coding"
                    and is_reference_obj
                    and not has_coding_markers
                    and _is_non_empty_value(cur.get("display"))
                ):
                    _emit(rule_ref, cur_path.child_element("display"))

                for k, v in cur.items():
                    if k in ("contained",) or (
                        in_bundle_entry and k == "resource" and isinstance(v, dict)
                    ):
                        continue
                    cp = _child_path(cur_path, k)

                    # FHIR-TEXT-001
                    if (
                        rule_text is not None
                        and k == "div"
                        and parent_k == "text"
                        and _is_non_empty_value(v)
                    ):
                        _emit(rule_text, cp)

                    # FHIR-EXT-001
                    if (
                        rule_ext is not None
                        and k in ("extension", "modifierExtension")
                        and isinstance(v, list)
                    ):
                        for idx, ext in enumerate(v):
                            if not isinstance(ext, dict):
                                continue
                            ext_url = ext.get("url")
                            if (
                                isinstance(ext_url, str)
                                and ext_url.strip() in rule_ext.allowlisted_extension_urls
                            ):
                                continue
                            _emit(rule_ext, cp.child_index(idx))

                    if isinstance(v, (dict, list)):
                        child_is_entry_list = (
                            cur is res
                            and rt == "Bundle"
                            and k == "entry"
                            and isinstance(v, list)
                        )
                        stack.append((v, cp, k, parent_k, child_is_entry_list))
                    elif isinstance(v, str) and rule_pat is not None:
                        _check_pat_string(
                            v,
                            cp,
                            parent_key=k,
                            grandparent_key=parent_k,
                            rule_pat=rule_pat,
                            allowlisted_url_prefixes=norm_allow_prefixes,
                            emit=_emit,
                        )
            elif isinstance(cur, list):
                for idx, item in enumerate(cur):
                    cp = cur_path.child_index(idx)
                    if isinstance(item, (dict, list)):
                        stack.append(
                            (
                                item,
                                cp,
                                parent_k,
                                grandparent_k,
                                in_bundle_entry and isinstance(item, dict),
                            )
                        )
                    elif isinstance(item, str) and rule_pat is not None:
                        _check_pat_string(
                            item,
                            cp,
                            parent_key=parent_k,
                            grandparent_key=grandparent_k,
                            rule_pat=rule_pat,
                            allowlisted_url_prefixes=norm_allow_prefixes,
                            emit=_emit,
                        )

    if isinstance(obj, dict):
        _inspect_resource(obj, resource_root_path(obj.get("resourceType")))

    # Apply HIPAA-PAT-001 to decoded Base64 text/plain attachments and stripped XHTML text.
    if rule_pat is not None and walked_nodes is not None:
        for node in walked_nodes:
            if node.source_kind in ("base64_text", "xhtml_text") and isinstance(node.value, str):
                _check_pat_string(
                    node.value,
                    node.path,
                    parent_key=None,
                    grandparent_key=None,
                    rule_pat=rule_pat,
                    allowlisted_url_prefixes=norm_allow_prefixes,
                    emit=_emit,
                )

    unique_reasons = list(dict.fromkeys(reasons))
    if coverage is not None:
        coverage.evaluated_rules |= local_coverage.evaluated_rules
        coverage.saw_type_without_dedicated_rules |= (
            local_coverage.saw_type_without_dedicated_rules
        )
    return findings, unique_reasons, errors, len(local_coverage.evaluated_rules)


def _check_pat_string(
    value: str,
    path: StructuralPath,
    *,
    parent_key: str | None,
    grandparent_key: str | None,
    rule_pat: PolicyRule,
    allowlisted_url_prefixes: tuple[str, ...] = (),
    emit: Callable[[PolicyRule, StructuralPath], None],
) -> None:
    stripped = value.strip()
    if not stripped:
        return
    # Skip standard FHIR/LOINC/SNOMED/UCUM canonical coding system URLs and profile URLs.
    is_system_url = (
        parent_key in ("system", "url")
        and (
            grandparent_key in ("coding", "identifier", "extension", "modifierExtension")
            or parent_key == "system"
        )
        and _is_allowlisted_coding_url(stripped, allowlisted_url_prefixes)
    )
    if parent_key == "profile" and _is_allowlisted_coding_url(stripped, allowlisted_url_prefixes):
        is_system_url = True

    if _SSN_RE.search(stripped) or _EMAIL_RE.search(stripped) or _IPV4_RE.search(stripped):
        emit(rule_pat, path)
        return
    if not is_system_url:
        for m in _URL_RE.finditer(stripped):
            if not _is_allowlisted_coding_url(m.group(0), allowlisted_url_prefixes):
                emit(rule_pat, path)
                return


def evaluate_policy_resources(
    resources_iter: Iterable[object],
    profile: PolicyProfile,
    limits: ResourceLimits,
    *,
    file_alias: str = NONE_FILE_ALIAS,
    reference_year: int | None = None,
    allowlisted_url_prefixes: tuple[str, ...] = (),
) -> tuple[list[Finding], list[CoverageReason], list[AuditError], int]:
    """Evaluate profile across multiple parsed resources."""
    all_findings: list[Finding] = []
    all_reasons: list[CoverageReason] = []
    all_errors: list[AuditError] = []
    coverage = RuleCoverage()
    for res in resources_iter:
        f, r, e, _count = evaluate_policy_resource(
            res,
            profile,
            limits,
            file_alias=file_alias,
            reference_year=reference_year,
            allowlisted_url_prefixes=allowlisted_url_prefixes,
            coverage=coverage,
        )
        all_findings.extend(f)
        all_reasons.extend(r)
        all_errors.extend(e)
    return (
        all_findings,
        list(dict.fromkeys(all_reasons)),
        all_errors,
        len(coverage.evaluated_rules),
    )


__all__ = [
    "ALLOWLISTED_CODING_SYSTEM_PREFIXES",
    "BUILTIN_PROFILE_NAMES",
    "CUSTOM_PROFILE_ID",
    "CUSTOM_PROFILE_VERSION",
    "CUSTOM_RULE_EXPECTED_BEHAVIOR",
    "CUSTOM_RULE_FIXTURE_PLACEHOLDER",
    "CUSTOM_RULE_LIMITATIONS",
    "CUSTOM_RULE_RATIONALE",
    "CUSTOM_RULE_SOURCE",
    "CUSTOM_RULE_SOURCE_VERSION",
    "DEFAULT_ALLOWLISTED_EXTENSION_URLS",
    "DEFAULT_RESTRICTED_ZIP3",
    "SUPPORTED_FHIR_VERSION",
    "SUPPORTED_PROFILE_SCHEMA_VERSION",
    "PolicyProfile",
    "PolicyRule",
    "RuleCoverage",
    "RuleScope",
    "date_precision_scope_is_limited",
    "detect_unsupported_fhir_version",
    "evaluate_policy_resource",
    "evaluate_policy_resources",
    "load_builtin_profile",
    "load_profile",
    "parse_profile_toml",
    "profile_has_executable_rules",
]
