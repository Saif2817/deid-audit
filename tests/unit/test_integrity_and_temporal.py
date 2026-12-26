"""Unit tests for WP-03 referential integrity and temporal verification."""

from __future__ import annotations

import pytest

from deid_audit.integrity import (
    DATA_ABSENT_REASON_URL,
    IndexedResource,
    check_referential_integrity,
    check_temporal_diff,
    check_temporal_standalone,
    parse_correspondence_manifest,
)
from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import AuditException, ErrorCode, RuleId
from deid_audit.verdict import CoverageReason, ExplicitExclusion


def test_all_eight_fhir_reference_classes_and_ndjson_cross_file() -> None:
    limits = ResourceLimits()

    # 1. Multi-file NDJSON cross-file relative resolution (Observation -> Patient)
    # 2. Absolute URL leak (non-allowlisted)
    # 3. URN reference resolving against Bundle.entry.fullUrl + orphaned URN
    # 4. Contained #ref valid and broken
    # 5. External allowlisted canonical URL -> EXTERNAL_UNVERIFIABLE
    # 6. Versioned reference Patient/p1/_history/2 -> REF-HISTORY-001
    # 7. Policy-stripped reference with data-absent-reason -> allowed under allow_policy_stripped
    items = [
        IndexedResource(
            resource={
                "resourceType": "Patient",
                "id": "p1",
            },
            file_alias="input_001",
            line_number=1,
        ),
        IndexedResource(
            resource={
                "resourceType": "Observation",
                "id": "obs-ok",
                "subject": {"reference": "Patient/p1"},
                "contained": [{"resourceType": "Medication", "id": "med-1"}],
                "extension": [],
                "focus": [{"reference": "#med-1"}],
            },
            file_alias="input_002",
            line_number=1,
        ),
        IndexedResource(
            resource={
                "resourceType": "Observation",
                "id": "obs-bad-refs",
                "subject": {"reference": "Patient/missing-999"},
                "performer": [
                    {"reference": "https://other-ehr.example.invalid/Practitioner/9"},
                    {"reference": "https://canonical.example.org/fhir/Organization/1"},
                    {"reference": "urn:uuid:00000000-0000-4000-8000-000000000099"},
                    {"reference": "#missing-contained"},
                    {"reference": "Patient/p1/_history/2"},
                ],
                "encounter": {
                    "reference": "Patient/policy-removed",
                    "extension": [{"url": DATA_ABSENT_REASON_URL, "valueCode": "masked"}],
                },
            },
            file_alias="input_002",
            line_number=2,
        ),
    ]

    # strict_internal catches broken, absolute, orphan URN, missing contained, history.
    strict_res = check_referential_integrity(
        items,
        limits,
        ref_policy="strict_internal",
        allowlisted_url_prefixes=("https://canonical.example.org/",),
    )
    rids = {f.rule_id for f in strict_res.findings}
    assert RuleId.REF_BROKEN_001 in rids
    assert RuleId.REF_ABS_001 in rids
    assert RuleId.REF_URN_ORPHAN_001 in rids
    assert RuleId.REF_CONTAINED_001 in rids
    assert RuleId.REF_HISTORY_001 in rids
    assert CoverageReason.EXTERNAL_UNVERIFIABLE in strict_res.coverage_reasons

    # allow_policy_stripped does NOT flag encounter with data-absent-reason as broken.
    stripped_res = check_referential_integrity(
        items,
        limits,
        ref_policy="allow_policy_stripped",
        allowlisted_url_prefixes=("https://canonical.example.org/",),
    )
    broken_paths = [
        f.path.render() for f in stripped_res.findings if f.rule_id == RuleId.REF_BROKEN_001
    ]
    assert any("subject.reference" in p for p in broken_paths)
    assert not any("encounter.reference" in p for p in broken_paths)
    assert ExplicitExclusion.POLICY_STRIPPED_REFERENCE in stripped_res.explicit_exclusions

    # off policy records explicit exclusion and emits no findings.
    off_res = check_referential_integrity(items, limits, ref_policy="off")
    assert off_res.findings == ()
    assert ExplicitExclusion.REFERENCE_CHECK_DISABLED in off_res.explicit_exclusions


def test_bundle_urn_resolution_and_ref_index_cap_breach() -> None:
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:11111111-1111-4111-8111-111111111111",
                "resource": {"resourceType": "Patient", "id": "p1"},
            },
            {
                "fullUrl": "urn:uuid:22222222-2222-4222-8222-222222222222",
                "resource": {
                    "resourceType": "Observation",
                    "id": "o1",
                    "subject": {"reference": "urn:uuid:11111111-1111-4111-8111-111111111111"},
                },
            },
        ],
    }
    res_ok = check_referential_integrity(
        [IndexedResource(bundle, "input_001")],
        ResourceLimits(),
        ref_policy="strict_internal",
    )
    assert res_ok.findings == ()
    assert res_ok.errors == ()

    # Duplicate ID cap breach -> ERR_REF_INDEX_LIMIT
    dup_items = [
        IndexedResource({"resourceType": "Patient", "id": "dup-1"}, "input_001", 1),
        IndexedResource({"resourceType": "Patient", "id": "dup-1"}, "input_001", 2),
        IndexedResource({"resourceType": "Patient", "id": "dup-1"}, "input_001", 3),
    ]
    tight = ResourceLimits(max_duplicate_resource_ids=1)
    res_dup = check_referential_integrity(dup_items, tight, ref_policy="strict_internal")
    assert any(e.error_code == ErrorCode.ERR_REF_INDEX_LIMIT for e in res_dup.errors)

    # Unique ID cap breach -> ERR_REF_INDEX_LIMIT
    tight_uniq = ResourceLimits(max_unique_resource_ids=1)
    res_uniq = check_referential_integrity(
        [
            IndexedResource({"resourceType": "Patient", "id": "p1"}, "input_001", 1),
            IndexedResource({"resourceType": "Patient", "id": "p2"}, "input_001", 2),
        ],
        tight_uniq,
        ref_policy="strict_internal",
    )
    assert any(e.error_code == ErrorCode.ERR_REF_INDEX_LIMIT for e in res_uniq.errors)


def test_temporal_uniform_shift_leap_year_tz_and_drift() -> None:
    limits = ResourceLimits()
    src = [
        IndexedResource(
            {
                "resourceType": "Patient",
                "id": "s-p1",
                "birthDate": "1930-05-01",  # Age > 89 for reference_year=2025 -> exempt
                "meta": {"lastUpdated": "2024-01-01T00:00:00Z"},
            },
            "input_001",
        ),
        IndexedResource(
            {
                "resourceType": "Encounter",
                "id": "s-e1",
                "period": {"start": "2024-02-28T23:30:00-04:00"},  # leap year + local TZ date
            },
            "input_001",
        ),
        IndexedResource(
            {
                "resourceType": "Observation",
                "id": "s-o1",
                "effectiveDateTime": "2024-03-01T05:15:00+05:30",
            },
            "input_001",
        ),
    ]
    # Shift ALL by +1 day: 2024-02-28 -> 2024-02-29 (leap day!), 2024-03-01 -> 2024-03-02
    out_ok = [
        IndexedResource(
            {
                "resourceType": "Patient",
                "id": "o-p1",
                "birthDate": "1935",  # year-only / top-coded
                "meta": {"lastUpdated": "2025-12-31T23:59:59Z"},
            },
            "input_002",
        ),
        IndexedResource(
            {
                "resourceType": "Encounter",
                "id": "o-e1",
                "period": {"start": "2024-02-29T23:30:00-04:00"},
            },
            "input_002",
        ),
        IndexedResource(
            {
                "resourceType": "Observation",
                "id": "o-o1",
                "effectiveDateTime": "2024-03-02T05:15:00+05:30",
            },
            "input_002",
        ),
    ]
    manifest = parse_correspondence_manifest(
        {
            "entries": [
                {
                    "source_resource_key": "Patient/s-p1",
                    "output_resource_key": "Patient/o-p1",
                    "patient_group_id": "grp-1",
                },
                {
                    "source_resource_key": "Encounter/s-e1",
                    "output_resource_key": "Encounter/o-e1",
                    "patient_group_id": "grp-1",
                },
                {
                    "source_resource_key": "Observation/s-o1",
                    "output_resource_key": "Observation/o-o1",
                    "patient_group_id": "grp-1",
                },
            ]
        },
        limits,
    )

    res_ok = check_temporal_diff(
        src,
        out_ok,
        limits,
        temporal_policy="uniform_shift",
        correspondence_mode="manifest",
        manifest=manifest,
        shift_bounds=(-50, 50),
        reference_year=2025,
    )
    assert res_ok.findings == ()
    assert res_ok.coverage_reasons == ()
    assert ExplicitExclusion.AGE_OVER_89_TOP_CODED in res_ok.explicit_exclusions
    assert ExplicitExclusion.META_LAST_UPDATED_EXCLUDED in res_ok.explicit_exclusions

    # Now introduce per-resource drift AND out-of-bounds shift on Observation (+60 days).
    out_drift = [
        out_ok[0],
        out_ok[1],
        IndexedResource(
            {
                "resourceType": "Observation",
                "id": "o-o1",
                "effectiveDateTime": "2024-04-30T05:15:00+05:30",
            },
            "input_002",
        ),
    ]
    res_drift = check_temporal_diff(
        src,
        out_drift,
        limits,
        temporal_policy="uniform_shift",
        correspondence_mode="manifest",
        manifest=manifest,
        shift_bounds=(-50, 50),
        reference_year=2025,
    )
    rids = {f.rule_id for f in res_drift.findings}
    assert RuleId.TEMP_DRIFT_001 in rids
    assert RuleId.TEMP_BOUNDS_001 in rids


def test_temporal_untrusted_correspondence_returns_inconclusive_reason() -> None:
    limits = ResourceLimits()
    src = [
        IndexedResource(
            {"resourceType": "Encounter", "id": "s1", "period": {"start": "2024-01-01"}},
            "input_001",
        )
    ]
    out = [
        IndexedResource(
            {"resourceType": "Encounter", "id": "o1", "period": {"start": "2024-01-10"}},
            "input_002",
        )
    ]

    # No manifest & no identical-ids -> NEVER infer by order!
    res = check_temporal_diff(src, out, limits, temporal_policy="uniform_shift")
    assert CoverageReason.UNTRUSTED_RECORD_CORRESPONDENCE in res.coverage_reasons

    # Standalone uniform_shift without source -> UNSUPPORTED_TEMPORAL_MODE
    res_st = check_temporal_standalone(out, limits, temporal_policy="uniform_shift")
    assert CoverageReason.UNSUPPORTED_TEMPORAL_MODE in res_st.coverage_reasons

    # Standalone truncate_year & redact
    res_trunc_bad = check_temporal_standalone(
        [
            IndexedResource(
                {"resourceType": "Observation", "id": "o", "effectiveDateTime": "2024-03"},
                "input_001",
            )
        ],
        limits,
        temporal_policy="truncate_year",
    )
    assert any(f.rule_id == RuleId.TEMP_PRECISION_001 for f in res_trunc_bad.findings)

    res_trunc_ok = check_temporal_standalone(
        [
            IndexedResource(
                {
                    "resourceType": "Patient",
                    "id": "p",
                    "birthDate": "1984",
                    "meta": {"lastUpdated": "2024-05-01T00:00:00Z"},
                },
                "input_001",
            )
        ],
        limits,
        temporal_policy="truncate_year",
    )
    assert res_trunc_ok.findings == ()
    assert ExplicitExclusion.META_LAST_UPDATED_EXCLUDED in res_trunc_ok.explicit_exclusions

    res_red = check_temporal_standalone(
        [IndexedResource({"resourceType": "Patient", "id": "p", "birthDate": "1984"}, "input_001")],
        limits,
        temporal_policy="redact",
    )
    assert any(f.rule_id == RuleId.TEMP_REDACTED_001 for f in res_red.findings)


def test_correspondence_manifest_rejects_duplicate_and_invalid() -> None:
    limits = ResourceLimits()
    with pytest.raises(AuditException) as exc_info:
        parse_correspondence_manifest(
            {
                "entries": [
                    {
                        "source_resource_key": "Patient/1",
                        "output_resource_key": "Patient/a",
                        "patient_group_id": "g1",
                    },
                    {
                        "source_resource_key": "Patient/1",
                        "output_resource_key": "Patient/b",
                        "patient_group_id": "g1",
                    },
                ]
            },
            limits,
        )
    assert exc_info.value.error.error_code == ErrorCode.ERR_CORRESPONDENCE_MANIFEST
