"""Unified resource limits for bounded processing in deid-audit."""

from __future__ import annotations

from dataclasses import dataclass

HARD_MAX_JSON_BYTES = 64 * 1024 * 1024
HARD_MAX_NDJSON_LINE_BYTES = 16 * 1024 * 1024
HARD_MAX_DEPTH = 128
HARD_MAX_B64_BYTES = 4 * 1024 * 1024
HARD_MAX_TOTAL_B64_DECODED_BYTES = 64 * 1024 * 1024
HARD_MAX_FILES = 10_000
HARD_MAX_TOTAL_BYTES = 1024 * 1024 * 1024
HARD_MAX_RESOURCES = 500_000
HARD_MAX_NODES_PER_RESOURCE = 250_000
HARD_MAX_TOTAL_NODES = 10_000_000
HARD_MAX_FINDINGS = 50_000
HARD_MAX_REPORT_BYTES = 64 * 1024 * 1024
HARD_MAX_CANARY_TOKENS = 250_000
HARD_MAX_CANARY_MATCH_UNITS = 2_000_000_000
HARD_MAX_REF_INDEX_ENTRIES = 1_000_000
HARD_MAX_UNIQUE_RESOURCE_IDS = 500_000
HARD_MAX_DUPLICATE_RESOURCE_IDS = 50_000
HARD_MAX_CORRESPONDENCE_ENTRIES = 500_000


def _validate_positive_int(field_name: str, value: object, hard_max: int) -> None:
    if type(value) is not int:
        raise TypeError(f"{field_name} must be a strict int (not bool)")
    if value <= 0 or value > hard_max:
        raise ValueError(f"{field_name} must be in range 1..{hard_max}")


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    """Validated processing caps for a single deid-audit run.

    These limits bound per-item and cumulative work units and do NOT
    constitute a hard OS process-memory ceiling.
    """

    max_json_bytes: int = 16 * 1024 * 1024
    max_ndjson_line_bytes: int = 4 * 1024 * 1024
    max_depth: int = 64
    max_b64_bytes: int = 1 * 1024 * 1024
    max_total_b64_decoded_bytes: int = 16 * 1024 * 1024
    max_files: int = 1_000
    max_total_bytes: int = 256 * 1024 * 1024
    max_resources: int = 100_000
    max_nodes_per_resource: int = 50_000
    max_total_nodes: int = 2_000_000
    max_findings: int = 10_000
    max_report_bytes: int = 16 * 1024 * 1024
    max_canary_tokens: int = 50_000
    max_ref_index_entries: int = 200_000
    max_unique_resource_ids: int = 100_000
    max_duplicate_resource_ids: int = 10_000
    max_correspondence_entries: int = 100_000
    max_canary_match_units: int = 200_000_000

    def __post_init__(self) -> None:
        _validate_positive_int("max_json_bytes", self.max_json_bytes, HARD_MAX_JSON_BYTES)
        _validate_positive_int(
            "max_ndjson_line_bytes", self.max_ndjson_line_bytes, HARD_MAX_NDJSON_LINE_BYTES
        )
        _validate_positive_int("max_depth", self.max_depth, HARD_MAX_DEPTH)
        _validate_positive_int("max_b64_bytes", self.max_b64_bytes, HARD_MAX_B64_BYTES)
        _validate_positive_int(
            "max_total_b64_decoded_bytes",
            self.max_total_b64_decoded_bytes,
            HARD_MAX_TOTAL_B64_DECODED_BYTES,
        )
        _validate_positive_int("max_files", self.max_files, HARD_MAX_FILES)
        _validate_positive_int("max_total_bytes", self.max_total_bytes, HARD_MAX_TOTAL_BYTES)
        _validate_positive_int("max_resources", self.max_resources, HARD_MAX_RESOURCES)
        _validate_positive_int(
            "max_nodes_per_resource",
            self.max_nodes_per_resource,
            HARD_MAX_NODES_PER_RESOURCE,
        )
        _validate_positive_int("max_total_nodes", self.max_total_nodes, HARD_MAX_TOTAL_NODES)
        _validate_positive_int("max_findings", self.max_findings, HARD_MAX_FINDINGS)
        _validate_positive_int("max_report_bytes", self.max_report_bytes, HARD_MAX_REPORT_BYTES)
        _validate_positive_int(
            "max_canary_tokens", self.max_canary_tokens, HARD_MAX_CANARY_TOKENS
        )
        _validate_positive_int(
            "max_ref_index_entries", self.max_ref_index_entries, HARD_MAX_REF_INDEX_ENTRIES
        )
        _validate_positive_int(
            "max_unique_resource_ids",
            self.max_unique_resource_ids,
            HARD_MAX_UNIQUE_RESOURCE_IDS,
        )
        _validate_positive_int(
            "max_duplicate_resource_ids",
            self.max_duplicate_resource_ids,
            HARD_MAX_DUPLICATE_RESOURCE_IDS,
        )
        _validate_positive_int(
            "max_correspondence_entries",
            self.max_correspondence_entries,
            HARD_MAX_CORRESPONDENCE_ENTRIES,
        )
        _validate_positive_int(
            "max_canary_match_units",
            self.max_canary_match_units,
            HARD_MAX_CANARY_MATCH_UNITS,
        )
