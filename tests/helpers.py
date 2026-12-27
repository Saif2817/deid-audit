"""Shared helpers for synthetic regression tests (100% synthetic data only)."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

from deid_audit.api import CheckConfig, DiffConfig, run_check_outcome, run_diff_outcome
from deid_audit.sanitizer import AuditReport

HIPAA_PROFILE = "hipaa-safe-harbor-tech-subset-r4"
_INDEX_RE = re.compile(r"\[\d+\]")


def write_json(path: Path, obj: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def check_obj(tmp_path: Path, obj: object, **overrides: Any) -> AuditReport:
    """Run a standalone check on one synthetic resource."""
    target = write_json(tmp_path / "check_input.json", obj)
    overrides.setdefault("reference_year", 2025)
    return run_check_outcome(CheckConfig(output_path=target, **overrides)).report


def diff_objs(tmp_path: Path, source: object, output: object, **overrides: Any) -> AuditReport:
    """Run a paired diff on one synthetic source/output pair."""
    src = write_json(tmp_path / "src" / "source.json", source)
    out = write_json(tmp_path / "out" / "output.json", output)
    overrides.setdefault("reference_year", 2025)
    return run_diff_outcome(DiffConfig(source_path=src, output_path=out, **overrides)).report


def bundle(*entries: dict[str, object]) -> dict[str, object]:
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [{"resource": entry} for entry in entries],
    }


def canonical_paths(report: AuditReport, rule_id: str) -> list[str]:
    """Return index-free canonical element paths for one rule."""
    return [
        _INDEX_RE.sub("", f.path.render()) for f in report.findings if f.rule_id.value == rule_id
    ]


def rule_ids(report: AuditReport) -> set[str]:
    return {f.rule_id.value for f in report.findings if not f.advisory}


def reasons(report: AuditReport) -> set[str]:
    return {r.value for r in report.coverage.unhandled_reasons}


def exclusions(report: AuditReport) -> set[str]:
    return {e.value for e in report.coverage.explicit_exclusions}


def error_codes(report: AuditReport) -> set[str]:
    return {e.error_code.value for e in report.errors}


def hipaa_profile_with_rules(
    tmp_path: Path,
    *,
    keep: set[str] | None = None,
    drop: set[str] | None = None,
) -> str:
    """Write an explicit custom profile holding a subset of the bundled HIPAA rules."""
    text = (
        resources.files("deid_audit.profiles")
        .joinpath(f"{HIPAA_PROFILE}.toml")
        .read_text(encoding="utf-8")
    )
    header, *chunks = text.split("[[rules]]")
    selected = []
    for chunk in chunks:
        match = re.search(r'rule_id = "([^"]+)"', chunk)
        assert match is not None
        rid = match.group(1)
        if (keep is None or rid in keep) and (drop is None or rid not in drop):
            selected.append(chunk)
    path = tmp_path / "custom_profile.toml"
    path.write_text("[[rules]]".join([header, *selected]), encoding="utf-8")
    return str(path)
