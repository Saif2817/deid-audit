"""Acceptance tests verifying every command documented in examples/quickstart/README.md."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from deid_audit.cli import main as cli_main
from deid_audit.sanitizer import ErrorCode, RuleId

REPO_ROOT = Path(__file__).resolve().parents[2]
QS_DIR = REPO_ROOT / "examples" / "quickstart"

FORBIDDEN_VALUES = (
    "Jordan Example",
    "Jordan",
    "Taylor Example",
    "Taylor",
    "666-77-8888",
    "666778888",
    "synthetic-ehr.example.invalid",
    "qs-pat-clean-001",
    "qs-pat-leaked-002",
    "qs-src-pat-002",
    "qs-doc-pdf-003",
    "qs-malformed-004",
    "qs-src-pat-005",
    "qs-out-pat-005",
    "JVBERi0xLjQK",
)


def _assert_value_free(text: str) -> None:
    for token in FORBIDDEN_VALUES:
        assert token not in text, f"Forbidden synthetic value leaked: {token}"


def test_quickstart_clean_bundle_passes_value_free(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main(
        [
            "check",
            str(QS_DIR / "clean_bundle.json"),
            "--profile",
            "hipaa-safe-harbor-tech-subset-r4",
            "--reference-year",
            "2025",
            "--ref-policy",
            "strict_internal",
            "--temporal-policy",
            "truncate_year",
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    _assert_value_free(captured.out)
    doc = json.loads(captured.out)
    assert doc["verdict"] == "PASS"
    assert doc["exit_code"] == 0
    assert doc["findings"] == []
    assert doc["errors"] == []


def test_quickstart_leaked_bundle_fails_value_free(capsys: pytest.CaptureFixture[str]) -> None:
    for fmt in ("json", "sarif", "md"):
        code = cli_main(
            [
                "check",
                str(QS_DIR / "leaked_bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
                "--format",
                fmt,
            ]
        )
        captured = capsys.readouterr()
        assert code == 1
        assert captured.err == ""
        _assert_value_free(captured.out)
        if fmt == "json":
            doc = json.loads(captured.out)
            assert doc["verdict"] == "FAIL"
            assert doc["exit_code"] == 1
            rule_ids = {f["rule_id"] for f in doc["findings"]}
            assert RuleId.FHIR_REF_001.value in rule_ids
            assert RuleId.FHIR_FULLURL_001.value in rule_ids


def test_quickstart_unsupported_pdf_is_inconclusive(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main(
        [
            "check",
            str(QS_DIR / "unsupported_pdf_bundle.json"),
            "--profile",
            "hipaa-safe-harbor-tech-subset-r4",
            "--reference-year",
            "2025",
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert captured.err == ""
    _assert_value_free(captured.out)
    doc = json.loads(captured.out)
    assert doc["verdict"] == "INCONCLUSIVE"
    assert doc["exit_code"] == 2
    assert "UNSUPPORTED_ATTACHMENT_MIME" in doc["coverage"]["unhandled_reasons"]


def test_quickstart_malformed_bundle_errors_value_free(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main(
        [
            "check",
            str(QS_DIR / "malformed_bundle.json"),
            "--profile",
            "hipaa-safe-harbor-tech-subset-r4",
            "--reference-year",
            "2025",
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 3
    _assert_value_free(captured.out)
    _assert_value_free(captured.err)
    doc = json.loads(captured.out)
    assert doc["verdict"] == "ERROR"
    assert doc["exit_code"] == 3
    assert any(e["error_code"] == ErrorCode.ERR_INVALID_JSON.value for e in doc["errors"])


def test_quickstart_paired_diff_detects_canary_and_drift(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for fmt in ("json", "sarif", "md"):
        code = cli_main(
            [
                "diff",
                "--source",
                str(QS_DIR / "paired_source.json"),
                "--output",
                str(QS_DIR / "paired_output_leaked.json"),
                "--manifest",
                str(QS_DIR / "paired_manifest.json"),
                "--correspondence-mode",
                "manifest",
                "--temporal-policy",
                "uniform_shift",
                "--shift-bounds=-50:50",
                "--reference-year",
                "2025",
                "--format",
                fmt,
            ]
        )
        captured = capsys.readouterr()
        assert code == 1
        assert captured.err == ""
        _assert_value_free(captured.out)
        if fmt == "json":
            doc = json.loads(captured.out)
            assert doc["verdict"] == "FAIL"
            assert doc["exit_code"] == 1
            rule_ids = {f["rule_id"] for f in doc["findings"]}
            assert RuleId.CANARY_EXACT_001.value in rule_ids
            assert RuleId.TEMP_DRIFT_001.value in rule_ids
            assert RuleId.FHIR_REF_001.value in rule_ids
