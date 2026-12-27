"""Acceptance tests for the CLI, SARIF/JSON/Markdown exporters, and value-free channels."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from deid_audit import __version__
from deid_audit.cli import main as cli_main
from deid_audit.exporters import SARIF_SCHEMA_URI, SARIF_VERSION, TOOL_VERSION
from deid_audit.sanitizer import LogEvent, RuleId, SafeLogger


def test_cli_version_and_explain(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main(["version"])
    assert code == 0
    ver = json.loads(capsys.readouterr().out)
    assert ver["supported_fhir_version"] == "4.0.1"
    assert "hipaa-safe-harbor-tech-subset-r4" in ver["profiles"]
    assert "hl7-dapl-ballot-subset-r4" in ver["profiles"]

    code = cli_main(["explain", "--list-profiles"])
    assert code == 0
    profs = json.loads(capsys.readouterr().out)
    assert len(profs["profiles"]) == 2

    code = cli_main(["explain", "HIPAA-ZIP-001"])
    assert code == 0
    rule_doc = json.loads(capsys.readouterr().out)
    assert rule_doc["rule_id"] == "HIPAA-ZIP-001"
    assert rule_doc["verification_status"] == "verified"
    assert "036" in rule_doc["exceptions_and_limitations"]


def test_cli_version_flags_and_subcommand_parity(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["version"]) == 0
    ver_cap = capsys.readouterr()
    assert ver_cap.err == ""
    ver_doc = json.loads(ver_cap.out)
    assert ver_doc["tool"] == "deid-audit"
    assert ver_doc["version"] == __version__ == TOOL_VERSION
    assert ver_doc["supported_fhir_version"] == "4.0.1"

    for flag in ("--version", "-V"):
        assert cli_main([flag]) == 0
        cap = capsys.readouterr()
        assert cap.err == ""
        assert cap.out.strip() == f"deid-audit {ver_doc['version']}"

    # --version is top-level only; subcommand usage remains rejected value-freely.
    assert cli_main(["check", "--version"]) == 3
    err_cap = capsys.readouterr()
    assert err_cap.out == ""
    assert "ERR_CLI_ARGUMENT" in err_cap.err


def test_cli_demo_detects_all_four_synthetic_defects(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main(["demo", "--format", "json"])
    assert code == 1
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert doc["verdict"] == "FAIL"
    assert doc["exit_code"] == 1
    assert "Carolee" not in out
    assert "Sanford" not in out
    assert "666-77-8888" not in out
    assert "synthetic-ehr.example.invalid" not in out

    rule_ids = {f["rule_id"] for f in doc["findings"]}
    assert RuleId.FHIR_REF_001.value in rule_ids
    assert RuleId.FHIR_FULLURL_001.value in rule_ids
    assert RuleId.FHIR_TEXT_001.value in rule_ids
    assert RuleId.TEMP_DRIFT_001.value in rule_ids
    assert RuleId.CANARY_EXACT_001.value in rule_ids

    # Markdown and SARIF formats work offline too
    code_md = cli_main(["demo", "--format", "md"])
    assert code_md == 1
    md_out = capsys.readouterr().out
    assert "# deid-audit Report" in md_out
    assert "Carolee" not in md_out

    code_sarif = cli_main(["demo", "--format", "sarif"])
    assert code_sarif == 1
    sarif_raw = capsys.readouterr().out
    sarif = json.loads(sarif_raw)
    assert sarif["$schema"] == SARIF_SCHEMA_URI
    assert sarif["version"] == SARIF_VERSION
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "deid-audit"
    assert sarif["runs"][0]["invocations"][0]["properties"]["verdict"] == "FAIL"
    for res in sarif["runs"][0]["results"]:
        phys = res["locations"][0]["physicalLocation"]
        assert "snippet" not in phys.get("region", {})
        assert "deidAuditLocationV1" in res["partialFingerprints"]
        assert phys["artifactLocation"]["uri"].startswith("input_")
    assert "Carolee" not in sarif_raw
    assert "Sanford" not in sarif_raw


def test_cli_all_four_exit_codes_and_determinism(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # PASS (0): clean synthetic patient with year-only birthDate and allowed ZIP3
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps(
            {
                "resourceType": "Patient",
                "id": "p-clean",
                "birthDate": "1985",
                "address": [{"state": "MA", "postalCode": "021"}],
            }
        ),
        encoding="utf-8",
    )
    outputs = []
    for _ in range(3):
        code = cli_main(
            [
                "check",
                str(clean),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--format",
                "json",
            ]
        )
        assert code == 0
        outputs.append(capsys.readouterr().out)
    # 3x byte-identical canonical JSON
    assert outputs[0] == outputs[1] == outputs[2]

    # FAIL (1): prohibited Patient.name
    dirty = tmp_path / "dirty.json"
    dirty.write_text(
        json.dumps({"resourceType": "Patient", "id": "p-dirty", "name": [{"family": "Synthetic"}]}),
        encoding="utf-8",
    )
    code_fail = cli_main(["check", str(dirty), "--format", "json"])
    assert code_fail == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "FAIL"

    # INCONCLUSIVE (2): diff uniform_shift without manifest/correspondence
    code_inc = cli_main(
        [
            "diff",
            "--source",
            str(clean),
            "--output",
            str(clean),
            "--temporal-policy",
            "uniform_shift",
            "--reference-year",
            "2025",
            "--format",
            "json",
        ]
    )
    assert code_inc == 2
    inc_doc = json.loads(capsys.readouterr().out)
    assert inc_doc["verdict"] == "INCONCLUSIVE"
    assert "UNTRUSTED_RECORD_CORRESPONDENCE" in inc_doc["coverage"]["unhandled_reasons"]

    # ERROR (3): malformed CLI flag
    code_err = cli_main(["check", str(clean), "--bogus-flag-val"])
    assert code_err == 3
    err_stderr = capsys.readouterr().err
    assert "ERR_CLI_ARGUMENT" in err_stderr


def test_cli_out_overlap_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inp_dir = tmp_path / "in_dir"
    inp_dir.mkdir()
    (inp_dir / "pat.json").write_text('{"resourceType":"Patient","id":"p1"}', encoding="utf-8")
    bad_out = inp_dir / "report.json"

    code = cli_main(["check", str(inp_dir), "--out", str(bad_out), "--format", "json"])
    assert code == 3
    assert not bad_out.exists()
    err_out = capsys.readouterr().err
    assert "ERR_IO_PATH_OVERLAP" in err_out


def test_twelve_channel_value_free_sentinel_leak_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sentinels = [
        "SNTL_VAL_77Q",
        "SNTL_FILE_88R",
        "SNTL_KEY_99S",
        "SNTL_MAL_11T",
        "SNTL_CLI_22U",
    ]
    in_dir = tmp_path / "corpus"
    in_dir.mkdir()

    # Canary in values, filename, and custom key
    good_file = in_dir / "SNTL_FILE_88R_pat.json"
    good_file.write_text(
        json.dumps(
            {
                "resourceType": "Patient",
                "id": "p1",
                "name": [{"family": "SNTL_VAL_77Q"}],
                "SNTL_KEY_99S": "SNTL_VAL_77Q",
            }
        ),
        encoding="utf-8",
    )
    # Canary in malformed JSON
    bad_file = in_dir / "broken.json"
    bad_file.write_text('{ "broken": SNTL_MAL_11T ', encoding="utf-8")

    # Channels: JSON stdout, SARIF stdout, MD stdout, stderr (both run + bad CLI flag), SafeLogger
    channels: list[str] = []
    for fmt in ("json", "sarif", "md"):
        code = cli_main(["check", str(in_dir), "--format", fmt])
        assert code == 3  # malformed JSON triggers execution error
        cap = capsys.readouterr()
        channels.extend([cap.out, cap.err])

    # Write report to disk channel
    rep_file = tmp_path / "rep.json"
    cli_main(["check", str(in_dir), "--format", "json", "--out", str(rep_file)])
    cap_file = capsys.readouterr()
    channels.extend([rep_file.read_text(encoding="utf-8"), cap_file.out, cap_file.err])

    # Bad CLI argument channel
    cli_main(["check", str(in_dir), "--format", "SNTL_CLI_22U"])
    cap_cli = capsys.readouterr()
    channels.extend([cap_cli.out, cap_cli.err])

    # Bad shift bounds channel
    cli_main(
        ["diff", "--source", str(in_dir), "--output", str(in_dir), "--shift-bounds", "SNTL_CLI_22U"]
    )
    cap_sb = capsys.readouterr()
    channels.extend([cap_sb.out, cap_sb.err])

    # SafeLogger channel
    log_lines: list[str] = []
    logger = SafeLogger(sink=log_lines.append)
    logger.emit(LogEvent.AUDIT_FAILED, file_alias="input_001")
    channels.extend(log_lines)

    combined = "\n".join(channels)
    for s in sentinels:
        assert s not in combined, f"Sentinel leaked: {s}"
