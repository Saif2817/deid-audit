"""Standalone cross-platform reproducibility runner for deid-audit v0.1.1 vs v0.1.2 interop.

Downloads and SHA-256-verifies:
  1. Published PyPI `deid-audit==0.1.1` wheel
  2. Published PyPI `deid-audit==0.1.2` wheel
  3. Pinned Microsoft `Tools-for-Health-Data-Anonymization` `v4.2.2` R4 CLI archive

Runs everything inside an isolated temporary directory without modifying bundle files,
and verifies the full before-and-after comparison (`51/1/4` -> `55/0/0`), `0` value leaks,
and `28/28` execution-time zero-egress parity across both versions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

BUNDLE_ROOT = Path(__file__).resolve().parents[1]

PINNED_WHEELS: dict[str, dict[str, str]] = {
    "0.1.1": {
        "filename": "deid_audit-0.1.1-py3-none-any.whl",
        "sha256": "dfae939806a2bde960f08679ee01e259cd54524e01ba512c2fbea022010b1232",
        "pypi_json": "https://pypi.org/pypi/deid-audit/0.1.1/json",
    },
    "0.1.2": {
        "filename": "deid_audit-0.1.2-py3-none-any.whl",
        "sha256": "57bbfdd45ce9be800399d5cd605f6b91d8cbc031a2d57b10e219db1cde347113",
        "pypi_json": "https://pypi.org/pypi/deid-audit/0.1.2/json",
    },
}

ENGINE_URL = (
    "https://github.com/microsoft/Tools-for-Health-Data-Anonymization/releases/"
    "download/v4.2.2/Microsoft.Health.Fhir.Anonymizer.R4.CommandLineTool.zip"
)
ENGINE_ZIP_SHA256 = "ee30fb393246f2257f5244d0c510d5b0cfc7004c14505bf4df59cefbb21ea76a"

SINGLE_SCENARIOS = [
    ("scenario_a", "scenario_a_source.json", "engine_scenario_a_ref_fullurl_regression.json"),
    (
        "scenario_b1",
        "scenario_b1_source.json",
        "engine_scenario_b1_temporal_and_secondary_regression.json",
    ),
    ("scenario_c1", "scenario_c1_source.json", "engine_scenario_c1_corrected_truncate.json"),
    ("scenario_d1", "scenario_d1_source.json", "engine_scenario_d1_keep_note.json"),
    ("scenario_d2", "scenario_d2_source.json", "engine_scenario_d2_keep_appointment.json"),
    ("scenario_d3", "scenario_d3_source.json", "engine_scenario_d3_keep_pdf_attachment.json"),
    ("scenario_d4", "scenario_d4_source.json", "engine_scenario_c1_corrected_truncate.json"),
    ("scenario_d5", "scenario_d5_source.json", "engine_scenario_d5_keep_custom_ext.json"),
]

NDJSON_SCENARIOS = [
    ("scenario_b2", "scenario_b2_source_ndjson", "engine_scenario_b2_dateshift_resource_scope.json"),
    ("scenario_c2", "scenario_c2_source_ndjson", "engine_scenario_c2_corrected_shift_folder.json"),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _download_verified(url: str, dest: Path, expected_sha256: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and _sha256_file(dest) == expected_sha256:
        return dest
    req = urllib.request.Request(url, headers={"User-Agent": "deid-audit-interop-repro"})
    with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)
    actual = _sha256_file(dest)
    if actual != expected_sha256:
        raise RuntimeError(f"SHA-256 mismatch for {dest.name}: {actual} != {expected_sha256}")
    return dest


def _resolve_pypi_wheel_url(pypi_json_url: str, expected_filename: str) -> str:
    req = urllib.request.Request(pypi_json_url, headers={"User-Agent": "deid-audit-interop-repro"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    for entry in data.get("urls", []):
        if entry.get("filename") == expected_filename and entry.get("packagetype") == "bdist_wheel":
            return str(entry["url"])
    raise RuntimeError(f"Wheel {expected_filename} not found in {pypi_json_url}")


def _venv_python(venv_dir: Path) -> Path:
    if platform.system() == "Windows":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _verify_bundle_checksums(bundle_root: Path) -> None:
    manifest = bundle_root / "results" / "SHA256SUMS.txt"
    if not manifest.exists():
        raise RuntimeError(f"Missing bundle manifest: {manifest}")
    lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for line in lines:
        expected, rel = line.split(None, 1)
        target = bundle_root / rel
        if not target.exists():
            raise RuntimeError(f"Missing bundle file listed in SHA256SUMS.txt: {rel}")
        actual = _sha256_file(target)
        if actual != expected.lower():
            raise RuntimeError(f"Bundle checksum mismatch on {rel}: {actual} != {expected}")
    print(f"[check] Verified {len(lines)}/{len(lines)} bundle SHA-256 entries.")


def _prepare_venv(version: str, wheel_dir: Path, venv_dir: Path) -> Path:
    spec = PINNED_WHEELS[version]
    whl_path = wheel_dir / spec["filename"]
    if not whl_path.exists():
        whl_url = _resolve_pypi_wheel_url(spec["pypi_json"], spec["filename"])
        _download_verified(whl_url, whl_path, spec["sha256"])
    elif _sha256_file(whl_path) != spec["sha256"]:
        raise RuntimeError(f"Cached wheel checksum mismatch: {whl_path}")

    vpy = _venv_python(venv_dir)
    if not vpy.exists():
        subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
        subprocess.run(
            [
                str(vpy),
                "-m",
                "pip",
                "install",
                "--no-deps",
                "--no-index",
                "--no-cache-dir",
                "--disable-pip-version-check",
                str(whl_path),
            ],
            check=True,
        )

    probe = (
        "import importlib.metadata as m; "
        f"d=m.distribution('deid-audit'); assert d.version=='{version}', d.version; "
        "assert not (d.requires or []), d.requires; "
        "print(f'deid-audit=={d.version} sha256_verified requires_dist=[]')"
    )
    out = subprocess.check_output([str(vpy), "-c", probe], text=True).strip()
    print(f"[pypi]  {out} ({spec['sha256'][:12]}...)")
    return vpy


def _engine_command(engine_dir: Path) -> list[str]:
    exe = engine_dir / "Microsoft.Health.Fhir.Anonymizer.R4.CommandLineTool.exe"
    dll = engine_dir / "Microsoft.Health.Fhir.Anonymizer.R4.CommandLineTool.dll"
    if platform.system() == "Windows" and exe.exists():
        return [str(exe)]
    if dll.exists():
        dotnet = shutil.which("dotnet")
        if dotnet:
            return [dotnet, str(dll)]
    raise RuntimeError(
        "Microsoft R4 CLI requires .NET 6.0+ runtime (`dotnet` on PATH or Windows host .exe)."
    )


def _run_engine(
    *,
    engine_dir: Path,
    fixtures_dir: Path,
    configs_dir: Path,
    engine_out_dir: Path,
    stage_dir: Path,
    work_dir: Path,
    bundle_root: Path,
) -> None:
    cmd_base = _engine_command(engine_dir)
    env = os.environ.copy()
    env["DOTNET_ROLL_FORWARD"] = "Major"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)

    def _sanitize_log(raw: str) -> str:
        text = raw
        for src, repl in (
            (str(work_dir), "<WORK_DIR>"),
            (str(bundle_root), "<BUNDLE_ROOT>"),
            (str(Path.home()), "<USER_HOME>"),
        ):
            text = text.replace(src, repl).replace(src.replace("\\", "/"), repl)
        return text

    for name, src_name, cfg_name in SINGLE_SCENARIOS:
        in_dir = stage_dir / f"{name}_in"
        out_dir = engine_out_dir / name
        if out_dir.exists():
            shutil.rmtree(out_dir)
        in_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fixtures_dir / src_name, in_dir / "bundle.json")
        proc = subprocess.run(
            [*cmd_base, "-i", str(in_dir), "-o", str(out_dir), "-c", str(configs_dir / cfg_name), "-v", "--validateOutput"],
            env=env,
            capture_output=True,
            text=True,
        )
        (out_dir / "engine.log").write_text(
            _sanitize_log(proc.stdout + proc.stderr), encoding="utf-8", newline="\n"
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Microsoft R4 CLI failed on {name} (exit {proc.returncode})")

    for name, src_dirname, cfg_name in NDJSON_SCENARIOS:
        in_dir = stage_dir / f"{name}_ndjson_in"
        out_dir = engine_out_dir / name
        if out_dir.exists():
            shutil.rmtree(out_dir)
        in_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        for nd in (fixtures_dir / src_dirname).glob("*.ndjson"):
            shutil.copy2(nd, in_dir / nd.name)
        proc = subprocess.run(
            [*cmd_base, "-i", str(in_dir), "-o", str(out_dir), "-c", str(configs_dir / cfg_name), "-b", "-v", "--validateOutput"],
            env=env,
            capture_output=True,
            text=True,
        )
        (out_dir / "engine.log").write_text(
            _sanitize_log(proc.stdout + proc.stderr), encoding="utf-8", newline="\n"
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Microsoft R4 CLI failed on {name} (exit {proc.returncode})")


def _case_specs(fixtures_dir: Path, configs_dir: Path, engine_out_dir: Path) -> list[tuple[str, list[str]]]:
    shift_prof = str(configs_dir / "deid_audit_date_shift_profile.toml")
    return [
        ("A_check", ["check", str(engine_out_dir / "scenario_a" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("A_diff", ["diff", "--source", str(fixtures_dir / "scenario_a_source.json"), "--output", str(engine_out_dir / "scenario_a" / "bundle.json"), "--manifest", str(configs_dir / "manifest_scenario_a.json"), "--correspondence-mode", "manifest", "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("B1_check", ["check", str(engine_out_dir / "scenario_b1" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("B1_diff", ["diff", "--source", str(fixtures_dir / "scenario_b1_source.json"), "--output", str(engine_out_dir / "scenario_b1" / "bundle.json"), "--manifest", str(configs_dir / "manifest_scenario_b1.json"), "--correspondence-mode", "manifest", "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("B2_diff_drift", ["diff", "--source", str(fixtures_dir / "scenario_b2_source_ndjson"), "--output", str(engine_out_dir / "scenario_b2"), "--manifest", str(configs_dir / "manifest_scenario_b2.json"), "--correspondence-mode", "manifest", "--profile", shift_prof, "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "uniform_shift", "--shift-bounds=-50:50"]),
        ("C1_check_clean", ["check", str(engine_out_dir / "scenario_c1" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("C1_diff_clean", ["diff", "--source", str(fixtures_dir / "scenario_c1_source.json"), "--output", str(engine_out_dir / "scenario_c1" / "bundle.json"), "--manifest", str(configs_dir / "manifest_scenario_c1.json"), "--correspondence-mode", "manifest", "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("C2_diff_uniform_clean", ["diff", "--source", str(fixtures_dir / "scenario_c2_source_ndjson"), "--output", str(engine_out_dir / "scenario_c2"), "--manifest", str(configs_dir / "manifest_scenario_c2.json"), "--correspondence-mode", "manifest", "--profile", shift_prof, "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "uniform_shift", "--shift-bounds=-50:50"]),
        ("D1_boundary_freetext", ["check", str(engine_out_dir / "scenario_d1" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("D2_boundary_out_of_scope_type", ["check", str(engine_out_dir / "scenario_d2" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("D3_boundary_pdf_attachment", ["check", str(engine_out_dir / "scenario_d3" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("D4_boundary_missing_ref_year", ["check", str(engine_out_dir / "scenario_d4" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
        ("D5_boundary_custom_ext", ["check", str(engine_out_dir / "scenario_d5" / "bundle.json"), "--profile", "hipaa-safe-harbor-tech-subset-r4", "--reference-year", "2025", "--ref-policy", "strict_internal", "--temporal-policy", "truncate_year"]),
    ]


def _run_version_eval(
    *,
    version: str,
    vpy: Path,
    scripts_dir: Path,
    fixtures_dir: Path,
    configs_dir: Path,
    shared_engine_out: Path,
    shared_gt: Path,
    ver_out_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if ver_out_dir.exists():
        shutil.rmtree(ver_out_dir)
    (ver_out_dir / "outputs").mkdir(parents=True, exist_ok=True)
    shutil.copytree(shared_engine_out, ver_out_dir / "outputs" / "engine")
    shutil.copy2(shared_gt, ver_out_dir / "GROUND_TRUTH.json")

    audit_dir = ver_out_dir / "outputs" / "deid_audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    specs = _case_specs(fixtures_dir, configs_dir, ver_out_dir / "outputs" / "engine")

    for cid, cli_args in specs:
        for fmt in ("json", "sarif"):
            out_file = audit_dir / f"{cid}.{fmt}"
            proc = subprocess.run(
                [str(vpy), "-m", "deid_audit.cli", *cli_args, "--format", fmt, "--out", str(out_file)],
                capture_output=True,
                text=True,
            )
            (audit_dir / f"{cid}.stdout.log").write_text(proc.stdout, encoding="utf-8", newline="\n")
            (audit_dir / f"{cid}.stderr.log").write_text(proc.stderr, encoding="utf-8", newline="\n")

    harness_report = ver_out_dir / "outputs" / "offline_harness_report.json"
    subprocess.run(
        [
            str(vpy),
            "-I",
            str(scripts_dir / "offline_egress_harness.py"),
            "--verify-parity",
            "--fixtures-dir",
            str(fixtures_dir),
            "--configs-dir",
            str(configs_dir),
            "--output-dir",
            str(ver_out_dir),
            "--report-out",
            str(harness_report),
        ],
        check=True,
    )

    comp_path = ver_out_dir / "outputs" / "evaluation_comparison.json"
    subprocess.run(
        [
            str(vpy),
            str(scripts_dir / "verify_ground_truth_and_value_free.py"),
            "--phase",
            "evaluate",
            "--fixtures-dir",
            str(fixtures_dir),
            "--configs-dir",
            str(configs_dir),
            "--output-dir",
            str(ver_out_dir),
            "--comparison-out",
            str(comp_path),
        ],
        check=True,
    )

    comp = json.loads(comp_path.read_text(encoding="utf-8"))
    harness = json.loads(harness_report.read_text(encoding="utf-8"))
    return comp, harness


def main() -> None:
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ is required.")

    parser = argparse.ArgumentParser(
        description="Reproduce deid-audit v0.1.1 -> v0.1.2 interop evaluation against Microsoft v4.2.2."
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=Path(tempfile.gettempdir()) / "deid_audit_interop_repro",
        help="Isolated writable directory for venvs, downloaded wheels, engine, and outputs.",
    )
    parser.add_argument(
        "--results-out",
        type=Path,
        default=None,
        help="Optional directory to write generated GROUND_TRUTH, comparison, and harness JSONs.",
    )
    parser.add_argument(
        "--skip-checksum-check",
        action="store_true",
        help="Skip verifying bundle SHA256SUMS.txt before execution.",
    )
    args = parser.parse_args()

    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    scripts_dir = BUNDLE_ROOT / "scripts"
    configs_dir = BUNDLE_ROOT / "configs"

    if not args.skip_checksum_check and (BUNDLE_ROOT / "results" / "SHA256SUMS.txt").exists():
        _verify_bundle_checksums(BUNDLE_ROOT)

    print(f"[setup] Isolated work_dir={work_dir}")
    wheel_dir = work_dir / "wheels"
    vpy_011 = _prepare_venv("0.1.1", wheel_dir, work_dir / "venv_0_1_1")
    vpy_012 = _prepare_venv("0.1.2", wheel_dir, work_dir / "venv_0_1_2")

    engine_zip = _download_verified(ENGINE_URL, work_dir / "engine_v4_2_2.zip", ENGINE_ZIP_SHA256)
    engine_dir = work_dir / "engine_v4_2_2"
    if not (engine_dir / "Microsoft.Health.Fhir.Anonymizer.R4.CommandLineTool.dll").exists():
        if engine_dir.exists():
            shutil.rmtree(engine_dir)
        with zipfile.ZipFile(engine_zip) as zf:
            zf.extractall(engine_dir)
    print(f"[engine] Microsoft v4.2.2 verified ({ENGINE_ZIP_SHA256[:12]}...)")

    fixtures_dir = work_dir / "fixtures"
    subprocess.run(
        [str(vpy_012), str(scripts_dir / "generate_fixtures.py"), "--fixtures-dir", str(fixtures_dir)],
        check=True,
    )

    shared_engine_out = work_dir / "shared_outputs" / "outputs" / "engine"
    _run_engine(
        engine_dir=engine_dir,
        fixtures_dir=fixtures_dir,
        configs_dir=configs_dir,
        engine_out_dir=shared_engine_out,
        stage_dir=work_dir / "engine_stage",
        work_dir=work_dir,
        bundle_root=BUNDLE_ROOT,
    )
    print("[engine] All 10 synthetic scenario transformations exited 0 (--validateOutput).")

    shared_gt_dir = work_dir / "shared_outputs"
    subprocess.run(
        [
            str(vpy_012),
            str(scripts_dir / "verify_ground_truth_and_value_free.py"),
            "--phase",
            "ground-truth",
            "--fixtures-dir",
            str(fixtures_dir),
            "--configs-dir",
            str(configs_dir),
            "--output-dir",
            str(shared_gt_dir),
        ],
        check=True,
    )
    shared_gt = shared_gt_dir / "GROUND_TRUTH.json"

    comp_011, harness_011 = _run_version_eval(
        version="0.1.1",
        vpy=vpy_011,
        scripts_dir=scripts_dir,
        fixtures_dir=fixtures_dir,
        configs_dir=configs_dir,
        shared_engine_out=shared_engine_out,
        shared_gt=shared_gt,
        ver_out_dir=work_dir / "eval_0_1_1",
    )
    comp_012, harness_012 = _run_version_eval(
        version="0.1.2",
        vpy=vpy_012,
        scripts_dir=scripts_dir,
        fixtures_dir=fixtures_dir,
        configs_dir=configs_dir,
        shared_engine_out=shared_engine_out,
        shared_gt=shared_gt,
        ver_out_dir=work_dir / "eval_0_1_2",
    )

    harness_summary: dict[str, Any] = {
        "schema_version": "1.0",
        "v0_1_1": {
            "deid_audit_version": harness_011["deid_audit_version"],
            "requires_dist": harness_011["requires_dist"],
            "third_party_modules_loaded": harness_011["third_party_modules_loaded"],
            "negative_control": harness_011["negative_control"],
            "egress_attempts_during_deid_audit_runs": harness_011["egress_attempts_during_deid_audit_runs"],
            "cases_executed": harness_011["cases_executed"],
            "all_byte_parity_ok": harness_011["all_byte_parity_ok"],
        },
        "v0_1_2": {
            "deid_audit_version": harness_012["deid_audit_version"],
            "requires_dist": harness_012["requires_dist"],
            "third_party_modules_loaded": harness_012["third_party_modules_loaded"],
            "negative_control": harness_012["negative_control"],
            "egress_attempts_during_deid_audit_runs": harness_012["egress_attempts_during_deid_audit_runs"],
            "cases_executed": harness_012["cases_executed"],
            "all_byte_parity_ok": harness_012["all_byte_parity_ok"],
        },
    }
    (work_dir / "offline_harness_summary.json").write_text(
        json.dumps(harness_summary, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    if args.results_out is not None:
        rout = args.results_out.resolve()
        rout.mkdir(parents=True, exist_ok=True)
        shutil.copy2(shared_gt, rout / "GROUND_TRUTH.json")
        shutil.copy2(work_dir / "eval_0_1_1" / "outputs" / "evaluation_comparison.json", rout / "comparison_v0_1_1.json")
        shutil.copy2(work_dir / "eval_0_1_2" / "outputs" / "evaluation_comparison.json", rout / "comparison_v0_1_2.json")
        shutil.copy2(work_dir / "offline_harness_summary.json", rout / "offline_harness_summary.json")

    t011 = comp_011["totals"]
    t012 = comp_012["totals"]
    print("\n=== Reproducibility Summary ===")
    print(
        f"v0.1.1: TP={t011['tp']} FP={t011['fp']} FN={t011['fn']} "
        f"boundary={t011['boundary_cases']}/5 value_leaks={t011['value_leaks']} "
        f"offline={harness_011['cases_executed']}/28 parity={harness_011['all_byte_parity_ok']}"
    )
    print(
        f"v0.1.2: TP={t012['tp']} FP={t012['fp']} FN={t012['fn']} "
        f"boundary={t012['boundary_cases']}/5 value_leaks={t012['value_leaks']} "
        f"offline={harness_012['cases_executed']}/28 parity={harness_012['all_byte_parity_ok']}"
    )

    assert t011 == {"tp": 51, "fp": 1, "fn": 4, "boundary_cases": 5, "value_leaks": 0}, t011
    assert t012 == {"tp": 55, "fp": 0, "fn": 0, "boundary_cases": 5, "value_leaks": 0}, t012
    assert harness_011["cases_executed"] == 28 and harness_011["all_byte_parity_ok"] is True
    assert harness_012["cases_executed"] == 28 and harness_012["all_byte_parity_ok"] is True
    assert harness_011["egress_attempts_during_deid_audit_runs"] == []
    assert harness_012["egress_attempts_during_deid_audit_runs"] == []
    print("REPRODUCTION_VERIFIED: PASS")


if __name__ == "__main__":
    main()
