"""Dedicated execution-time zero-egress verification harness for deid-audit.

Separates installation/build-time network access from execution-time network access:
1. Installs a Python audit hook (PEP 578) AND monkeypatches socket/DNS/HTTP/subprocess
   APIs so any outbound network or DNS attempt fails hard and is recorded.
2. Runs an explicit negative control confirming socket.create_connection() and
   urllib.request.urlopen() are actively trapped by the harness.
3. Executes deid-audit across all evaluation cases and `demo`, verifies zero
   egress attempts, zero third-party runtime modules, and byte-identical JSON/SARIF
   output compared with normal CLI execution.
"""

from __future__ import annotations

import argparse
import http.client
import importlib.metadata
import json
import os
import socket
import subprocess
import sys
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any

BUNDLE_ROOT = Path(__file__).resolve().parents[1]

_TRAPPED_EVENTS: list[dict[str, str]] = []
_HOOK_INSTALLED = False

_BLOCKED_AUDIT_PREFIXES = (
    "socket.connect",
    "socket.getaddrinfo",
    "socket.getnameinfo",
    "socket.gethostbyname",
    "urllib.Request",
    "http.client.connect",
    "subprocess.Popen",
    "os.system",
)


def _record_and_raise(source: str, detail: str) -> None:
    _TRAPPED_EVENTS.append({"source": source, "detail": detail})
    raise RuntimeError(f"ZERO_EGRESS_HARNESS_BLOCKED:{source}")


def install_zero_egress_traps() -> None:
    global _HOOK_INSTALLED
    if not _HOOK_INSTALLED:

        def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
            if event in _BLOCKED_AUDIT_PREFIXES or event.startswith("socket.connect"):
                _record_and_raise(f"audit:{event}", repr(args)[:120])

        sys.addaudithook(_audit_hook)
        _HOOK_INSTALLED = True

    def _blocked_connect(self: Any, *args: Any, **kwargs: Any) -> Any:
        _record_and_raise("socket.socket.connect", "blocked")

    def _blocked_connect_ex(self: Any, *args: Any, **kwargs: Any) -> Any:
        _record_and_raise("socket.socket.connect_ex", "blocked")

    def _blocked_create_conn(*args: Any, **kwargs: Any) -> Any:
        _record_and_raise("socket.create_connection", "blocked")

    def _blocked_getaddrinfo(*args: Any, **kwargs: Any) -> Any:
        _record_and_raise("socket.getaddrinfo", "blocked")

    def _blocked_gethostbyname(*args: Any, **kwargs: Any) -> Any:
        _record_and_raise("socket.gethostbyname", "blocked")

    def _blocked_urlopen(*args: Any, **kwargs: Any) -> Any:
        _record_and_raise("urllib.request.urlopen", "blocked")

    def _blocked_http_connect(self: Any, *args: Any, **kwargs: Any) -> Any:
        _record_and_raise("http.client.HTTPConnection.connect", "blocked")

    def _blocked_popen(*args: Any, **kwargs: Any) -> Any:
        _record_and_raise("subprocess.Popen", "blocked")

    socket.socket.connect = _blocked_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _blocked_connect_ex  # type: ignore[method-assign]
    socket.create_connection = _blocked_create_conn
    socket.getaddrinfo = _blocked_getaddrinfo
    socket.gethostbyname = _blocked_gethostbyname
    urllib.request.urlopen = _blocked_urlopen
    http.client.HTTPConnection.connect = _blocked_http_connect  # type: ignore[method-assign]
    http.client.HTTPSConnection.connect = _blocked_http_connect  # type: ignore[method-assign]
    subprocess.Popen = _blocked_popen  # type: ignore[assignment,misc]

    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        os.environ[key] = "http://127.0.0.1:9"
    os.environ["NO_PROXY"] = ""


def verify_negative_control_trap() -> dict[str, Any]:
    """Prove the trap actively catches and fails hard on outbound network attempts."""
    _TRAPPED_EVENTS.clear()
    sock_caught = False
    url_caught = False
    try:
        socket.create_connection(("example.invalid", 443), timeout=1)
    except RuntimeError as exc:
        sock_caught = "ZERO_EGRESS_HARNESS_BLOCKED" in str(exc)
    try:
        urllib.request.urlopen("https://example.invalid/test", timeout=1)
    except RuntimeError as exc:
        url_caught = "ZERO_EGRESS_HARNESS_BLOCKED" in str(exc)
    trapped = list(_TRAPPED_EVENTS)
    _TRAPPED_EVENTS.clear()
    if not (sock_caught and url_caught and trapped):
        raise SystemExit(
            "Negative control failed: zero-egress harness did not trap outbound calls."
        )
    return {
        "socket_create_connection_blocked": sock_caught,
        "urllib_urlopen_blocked": url_caught,
        "captured_events": trapped,
    }


def case_cli_args(
    *, fixtures_dir: Path, configs_dir: Path, engine_out_dir: Path
) -> list[dict[str, Any]]:
    shift_prof = str(configs_dir / "deid_audit_date_shift_profile.toml")
    return [
        {
            "case_id": "A_check",
            "args": [
                "check",
                str(engine_out_dir / "scenario_a" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "A_diff",
            "args": [
                "diff",
                "--source",
                str(fixtures_dir / "scenario_a_source.json"),
                "--output",
                str(engine_out_dir / "scenario_a" / "bundle.json"),
                "--manifest",
                str(configs_dir / "manifest_scenario_a.json"),
                "--correspondence-mode",
                "manifest",
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "B1_check",
            "args": [
                "check",
                str(engine_out_dir / "scenario_b1" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "B1_diff",
            "args": [
                "diff",
                "--source",
                str(fixtures_dir / "scenario_b1_source.json"),
                "--output",
                str(engine_out_dir / "scenario_b1" / "bundle.json"),
                "--manifest",
                str(configs_dir / "manifest_scenario_b1.json"),
                "--correspondence-mode",
                "manifest",
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "B2_diff_drift",
            "args": [
                "diff",
                "--source",
                str(fixtures_dir / "scenario_b2_source_ndjson"),
                "--output",
                str(engine_out_dir / "scenario_b2"),
                "--manifest",
                str(configs_dir / "manifest_scenario_b2.json"),
                "--correspondence-mode",
                "manifest",
                "--profile",
                shift_prof,
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "uniform_shift",
                "--shift-bounds=-50:50",
            ],
        },
        {
            "case_id": "C1_check_clean",
            "args": [
                "check",
                str(engine_out_dir / "scenario_c1" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "C1_diff_clean",
            "args": [
                "diff",
                "--source",
                str(fixtures_dir / "scenario_c1_source.json"),
                "--output",
                str(engine_out_dir / "scenario_c1" / "bundle.json"),
                "--manifest",
                str(configs_dir / "manifest_scenario_c1.json"),
                "--correspondence-mode",
                "manifest",
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "C2_diff_uniform_clean",
            "args": [
                "diff",
                "--source",
                str(fixtures_dir / "scenario_c2_source_ndjson"),
                "--output",
                str(engine_out_dir / "scenario_c2"),
                "--manifest",
                str(configs_dir / "manifest_scenario_c2.json"),
                "--correspondence-mode",
                "manifest",
                "--profile",
                shift_prof,
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "uniform_shift",
                "--shift-bounds=-50:50",
            ],
        },
        {
            "case_id": "D1_boundary_freetext",
            "args": [
                "check",
                str(engine_out_dir / "scenario_d1" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "D2_boundary_out_of_scope_type",
            "args": [
                "check",
                str(engine_out_dir / "scenario_d2" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "D3_boundary_pdf_attachment",
            "args": [
                "check",
                str(engine_out_dir / "scenario_d3" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "D4_boundary_missing_ref_year",
            "args": [
                "check",
                str(engine_out_dir / "scenario_d4" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
        {
            "case_id": "D5_boundary_custom_ext",
            "args": [
                "check",
                str(engine_out_dir / "scenario_d5" / "bundle.json"),
                "--profile",
                "hipaa-safe-harbor-tech-subset-r4",
                "--reference-year",
                "2025",
                "--ref-policy",
                "strict_internal",
                "--temporal-policy",
                "truncate_year",
            ],
        },
    ]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-parity", action="store_true")
    parser.add_argument("--fixtures-dir", type=Path, default=BUNDLE_ROOT / "fixtures")
    parser.add_argument("--configs-dir", type=Path, default=BUNDLE_ROOT / "configs")
    parser.add_argument("--output-dir", type=Path, default=BUNDLE_ROOT)
    parser.add_argument("--report-out", type=Path, default=None)
    args = parser.parse_args()

    engine_out_dir = args.output_dir / "outputs" / "engine"
    audit_out_dir = args.output_dir / "outputs" / "deid_audit"
    harness_report_path = (
        args.report_out
        if args.report_out is not None
        else args.output_dir / "outputs" / "offline_harness_report.json"
    )

    install_zero_egress_traps()
    neg_ctrl = verify_negative_control_trap()

    import deid_audit
    from deid_audit.cli import main as cli_main

    dist = importlib.metadata.distribution("deid-audit")
    requires_dist = dist.requires or []
    stdlib_names = set(sys.stdlib_module_names)

    _TRAPPED_EVENTS.clear()
    case_results: list[dict[str, Any]] = []

    specs = [
        *case_cli_args(
            fixtures_dir=args.fixtures_dir,
            configs_dir=args.configs_dir,
            engine_out_dir=engine_out_dir,
        ),
        {"case_id": "demo", "args": ["demo"]},
    ]

    for spec in specs:
        cid = spec["case_id"]
        for fmt in ("json", "sarif"):
            out_buf = StringIO()
            err_buf = StringIO()
            argv = [*spec["args"], "--format", fmt]
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli_main(argv)
            rendered = out_buf.getvalue()
            err_text = err_buf.getvalue()
            parity_ok: bool | None = None
            if args.verify_parity and cid != "demo":
                disk_file = audit_out_dir / f"{cid}.{fmt}"
                parity_ok = disk_file.read_text(encoding="utf-8") == rendered
            case_results.append(
                {
                    "case_id": cid,
                    "format": fmt,
                    "exit_code": rc,
                    "stderr_empty": err_text == "",
                    "byte_parity_with_cli_output": parity_ok,
                }
            )

    loaded_non_stdlib = sorted(
        {
            name.split(".", 1)[0]
            for name in sys.modules
            if name
            and name.split(".", 1)[0] not in stdlib_names
            and name.split(".", 1)[0] != "deid_audit"
            and not name.startswith("_")
        }
    )

    report = {
        "deid_audit_version": dist.version,
        "deid_audit_file": str(Path(deid_audit.__file__).name),
        "requires_dist": requires_dist,
        "third_party_modules_loaded": loaded_non_stdlib,
        "negative_control": neg_ctrl,
        "egress_attempts_during_deid_audit_runs": list(_TRAPPED_EVENTS),
        "cases_executed": len(case_results),
        "all_byte_parity_ok": all(
            c["byte_parity_with_cli_output"] in (True, None) for c in case_results
        ),
        "results": case_results,
    }
    harness_report_path.parent.mkdir(parents=True, exist_ok=True)
    harness_report_path.write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        json.dumps(
            {
                k: report[k]
                for k in (
                    "deid_audit_version",
                    "requires_dist",
                    "third_party_modules_loaded",
                    "egress_attempts_during_deid_audit_runs",
                    "cases_executed",
                    "all_byte_parity_ok",
                )
            },
            indent=2,
        )
    )
    if _TRAPPED_EVENTS:
        raise SystemExit(1)
    if args.verify_parity and not report["all_byte_parity_ok"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
