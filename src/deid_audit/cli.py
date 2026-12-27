"""Hardened value-free CLI entrypoint for deid-audit."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from deid_audit.api import (
    AuditOutcome,
    CheckConfig,
    DiffConfig,
    run_check_outcome,
    run_demo_outcome,
    run_diff_outcome,
)
from deid_audit.exporters import TOOL_NAME, TOOL_VERSION, export_json, export_markdown, export_sarif
from deid_audit.integrity import CorrespondenceMode, RefPolicy, TemporalPolicy
from deid_audit.io_guard import validate_standalone_output_path
from deid_audit.limits import ResourceLimits
from deid_audit.policy import (
    BUILTIN_PROFILE_NAMES,
    CUSTOM_PROFILE_ID,
    CUSTOM_PROFILE_VERSION,
    CUSTOM_RULE_SOURCE,
    SUPPORTED_FHIR_VERSION,
    load_builtin_profile,
    load_profile,
)
from deid_audit.sanitizer import (
    ASSURANCE_DISCLAIMER,
    AuditError,
    AuditException,
    ErrorCode,
    get_error_template,
)
from deid_audit.verdict import CoverageReason, ExitCode

_SHIFT_BOUNDS_RE = re.compile(r"^(-?\d+):(-?\d+)$")
_YEAR_RE = re.compile(r"^\d{4}$")
_COVERAGE_REASON_MAP: dict[str, CoverageReason] = {r.value: r for r in CoverageReason}


class _CliArgumentError(Exception):
    """Internal sentinel raised by _SafeArgumentParser without echoing raw user values."""


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that never echoes untrusted argument values on error."""

    def error(self, message: str) -> NoReturn:  # noqa: ARG002
        raise _CliArgumentError()


def _emit_cli_error(error_code: ErrorCode = ErrorCode.ERR_CLI_ARGUMENT) -> int:
    payload = json.dumps(
        {
            "assurance_disclaimer": ASSURANCE_DISCLAIMER,
            "error_code": error_code.value,
            "exit_code": int(ExitCode.ERROR),
            "message": get_error_template(error_code),
            "verdict": "ERROR",
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    sys.stderr.write(payload + "\n")
    return int(ExitCode.ERROR)


def _parse_shift_bounds(raw: str | None) -> tuple[int, int] | None:
    if raw is None:
        return None
    m = _SHIFT_BOUNDS_RE.fullmatch(raw.strip())
    if m is None:
        raise _CliArgumentError()
    low, high = int(m.group(1)), int(m.group(2))
    if low > high:
        raise _CliArgumentError()
    return (low, high)


def _parse_reference_year(raw: str | None) -> int | None:
    if raw is None:
        return None
    if not _YEAR_RE.fullmatch(raw.strip()):
        raise _CliArgumentError()
    year = int(raw.strip())
    if year < 1900 or year > 2200:
        raise _CliArgumentError()
    return year


def _parse_allow_unsupported(raw_list: Sequence[str] | None) -> tuple[CoverageReason, ...]:
    if not raw_list:
        return ()
    out: list[CoverageReason] = []
    for item in raw_list:
        key = item.strip()
        if key not in _COVERAGE_REASON_MAP:
            raise _CliArgumentError()
        out.append(_COVERAGE_REASON_MAP[key])
    return tuple(out)


def _render_outcome(outcome: AuditOutcome, fmt: str, limits: ResourceLimits) -> str:
    if fmt == "json":
        return export_json(outcome.report, limits, metadata=outcome.metadata)
    if fmt == "sarif":
        return export_sarif(outcome.report, limits, metadata=outcome.metadata)
    if fmt == "md":
        return export_markdown(outcome.report, limits, metadata=outcome.metadata)
    raise _CliArgumentError()


_OUTPUT_PATH_ERROR_CODES: frozenset[ErrorCode] = frozenset(
    {
        ErrorCode.ERR_IO_PATH_OVERLAP,
        ErrorCode.ERR_JUNCTION_REJECTED,
        ErrorCode.ERR_SYMLINK_REJECTED,
        ErrorCode.ERR_REPARSE_POINT_REJECTED,
        ErrorCode.ERR_INVALID_PATH,
        ErrorCode.ERR_NON_REGULAR_FILE,
        ErrorCode.ERR_HARD_LINK_REJECTED,
    }
)


def _write_output(rendered: str, out_path: Path | None) -> int:
    if out_path is None:
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")
        return 0
    target = validate_standalone_output_path(out_path)
    with target.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)
        if not rendered.endswith("\n"):
            fh.write("\n")
    return 0


def _emit_outcome_with_out_guard(
    outcome: AuditOutcome,
    fmt: str,
    limits: ResourceLimits,
    out_path: Path | None,
) -> int:
    rendered = _render_outcome(outcome, fmt, limits)
    if out_path is None:
        _write_output(rendered, None)
        return int(outcome.report.exit_code)
    has_out_err = any(e.error_code in _OUTPUT_PATH_ERROR_CODES for e in outcome.report.errors)
    if has_out_err:
        sys.stderr.write(rendered + ("" if rendered.endswith("\n") else "\n"))
        return int(outcome.report.exit_code)
    try:
        _write_output(rendered, out_path)
    except AuditException as exc:
        return _emit_cli_error(exc.error.error_code)
    return int(outcome.report.exit_code)


def _build_parser() -> _SafeArgumentParser:
    parser = _SafeArgumentParser(
        prog="deid-audit",
        description=(
            "Offline-first FHIR R4 privacy regression testing and policy verification CLI. "
            "Does not certify regulatory compliance or guarantee complete anonymization."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"{TOOL_NAME} {TOOL_VERSION}",
        help="Print tool version and exit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = sub.add_parser("check", help="Run standalone policy and integrity audit.")
    p_check.add_argument("output_path", help="FHIR JSON/NDJSON file or directory to check.")
    p_check.add_argument("--profile", default=BUILTIN_PROFILE_NAMES[0])
    p_check.add_argument("--format", dest="fmt", choices=("json", "sarif", "md"), default="json")
    p_check.add_argument("--out", default=None)
    p_check.add_argument(
        "--ref-policy",
        choices=("strict_internal", "allow_policy_stripped", "off"),
        default="strict_internal",
    )
    p_check.add_argument(
        "--temporal-policy",
        choices=("none", "truncate_year", "redact", "uniform_shift"),
        default="none",
    )
    p_check.add_argument("--reference-year", default=None)
    p_check.add_argument("--allow-unsupported", nargs="*", default=None)
    p_check.add_argument("--emit-paths", choices=("opaque", "relative"), default="opaque")

    # diff
    p_diff = sub.add_parser("diff", help="Run paired raw-vs-transformed differential audit.")
    p_diff.add_argument("--source", required=True, help="Synthetic source FHIR file or directory.")
    p_diff.add_argument("--output", required=True, help="Transformed FHIR file or directory.")
    p_diff.add_argument("--manifest", default=None, help="Explicit correspondence manifest JSON.")
    p_diff.add_argument(
        "--correspondence-mode",
        choices=("manifest", "identical-ids"),
        default=None,
    )
    p_diff.add_argument("--profile", default=BUILTIN_PROFILE_NAMES[0])
    p_diff.add_argument(
        "--ref-policy",
        choices=("strict_internal", "allow_policy_stripped", "off"),
        default="strict_internal",
    )
    p_diff.add_argument(
        "--temporal-policy",
        choices=("none", "uniform_shift", "truncate_year", "redact"),
        default="none",
    )
    p_diff.add_argument("--shift-bounds", default=None, help="Allowed day-shift range MIN:MAX.")
    p_diff.add_argument("--reference-year", default=None)
    p_diff.add_argument("--format", dest="fmt", choices=("json", "sarif", "md"), default="json")
    p_diff.add_argument("--out", default=None)
    p_diff.add_argument("--allow-unsupported", nargs="*", default=None)
    p_diff.add_argument("--emit-paths", choices=("opaque", "relative"), default="opaque")

    # demo
    p_demo = sub.add_parser("demo", help="Run offline bundled synthetic demo.")
    p_demo.add_argument("--format", dest="fmt", choices=("md", "json", "sarif"), default="md")
    p_demo.add_argument("--out", default=None)

    # explain
    p_exp = sub.add_parser("explain", help="Display built-in profiles and 8-field rule provenance.")
    p_exp.add_argument("rule_id", nargs="?", default=None)
    p_exp.add_argument("--list-profiles", action="store_true")
    p_exp.add_argument("--list-rules", action="store_true")
    p_exp.add_argument("--profile", default=BUILTIN_PROFILE_NAMES[0])

    # version
    sub.add_parser("version", help="Print tool, FHIR, and bundled profile versions.")
    return parser


def _handle_explain(args: argparse.Namespace, limits: ResourceLimits) -> int:
    if args.list_profiles:
        profiles = []
        for name in BUILTIN_PROFILE_NAMES:
            p = load_builtin_profile(name)
            profiles.append(
                {
                    "assurance_notice": p.assurance_notice,
                    "fhir_version": p.fhir_version,
                    "profile_id": p.profile_id,
                    "profile_version": p.profile_version,
                    "rule_count": len(p.rules),
                }
            )
        sys.stdout.write(json.dumps({"profiles": profiles}, sort_keys=True, indent=2) + "\n")
        return int(ExitCode.PASS)

    try:
        profile = load_profile(args.profile, limits)
    except AuditException as exc:
        return _emit_cli_error(exc.error.error_code)

    trusted = profile.is_trusted_builtin()
    if args.rule_id is not None:
        target_slug = str(args.rule_id).strip()
        for rule in profile.rules:
            if rule.rule_id.value == target_slug:
                sys.stdout.write(
                    json.dumps(
                        rule.to_provenance_dict(is_builtin=trusted),
                        sort_keys=True,
                        indent=2,
                    )
                    + "\n"
                )
                return int(ExitCode.PASS)
        return _emit_cli_error(ErrorCode.ERR_CLI_ARGUMENT)

    rules_list = [
        {
            "rule_id": r.rule_id.value,
            "rule_kind": r.rule_kind,
            "source": r.source if trusted else CUSTOM_RULE_SOURCE,
            "verification_status": r.verification_status,
        }
        for r in profile.rules
    ]
    sys.stdout.write(
        json.dumps(
            {
                "assurance_notice": profile.assurance_notice if trusted else ASSURANCE_DISCLAIMER,
                "profile_id": profile.profile_id if trusted else CUSTOM_PROFILE_ID,
                "profile_version": profile.profile_version if trusted else CUSTOM_PROFILE_VERSION,
                "rules": rules_list,
            },
            sort_keys=True,
            indent=2,
        )
        + "\n"
    )
    return int(ExitCode.PASS)


def _handle_version() -> int:
    profile_versions = {}
    for name in BUILTIN_PROFILE_NAMES:
        p = load_builtin_profile(name)
        profile_versions[p.profile_id] = p.profile_version
    payload = {
        "assurance_disclaimer": ASSURANCE_DISCLAIMER,
        "profiles": profile_versions,
        "supported_fhir_version": SUPPORTED_FHIR_VERSION,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    return int(ExitCode.PASS)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning strict exit codes PASS=0, FAIL=1, INCONCLUSIVE=2, ERROR=3."""
    limits = ResourceLimits()
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _CliArgumentError:
        return _emit_cli_error(ErrorCode.ERR_CLI_ARGUMENT)
    except SystemExit as exc:
        # Allow normal --help (code 0); map any non-zero argparse exit to ERROR=3.
        code = exc.code if isinstance(exc.code, int) else 3
        return int(ExitCode.PASS) if code == 0 else _emit_cli_error(ErrorCode.ERR_CLI_ARGUMENT)

    try:
        cmd = args.command
        if cmd == "version":
            return _handle_version()

        if cmd == "explain":
            return _handle_explain(args, limits)

        if cmd == "demo":
            out_path = Path(args.out) if args.out is not None else None
            if out_path is not None:
                try:
                    validate_standalone_output_path(out_path)
                except AuditException as exc:
                    return _emit_cli_error(exc.error.error_code)
            outcome = run_demo_outcome(limits, report_output_path=out_path)
            return _emit_outcome_with_out_guard(outcome, args.fmt, limits, out_path)

        if cmd == "check":
            ref_year = _parse_reference_year(args.reference_year)
            allow_unsup = _parse_allow_unsupported(args.allow_unsupported)
            out_path = Path(args.out) if args.out is not None else None
            if out_path is not None:
                try:
                    validate_standalone_output_path(out_path)
                except AuditException as exc:
                    return _emit_cli_error(exc.error.error_code)
            ref_policy: RefPolicy = args.ref_policy
            temp_policy: TemporalPolicy = args.temporal_policy
            cfg = CheckConfig(
                output_path=Path(args.output_path),
                profile=args.profile,
                ref_policy=ref_policy,
                temporal_policy=temp_policy,
                reference_year=ref_year,
                allow_unsupported=allow_unsup,
                emit_paths=args.emit_paths,
                report_output_path=out_path,
                limits=limits,
            )
            outcome = run_check_outcome(cfg)
            return _emit_outcome_with_out_guard(outcome, args.fmt, limits, out_path)

        if cmd == "diff":
            ref_year = _parse_reference_year(args.reference_year)
            allow_unsup = _parse_allow_unsupported(args.allow_unsupported)
            shift_bounds = _parse_shift_bounds(args.shift_bounds)
            out_path = Path(args.out) if args.out is not None else None
            if out_path is not None:
                try:
                    validate_standalone_output_path(out_path)
                except AuditException as exc:
                    return _emit_cli_error(exc.error.error_code)
            man_path = Path(args.manifest) if args.manifest is not None else None
            corr_mode: CorrespondenceMode | None = args.correspondence_mode
            ref_policy_d: RefPolicy = args.ref_policy
            temp_policy_d: TemporalPolicy = args.temporal_policy
            d_cfg = DiffConfig(
                source_path=Path(args.source),
                output_path=Path(args.output),
                profile=args.profile,
                manifest_path=man_path,
                correspondence_mode=corr_mode,
                ref_policy=ref_policy_d,
                temporal_policy=temp_policy_d,
                shift_bounds=shift_bounds,
                reference_year=ref_year,
                allow_unsupported=allow_unsup,
                emit_paths=args.emit_paths,
                report_output_path=out_path,
                limits=limits,
            )
            outcome = run_diff_outcome(d_cfg)
            return _emit_outcome_with_out_guard(outcome, args.fmt, limits, out_path)

        return _emit_cli_error(ErrorCode.ERR_CLI_ARGUMENT)
    except _CliArgumentError:
        return _emit_cli_error(ErrorCode.ERR_CLI_ARGUMENT)
    except AuditException as exc:
        return _emit_cli_error(exc.error.error_code)
    except Exception:
        return _emit_cli_error(AuditError(ErrorCode.ERR_INTERNAL).error_code)


if __name__ == "__main__":
    raise SystemExit(main())
