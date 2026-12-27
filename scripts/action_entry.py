"""Entry point for the composite GitHub Action in action.yml.

    python -I scripts/action_entry.py install   # validate package-spec, then install
    python -I scripts/action_entry.py run       # run the audit and set step outputs

Inputs arrive only through environment variables, commands never pass through a shell,
and `-I` keeps modules planted in the audited checkout off sys.path.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

EXIT_ERROR = 3
_VERDICTS = {0: "PASS", 1: "FAIL", 2: "INCONCLUSIVE", 3: "ERROR"}
_VERSION_RE = re.compile(r"(?:deid-audit==)?([0-9]+\.[0-9]+\.[0-9]+)")
_WHEEL_NAME_RE = re.compile(r"deid_audit-[0-9]+\.[0-9]+\.[0-9]+-py3-none-any\.whl")
_PIP = (sys.executable, "-I", "-m", "pip")
_PIP_INSTALL_FLAGS = ("--no-deps", "--no-cache-dir", "--disable-pip-version-check")


class ActionInputError(ValueError):
    """An action input is missing or not allowed. Messages never echo the value."""


def build_install_commands(package_spec: str, action_root: Path) -> list[list[str]]:
    """Return pip commands for one of three trusted sources; reject anything else.

    An empty spec installs the action's own checkout. Otherwise the spec must be a local
    deid_audit wheel, or an exact version, which is resolved only as a wheel from PyPI.
    """
    if not package_spec:
        return [
            [
                *_PIP,
                "install",
                *_PIP_INSTALL_FLAGS,
                "--require-hashes",
                "-r",
                str(action_root / "requirements-build.lock"),
            ],
            [*_PIP, "install", *_PIP_INSTALL_FLAGS, "--no-build-isolation", str(action_root)],
        ]
    if version := _VERSION_RE.fullmatch(package_spec):
        return [
            [
                *_PIP,
                "--isolated",
                "install",
                *_PIP_INSTALL_FLAGS,
                "--only-binary=:all:",
                "--index-url=https://pypi.org/simple",
                f"deid-audit=={version.group(1)}",
            ]
        ]
    wheel = Path(package_spec)
    if _WHEEL_NAME_RE.fullmatch(wheel.name) and wheel.is_file():
        # An absolute path can never be parsed by pip as an option or a requirement.
        return [[*_PIP, "install", *_PIP_INSTALL_FLAGS, "--no-index", os.path.abspath(wheel)]]
    raise ActionInputError(
        "package-spec must be empty, an exact version (X.Y.Z or deid-audit==X.Y.Z), or an "
        "existing local deid_audit-X.Y.Z-py3-none-any.whl file"
    )


def build_audit_command(env: Mapping[str, str]) -> list[str]:
    """Translate INPUT_* variables into a deid-audit command line."""

    def value(name: str) -> str:
        raw = env.get(f"INPUT_{name}", "")
        if raw.startswith("-"):
            raise ActionInputError(f"{name.lower().replace('_', '-')} must not start with '-'")
        return raw

    mode = value("MODE")
    report = ["--format", value("FORMAT"), "--out", value("REPORT_PATH")]
    if mode == "demo":
        return ["deid-audit", "demo", *report]

    output_path = value("OUTPUT_PATH")
    source_path = value("SOURCE_PATH")
    if mode == "check":
        if not output_path:
            raise ActionInputError("output-path is required for mode=check")
        command = ["deid-audit", "check", output_path]
    elif mode == "diff":
        if not source_path or not output_path:
            raise ActionInputError("source-path and output-path are required for mode=diff")
        command = ["deid-audit", "diff", "--source", source_path, "--output", output_path]
        if value("MANIFEST_PATH"):
            command += ["--manifest", value("MANIFEST_PATH")]
    else:
        raise ActionInputError("mode must be check, diff, or demo")

    command += ["--profile", value("PROFILE"), "--ref-policy", value("REF_POLICY")]
    command += ["--temporal-policy", value("TEMPORAL_POLICY"), *report]
    if value("REFERENCE_YEAR"):
        command += ["--reference-year", value("REFERENCE_YEAR")]
    return command


def is_sarif_ready(report_path: Path, exit_code: int) -> bool:
    """Return True only for a valid deid-audit SARIF file written by a completed audit.

    ERROR runs are excluded: uploading their empty result set could close open alerts.
    """
    if exit_code not in (0, 1, 2):
        return False
    try:
        doc = json.loads(report_path.read_text(encoding="utf-8"))
        (run,) = doc["runs"]
        (invocation,) = run["invocations"]
        return bool(
            doc["version"] == "2.1.0"
            and run["tool"]["driver"]["name"] == "deid-audit"
            and invocation["executionSuccessful"] is True
            and invocation["exitCode"] == exit_code
        )
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _install(env: Mapping[str, str]) -> int:
    for command in build_install_commands(env.get("PACKAGE_SPEC", ""), Path(env["ACTION_ROOT"])):
        if subprocess.run(command, check=False).returncode != 0:  # noqa: S603
            return EXIT_ERROR
    return 0


def _run(env: Mapping[str, str]) -> int:
    exit_code = EXIT_ERROR
    sarif_ready = False
    try:
        command = build_audit_command(env)
    except ActionInputError as exc:
        print(f"::error::{exc}", file=sys.stderr)
    else:
        returncode = subprocess.run(command, check=False).returncode  # noqa: S603
        exit_code = returncode if returncode in _VERDICTS else EXIT_ERROR
        if env["INPUT_FORMAT"] == "sarif":
            sarif_ready = is_sarif_ready(Path(env["INPUT_REPORT_PATH"]), exit_code)

    verdict = _VERDICTS[exit_code]
    if github_output := env.get("GITHUB_OUTPUT"):
        with open(github_output, "a", encoding="utf-8") as handle:
            handle.write(f"verdict={verdict}\n")
            handle.write(f"exit-code={exit_code}\n")
            handle.write(f"sarif-ready={str(sarif_ready).lower()}\n")
    print(f"deid-audit verdict={verdict} exit_code={exit_code}", file=sys.stderr)
    return exit_code


def main(argv: list[str]) -> int:
    if argv == ["install"]:
        try:
            return _install(os.environ)
        except ActionInputError as exc:
            print(f"::error::{exc}", file=sys.stderr)
            return EXIT_ERROR
    if argv == ["run"]:
        return _run(os.environ)
    print("usage: action_entry.py install|run", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
