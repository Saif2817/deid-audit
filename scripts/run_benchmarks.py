"""Reproducible offline performance and memory benchmark runner for deid-audit.

Generates 100% synthetic FHIR R4 datasets dynamically inside a temporary directory
deleted on exit (never committed to Git). Uses Python stdlib only and spawns a
fresh isolated worker process per measured run so tracemalloc peak heap and OS
PeakWorkingSetSize (RSS) are uncontaminated by dataset generation or prior runs.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import json
import multiprocessing
import os
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

from deid_audit.api import CheckConfig, DiffConfig, run_check_outcome, run_diff_outcome
from deid_audit.limits import ResourceLimits

if sys.platform == "win32":
    import winreg


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.wintypes.DWORD),
        ("dwMemoryLoad", ctypes.wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.wintypes.DWORD),
        ("PageFaultCount", ctypes.wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _get_os_peak_rss_bytes() -> int | None:
    if sys.platform != "win32":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.POINTER(_ProcessMemoryCounters),
        ctypes.wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
    pmc = _ProcessMemoryCounters()
    pmc.cb = ctypes.sizeof(pmc)
    proc = kernel32.GetCurrentProcess()
    if psapi.GetProcessMemoryInfo(proc, ctypes.byref(pmc), pmc.cb):
        return int(pmc.PeakWorkingSetSize)
    return None


def _get_hardware_metadata() -> dict[str, object]:
    ram_gb: float | None = None
    cpu_model = platform.processor() or "unknown"
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ms = _MemoryStatusEx()
        ms.dwLength = ctypes.sizeof(ms)
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            ram_gb = round(ms.ullTotalPhys / (1024**3), 2)
        try:
            key_path = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as handle:
                cpu_val, _ = winreg.QueryValueEx(handle, "ProcessorNameString")
                if isinstance(cpu_val, str) and cpu_val.strip():
                    cpu_model = cpu_val.strip()
        except OSError:
            pass
    return {
        "cpu_cores_logical": os.cpu_count(),
        "cpu_model": cpu_model,
        "os_platform": platform.platform(),
        "python_version": sys.version.split()[0],
        "ram_total_gb": ram_gb,
    }


def _make_clean_patient(idx: int) -> dict[str, object]:
    return {
        "resourceType": "Patient",
        "id": f"syn-pat-{idx:06d}",
        "gender": "female" if idx % 2 == 0 else "male",
        "birthDate": str(1950 + (idx % 50)),
        "address": [{"state": "MA", "postalCode": "021"}],
    }


def _make_clean_observation(
    obs_idx: int,
    pat_idx: int,
    note_text: str,
    *,
    extra_category: bool = False,
) -> dict[str, object]:
    obs: dict[str, object] = {
        "resourceType": "Observation",
        "id": f"syn-obs-{obs_idx:06d}",
        "status": "final",
        "code": {
            "coding": [
                {
                    "system": "http://loinc.org",
                    "code": "29463-7",
                    "display": "Body weight",
                }
            ]
        },
        "subject": {"reference": f"Patient/syn-pat-{pat_idx:06d}"},
        "effectiveDateTime": "2024",
        "note": [{"text": note_text}],
    }
    if extra_category:
        obs["category"] = [
            {
                "coding": [
                    {
                        "system": "http://terminology.hl7.org/CodeSystem/observation-category",
                        "code": "vital-signs",
                        "display": "Vital Signs",
                    }
                ]
            }
        ]
    return obs


def _generate_small_bundle_pair(base_dir: Path) -> tuple[Path, Path, int]:
    """Generate ~500 KB synthetic R4 Bundle pair for check and diff benchmarks."""
    small_dir = base_dir / "small"
    small_dir.mkdir(parents=True, exist_ok=True)
    src_entries: list[dict[str, object]] = []
    out_entries: list[dict[str, object]] = []
    note_pad = "Synthetic non-identifying vital sign measurement within expected bounds. " * 4

    for p in range(1, 26):
        src_entries.append(
            {
                "fullUrl": f"urn:uuid:00000001-0000-4000-8000-{p:012d}",
                "resource": {
                    "resourceType": "Patient",
                    "id": f"src-pat-{p:04d}",
                    "name": [{"family": f"Synthfam{p}", "given": ["Zephaniah"]}],
                    "birthDate": "1985-05-01",
                    "address": [{"state": "MA", "postalCode": "021"}],
                },
            }
        )
        out_entries.append(
            {
                "fullUrl": f"urn:uuid:00000002-0000-4000-8000-{p:012d}",
                "resource": _make_clean_patient(p),
            }
        )

    for i in range(1, 720):
        pat_idx = ((i - 1) % 25) + 1
        src_entries.append(
            {
                "fullUrl": f"urn:uuid:00000003-0000-4000-8000-{i:012d}",
                "resource": {
                    "resourceType": "Observation",
                    "id": f"src-obs-{i:06d}",
                    "status": "final",
                    "code": {
                        "coding": [
                            {
                                "system": "http://loinc.org",
                                "code": "29463-7",
                                "display": "Body weight",
                            }
                        ]
                    },
                    "subject": {"reference": f"Patient/src-pat-{pat_idx:04d}"},
                    "effectiveDateTime": "2024-03-10",
                    "note": [{"text": note_pad}],
                },
            }
        )
        out_entries.append(
            {
                "fullUrl": f"urn:uuid:00000004-0000-4000-8000-{i:012d}",
                "resource": _make_clean_observation(i, pat_idx, note_pad),
            }
        )

    src_path = small_dir / "small_source_bundle.json"
    out_path = small_dir / "small_output_bundle.json"
    src_path.write_text(
        json.dumps({"resourceType": "Bundle", "type": "collection", "entry": src_entries}),
        encoding="utf-8",
    )
    out_path.write_text(
        json.dumps({"resourceType": "Bundle", "type": "collection", "entry": out_entries}),
        encoding="utf-8",
    )
    return src_path, out_path, out_path.stat().st_size


def _generate_ndjson_dir(
    target_dir: Path,
    *,
    num_patients: int,
    num_observations: int,
    note_text: str,
    extra_category: bool = False,
) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    pat_file = target_dir / "Patient.ndjson"
    obs_file = target_dir / "Observation.ndjson"

    with pat_file.open("w", encoding="utf-8", newline="\n") as pf:
        for p in range(1, num_patients + 1):
            pf.write(json.dumps(_make_clean_patient(p), separators=(",", ":")) + "\n")

    with obs_file.open("w", encoding="utf-8", newline="\n") as of:
        for i in range(1, num_observations + 1):
            pat_idx = ((i - 1) % num_patients) + 1
            rec = _make_clean_observation(
                i, pat_idx, note_text, extra_category=extra_category
            )
            of.write(json.dumps(rec, separators=(",", ":")) + "\n")

    return pat_file.stat().st_size + obs_file.stat().st_size


def _generate_ndjson_pair(
    base_dir: Path, *, num_patients: int, num_observations: int, note_text: str
) -> int:
    """Generate a source/output NDJSON pair; every source patient carries canaries."""
    source_dir = base_dir / "source"
    source_dir.mkdir(parents=True)
    with (source_dir / "Patient.ndjson").open("w", encoding="utf-8", newline="\n") as pf:
        for p in range(1, num_patients + 1):
            patient = {
                "resourceType": "Patient",
                "id": f"src-pat-{p:06d}",
                "name": [{"family": f"Synthfam{p}", "given": ["Zephaniah"]}],
                "telecom": [{"system": "phone", "value": f"555{p:07d}"}],
                "birthDate": "1985-05-01",
                "address": [{"line": [f"{p} Example Street"], "postalCode": f"{10_000 + p}"}],
            }
            pf.write(json.dumps(patient, separators=(",", ":")) + "\n")
    with (source_dir / "Observation.ndjson").open("w", encoding="utf-8", newline="\n") as of:
        for i in range(1, num_observations + 1):
            obs = _make_clean_observation(i, ((i - 1) % num_patients) + 1, note_text)
            obs["id"] = f"src-obs-{i:06d}"
            obs["effectiveDateTime"] = f"2024-03-{1 + i % 28:02d}"
            of.write(json.dumps(obs, separators=(",", ":")) + "\n")
    return _generate_ndjson_dir(
        base_dir / "output",
        num_patients=num_patients,
        num_observations=num_observations,
        note_text=note_text,
    )


def _worker_run(task: dict[str, Any], queue: Any) -> None:
    mode = task["mode"]
    ref_policy = task["ref_policy"]
    use_tracemalloc = bool(task.get("use_tracemalloc", False))
    limits = ResourceLimits()
    if use_tracemalloc:
        tracemalloc.start()
    t0 = time.perf_counter()

    if mode == "check":
        outcome = run_check_outcome(
            CheckConfig(
                output_path=Path(task["output_path"]),
                ref_policy=ref_policy,
                reference_year=2025,
                limits=limits,
            )
        )
    elif mode == "diff":
        outcome = run_diff_outcome(
            DiffConfig(
                source_path=Path(task["source_path"]),
                output_path=Path(task["output_path"]),
                ref_policy=ref_policy,
                reference_year=2025,
                limits=limits,
            )
        )
    else:
        raise ValueError(f"Unknown mode: {mode}")

    elapsed = time.perf_counter() - t0
    peak_heap: int | None = None
    if use_tracemalloc:
        _cur_heap, peak_heap = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    peak_rss = _get_os_peak_rss_bytes()

    err_counts: dict[str, int] = {}
    for err in outcome.report.errors:
        code_val = err.error_code.value
        err_counts[code_val] = err_counts.get(code_val, 0) + 1

    queue.put(
        {
            "elapsed_s": elapsed,
            "error_code_counts": err_counts,
            "findings_count": len(outcome.report.findings),
            "peak_heap_bytes": peak_heap,
            "peak_rss_bytes": peak_rss,
            "resources_scanned": outcome.report.coverage.resources_scanned,
            "verdict": outcome.report.verdict.value,
        }
    )


def _run_isolated(label: str, task: dict[str, Any], repeats: int) -> dict[str, object]:
    ctx = multiprocessing.get_context("spawn")
    runs: list[dict[str, Any]] = []
    for run_idx in range(1, repeats + 1):
        queue = ctx.Queue()
        timed_task = {**task, "use_tracemalloc": False}
        proc = ctx.Process(target=_worker_run, args=(timed_task, queue))
        proc.start()
        result = queue.get(timeout=300)
        proc.join(timeout=30)
        if proc.exitcode != 0:
            raise RuntimeError(f"Benchmark worker exited with code {proc.exitcode}")
        runs.append(result)
        sys.stderr.write(
            f"[bench] {label} timed run {run_idx}/{repeats}: "
            f"{result['elapsed_s']:.3f}s verdict={result['verdict']}\n"
        )
        sys.stderr.flush()

    # Dedicated isolated worker with tracemalloc so traced heap does not inflate
    # un-instrumented wall-clock runtime or OS PeakWorkingSetSize.
    mem_queue = ctx.Queue()
    mem_task = {**task, "use_tracemalloc": True}
    mem_proc = ctx.Process(target=_worker_run, args=(mem_task, mem_queue))
    mem_proc.start()
    mem_result = mem_queue.get(timeout=300)
    mem_proc.join(timeout=30)
    if mem_proc.exitcode != 0:
        raise RuntimeError(f"Benchmark tracemalloc worker exited with code {mem_proc.exitcode}")
    peak_heap = mem_result["peak_heap_bytes"]
    sys.stderr.write(
        f"[bench] {label} tracemalloc peak={peak_heap / (1024**2):.2f} MiB\n"
    )
    sys.stderr.flush()

    elapsed_med = statistics.median(r["elapsed_s"] for r in runs)
    rss_vals = [r["peak_rss_bytes"] for r in runs if r["peak_rss_bytes"] is not None]
    rss_med = statistics.median(rss_vals) if rss_vals else None
    sample = runs[0]
    return {
        "elapsed_s_all": [round(r["elapsed_s"], 4) for r in runs],
        "elapsed_s_median": round(elapsed_med, 4),
        "error_code_counts": sample["error_code_counts"],
        "findings_count": sample["findings_count"],
        "peak_heap_mib": round(peak_heap / (1024**2), 2) if peak_heap is not None else None,
        "peak_rss_mib_median": round(rss_med / (1024**2), 2) if rss_med is not None else None,
        "repeats": repeats,
        "resources_scanned": sample["resources_scanned"],
        "verdict": sample["verdict"],
    }


ALL_TIERS = ("small", "medium", "diff", "large")


def run_all_benchmarks(
    *, large_repeats: int = 1, tiers: tuple[str, ...] = ALL_TIERS
) -> dict[str, object]:
    """Generate dynamic temp datasets, run the selected tiers, and return a summary."""
    hw = _get_hardware_metadata()
    results: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="deid_audit_bench_") as td:
        tmp = Path(td)

        # 1. Small (~500 KB Bundle)
        if "small" in tiers:
            small_src, small_out, small_bytes = _generate_small_bundle_pair(tmp)
            for mode in ("check", "diff"):
                tier_label = f"Small (~500 KB Bundle, {mode})"
                metrics = _run_isolated(
                    tier_label,
                    {
                        "mode": mode,
                        "output_path": str(small_out),
                        "ref_policy": "strict_internal",
                        "source_path": str(small_src),
                    },
                    repeats=3,
                )
                results.append(
                    {
                        "dataset_bytes": small_bytes,
                        "dataset_mib": round(small_bytes / (1024**2), 3),
                        "mode": mode,
                        "ref_policy": "strict_internal",
                        "tier": tier_label,
                        **metrics,
                    }
                )

        # 2. Medium (~10 MB NDJSON, 10,000 resources)
        if "medium" in tiers:
            med_dir = tmp / "medium_ndjson"
            med_note = "Synthetic clinical narrative filler for 1 KB NDJSON record size. " * 13
            med_bytes = _generate_ndjson_dir(
                med_dir,
                num_patients=500,
                num_observations=9_500,
                note_text=med_note,
            )
            for ref_pol in ("strict_internal", "off"):
                tier_label = f"Medium (~10 MB NDJSON, ref={ref_pol})"
                metrics = _run_isolated(
                    tier_label,
                    {
                        "mode": "check",
                        "output_path": str(med_dir),
                        "ref_policy": ref_pol,
                    },
                    repeats=3,
                )
                results.append(
                    {
                        "dataset_bytes": med_bytes,
                        "dataset_mib": round(med_bytes / (1024**2), 2),
                        "mode": "check",
                        "ref_policy": ref_pol,
                        "tier": tier_label,
                        **metrics,
                    }
                )

        # 3. Paired NDJSON diff at two sizes, because diff keeps both sides in memory
        if "diff" in tiers:
            diff_note = "Synthetic clinical narrative filler for 1 KB NDJSON record size. " * 13
            for num_patients, num_observations in ((125, 2_375), (500, 9_500)):
                pair_dir = tmp / f"diff_pair_{num_observations}"
                pair_bytes = _generate_ndjson_pair(
                    pair_dir,
                    num_patients=num_patients,
                    num_observations=num_observations,
                    note_text=diff_note,
                )
                tier_label = f"Paired NDJSON ({num_patients + num_observations} per side, diff)"
                metrics = _run_isolated(
                    tier_label,
                    {
                        "mode": "diff",
                        "output_path": str(pair_dir / "output"),
                        "ref_policy": "strict_internal",
                        "source_path": str(pair_dir / "source"),
                    },
                    repeats=3,
                )
                results.append(
                    {
                        "dataset_bytes": pair_bytes,
                        "dataset_mib": round(pair_bytes / (1024**2), 2),
                        "mode": "diff",
                        "ref_policy": "strict_internal",
                        "tier": tier_label,
                        **metrics,
                    }
                )

        # 4a. Large (~100 MB NDJSON, 100,000 resources, <= 2M total nodes -> within defaults)
        if "large" in tiers:
            large_dir = tmp / "large_ndjson"
            large_note = (
                "Synthetic clinical observation text padding for ~100 MB NDJSON benchmark. " * 12
            )
            large_bytes = _generate_ndjson_dir(
                large_dir,
                num_patients=1_000,
                num_observations=99_000,
                note_text=large_note,
                extra_category=False,
            )
            for ref_pol in ("strict_internal", "off"):
                tier_label = f"Large (~100 MB NDJSON 100k, ref={ref_pol})"
                metrics = _run_isolated(
                    tier_label,
                    {
                        "mode": "check",
                        "output_path": str(large_dir),
                        "ref_policy": ref_pol,
                    },
                    repeats=large_repeats,
                )
                results.append(
                    {
                        "dataset_bytes": large_bytes,
                        "dataset_mib": round(large_bytes / (1024**2), 2),
                        "mode": "check",
                        "ref_policy": ref_pol,
                        "tier": tier_label,
                        **metrics,
                    }
                )

            # 4b. Large Cap Probe (~100 MB NDJSON, 100,000 multi-category resources -> > 2M nodes)
            cap_dir = tmp / "large_cap_probe"
            cap_note = (
                "Synthetic multi-category observation padding for default "
                "ResourceLimits check. "
            ) * 10
            cap_bytes = _generate_ndjson_dir(
                cap_dir,
                num_patients=1_000,
                num_observations=99_000,
                note_text=cap_note,
                extra_category=True,
            )
            cap_label = "Large Cap Probe (~100 MB NDJSON >2M nodes)"
            cap_metrics = _run_isolated(
                cap_label,
                {
                    "mode": "check",
                    "output_path": str(cap_dir),
                    "ref_policy": "strict_internal",
                },
                repeats=1,
            )
            results.append(
                {
                    "dataset_bytes": cap_bytes,
                    "dataset_mib": round(cap_bytes / (1024**2), 2),
                    "mode": "check",
                    "ref_policy": "strict_internal",
                    "tier": cap_label,
                    **cap_metrics,
                }
            )

    # The scaling column is relative to the first selected tier (Small check by default).
    baseline_s = float(results[0]["elapsed_s_median"])  # type: ignore[arg-type]
    for row in results:
        elapsed = float(row["elapsed_s_median"])  # type: ignore[arg-type]
        ds_mib = float(row["dataset_mib"])  # type: ignore[arg-type]
        row["scaling_vs_first_tier"] = round(elapsed / baseline_s, 2) if baseline_s > 0 else None
        row["throughput_mib_per_s"] = round(ds_mib / elapsed, 2) if elapsed > 0 else None

    return {
        "hardware": hw,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run deid-audit local synthetic benchmarks.")
    parser.add_argument("--large-repeats", type=int, default=1)
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--tiers", nargs="+", choices=ALL_TIERS, default=list(ALL_TIERS))
    args = parser.parse_args()

    summary = run_all_benchmarks(large_repeats=args.large_repeats, tiers=tuple(args.tiers))
    text = json.dumps(summary, indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
