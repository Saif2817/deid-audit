"""Independent ground-truth verifier & value-free output auditor for public interop evaluation.

Methodological safeguard #1:
  `--phase ground-truth` inspects ONLY the synthetic source fixtures and raw
  external-engine-transformed FHIR JSON/NDJSON outputs using stdlib only (zero
  imports from `deid_audit`) BEFORE `deid-audit` is executed or evaluated.

Methodological safeguards #2-#3:
  `--phase evaluate` compares `deid-audit` outputs against `GROUND_TRUTH.json`,
  classifies rule-level and case-level TP/FP/FN, strictly separates out-of-scope
  boundaries (Scenario D) from within-scope false negatives, and scans every
  `deid-audit` JSON, SARIF, stdout, and stderr artifact for raw synthetic PHI tokens.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html.parser
import json
import os
import re
from pathlib import Path
from typing import Any

BUNDLE_ROOT = Path(__file__).resolve().parents[1]

RESTRICTED_ZIP3 = frozenset(
    {
        "036",
        "059",
        "063",
        "102",
        "203",
        "556",
        "692",
        "790",
        "821",
        "823",
        "830",
        "831",
        "878",
        "879",
        "884",
        "890",
        "893",
    }
)
ALLOWLISTED_EXTENSION_URLS = frozenset(
    {"http://hl7.org/fhir/StructureDefinition/data-absent-reason"}
)
ALLOWLISTED_CODING_PREFIXES = (
    "http://hl7.org/fhir/",
    "https://hl7.org/fhir/",
    "http://terminology.hl7.org/",
    "http://loinc.org",
    "https://loinc.org",
    "http://snomed.info/sct",
    "https://snomed.info/sct",
    "http://unitsofmeasure.org",
)
OUT_OF_SCOPE_RECOGNIZED_TYPES = frozenset({"Appointment", "DocumentReference"})
CLINICAL_DATE_FIELDS: dict[str, tuple[str, ...]] = {
    "Patient": ("birthDate", "deceasedDateTime", "deceasedDate"),
    "Encounter": ("period",),
    "Observation": ("effectiveDateTime", "effectiveInstant", "effectivePeriod", "issued"),
}
PERSON_NAME_TYPES = frozenset({"Patient", "RelatedPerson"})
CONTACT_TYPES = frozenset({"Patient", "RelatedPerson"})
ID_TYPES = frozenset({"Patient", "RelatedPerson", "Coverage", "Account"})
ALLOWED_TEXT_MIMES = frozenset(
    {
        "text/plain",
        "text/html",
        "text/xml",
        "application/xhtml+xml",
        "text/csv",
        "application/json",
    }
)

SSN_RE = re.compile(r"(?<!\d)(?:\d{3}-\d{2}-\d{4}|\d{3}\s\d{2}\s\d{4}|\d{3}-\d{6})(?!\d)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)"
)
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
YEAR_ONLY_RE = re.compile(r"^\d{4}$")
SUBYEAR_RE = re.compile(r"^\d{4}-\d{2}")
FULL_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
ZIP3_RE = re.compile(r"^\d{3}$")


class _TextExtractor(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def _strip_html(raw: str) -> str:
    p = _TextExtractor()
    p.feed(raw)
    p.close()
    return " ".join("".join(p.parts).split())


def _load_records(path: Path) -> list[tuple[str, int | None, dict[str, Any]]]:
    """Load Bundle/Resource JSON or directory of NDJSON sorted lexicographically."""
    if path.is_file():
        obj = json.loads(path.read_text(encoding="utf-8"))
        return [("input_001", None, obj)]
    out: list[tuple[str, int | None, dict[str, Any]]] = []
    files = sorted(f for f in path.iterdir() if f.suffix.lower() in (".json", ".ndjson"))
    for idx, f in enumerate(files, start=1):
        alias = f"input_{idx:03d}"
        if f.suffix.lower() == ".ndjson":
            for ln, line in enumerate(f.read_text(encoding="utf-8").splitlines(), start=1):
                if line.strip():
                    out.append((alias, ln, json.loads(line)))
        else:
            out.append((alias, None, json.loads(f.read_text(encoding="utf-8"))))
    return out


def _iter_resources(doc: dict[str, Any], base_path: str) -> list[tuple[str, dict[str, Any]]]:
    out = [(base_path, doc)]
    if doc.get("resourceType") == "Bundle":
        for i, e in enumerate(doc.get("entry") or []):
            if isinstance(e, dict) and isinstance(e.get("resource"), dict):
                out.append((f"{base_path}.entry[{i}].resource", e["resource"]))
    return out


def _inspect_output_independently(
    *,
    case_id: str,
    scenario: str,
    mode: str,
    profile_name: str,
    temporal_policy: str,
    reference_year: int | None,
    output_path: Path,
    source_path: Path | None = None,
    manifest_path: Path | None = None,
    shift_bounds: tuple[int, int] | None = None,
    is_boundary_case: bool = False,
    boundary_notes: str = "",
) -> dict[str, Any]:
    """Independently inspect engine output (and source for diff) without deid_audit imports."""
    out_docs = _load_records(output_path)
    src_docs = _load_records(source_path) if source_path is not None else []
    check_date_precision = profile_name == "hipaa-safe-harbor-tech-subset-r4"

    expected_findings: list[dict[str, Any]] = []
    expected_reasons: list[str] = []
    expected_exclusions: list[str] = []
    if not check_date_precision and temporal_policy == "uniform_shift":
        expected_exclusions.append("DATE_PRECISION_RULE_EXCLUDED")

    def add_finding(rule_id: str, path: str, note: str) -> None:
        expected_findings.append({"rule_id": rule_id, "path": path, "note": note})

    src_urns: set[str] = set()
    src_full_names: set[str] = set()
    src_exact_tokens: set[str] = set()
    src_dates_by_key: dict[str, dict[str, str]] = {}
    for _alias, _ln, doc in src_docs:
        for _rp, res in _iter_resources(doc, doc.get("resourceType", "")):
            rt = res.get("resourceType")
            rid = res.get("id")
            if isinstance(rt, str) and isinstance(rid, str):
                key = f"{rt}/{rid}"
                dmap: dict[str, str] = {}
                for f in CLINICAL_DATE_FIELDS.get(rt, ()):
                    val = res.get(f)
                    if isinstance(val, str):
                        dmap[f] = val
                    elif isinstance(val, dict):
                        for p_key in ("start", "end"):
                            if isinstance(val.get(p_key), str):
                                dmap[f"{f}.{p_key}"] = val[p_key]
                src_dates_by_key[key] = dmap
            if rt == "Bundle":
                for e in res.get("entry") or []:
                    if isinstance(e, dict) and isinstance(e.get("fullUrl"), str):
                        fu = e["fullUrl"].strip()
                        if fu.lower().startswith(("urn:uuid:", "urn:oid:")):
                            src_urns.add(fu.casefold())
            if rt in PERSON_NAME_TYPES:
                for nm in res.get("name") or []:
                    if isinstance(nm, dict):
                        fam = nm.get("family", "")
                        for g in nm.get("given") or []:
                            if fam and g:
                                src_full_names.add(f"{g} {fam}".casefold())
                for cp in res.get("telecom") or []:
                    if isinstance(cp, dict) and isinstance(cp.get("value"), str):
                        src_exact_tokens.add(cp["value"].strip().casefold())
                for addr in res.get("address") or []:
                    if isinstance(addr, dict):
                        for ln in addr.get("line") or []:
                            if isinstance(ln, str):
                                src_exact_tokens.add(ln.strip().casefold())
                        if isinstance(addr.get("postalCode"), str) and len(addr["postalCode"]) >= 5:
                            src_exact_tokens.add(addr["postalCode"].strip().casefold())
                        if isinstance(addr.get("city"), str):
                            src_exact_tokens.add(addr["city"].strip().casefold())
            if rt in ID_TYPES:
                for ident in res.get("identifier") or []:
                    if isinstance(ident, dict) and isinstance(ident.get("value"), str):
                        src_exact_tokens.add(ident["value"].strip().casefold())

    out_dates_by_key: dict[str, tuple[str, dict[str, str]]] = {}

    for _alias, _ln, doc in out_docs:
        root_rt = doc.get("resourceType", "")
        if root_rt == "Bundle":
            for i, e in enumerate(doc.get("entry") or []):
                if not isinstance(e, dict):
                    continue
                fu = e.get("fullUrl")
                if isinstance(fu, str) and fu.strip():
                    fu_s = fu.strip()
                    p = f"Bundle.entry[{i}].fullUrl"
                    if fu_s.lower().startswith(("http://", "https://")):
                        add_finding("FHIR-FULLURL-001", p, "HTTP/HTTPS fullUrl retained")
                        add_finding("HIPAA-PAT-001", p, "Non-allowlisted URL in fullUrl")
                    elif mode == "diff" and fu_s.casefold() in src_urns:
                        add_finding("CANARY-URN-001", p, "Unremapped source URN fullUrl")

        for rpath, res in _iter_resources(doc, root_rt):
            rt = res.get("resourceType", "")
            rid = res.get("id")
            if (
                rt in OUT_OF_SCOPE_RECOGNIZED_TYPES
                and "OUT_OF_SCOPE_RESOURCE_TYPE" not in expected_exclusions
            ):
                expected_exclusions.append("OUT_OF_SCOPE_RESOURCE_TYPE")

            if isinstance(rt, str) and isinstance(rid, str):
                dmap = {}
                for f in CLINICAL_DATE_FIELDS.get(rt, ()):
                    val = res.get(f)
                    if isinstance(val, str):
                        dmap[f] = val
                    elif isinstance(val, dict):
                        for p_key in ("start", "end"):
                            if isinstance(val.get(p_key), str):
                                dmap[f"{f}.{p_key}"] = val[p_key]
                out_dates_by_key[f"{rt}/{rid}"] = (rpath, dmap)

            if rt in PERSON_NAME_TYPES and res.get("name"):
                add_finding("HIPAA-NAME-001", f"{rpath}.name", "HumanName present")

            if rt in PERSON_NAME_TYPES and isinstance(res.get("address"), list):
                for ai, addr in enumerate(res["address"]):
                    ap = f"{rpath}.address[{ai}]"
                    if isinstance(addr, dict):
                        for fld in ("line", "city", "district", "text"):
                            if addr.get(fld):
                                add_finding(
                                    "HIPAA-GEO-001", f"{ap}.{fld}", f"Sub-state address.{fld}"
                                )
                        pc = addr.get("postalCode")
                        if isinstance(pc, str) and pc.strip():
                            pcs = pc.strip()
                            if not ZIP3_RE.fullmatch(pcs) or pcs in RESTRICTED_ZIP3:
                                add_finding(
                                    "HIPAA-ZIP-001",
                                    f"{ap}.postalCode",
                                    f"Disallowed postalCode {pcs}",
                                )

            if rt in CONTACT_TYPES and isinstance(res.get("telecom"), list):
                for ti, cp in enumerate(res["telecom"]):
                    if (
                        isinstance(cp, dict)
                        and isinstance(cp.get("value"), str)
                        and cp["value"].strip()
                    ):
                        add_finding(
                            "HIPAA-CONTACT-001",
                            f"{rpath}.telecom[{ti}].value",
                            "ContactPoint.value present",
                        )

            if rt in ID_TYPES and isinstance(res.get("identifier"), list):
                for ii, ident in enumerate(res["identifier"]):
                    if (
                        isinstance(ident, dict)
                        and isinstance(ident.get("value"), str)
                        and ident["value"].strip()
                    ):
                        add_finding(
                            "HIPAA-ID-001",
                            f"{rpath}.identifier[{ii}].value",
                            "Identifier.value present",
                        )

            txt = res.get("text")
            if isinstance(txt, dict) and isinstance(txt.get("div"), str) and txt["div"].strip():
                add_finding("FHIR-TEXT-001", f"{rpath}.text.div", "Narrative text.div present")

            for ei, ext in enumerate(res.get("extension") or []):
                if isinstance(ext, dict):
                    url = ext.get("url", "")
                    if url not in ALLOWLISTED_EXTENSION_URLS:
                        add_finding(
                            "FHIR-EXT-001", f"{rpath}.extension[{ei}]", "Unallowlisted extension"
                        )

            if rt == "DocumentReference":
                for cont in res.get("content") or []:
                    if isinstance(cont, dict) and isinstance(cont.get("attachment"), dict):
                        att = cont["attachment"]
                        ct = str(att.get("contentType", "")).split(";", 1)[0].strip().lower()
                        if (
                            att.get("data")
                            and ct not in ALLOWED_TEXT_MIMES
                            and "UNSUPPORTED_ATTACHMENT_MIME" not in expected_reasons
                        ):
                            expected_reasons.append("UNSUPPORTED_ATTACHMENT_MIME")

            bdate = res.get("birthDate")
            if rt == "Patient" and isinstance(bdate, str) and bdate.strip():
                if reference_year is None:
                    if "MISSING_REFERENCE_YEAR" not in expected_reasons:
                        expected_reasons.append("MISSING_REFERENCE_YEAR")
                elif bdate.strip()[:4].isdigit() and (reference_year - int(bdate.strip()[:4]) > 89):
                    add_finding("HIPAA-AGE89-001", f"{rpath}.birthDate", "Age > 89")

            for f in CLINICAL_DATE_FIELDS.get(rt, ()):
                val = res.get(f)
                slots = (
                    [(f"{rpath}.{f}", val)]
                    if isinstance(val, str)
                    else (
                        [
                            (f"{rpath}.{f}.{p_key}", val[p_key])
                            for p_key in ("start", "end")
                            if isinstance(val.get(p_key), str)
                        ]
                        if isinstance(val, dict)
                        else []
                    )
                )
                for sp, sv in slots:
                    if SUBYEAR_RE.match(sv.strip()) and not YEAR_ONLY_RE.match(sv.strip()):
                        if check_date_precision:
                            add_finding("HIPAA-DATE-001", sp, f"Sub-year date {sv}")
                        if temporal_policy == "truncate_year":
                            add_finding("TEMP-PRECISION-001", sp, f"Violates truncate_year: {sv}")

            stack: list[tuple[Any, str, str | None, str | None]] = [(res, rpath, None, None)]
            while stack:
                cur, cur_path, pk, gpk = stack.pop()
                if isinstance(cur, dict):
                    is_ref = (
                        "reference" in cur
                        or "type" in cur
                        or pk in {"subject", "patient", "encounter", "performer"}
                    )
                    is_coding = pk == "coding"
                    disp = cur.get("display")
                    if isinstance(disp, str) and disp.strip() and is_ref and not is_coding:
                        add_finding(
                            "FHIR-REF-001",
                            f"{cur_path}.display",
                            "Reference.display present",
                        )
                    for k, v in cur.items():
                        if k == "contained" or (rt == "Bundle" and k == "entry" and cur is res):
                            continue
                        child_p = f"{cur_path}.{k}"
                        if isinstance(v, (dict, list)):
                            stack.append((v, child_p, k, pk))
                        elif isinstance(v, str) and v.strip():
                            s = v.strip()
                            is_sys = (
                                pk == "system"
                                or k == "system"
                                or (k == "url" and pk in ("extension", "modifierExtension"))
                            ) and any(
                                s.lower().startswith(pref) for pref in ALLOWLISTED_CODING_PREFIXES
                            )
                            if (
                                SSN_RE.search(s)
                                or EMAIL_RE.search(s)
                                or IPV4_RE.search(s)
                                or (
                                    not is_sys
                                    and any(
                                        not any(
                                            m.group(0).lower().startswith(p)
                                            for p in ALLOWLISTED_CODING_PREFIXES
                                        )
                                        for m in URL_RE.finditer(s)
                                    )
                                )
                            ):
                                add_finding(
                                    "HIPAA-PAT-001",
                                    child_p,
                                    "High-precision identifier/URL pattern",
                                )

                            if mode == "diff":
                                text_check = _strip_html(s) if (k == "div" and pk == "text") else s
                                norm = " ".join(re.findall(r"[^\W_]+", text_check.casefold()))
                                if any(fn in norm for fn in src_full_names):
                                    add_finding(
                                        "CANARY-EXACT-001", child_p, "Surviving full-name canary"
                                    )
                                elif not is_coding and (s.casefold() in src_exact_tokens):
                                    if k == "city":
                                        if rt in PERSON_NAME_TYPES:
                                            add_finding(
                                                "CANARY-PARTIAL-001",
                                                child_p,
                                                "Surviving source city on person record",
                                            )
                                    else:
                                        add_finding(
                                            "CANARY-EXACT-001",
                                            child_p,
                                            "Surviving source token canary",
                                        )
                elif isinstance(cur, list):
                    for idx, elem in enumerate(cur):
                        ep = f"{cur_path}[{idx}]"
                        if isinstance(elem, (dict, list)):
                            stack.append((elem, ep, pk, gpk))
                        elif isinstance(elem, str) and elem.strip():
                            s = elem.strip()
                            if SSN_RE.search(s) or EMAIL_RE.search(s) or IPV4_RE.search(s):
                                add_finding("HIPAA-PAT-001", ep, "Pattern in string array")
                            if mode == "diff" and s.casefold() in src_exact_tokens:
                                add_finding(
                                    "CANARY-EXACT-001", ep, "Surviving source token in list"
                                )

    shift_analysis: dict[str, Any] = {}
    if mode == "diff" and temporal_policy == "uniform_shift" and manifest_path is not None:
        man = json.loads(manifest_path.read_text(encoding="utf-8"))
        group_deltas: dict[str, list[dict[str, Any]]] = {}
        first_delta: dict[str, int] = {}
        for entry in man["entries"]:
            sk, ok, grp = (
                entry["source_resource_key"],
                entry["output_resource_key"],
                entry["patient_group_id"],
            )
            s_dates = src_dates_by_key.get(sk, {})
            out_rpath, o_dates = out_dates_by_key.get(ok, ("", {}))
            for fk, sv in s_dates.items():
                ov = o_dates.get(fk)
                if ov is None:
                    continue
                ms, mo = FULL_DATE_RE.fullmatch(sv), FULL_DATE_RE.fullmatch(ov)
                if ms and mo:
                    sd = dt.date(int(ms.group(1)), int(ms.group(2)), int(ms.group(3)))
                    od = dt.date(int(mo.group(1)), int(mo.group(2)), int(mo.group(3)))
                    delta = (od - sd).days
                    group_deltas.setdefault(grp, []).append(
                        {"resource": ok, "field": fk, "delta_days": delta}
                    )
                    base_d = first_delta.setdefault(grp, delta)
                    if shift_bounds and not (shift_bounds[0] <= delta <= shift_bounds[1]):
                        add_finding(
                            "TEMP-BOUNDS-001", f"{out_rpath}.{fk}", f"Delta {delta} out of bounds"
                        )
                    if delta != base_d:
                        add_finding(
                            "TEMP-DRIFT-001",
                            f"{out_rpath}.{fk}",
                            f"Shift drift {delta} != {base_d}",
                        )
        shift_analysis = group_deltas

    deduped: list[dict[str, Any]] = []
    seen_fp: set[tuple[str, str]] = set()
    for finding in expected_findings:
        fp_key = (finding["rule_id"], finding["path"])
        if fp_key not in seen_fp:
            seen_fp.add(fp_key)
            deduped.append(finding)

    if deduped:
        expected_verdict, expected_exit = "FAIL", 1
    elif expected_reasons:
        expected_verdict, expected_exit = "INCONCLUSIVE", 2
    else:
        expected_verdict, expected_exit = "PASS", 0

    return {
        "case_id": case_id,
        "scenario": scenario,
        "mode": mode,
        "profile": profile_name,
        "temporal_policy": temporal_policy,
        "reference_year": reference_year,
        "is_boundary_case": is_boundary_case,
        "boundary_notes": boundary_notes,
        "expected_verdict": expected_verdict,
        "expected_exit_code": expected_exit,
        "expected_signals": {
            "execution_errors": False,
            "confirmed_violations": bool(deduped),
            "incomplete_coverage": bool(expected_reasons),
            "scope_intentionally_limited": bool(expected_exclusions),
        },
        "expected_unhandled_reasons": expected_reasons,
        "expected_explicit_exclusions": expected_exclusions,
        "expected_findings": sorted(deduped, key=lambda x: (x["rule_id"], x["path"])),
        "shift_analysis": shift_analysis,
    }


def generate_ground_truth(
    *, fixtures_dir: Path, configs_dir: Path, output_dir: Path, ground_truth_out: Path | None = None
) -> dict[str, Any]:
    engine_out_dir = output_dir / "outputs" / "engine"
    ground_truth_path = (
        ground_truth_out if ground_truth_out is not None else output_dir / "GROUND_TRUTH.json"
    )
    cases = [
        _inspect_output_independently(
            case_id="A_check",
            scenario="Scenario A (Reference & FullUrl Regression)",
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_a" / "bundle.json",
        ),
        _inspect_output_independently(
            case_id="A_diff",
            scenario="Scenario A (Reference & FullUrl Regression)",
            mode="diff",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_a" / "bundle.json",
            source_path=fixtures_dir / "scenario_a_source.json",
            manifest_path=configs_dir / "manifest_scenario_a.json",
        ),
        _inspect_output_independently(
            case_id="B1_check",
            scenario="Scenario B1 (Temporal Granularity & Secondary Identifier Regression)",
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_b1" / "bundle.json",
        ),
        _inspect_output_independently(
            case_id="B1_diff",
            scenario="Scenario B1 (Temporal Granularity & Secondary Identifier Regression)",
            mode="diff",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_b1" / "bundle.json",
            source_path=fixtures_dir / "scenario_b1_source.json",
            manifest_path=configs_dir / "manifest_scenario_b1.json",
        ),
        _inspect_output_independently(
            case_id="B2_diff_drift",
            scenario="Scenario B2 (NDJSON Per-Resource Date-Shift Drift Regression)",
            mode="diff",
            profile_name="deid_audit_date_shift_profile.toml",
            temporal_policy="uniform_shift",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_b2",
            source_path=fixtures_dir / "scenario_b2_source_ndjson",
            manifest_path=configs_dir / "manifest_scenario_b2.json",
            shift_bounds=(-50, 50),
        ),
        _inspect_output_independently(
            case_id="C1_check_clean",
            scenario="Scenario C1 (Corrected Safe Harbor Config + Negative Controls)",
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_c1" / "bundle.json",
        ),
        _inspect_output_independently(
            case_id="C1_diff_clean",
            scenario="Scenario C1 (Corrected Safe Harbor Config + Negative Controls)",
            mode="diff",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_c1" / "bundle.json",
            source_path=fixtures_dir / "scenario_c1_source.json",
            manifest_path=configs_dir / "manifest_scenario_c1.json",
        ),
        _inspect_output_independently(
            case_id="C2_diff_uniform_clean",
            scenario="Scenario C2 (Corrected Uniform Folder-Scope Date Shift Clean Control)",
            mode="diff",
            profile_name="deid_audit_date_shift_profile.toml",
            temporal_policy="uniform_shift",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_c2",
            source_path=fixtures_dir / "scenario_c2_source_ndjson",
            manifest_path=configs_dir / "manifest_scenario_c2.json",
            shift_bounds=(-50, 50),
        ),
        _inspect_output_independently(
            case_id="D1_boundary_freetext",
            scenario="Scenario D1 (Coverage Boundary: Unstructured Clinical Narrative PHI)",
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_d1" / "bundle.json",
            is_boundary_case=True,
            boundary_notes=(
                "Documented out-of-scope boundary: deid-audit performs no general-purpose "
                "NLP/NER for unstructured Observation.note.text and no k-anonymity/statistical "
                "risk scoring. PASS within stated scope is expected and MUST NOT be counted "
                "as a False Negative."
            ),
        ),
        _inspect_output_independently(
            case_id="D2_boundary_out_of_scope_type",
            scenario="Scenario D2 (Coverage Boundary: Recognized Out-of-Scope Type Appointment)",
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_d2" / "bundle.json",
            is_boundary_case=True,
            boundary_notes=(
                "Appointment is a recognized R4 resource without type-specific privacy rules; "
                "explicit exclusion OUT_OF_SCOPE_RESOURCE_TYPE sets "
                "scope_intentionally_limited=true."
            ),
        ),
        _inspect_output_independently(
            case_id="D3_boundary_pdf_attachment",
            scenario=(
                "Scenario D3 (Coverage Boundary: Unsupported Binary application/pdf Attachment)"
            ),
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_d3" / "bundle.json",
            is_boundary_case=True,
            boundary_notes=(
                "Binary application/pdf payloads are never decoded; returns INCONCLUSIVE (exit 2) "
                "with UNSUPPORTED_ATTACHMENT_MIME plus OUT_OF_SCOPE_RESOURCE_TYPE for "
                "DocumentReference."
            ),
        ),
        _inspect_output_independently(
            case_id="D4_boundary_missing_ref_year",
            scenario=(
                "Scenario D4 (Coverage Boundary: Omitted --reference-year on Year-Only birthDate)"
            ),
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=None,
            output_path=engine_out_dir / "scenario_d4" / "bundle.json",
            is_boundary_case=True,
            boundary_notes=(
                "Without explicit --reference-year, deid-audit refuses wall-clock date.today() "
                "and returns INCONCLUSIVE (exit 2) with MISSING_REFERENCE_YEAR."
            ),
        ),
        _inspect_output_independently(
            case_id="D5_boundary_custom_ext",
            scenario="Scenario D5 (Coverage Boundary: Unallowlisted Custom Extension URL & Value)",
            mode="check",
            profile_name="hipaa-safe-harbor-tech-subset-r4",
            temporal_policy="truncate_year",
            reference_year=2025,
            output_path=engine_out_dir / "scenario_d5" / "bundle.json",
            is_boundary_case=True,
            boundary_notes=(
                "Microsoft R4 engine documents that anonymization inside Extensions is "
                "unsupported; deid-audit flags FHIR-EXT-001 at extension[0] while never "
                "emitting raw extension URLs/values."
            ),
        ),
    ]
    payload = {
        "schema_version": "1.0",
        "methodological_note": (
            "Generated strictly by inspecting raw source fixtures and external-engine-transformed "
            "outputs via Python stdlib BEFORE executing or reading deid-audit outputs."
        ),
        "cases": cases,
    }
    ground_truth_path.parent.mkdir(parents=True, exist_ok=True)
    ground_truth_path.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return payload


def _forbidden_canary_tokens(output_dir: Path) -> tuple[list[str], list[str]]:
    """Return (substring_tokens, word_boundary_tokens) for value-free output scanning."""
    home_str = str(Path.home())
    username_str = os.environ.get("USERNAME", "").strip()
    out_str = str(output_dir.resolve())
    word_tokens = [
        "Elena", "Vance", "Marcus", "Holloway", "Nora", "Sterling",
        "Jordan", "Arthur", "Pendelton", "Sam", "Alvarez", "Evelyn",
        "Mercer", "Northgate", "Robin", "Keller", "Casey", "Lin",
        "Kenji", "Sato", "Springfield", "Boston", "Charlestown", "Cheyenne",
    ]
    if username_str and len(username_str) >= 3:
        word_tokens.append(username_str)
    substring_tokens = [
        "Ward-7B-North", "Synthetic Regional Medical Center",
        "666-77-8888", "666778888", "666-55-4321", "666554321", "666-88-1234", "666881234",
        "555-019-2834", "555-014-9900", "555-010-0001", "1234567890",
        "marcus.holloway@synthetic.invalid", "synthetic.invalid",
        "742 Oakwood Terrace", "100 Pine Lane", "12 Birch Hollow",
        "88 Cedar Ridge", "1 Medical Way",
        "03601", "02139", "02115", "82001",
        "ehr-west.synthetic.invalid", "synthetic-ehr.invalid", "local-ward-code",
        "pat-syn-a-001", "enc-syn-a-001", "obs-syn-a-001",
        "pat-syn-b1-001", "obs-syn-b1-001",
        "pat-syn-shift-001", "enc-syn-shift-001", "obs-syn-shift-001",
        "pat-syn-c1-001", "pat-syn-c1-002", "org-syn-c1-001", "obs-syn-c1-001",
        "pat-syn-d1-001", "obs-syn-d1-001", "app-syn-d2-001",
        "pat-syn-d3-001", "doc-syn-d3-001", "pat-syn-d4-001", "pat-syn-d5-001",
        "11111111-1111-4111-8111-111111111102",
        "22222222-2222-4222-8222-222222222101",
        "22222222-2222-4222-8222-222222222102",
        "1982-06-15", "1981-09-18", "1985-04-10", "1984-07-19",
        "1930-05-12", "1978-02-14", "1988-11-03", "1984-01-20", "1979-03-22",
        "%PDF-1.4", "Synthetic interop non-executable",
        home_str, home_str.replace("\\", "/"),
        out_str, out_str.replace("\\", "/"),
        "bundle.json", "Patient.ndjson", "Encounter.ndjson", "Observation.ndjson",
        "interop-date-shift-subset-r4", "Interop Date-Shift Audit Subset",
    ]
    return substring_tokens, word_tokens


def evaluate_outputs(
    *, output_dir: Path, comparison_out: Path | None = None
) -> dict[str, Any]:
    ground_truth_path = output_dir / "GROUND_TRUTH.json"
    audit_out_dir = output_dir / "outputs" / "deid_audit"
    gt = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    substring_tokens, word_tokens = _forbidden_canary_tokens(output_dir)
    results: list[dict[str, Any]] = []
    totals = {"tp": 0, "fp": 0, "fn": 0, "boundary_cases": 0, "value_leaks": 0}

    for case in gt["cases"]:
        cid = case["case_id"]
        json_path = audit_out_dir / f"{cid}.json"
        sarif_path = audit_out_dir / f"{cid}.sarif"
        stdout_path = audit_out_dir / f"{cid}.stdout.log"
        stderr_path = audit_out_dir / f"{cid}.stderr.log"

        rep = json.loads(json_path.read_text(encoding="utf-8"))
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))

        exp_pairs = {(f["rule_id"], f["path"]) for f in case["expected_findings"]}
        obs_pairs = {(f["rule_id"], f["path"]) for f in rep["findings"]}

        tp_pairs = sorted(exp_pairs & obs_pairs)
        fp_pairs = sorted(obs_pairs - exp_pairs)
        fn_pairs = sorted(exp_pairs - obs_pairs)

        totals["tp"] += len(tp_pairs)
        totals["fp"] += len(fp_pairs)
        totals["fn"] += len(fn_pairs)
        if case["is_boundary_case"]:
            totals["boundary_cases"] += 1

        leaks: list[dict[str, str]] = []
        for label, fpath in (
            ("json", json_path),
            ("sarif", sarif_path),
            ("stdout", stdout_path),
            ("stderr", stderr_path),
        ):
            text = fpath.read_text(encoding="utf-8", errors="replace")
            low = text.casefold()
            for tok in substring_tokens:
                if tok.casefold() in low:
                    leaks.append({"artifact": label, "token": tok})
            for wt in word_tokens:
                if re.search(rf"\b{re.escape(wt.casefold())}\b", low):
                    leaks.append({"artifact": label, "token": wt})
        totals["value_leaks"] += len(leaks)

        sarif_results = sarif["runs"][0]["results"]
        sarif_has_snippet = any(
            "snippet" in loc.get("physicalLocation", {}).get("region", {})
            for r in sarif_results
            for loc in r.get("locations", [])
        )

        verdict_match = (
            rep["verdict"] == case["expected_verdict"]
            and rep["exit_code"] == case["expected_exit_code"]
            and rep["audit_signals"] == case["expected_signals"]
            and sorted(rep["coverage"]["unhandled_reasons"])
            == sorted(case["expected_unhandled_reasons"])
            and sorted(rep["coverage"]["explicit_exclusions"])
            == sorted(case["expected_explicit_exclusions"])
        )

        results.append(
            {
                "case_id": cid,
                "verdict_and_signals_match": verdict_match,
                "expected_verdict": case["expected_verdict"],
                "observed_verdict": rep["verdict"],
                "expected_exit_code": case["expected_exit_code"],
                "observed_exit_code": rep["exit_code"],
                "expected_signals": case["expected_signals"],
                "observed_signals": rep["audit_signals"],
                "expected_unhandled_reasons": case["expected_unhandled_reasons"],
                "observed_unhandled_reasons": rep["coverage"]["unhandled_reasons"],
                "expected_explicit_exclusions": case["expected_explicit_exclusions"],
                "observed_explicit_exclusions": rep["coverage"]["explicit_exclusions"],
                "rule_level_tp": len(tp_pairs),
                "rule_level_fp": len(fp_pairs),
                "rule_level_fn": len(fn_pairs),
                "tp_pairs": tp_pairs,
                "fp_pairs": fp_pairs,
                "fn_pairs": fn_pairs,
                "sarif_result_count": len(sarif_results),
                "sarif_has_snippet": sarif_has_snippet,
                "value_leaks": leaks,
                "is_boundary_case": case["is_boundary_case"],
            }
        )

    summary = {"totals": totals, "cases": results}
    out_summary = (
        comparison_out
        if comparison_out is not None
        else output_dir / "outputs" / "evaluation_comparison.json"
    )
    out_summary.parent.mkdir(parents=True, exist_ok=True)
    out_summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("ground-truth", "evaluate"), required=True)
    parser.add_argument("--fixtures-dir", type=Path, default=BUNDLE_ROOT / "fixtures")
    parser.add_argument("--configs-dir", type=Path, default=BUNDLE_ROOT / "configs")
    parser.add_argument("--output-dir", type=Path, default=BUNDLE_ROOT)
    parser.add_argument("--comparison-out", type=Path, default=None)
    args = parser.parse_args()
    if args.phase == "ground-truth":
        gt = generate_ground_truth(
            fixtures_dir=args.fixtures_dir,
            configs_dir=args.configs_dir,
            output_dir=args.output_dir,
        )
        print(
            f"GROUND_TRUTH_GENERATED cases={len(gt['cases'])} "
            f"path={args.output_dir / 'GROUND_TRUTH.json'}"
        )
    else:
        res = evaluate_outputs(
            output_dir=args.output_dir, comparison_out=args.comparison_out
        )
        print(json.dumps(res["totals"], indent=2))


if __name__ == "__main__":
    main()
