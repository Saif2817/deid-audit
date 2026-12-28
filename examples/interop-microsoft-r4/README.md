# Reproducible FHIR R4 Interoperability Evaluation (`deid-audit` `v0.1.1` → `v0.1.2` vs. Microsoft `Tools-for-Health-Data-Anonymization` `v4.2.2`)

This self-contained package lets any FHIR R4 implementer independently reproduce our bounded synthetic interoperability evaluation pairing **`deid-audit`** (`v0.1.1` and `v0.1.2`) against **`microsoft/Tools-for-Health-Data-Anonymization`** (`v4.2.2`, commit `ebb8f3017c99e9895c2fea66037c45c4b879ba27`, MIT License).

No Microsoft binaries, source code, or real patient data are redistributed here. All test inputs are 100% synthetic, and `scripts/reproduce.py` downloads and SHA-256-verifies the exact published PyPI wheels and Microsoft release archive into an isolated temporary directory.

---

## 1. Summary of Findings (`v0.1.1` → `v0.1.2`)

Testing `deid-audit==0.1.1` against real transformed outputs from Microsoft `v4.2.2` surfaced two concrete defects in `deid-audit`:

1. **`CANARY-PARTIAL-001` false positive on facility addresses (`src/deid_audit/canary.py`):**
   When a synthetic `Patient` and a preserved `Organization` shared the same city (`"Boston"` in `C1_diff_clean`), `deid-audit==0.1.1` `diff` mode raised a blocking `CANARY-PARTIAL-001` `FAIL` (`exit 1`) on `Organization.address[0].city` while `check` mode passed (`exit 0`). In `v0.1.2`, city-canary matching is scoped strictly to identity resource types (`Patient`, `RelatedPerson`, `Person`, `Practitioner`) and exempted on facility addresses (`Organization`, `Location`), while continuing to fail strictly if sensitive `Patient` tokens (names, SSNs, phones, emails, street lines, 5-digit ZIPs) leak into `Organization`.
2. **`HIPAA-PAT-001` `Bundle.entry` traversal skip (`src/deid_audit/policy.py`):**
   `_inspect_resource` skipped the entire `Bundle.entry` key rather than skipping only `Bundle.entry[].resource` dict payloads, causing `HIPAA-PAT-001` to miss HTTP/HTTPS URLs on `Bundle.entry[].fullUrl` (`4` rule-level false negatives across `A_check` and `A_diff`, even though `FHIR-FULLURL-001` still flagged the violation). In `v0.1.2`, `Bundle.entry[].fullUrl`, `request.url`, `response.location`, `link.url`, and extensions are scanned cleanly without double-counting child resources.

### Before-and-After Reproduction Matrix (`13` Scenarios, `28` Zero-Egress Runs)

| Metric | `deid-audit==0.1.1` | `deid-audit==0.1.2` |
| :--- | :---: | :---: |
| **Rule-Level `TP / FP / FN`** | `51 / 1 / 4` | **`55 / 0 / 0`** |
| **Precision / Recall** | `98.08%` / `92.73%` | **`100.00%`** / **`100.00%`** |
| **Positive Regressions (`A`, `B1`, `B2`)** | `5 / 5 FAIL` (`exit 1`) | **`5 / 5 FAIL`** (`exit 1`) |
| **Clean Controls (`C1`, `C2`)** | `2 / 3 PASS` (`C1_diff_clean` false `FAIL`) | **`3 / 3 PASS`** (`exit 0`) |
| **Boundary Cases (`D1`–`D5`)** | `5 / 5` exact | **`5 / 5`** exact |
| **Raw Synthetic PHI / Host Path Leaks** | `0` (JSON, SARIF, stdout, stderr) | **`0`** (JSON, SARIF, stdout, stderr) |
| **Execution-Time Offline Parity (`python -I`)** | `28 / 28` (`0` egress, `0` 3rd-party mods) | **`28 / 28`** (`0` egress, `0` 3rd-party mods) |

See [results/BEFORE_AFTER_RESULTS.md](results/BEFORE_AFTER_RESULTS.md) for the full 13-case table and observed engine/config friction notes (including `dateShiftScope: "resource"` vs. `"folder"` offsets and `enablePartialZipCodesForRedact` 5-character `02100` vs. 3-digit `021` formatting).

---

## 2. Pinned Versions & Integrity Checksums

| Component | Version / Tag | Exact Artifact & SHA-256 |
| :--- | :--- | :--- |
| **`deid-audit` (before)** | `0.1.1` (PyPI) | `deid_audit-0.1.1-py3-none-any.whl` — `dfae939806a2bde960f08679ee01e259cd54524e01ba512c2fbea022010b1232` |
| **`deid-audit` (after)** | `0.1.2` (PyPI) | `deid_audit-0.1.2-py3-none-any.whl` — `57bbfdd45ce9be800399d5cd605f6b91d8cbc031a2d57b10e219db1cde347113` |
| **Microsoft FHIR Anonymizer** | `v4.2.2` (`ebb8f3017c99e9895c2fea66037c45c4b879ba27`) | `Microsoft.Health.Fhir.Anonymizer.R4.CommandLineTool.zip` — `ee30fb393246f2257f5244d0c510d5b0cfc7004c14505bf4df59cefbb21ea76a` |

---

## 3. Prerequisites & Exact Reproduction Commands

### Prerequisites

- **Python:** `3.11+` (tested on `3.11`–`3.13`)
- **.NET Runtime:** `.NET 6.0`, or `.NET 8+` with `DOTNET_ROLL_FORWARD=Major` (set automatically by `scripts/reproduce.py`; on non-Windows hosts `dotnet` must be on `PATH`)
- **Network access during setup only:** Required by `scripts/reproduce.py` to fetch the two PyPI wheels and the Microsoft `v4.2.2` release zip into an isolated temporary directory; all `deid-audit` audit runs execute strictly offline and are verified under Python `-I` + PEP 578 audit-hook + socket/DNS/HTTP traps (`scripts/offline_egress_harness.py`).

### Run Full Reproduction (`examples/interop-microsoft-r4/scripts/reproduce.py`)

From the root of the repository (or run `python3 scripts/reproduce.py` from inside `examples/interop-microsoft-r4/`):

**Bash (Linux / macOS / Git Bash):**
```bash
python3 examples/interop-microsoft-r4/scripts/reproduce.py
```

**PowerShell (Windows):**
```powershell
python .\examples\interop-microsoft-r4\scripts\reproduce.py
```

All temporary virtual environments, downloaded wheels, Microsoft R4 CLI extraction, generated fixtures, and outputs default to `<system-temp>/deid_audit_interop_repro` (override with `--work-dir <path>`), leaving this directory clean. Pass `--results-out <path>` if you want to export a copy of the generated `GROUND_TRUTH.json`, `comparison_v0_1_1.json`, `comparison_v0_1_2.json`, and `offline_harness_summary.json`.

### Verify Bundle File Checksums

From `examples/interop-microsoft-r4/`:

**Bash:**
```bash
cd examples/interop-microsoft-r4
sha256sum -c results/SHA256SUMS.txt
```

**PowerShell:**
```powershell
Push-Location .\examples\interop-microsoft-r4
Get-Content .\results\SHA256SUMS.txt | ForEach-Object {
  $expected, $rel = $_ -split '\s+', 2
  $actual = (Get-FileHash $rel -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) { throw "Checksum mismatch: $rel" }
}
Pop-Location
```

---

## 4. Package Contents

- `README.md` — Technical overview, pinned artifacts, reproduction commands, and scope boundaries.
- `THIRD_PARTY_NOTICES.md` — MIT license and Microsoft Corporation attribution, HL7® FHIR® trademark notice, and Apache-2.0 notice.
- `configs/` — Microsoft `v4.2.2` FHIRPath transformation configs (`A` through `D5`, plus upstream baseline sample), `deid-audit` date-shift profile (`deid_audit_date_shift_profile.toml`), and source-to-output correspondence manifests.
- `scripts/` — Standalone `reproduce.py`, `generate_fixtures.py`, `verify_ground_truth_and_value_free.py`, and `offline_egress_harness.py`.
- `results/` — Pre-generated value-free artifacts (`BEFORE_AFTER_RESULTS.md`, `GROUND_TRUTH.json`, `comparison_v0_1_1.json`, `comparison_v0_1_2.json`, `offline_harness_summary.json`, `SHA256SUMS.txt`).

---

## 5. Methodological & Coverage Limitations

- **Bounded synthetic corpus only:** The `13` cases target specific structural, differential canary, temporal shift, and boundary behaviors; they do **not** measure statistical recall over real clinical corpora.
- **No free-text NLP/NER:** As verified in `D1_boundary_freetext`, `deid-audit` does not run general-purpose NLP/NER over unstructured clinical notes (`Observation.note.text`).
- **No re-identification risk scoring:** `deid-audit` does not compute `k`-anonymity, `l`-diversity, or statistical linkage risk metrics.
- **Not universal assurance or certification:** A `PASS` verdict means only that enabled deterministic rules found no violations across covered FHIR R4 surfaces within declared scope; it is **not** HIPAA/GDPR/EHDS/DPDP compliance certification, clinical validation, or a guarantee of zero residual PHI.
- **Process-level offline trap scope:** `offline_egress_harness.py` verifies zero runtime imports and zero Python socket/DNS/HTTP/subprocess calls via `python -I`, PEP 578 audit hooks, and monkeypatched network primitives; this is not an OS kernel firewall or container sandbox.
