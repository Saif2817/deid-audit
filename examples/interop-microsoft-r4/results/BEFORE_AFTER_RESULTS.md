# Before & After Interoperability Results (`deid-audit==0.1.1` vs. `deid-audit==0.1.2`)

This summary compares `deid-audit==0.1.1` against `deid-audit==0.1.2` across the exact same `13` bounded synthetic scenarios evaluated on outputs from pinned Microsoft `Tools-for-Health-Data-Anonymization` `v4.2.2` (`ebb8f3017c99e9895c2fea66037c45c4b879ba27`, MIT).

All inputs are 100% synthetic. `GROUND_TRUTH.json` was generated independently from raw synthetic fixtures and external-engine outputs using Python standard library inspection prior to evaluating `deid-audit`.

## 1. Aggregate Matrix (`TP / FP / FN`)

| Metric | `deid-audit==0.1.1` | `deid-audit==0.1.2` | Delta |
| :--- | :---: | :---: | :--- |
| **Rule-Level True Positives (`TP`)** | `51` | **`55`** | `+4` (`HIPAA-PAT-001` recovered on `Bundle.entry[].fullUrl`) |
| **Rule-Level False Positives (`FP`)** | `1` | **`0`** | `-1` (`CANARY-PARTIAL-001` FP on `Organization.address[0].city` eliminated) |
| **Rule-Level False Negatives (`FN`)** | `4` | **`0`** | `-4` (`A_check` and `A_diff` `Bundle.entry` `HIPAA-PAT-001` FNs eliminated) |
| **Precision (`TP / (TP + FP)`)** | `98.08%` (`51 / 52`) | **`100.00%` (`55 / 55`)** | `+1.92%` |
| **Recall (`TP / (TP + FN)`)** | `92.73%` (`51 / 55`) | **`100.00%` (`55 / 55`)** | `+7.27%` |
| **Positive Regressions Detected** | `5 / 5` (`FAIL`, exit `1`) | **`5 / 5`** (`FAIL`, exit `1`) | Preserved |
| **Clean Controls** | `2 / 3 PASS` (`C1_diff_clean` false `FAIL`) | **`3 / 3 PASS`** (`exit 0`) | `C1_diff_clean` fixed (`exit 1` -> `exit 0`) |
| **Boundary Cases Separated (`D1`–`D5`)** | `5 / 5` exact | **`5 / 5`** exact | Preserved |
| **Value Leaks (`JSON`, `SARIF`, `stdout`, `stderr`)** | `0` (`sarif_has_snippet: false`) | **`0`** (`sarif_has_snippet: false`) | Preserved |
| **Execution-Time Offline Parity (`python -I`)** | `28 / 28` (`0` egress, `0` 3rd-party mods) | **`28 / 28`** (`0` egress, `0` 3rd-party mods) | Preserved |

## 2. Case-by-Case Breakdown (`13 / 13` Cases)

| Case ID | Mode | Expected | `v0.1.1` Verdict (Exit) | `v0.1.1` `TP/FP/FN` | `v0.1.2` Verdict (Exit) | `v0.1.2` `TP/FP/FN` | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `A_check` | `check` | `FAIL` (`1`) | `FAIL` (`1`) | `4 / 0 / 2` | **`FAIL` (`1`)** | **`6 / 0 / 0`** | Recovered `2` `HIPAA-PAT-001` TPs on `Bundle.entry[0/2].fullUrl` |
| `A_diff` | `diff` | `FAIL` (`1`) | `FAIL` (`1`) | `7 / 0 / 2` | **`FAIL` (`1`)** | **`9 / 0 / 0`** | Recovered `2` `HIPAA-PAT-001` TPs on `Bundle.entry[0/2].fullUrl` |
| `B1_check` | `check` | `FAIL` (`1`) | `FAIL` (`1`) | `14 / 0 / 0` | `FAIL` (`1`) | `14 / 0 / 0` | `14` policy & temporal precision findings |
| `B1_diff` | `diff` | `FAIL` (`1`) | `FAIL` (`1`) | `21 / 0 / 0` | `FAIL` (`1`) | `21 / 0 / 0` | `14` policy + `6` `CANARY-EXACT-001` + `1` `CANARY-PARTIAL-001` (`Patient.address[0].city`) |
| `B2_diff_drift` | `diff` | `FAIL` (`1`) | `FAIL` (`1`) | `3 / 0 / 0` | `FAIL` (`1`) | `3 / 0 / 0` | `dateShiftScope: "resource"` shifted `Patient` (`-30d`), `Encounter` (`-39d`), `Observation` (`-13d`); `TEMP-DRIFT-001` x3 |
| `C1_check_clean` | `check` | `PASS` (`0`) | `PASS` (`0`) | `0 / 0 / 0` | `PASS` (`0`) | `0 / 0 / 0` | Clean Safe Harbor truncation + preserved `Organization` |
| `C1_diff_clean` | `diff` | `PASS` (`0`) | **`FAIL` (`1`)** | `0 / 1 / 0` | **`PASS` (`0`)** | **`0 / 0 / 0`** | **Fixed:** shared city (`Organization.address[0].city`) no longer triggers `CANARY-PARTIAL-001` FP |
| `C2_diff_uniform_clean` | `diff` | `PASS` (`0`) | `PASS` (`0`) | `0 / 0 / 0` | `PASS` (`0`) | `0 / 0 / 0` | `dateShiftScope: "folder"` shifted all 3 NDJSON resources uniformly (`+17d`); `DATE_PRECISION_RULE_EXCLUDED` recorded |
| `D1_boundary_freetext` | `check` | `PASS` (`0`) | `PASS` (`0`) | `0 / 0 / 0` | `PASS` (`0`) | `0 / 0 / 0` | Unstructured `Observation.note.text` (documented non-NLP/NER scope boundary) |
| `D2_boundary_out_of_scope_type` | `check` | `PASS` (`0`) | `PASS` (`0`) | `0 / 0 / 0` | `PASS` (`0`) | `0 / 0 / 0` | Recognized `Appointment` flagged with `OUT_OF_SCOPE_RESOURCE_TYPE` |
| `D3_boundary_pdf_attachment` | `check` | `INCONCLUSIVE` (`2`) | `INCONCLUSIVE` (`2`) | `0 / 0 / 0` | `INCONCLUSIVE` (`2`) | `0 / 0 / 0` | Binary `application/pdf` refused safely (`UNSUPPORTED_ATTACHMENT_MIME`) |
| `D4_boundary_missing_ref_year` | `check` | `INCONCLUSIVE` (`2`) | `INCONCLUSIVE` (`2`) | `0 / 0 / 0` | `INCONCLUSIVE` (`2`) | `0 / 0 / 0` | Omitted `--reference-year` refused safely (`MISSING_REFERENCE_YEAR`) |
| `D5_boundary_custom_ext` | `check` | `FAIL` (`1`) | `FAIL` (`1`) | `2 / 0 / 0` | `FAIL` (`1`) | `2 / 0 / 0` | Unallowlisted custom extension caught (`FHIR-EXT-001` + `HIPAA-PAT-001`), raw URL/value masked |

## 3. Observed Signal Notes (`OUT_OF_SCOPE_RESOURCE_TYPE`)

In `B2_diff_drift`, `C1_check_clean`, `C1_diff_clean`, and `C2_diff_uniform_clean`, `comparison_v0_1_1.json` and `comparison_v0_1_2.json` report `verdict_and_signals_match: false` solely because `deid-audit` emits the orthogonal non-blocking signal `scope_intentionally_limited: true` (`OUT_OF_SCOPE_RESOURCE_TYPE`) whenever a dataset includes recognized R4 resource types lacking type-specific rules in the active profile (`Bundle` / `Organization`, or `Encounter` / `Observation` when `HIPAA-DATE-001` is excluded by `deid_audit_date_shift_profile.toml`), whereas the simplified ground-truth expectation helper only tagged `Appointment` and `DocumentReference` for `OUT_OF_SCOPE_RESOURCE_TYPE`. All verdicts, exit codes, and `TP / FP / FN` counts match 100%.
