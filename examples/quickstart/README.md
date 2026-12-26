# Quick-Start Demonstration Dataset (100% Synthetic)

This directory contains small, self-contained, 100% synthetic HL7® FHIR® R4
examples demonstrating all four `deid-audit` verdict states and exit codes.
Never replace these files with real patient data.

A `PASS` verdict means only that no violations were detected within the
supported checks and supplied policy scope. It does **not** prove complete
de-identification, absence of PHI, negligible re-identification risk, or
regulatory compliance.

## Commands and Expected Outcomes

Run from the repository root (or adjust the path to `examples/quickstart/`):

1. **Clean bundle -> `PASS` (exit `0`)**

   ```text
   deid-audit check examples/quickstart/clean_bundle.json --profile hipaa-safe-harbor-tech-subset-r4 --reference-year 2025 --ref-policy strict_internal --temporal-policy truncate_year --format json
   ```

2. **Residual `Reference.display` and HTTP `fullUrl` -> `FAIL` (exit `1`)**

   ```text
   deid-audit check examples/quickstart/leaked_bundle.json --profile hipaa-safe-harbor-tech-subset-r4 --reference-year 2025 --ref-policy strict_internal --temporal-policy truncate_year --format json
   ```

3. **Unsupported Base64 `application/pdf` attachment -> `INCONCLUSIVE` (exit `2`)**

   ```text
   deid-audit check examples/quickstart/unsupported_pdf_bundle.json --profile hipaa-safe-harbor-tech-subset-r4 --reference-year 2025 --format json
   ```

4. **Malformed/truncated JSON -> `ERROR` (exit `3`)**

   ```text
   deid-audit check examples/quickstart/malformed_bundle.json --profile hipaa-safe-harbor-tech-subset-r4 --reference-year 2025 --format json
   ```

5. **Paired synthetic differential check (canary + temporal drift) -> `FAIL` (exit `1`)**

   ```text
   deid-audit diff --source examples/quickstart/paired_source.json --output examples/quickstart/paired_output_leaked.json --manifest examples/quickstart/paired_manifest.json --correspondence-mode manifest --temporal-policy uniform_shift --shift-bounds=-50:50 --reference-year 2025 --format json
   ```

All outputs are value-free: synthetic names (`Jordan Example`, `Taylor Example`),
SSNs (`666-77-8888`), EHR hostnames (`synthetic-ehr.example.invalid`), and raw
JSON fragments are never echoed into reports.
