# Third-Party Notices and Attribution

This evaluation bundle pairs `deid-audit` (`v0.1.1` and `v0.1.2`, Apache License 2.0) with an unmodified external open-source FHIR R4 anonymization engine for reproducible interoperability verification.

**No third-party binaries or source code are redistributed in this bundle.** The reproduction script downloads the pinned external release archive on demand from its official GitHub Release URL and verifies its SHA-256 digest before execution.

---

## 1. Microsoft `Tools-for-Health-Data-Anonymization` (`v4.2.2`)

- **Repository:** `https://github.com/microsoft/Tools-for-Health-Data-Anonymization`
- **Pinned Version / Commit:** `v4.2.2` (`ebb8f3017c99e9895c2fea66037c45c4b879ba27`)
- **Downloaded Release Asset:** `Microsoft.Health.Fhir.Anonymizer.R4.CommandLineTool.zip` (`4,549,520` bytes, SHA-256 `ee30fb393246f2257f5244d0c510d5b0cfc7004c14505bf4df59cefbb21ea76a`)
- **License:** MIT License

```text
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. HL7® FHIR® Trademarks

FHIR® is the registered trademark of Health Level Seven International (HL7). Reference to HL7® FHIR® R4 (`4.0.1`) or ballot profiles in this evaluation bundle does not constitute HL7 endorsement, certification, or conformance verification.

---

## 3. `deid-audit`

- **Repository:** `https://github.com/Saif2817/deid-audit`
- **License:** Apache License, Version 2.0 (see repository `LICENSE` and `NOTICE`)
- **Runtime Dependencies:** None (`Requires-Dist: []`, Python 3.11+ standard library only)
