# Standards and Format Matrix

| Standard / Specification | Relevance to `deid-audit` | v0.1.0 Scope | Notes / Disclaimers |
| --- | --- | --- | --- |
| HL7(R) FHIR(R) R4 JSON (`4.0.1`) | Core structural target | Closed structural inventory of core R4 resources, datatypes, `Bundle`, `contained`, `extension`, `value[x]`, `text.div`, and `Attachment`; rejection of input that declares another FHIR version or contains R5-only elements (`ERR_UNSUPPORTED_FHIR_VERSION`). | Descriptive reference only; not affiliated with or endorsed by HL7. |
| 45 CFR §164.514(b)(2) (HIPAA Safe Harbor) | Structural inspiration for built-in subset profile | `hipaa-safe-harbor-tech-subset-r4.toml` checks a limited technical subset including 17 pinned 2000 Census ZIP3 prefixes (`036`–`893`), explicit `--reference-year` age > 89, sub-year dates, names, contacts, direct IDs, media, and high-precision patterns. | NOT HIPAA certification, NOT Expert Determination; entities must verify current US Census Bureau data. |
| IHE ITI De-Identification Handbook `2.0.0` (`ihe.iti.deid#2.0.0`) | Normative IHE implementation guidance (generated `2026-10-17`, based on FHIR R4 `4.0.1`) | Background rationale only; `deid-audit` supports repeatable test-data validation and periodic re-auditing of de-identification outputs. | Non-binding guidance (NOT a binding legal mandate). `process.html` recommends test-data validation, operational validation, and periodic monitoring/auditing; `concepts.html` / `ihe-use.html` advise recipient-perspective assessment and recipient-side verification before use. |
| HL7 FHIR DAPL `1.0.0-ballot` (`hl7.fhir.us.dapl#1.0.0-ballot`, `2026MAY`) | Trial-use ballot alignment (Maturity Level `2`, generated `2026-05-08`) | `hl7-dapl-ballot-subset-r4.toml` checks `Reference.display`, `text.div`, `contained`, sub-year clinical dates, and core `Patient` identifiers. | Non-binding Trial-use draft (*"No current official version has been published yet"*). Defines output profiles only — not verification/audit tooling. |
| HL7 FHIR DARTS `1.0.0-ballot` (`hl7.fhir.us.darts#1.0.0-ballot`, `2026MAY`) | Trial-use ballot context (Maturity Level `2`, generated `2026-05-08`) | External service context only; not implemented as a service client or server in `deid-audit`. | Non-binding Trial-use draft (*"No current official version has been published yet"*). Defines transformation service `OperationDefinition`s with zero built-in audit or verify operations (`index.html`, `spec.html`). |
| OASIS SARIF `2.1.0` | Interoperability report export | `exporters.export_sarif()` emits conformant schema string metadata (zero network fetch), opaque `artifactLocation.uri`, omitted `region.snippet`, static messages, and structural-only `partialFingerprints`. | Value-free invariant strictly enforced. |
| TOML (`tomllib`) | Declarative policy profiles | Stdlib-only `tomllib.loads()` with typed 8-field provenance schema validation and zero CWD auto-discovery. | Never uses PyYAML or executable configs. |
| NDJSON (Newline Delimited JSON) | Bulk FHIR export format | True line-by-line bounded reader (`iter_bounded_ndjson_lines`) plus two-pass cross-file referential indexing. | Enforces `max_ndjson_line_bytes`, `max_total_bytes`, and ref-index caps. |
| RFC 8259 (JSON) | Input syntax & serialization | Strict UTF-8, pre-parse depth guard, duplicate-key rejection, finite IEEE-754 numbers only (`allow_nan=False`). | Stricter than permissive Python `json.loads()` defaults. |
| RFC 4648 (Base64) | `Attachment.data` decoding | Strict padded decoding (`validate=True`) after whitespace-flood guard and text MIME allowlist check. | Binary/archive/unknown MIME types are never decoded. |
| WHATWG HTML / XHTML subset | `Narrative.text.div` | Stdlib `html.parser.HTMLParser` tag stripping and entity unescaping only. | Never uses XML DTD/entity-expanding parsers (`xml.etree`, `lxml`). |
| PEP 517 / PEP 621 | Python packaging | `flit_core.buildapi` build backend, `pyproject.toml`, `dependencies = []`, `deid-audit` console script, bundled `.toml` profiles and synthetic demo JSON. | Zero runtime dependencies. |
| Apache-2.0 & DCO 1.1 | Licensing & provenance | Full Apache-2.0 `LICENSE`, `NOTICE`, and `Signed-off-by` commit trailers. | DCO is an origin attestation, not cryptographic commit signing. |

## Regulatory Frameworks (Non-Certification Notice)

`deid-audit` does **not** certify compliance with HIPAA (US), GDPR (EU), EHDS
(EU), DPDP (India), or any other privacy law or regulation. Built-in profiles
assist with automated regression testing only and do not substitute for legal
or privacy review.
