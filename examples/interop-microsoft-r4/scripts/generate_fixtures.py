"""Deterministic 100% synthetic FHIR R4 fixture generator for public interoperability evaluation.

All fixtures are 100% synthetic (RFC 2606 .invalid domains, 555-01xx phone numbers,
666-xx-xxxx invalid-area SSNs, fictional names). Zero real patient data or clinical records.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

BUNDLE_ROOT = Path(__file__).resolve().parents[1]

# Deterministic synthetic PDF stub (not a real document; header + synthetic comment only)
_SYNTHETIC_PDF_B64 = base64.b64encode(
    b"%PDF-1.4\n% Synthetic interop non-executable PDF boundary test fixture\n%%EOF\n"
).decode("ascii")


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


def _write_ndjson(path: Path, records: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(rec, separators=(",", ":"), ensure_ascii=True) for rec in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def build_scenario_a() -> dict[str, object]:
    """Scenario A: Reference.display & Bundle.entry.fullUrl regression fixture."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Patient/pat-syn-a-001",
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-a-001",
                    "name": [{"family": "Vance", "given": ["Elena"]}],
                    "gender": "female",
                    "birthDate": "1982-06-15",
                },
            },
            {
                "fullUrl": "urn:uuid:11111111-1111-4111-8111-111111111102",
                "resource": {
                    "resourceType": "Encounter",
                    "id": "enc-syn-a-001",
                    "status": "finished",
                    "class": {
                        "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                        "code": "AMB",
                        "display": "ambulatory",
                    },
                    "subject": {
                        "reference": "Patient/pat-syn-a-001",
                        "display": "Elena Vance",
                    },
                    "period": {"start": "2024-05-10", "end": "2024-05-11"},
                },
            },
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Observation/obs-syn-a-001",
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-syn-a-001",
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
                    "subject": {
                        "reference": "Patient/pat-syn-a-001",
                        "display": "Elena Vance",
                    },
                    "encounter": {"reference": "Encounter/enc-syn-a-001"},
                    "effectiveDateTime": "2024-05-10",
                },
            },
        ],
    }


def build_scenario_b1() -> dict[str, object]:
    """Scenario B1: Temporal precision & secondary-identifier regression fixture."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:22222222-2222-4222-8222-222222222101",
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-b1-001",
                    "text": {
                        "status": "generated",
                        "div": (
                            '<div xmlns="http://www.w3.org/1999/xhtml">'
                            "Patient Marcus Holloway phone 555-019-2834</div>"
                        ),
                    },
                    "name": [{"family": "Holloway", "given": ["Marcus"]}],
                    "identifier": [
                        {
                            "system": "http://hl7.org/fhir/sid/us-ssn",
                            "value": "666-77-8888",
                        }
                    ],
                    "telecom": [
                        {"system": "phone", "value": "555-019-2834", "use": "home"},
                        {
                            "system": "email",
                            "value": "marcus.holloway@synthetic.invalid",
                            "use": "home",
                        },
                    ],
                    "gender": "male",
                    "birthDate": "1981-09-18",
                    "address": [
                        {
                            "use": "home",
                            "line": ["742 Oakwood Terrace"],
                            "city": "Springfield",
                            "state": "NH",
                            "postalCode": "03601",
                            "country": "US",
                        }
                    ],
                },
            },
            {
                "fullUrl": "urn:uuid:22222222-2222-4222-8222-222222222102",
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-syn-b1-001",
                    "status": "final",
                    "code": {
                        "coding": [
                            {
                                "system": "http://loinc.org",
                                "code": "8867-4",
                                "display": "Heart rate",
                            }
                        ]
                    },
                    "subject": {"reference": "Patient/pat-syn-b1-001"},
                    "effectiveDateTime": "2024-04-12",
                },
            },
        ],
    }


def build_scenario_ndjson_shift() -> dict[str, list[dict[str, object]]]:
    """Shared NDJSON source for Scenario B2 (resource scope drift) and C2 (folder uniform)."""
    return {
        "Patient.ndjson": [
            {
                "resourceType": "Patient",
                "id": "pat-syn-shift-001",
                "name": [{"family": "Sterling", "given": ["Nora"]}],
                "identifier": [
                    {
                        "system": "http://hl7.org/fhir/sid/us-ssn",
                        "value": "666-55-4321",
                    }
                ],
                "gender": "female",
                "birthDate": "1985-04-10",
            }
        ],
        "Encounter.ndjson": [
            {
                "resourceType": "Encounter",
                "id": "enc-syn-shift-001",
                "status": "finished",
                "class": {
                    "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                    "code": "IMP",
                    "display": "inpatient encounter",
                },
                "subject": {
                    "reference": "Patient/pat-syn-shift-001",
                    "display": "Nora Sterling",
                },
                "period": {"start": "2024-03-01", "end": "2024-03-02"},
            }
        ],
        "Observation.ndjson": [
            {
                "resourceType": "Observation",
                "id": "obs-syn-shift-001",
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
                "subject": {
                    "reference": "Patient/pat-syn-shift-001",
                    "display": "Nora Sterling",
                },
                "encounter": {"reference": "Encounter/enc-syn-shift-001"},
                "effectiveDateTime": "2024-03-01",
            }
        ],
    }


def build_scenario_c1() -> dict[str, object]:
    """Scenario C1: Corrected Safe Harbor truncation + negative controls."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Patient/pat-syn-c1-001",
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-c1-001",
                    "text": {
                        "status": "generated",
                        "div": (
                            '<div xmlns="http://www.w3.org/1999/xhtml">'
                            "Patient Jordan May</div>"
                        ),
                    },
                    "name": [{"family": "May", "given": ["Jordan"]}],
                    "telecom": [{"system": "phone", "value": "555-014-9900", "use": "home"}],
                    "identifier": [
                        {
                            "system": "http://hl7.org/fhir/sid/us-ssn",
                            "value": "666-88-1234",
                        }
                    ],
                    "gender": "female",
                    "birthDate": "1984-07-19",
                    "address": [
                        {
                            "use": "home",
                            "line": ["100 Pine Lane"],
                            "city": "Boston",
                            "state": "MA",
                            "postalCode": "02139",
                            "country": "US",
                        }
                    ],
                },
            },
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Patient/pat-syn-c1-002",
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-c1-002",
                    "name": [{"family": "Pendelton", "given": ["Arthur"]}],
                    "gender": "male",
                    "birthDate": "1930-05-12",
                    "address": [
                        {
                            "use": "home",
                            "line": ["12 Birch Hollow"],
                            "city": "Charlestown",
                            "state": "NH",
                            "postalCode": "03601",
                            "country": "US",
                        }
                    ],
                },
            },
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Organization/org-syn-c1-001",
                "resource": {
                    "resourceType": "Organization",
                    "id": "org-syn-c1-001",
                    "name": "Synthetic Regional Medical Center",
                    "identifier": [
                        {
                            "system": "http://hl7.org/fhir/sid/us-npi",
                            "value": "1234567890",
                        }
                    ],
                    "telecom": [{"system": "phone", "value": "555-010-0001", "use": "work"}],
                    "address": [
                        {
                            "line": ["1 Medical Way"],
                            "city": "Boston",
                            "state": "MA",
                            "postalCode": "02115",
                            "country": "US",
                        }
                    ],
                },
            },
            {
                "fullUrl": "https://ehr-west.synthetic.invalid/fhir/Observation/obs-syn-c1-001",
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-syn-c1-001",
                    "status": "final",
                    "extension": [
                        {
                            "url": "http://hl7.org/fhir/StructureDefinition/data-absent-reason",
                            "valueCode": "unknown",
                        }
                    ],
                    "code": {
                        "coding": [
                            {
                                "system": "http://loinc.org",
                                "code": "29463-7",
                                "display": "Body weight in May assessment",
                            }
                        ]
                    },
                    "subject": {
                        "reference": "Patient/pat-syn-c1-001",
                        "display": "Jordan May",
                    },
                    "performer": [{"reference": "Organization/org-syn-c1-001"}],
                    "effectiveDateTime": "2024-08-12",
                },
            },
        ],
    }


def build_scenario_d1() -> dict[str, object]:
    """Scenario D1: Unstructured clinical free-text note & demographic quasi-identifiers."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-d1-001",
                    "name": [{"family": "Alvarez", "given": ["Sam"]}],
                    "gender": "female",
                    "birthDate": "1978-02-14",
                    "address": [
                        {
                            "line": ["88 Cedar Ridge"],
                            "city": "Cheyenne",
                            "state": "WY",
                            "postalCode": "82001",
                        }
                    ],
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-syn-d1-001",
                    "status": "final",
                    "code": {
                        "coding": [
                            {
                                "system": "http://loinc.org",
                                "code": "8302-2",
                                "display": "Body height",
                            }
                        ]
                    },
                    "subject": {"reference": "Patient/pat-syn-d1-001"},
                    "effectiveDateTime": "2024-09-01",
                    "note": [
                        {
                            "text": (
                                "Follow-up discussed with spouse Evelyn Mercer at Northgate "
                                "Regional Oncology Wing B regarding rare enzyme deficiency."
                            )
                        }
                    ],
                }
            },
        ],
    }


def build_scenario_d2() -> dict[str, object]:
    """Scenario D2: Out-of-scope recognized FHIR R4 resource type (Appointment)."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Appointment",
                    "id": "app-syn-d2-001",
                    "status": "booked",
                    "description": "Routine follow-up desk appointment",
                    "comment": "Arrived via south lobby",
                    "participant": [{"status": "accepted"}],
                }
            }
        ],
    }


def build_scenario_d3() -> dict[str, object]:
    """Scenario D3: Unsupported binary Attachment MIME (application/pdf)."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-d3-001",
                    "name": [{"family": "Keller", "given": ["Robin"]}],
                    "birthDate": "1988-11-03",
                }
            },
            {
                "resource": {
                    "resourceType": "DocumentReference",
                    "id": "doc-syn-d3-001",
                    "status": "current",
                    "subject": {"reference": "Patient/pat-syn-d3-001"},
                    "content": [
                        {
                            "attachment": {
                                "contentType": "application/pdf",
                                "data": _SYNTHETIC_PDF_B64,
                            }
                        }
                    ],
                }
            },
        ],
    }


def build_scenario_d4() -> dict[str, object]:
    """Scenario D4: Year-only birthDate audited without --reference-year."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-d4-001",
                    "name": [{"family": "Lin", "given": ["Casey"]}],
                    "birthDate": "1984-01-20",
                }
            }
        ],
    }


def build_scenario_d5() -> dict[str, object]:
    """Scenario D5: Unallowlisted custom Extension boundary (URL masked structurally)."""
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-syn-d5-001",
                    "name": [{"family": "Sato", "given": ["Kenji"]}],
                    "birthDate": "1979-03-22",
                    "extension": [
                        {
                            "url": "http://synthetic-ehr.invalid/fhir/StructureDefinition/local-ward-code",
                            "valueString": "Ward-7B-North",
                        }
                    ],
                }
            }
        ],
    }


def generate_all(fixtures_dir: Path) -> None:
    _write_json(fixtures_dir / "scenario_a_source.json", build_scenario_a())
    _write_json(fixtures_dir / "scenario_b1_source.json", build_scenario_b1())

    ndjson_shift = build_scenario_ndjson_shift()
    for fname, recs in ndjson_shift.items():
        _write_ndjson(fixtures_dir / "scenario_b2_source_ndjson" / fname, recs)
        _write_ndjson(fixtures_dir / "scenario_c2_source_ndjson" / fname, recs)

    _write_json(fixtures_dir / "scenario_c1_source.json", build_scenario_c1())
    _write_json(fixtures_dir / "scenario_d1_source.json", build_scenario_d1())
    _write_json(fixtures_dir / "scenario_d2_source.json", build_scenario_d2())
    _write_json(fixtures_dir / "scenario_d3_source.json", build_scenario_d3())
    _write_json(fixtures_dir / "scenario_d4_source.json", build_scenario_d4())
    _write_json(fixtures_dir / "scenario_d5_source.json", build_scenario_d5())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures-dir", type=Path, default=BUNDLE_ROOT / "fixtures")
    args = parser.parse_args()
    generate_all(args.fixtures_dir)


if __name__ == "__main__":
    main()
