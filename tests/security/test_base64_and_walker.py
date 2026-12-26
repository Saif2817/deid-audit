"""Security tests for Base64 decoding boundaries, safe XHTML, and iterative FHIR walker."""

from __future__ import annotations

import base64

import pytest

from deid_audit.limits import ResourceLimits
from deid_audit.sanitizer import ElementSegment, ErrorCode, StructuralPath
from deid_audit.verdict import CoverageReason
from deid_audit.walker import (
    WalkBudget,
    decode_attachment_base64,
    strip_xhtml_text,
    walk_fhir_resource,
)


def _root_att_path() -> StructuralPath:
    return StructuralPath((ElementSegment("DocumentReference"), ElementSegment("data")))


@pytest.mark.security
@pytest.mark.parametrize("decoded_len", [9, 10, 11])  # mod 3 == 0, 1 (==), 2 (=)
def test_base64_exact_limit_with_all_padding_modes(decoded_len: int) -> None:
    payload = b"A" * decoded_len
    encoded = base64.b64encode(payload).decode("ascii")
    limits = ResourceLimits(max_b64_bytes=decoded_len, max_total_b64_decoded_bytes=1024)
    budget = WalkBudget(limits=limits)

    decoded, reason, err = decode_attachment_base64(
        "text/plain; charset=utf-8",
        encoded,
        limits,
        budget,
        file_alias="input_001",
        path=_root_att_path(),
    )
    assert decoded == "A" * decoded_len
    assert reason is None
    assert err is None
    assert budget.total_b64_decoded_bytes == decoded_len


@pytest.mark.security
def test_base64_over_limit_by_one_byte_rejected() -> None:
    encoded = base64.b64encode(b"B" * 11).decode("ascii")
    limits = ResourceLimits(max_b64_bytes=10, max_total_b64_decoded_bytes=1024)
    budget = WalkBudget(limits=limits)

    decoded, reason, err = decode_attachment_base64(
        "text/plain",
        encoded,
        limits,
        budget,
        file_alias="input_001",
        path=_root_att_path(),
    )
    assert decoded is None
    assert reason == CoverageReason.OVERSIZED_ATTACHMENT
    assert err is None or err.error_code == ErrorCode.ERR_B64_SIZE_LIMIT


@pytest.mark.security
def test_base64_invalid_padding_and_alphabet_rejected() -> None:
    limits = ResourceLimits(max_b64_bytes=64, max_total_b64_decoded_bytes=1024)
    for bad in ("QUJD=", "QU$D", "A"):
        budget = WalkBudget(limits=limits)
        decoded, reason, err = decode_attachment_base64(
            "text/plain",
            bad,
            limits,
            budget,
            file_alias="input_001",
            path=_root_att_path(),
        )
        assert decoded is None
        assert reason == CoverageReason.MALFORMED_ATTACHMENT
        assert err is not None
        assert err.error_code == ErrorCode.ERR_MALFORMED_BASE64


@pytest.mark.security
def test_base64_empty_payload_handled_safely() -> None:
    limits = ResourceLimits(max_b64_bytes=64, max_total_b64_decoded_bytes=1024)
    budget = WalkBudget(limits=limits)
    decoded, reason, err = decode_attachment_base64(
        "text/plain",
        "   \r\n\t  ",
        limits,
        budget,
        file_alias="input_001",
        path=_root_att_path(),
    )
    assert decoded == ""
    assert reason == CoverageReason.EMPTY_ATTACHMENT
    assert err is None


@pytest.mark.security
def test_base64_whitespace_flood_and_cumulative_cap() -> None:
    limits = ResourceLimits(max_b64_bytes=12, max_total_b64_decoded_bytes=16)
    budget = WalkBudget(limits=limits)
    # Raw length > 2 * (4 * ((12 + 2) // 3)) = 32
    flood = (" " * 40) + base64.b64encode(b"hello").decode("ascii")
    decoded, reason, err = decode_attachment_base64(
        "text/plain",
        flood,
        limits,
        budget,
        file_alias="input_001",
        path=_root_att_path(),
    )
    assert decoded is None
    assert reason == CoverageReason.OVERSIZED_ATTACHMENT
    assert err is None or err.error_code == ErrorCode.ERR_B64_SIZE_LIMIT

    # Cumulative decoded byte cap
    chunk = base64.b64encode(b"1234567890").decode("ascii")
    d1, r1, e1 = decode_attachment_base64(
        "text/plain", chunk, limits, budget, file_alias="input_001", path=_root_att_path()
    )
    assert d1 == "1234567890"
    assert r1 is None
    assert e1 is None
    d2, r2, e2 = decode_attachment_base64(
        "text/plain", chunk, limits, budget, file_alias="input_001", path=_root_att_path()
    )
    assert d2 is None
    assert r2 == CoverageReason.OVERSIZED_ATTACHMENT
    assert e2 is not None
    assert e2.error_code == ErrorCode.ERR_TOTAL_B64_LIMIT


@pytest.mark.security
@pytest.mark.parametrize(
    "mime",
    [
        "application/pdf",
        "image/png",
        "application/octet-stream",
        "application/gzip",
        "application/zip",
        None,
        "",
    ],
)
def test_base64_non_allowlisted_mime_never_decoded(mime: str | None) -> None:
    limits = ResourceLimits(max_b64_bytes=64, max_total_b64_decoded_bytes=1024)
    budget = WalkBudget(limits=limits)
    encoded = base64.b64encode(b"CANARY_PATIENT_X9K2").decode("ascii")
    decoded, reason, err = decode_attachment_base64(
        mime,
        encoded,
        limits,
        budget,
        file_alias="input_001",
        path=_root_att_path(),
    )
    assert decoded is None
    assert reason == CoverageReason.UNSUPPORTED_ATTACHMENT_MIME
    assert err is None
    assert budget.total_b64_decoded_bytes == 0


@pytest.mark.security
def test_base64_invalid_utf8_records_binary_coverage_reason() -> None:
    limits = ResourceLimits(max_b64_bytes=64, max_total_b64_decoded_bytes=1024)
    budget = WalkBudget(limits=limits)
    encoded = base64.b64encode(b"\xff\xfe\xfd").decode("ascii")
    decoded, reason, err = decode_attachment_base64(
        "text/plain",
        encoded,
        limits,
        budget,
        file_alias="input_001",
        path=_root_att_path(),
    )
    assert decoded is None
    assert reason == CoverageReason.UNSUPPORTED_BINARY_PAYLOAD
    assert err is None


@pytest.mark.security
def test_safe_xhtml_strips_tags_and_ignores_xml_dtd_entities() -> None:
    # Malicious XML entity expansion / DTD MUST NOT expand under html.parser
    malicious = (
        '<!DOCTYPE foo [<!ENTITY xxe "EXPANDED_SECRET">]>'
        "<div><p>Hello &amp; &lt;World&gt; &xxe;</p></div>"
    )
    text = strip_xhtml_text(malicious, max_length=256)
    assert "Hello & <World>" in text
    assert "EXPANDED_SECRET" not in text
    assert "<div>" not in text


@pytest.mark.security
def test_walker_traverses_bundle_contained_extension_value_x_and_xhtml() -> None:
    note_b64 = base64.b64encode(b"Synthetic note text").decode("ascii")
    bundle = {
        "resourceType": "Bundle",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "text": {"status": "generated", "div": "<div><span>Synthetic</span></div>"},
                    "contained": [
                        {
                            "resourceType": "Observation",
                            "extension": [
                                {
                                    "url": "https://example.invalid/custom-ext",
                                    "valueString": "SYNTHETIC_VAL",
                                }
                            ],
                        }
                    ],
                }
            },
            {
                "resource": {
                    "resourceType": "DocumentReference",
                    "content": [
                        {"attachment": {"contentType": "text/plain", "data": note_b64}},
                        {"attachment": {"contentType": "application/pdf", "data": "JVBERi0x"}},
                    ],
                }
            },
        ],
    }
    res = walk_fhir_resource(bundle, ResourceLimits(), file_alias="input_001")
    rendered = [n.path.render() for n in res.nodes]
    assert res.resources_scanned >= 3
    assert any("text.div" in p for p in rendered)
    assert any("contained[0]" in p for p in rendered)
    assert any("valueString" in p for p in rendered)
    assert any("<unallowlisted_extension_url>" in p for p in rendered)
    assert any(n.source_kind == "xhtml_text" for n in res.nodes)
    assert any(n.source_kind == "base64_text" for n in res.nodes)
    assert CoverageReason.UNSUPPORTED_ATTACHMENT_MIME in res.coverage_reasons


@pytest.mark.security
def test_walker_enforces_node_and_total_node_limits() -> None:
    obj = {"resourceType": "Patient", "note": [{"text": f"s{i}"} for i in range(40)]}
    limits = ResourceLimits(max_nodes_per_resource=15, max_total_nodes=100)
    res = walk_fhir_resource(obj, limits, file_alias="input_001")
    assert any(e.error_code == ErrorCode.ERR_NODE_LIMIT for e in res.errors)

    limits2 = ResourceLimits(max_nodes_per_resource=100, max_total_nodes=15)
    budget2 = WalkBudget(limits=limits2)
    res2 = walk_fhir_resource(obj, limits2, file_alias="input_001", budget=budget2)
    assert any(e.error_code == ErrorCode.ERR_TOTAL_NODES_LIMIT for e in res2.errors)
