import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app
from domain_intel import (
    analyze_lookalike_domain,
    clear_domain_intel_cache,
    lookup_domain_intelligence,
)

client = TestClient(app)


def test_lookalike_and_typosquatting_detection():
    # Example from prompt: paypal.com vs paypa1-security.com
    m1 = analyze_lookalike_domain("paypa1-security.com")
    assert m1 is not None
    assert m1.target_domain == "paypal.com"
    assert m1.confidence == "heuristic"
    assert "paypal.com" in m1.explanation

    # Homoglyph substitution: 1 -> l, 0 -> o
    m2 = analyze_lookalike_domain("paypa1.com")
    assert m2 is not None
    assert m2.target_domain == "paypal.com"
    assert m2.technique == "homoglyph_substitution"

    m3 = analyze_lookalike_domain("micros0ft.com")
    assert m3 is not None
    assert m3.target_domain == "microsoft.com"

    # Edit distance typosquatting
    m4 = analyze_lookalike_domain("payapl.com")
    assert m4 is not None
    assert m4.target_domain == "paypal.com"
    assert m4.technique == "typosquatting_edit_distance"

    # Genuine domains & subdomains must not be flagged
    assert analyze_lookalike_domain("paypal.com") is None
    assert analyze_lookalike_domain("mail.paypal.com") is None
    assert analyze_lookalike_domain("clean-startup-vendor.org") is None


def test_reserved_tld_skips_external_lookups():
    clear_domain_intel_cache()
    with patch("domain_intel.httpx.Client") as mock_client:
        res = lookup_domain_intelligence("company.example")
        assert res.dns_status == "skipped_reserved"
        assert res.rdap_status == "skipped_reserved"
        mock_client.assert_not_called()


def test_dns_rdap_caching_and_new_domain_not_auto_malicious():
    clear_domain_intel_cache()
    recent_date = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    def fake_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        if "dns.google" in url:
            rtype = (kwargs.get("params") or {}).get("type")
            if rtype == "A":
                resp.json.return_value = {"Answer": [{"data": "93.184.216.34"}]}
            elif rtype == "MX":
                resp.json.return_value = {"Answer": [{"data": "10 mx.freshstartup.io."}]}
            elif rtype == "TXT":
                qname = (kwargs.get("params") or {}).get("name", "")
                if qname.startswith("_dmarc."):
                    resp.json.return_value = {"Answer": [{"data": '"v=DMARC1; p=quarantine;"'}]}
                else:
                    resp.json.return_value = {"Answer": [{"data": '"v=spf1 mx -all"'}]}
            return resp
        if "rdap.org" in url:
            resp.json.return_value = {
                "events": [{"eventAction": "registration", "eventDate": recent_date}],
                "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}],
                "status": ["client transfer prohibited"],
            }
            return resp
        raise AssertionError(f"Unexpected URL: {url}")

    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value.get.side_effect = fake_get

    with patch("domain_intel.httpx.Client", return_value=mock_ctx) as mock_client:
        d1 = lookup_domain_intelligence("freshstartup.io")
        d2 = lookup_domain_intelligence("freshstartup.io")

        assert d1.dns_status == "verified"
        assert d1.a_records == ["93.184.216.34"]
        assert d1.mx_records == ["10 mx.freshstartup.io."]
        assert d1.spf_record == "v=spf1 mx -all"
        assert d1.dmarc_record == "v=DMARC1; p=quarantine;"
        assert d1.rdap_status == "verified"
        assert d1.registrar == "Example Registrar Inc."
        assert d1.domain_age_days is not None and d1.domain_age_days <= 11
        assert any("not proof of malicious intent" in n for n in d1.notes)
        # Cached on second call
        assert d2.registrar == "Example Registrar Inc."
        calls_first = mock_client.call_count
        assert calls_first == 5  # A, MX, TXT, _dmarc TXT, RDAP (cached on second call!)


def test_offline_failure_does_not_fabricate_records():
    clear_domain_intel_cache()
    with patch("domain_intel.httpx.Client", side_effect=RuntimeError("Offline")):
        res = lookup_domain_intelligence("paypa1-security.com")
        assert res.dns_status == "unavailable"
        assert res.rdap_status == "unavailable"
        assert res.a_records == []
        assert res.mx_records == []
        assert res.domain_age_days is None
        assert res.lookalike_match is not None
        assert res.lookalike_match.target_domain == "paypal.com"


def test_domain_intel_endpoint_and_analyze_integration(monkeypatch):
    clear_domain_intel_cache()
    monkeypatch.setenv("DOMAIN_INTEL_ENABLED", "false")
    monkeypatch.setenv("IP_INTEL_ENABLED", "false")

    res_dom = client.post("/domain-intel", json={"domain": "paypa1-security.com"})
    assert res_dom.status_code == 200
    d = res_dom.json()
    assert d["domain"] == "paypa1-security.com"
    assert d["lookalike_match"]["target_domain"] == "paypal.com"
    assert d["dns_status"] == "unavailable"

    res_email = client.post(
        "/analyze-email",
        json={
            "email_content": (
                "From: Security <alert@paypa1-security.com>\n"
                "Subject: Account notice\n\nPlease review your details."
            )
        },
    )
    assert res_email.status_code == 200
    assert res_email.json()["domain_risk"] == "CRITICAL"
