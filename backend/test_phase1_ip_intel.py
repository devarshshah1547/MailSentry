import os
import sys
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app
from parser import parse_raw_email, extract_ips
from analyzer import analyze_relay_path
from ip_intel import classify_ip, lookup_ip_intelligence, clear_ip_intel_cache

client = TestClient(app)


def test_ip_classification_and_ipv6_extraction():
    assert classify_ip("10.0.0.1")[0] == "private"
    assert classify_ip("172.16.5.4")[0] == "private"
    assert classify_ip("192.168.10.20")[0] == "private"
    assert classify_ip("127.0.0.1")[0] == "loopback"
    assert classify_ip("169.254.1.1")[0] == "link_local"
    assert classify_ip("100.64.0.5")[0] == "reserved"
    assert classify_ip("192.0.2.10")[0] == "reserved"
    assert classify_ip("198.51.100.42")[0] == "reserved"
    assert classify_ip("203.0.113.88")[0] == "reserved"
    assert classify_ip("2001:db8::1")[0] == "reserved"
    assert classify_ip("8.8.4.4")[0] == "public"
    assert classify_ip("2606:4700:4700::1111")[0] == "public"
    assert classify_ip("not-an-ip")[0] == "unavailable"

    # Ensure IPv6 extraction ignores timestamps
    ips = extract_ips("from mail.example ([IPv6:2606:4700:4700::1111]) by mx.target; Tue, 1 Jan 2026 12:05:00 +0000")
    assert ips == ["2606:4700:4700::1111"]


def test_trusted_boundary_ignores_forged_upstream_and_private_hops():
    raw = """Received: from internal-gw.corp.example (internal-gw.corp.example [10.10.1.5])
    by mail.corp.example with ESMTPS; Tue, 10 Nov 2026 10:02:00 +0000
Received: from vps-edge.badhost.net (vps-edge.badhost.net [45.33.32.156])
    by internal-gw.corp.example with ESMTP; Tue, 10 Nov 2026 10:01:45 +0000
Received: from forged-client.local (forged-client.local [192.168.100.9])
    by vps-edge.badhost.net with ESMTP; Tue, 10 Nov 2026 10:01:00 +0000
Received: from fake-origin.example (fake-origin.example [1.1.1.1])
    by forged-client.local with ESMTP; Tue, 10 Nov 2026 10:00:00 +0000
From: Sender <user@example.com>
Subject: Boundary test

Hello world."""
    parsed = parse_raw_email(raw)
    origin_ip, hops = analyze_relay_path(parsed)
    assert origin_ip == "45.33.32.156"
    assert hops[0].status == "UNVERIFIED"
    assert hops[1].status == "UNVERIFIED"
    assert hops[2].label == "Boundary Ingress IP"
    assert hops[2].status == "OK"
    assert hops[3].label == "Final Delivery"


def test_ip_intel_caching_and_proxy_tor_detection():
    clear_ip_intel_cache()
    fake_resp = MagicMock()
    fake_resp.raise_for_status.return_value = None
    fake_resp.json.return_value = {
        "status": "success",
        "country": "Germany",
        "regionName": "Hesse",
        "city": "Frankfurt am Main",
        "lat": 50.1109,
        "lon": 8.6821,
        "isp": "Hetzner Online GmbH",
        "org": "Hetzner Online GmbH",
        "as": "AS24940 Hetzner Online GmbH",
        "asname": "HETZNER-AS",
        "reverse": "tor-exit-01.example.net",
        "proxy": True,
        "hosting": True,
        "query": "45.33.32.156",
    }
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value.get.return_value = fake_resp

    with patch("ip_intel.httpx.Client", return_value=mock_ctx) as mock_client:
        geo1 = lookup_ip_intelligence("45.33.32.156")
        geo2 = lookup_ip_intelligence("45.33.32.156")

        assert mock_client.call_count == 1  # Served from TTL cache on second call
        assert geo1.country == "Germany"
        assert geo1.asn == "AS24940"
        assert geo1.is_vpn_or_proxy is True
        assert geo1.is_hosting is True
        assert geo1.is_tor is True
        assert geo1.intel_status == "verified"
        assert geo2.city == "Frankfurt am Main"


def test_end_to_end_analyze_email_scenarios(monkeypatch):
    clear_ip_intel_cache()
    monkeypatch.setenv("IP_INTEL_ENABLED", "false")

    # 1. Public IP with external lookup disabled -> graceful unavailable
    res_pub = client.post(
        "/analyze-email",
        json={
            "email_content": (
                "Received: from relay.attacker.net ([45.33.32.156]) by mx.company.example; "
                "Tue, 10 Nov 2026 10:00:00 +0000\n"
                "From: alerts@company.example\nSubject: Test\n\nHello."
            )
        },
    )
    assert res_pub.status_code == 200
    d_pub = res_pub.json()
    assert d_pub["ips"]["origin_ip"] == "45.33.32.156"
    assert d_pub["geolocation"]["ip_classification"] == "public"
    assert d_pub["geolocation"]["intel_status"] == "unavailable"
    assert d_pub["geolocation"]["country"] == "Unavailable"

    # 2. Private IP only -> never treated as external attacker origin
    res_priv = client.post(
        "/analyze-email",
        json={
            "email_content": (
                "Received: from app01.internal ([192.168.10.5]) by mx.company.example; "
                "Tue, 10 Nov 2026 10:00:00 +0000\n"
                "From: it@company.example\nSubject: Internal alert\n\nBody text."
            )
        },
    )
    assert res_priv.status_code == 200
    d_priv = res_priv.json()
    assert d_priv["ips"]["origin_ip"] == "No Public Origin IP"
    assert d_priv["geolocation"]["country"] == "Internal Network"
    assert d_priv["geolocation"]["intel_status"] == "internal"

    # 3. Missing Received headers -> graceful fallback
    res_none = client.post(
        "/analyze-email",
        json={"email_content": "From: a@b.com\nSubject: Missing headers\n\nHello."},
    )
    assert res_none.status_code == 200
    d_none = res_none.json()
    assert d_none["ips"]["origin_ip"] == "Unknown"
    assert d_none["relay_path"] == []
    assert d_none["geolocation"]["intel_status"] == "unavailable"
