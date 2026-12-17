import sys
import os
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath("."))

from analyzer import get_geolocation
from ip_intel import clear_ip_intel_cache


def test_geolocation():
    clear_ip_intel_cache()

    # 1. Private & loopback IPs must NEVER call external geolocation APIs
    with patch("ip_intel.httpx.Client") as mock_client:
        geo_loopback = get_geolocation("127.0.0.1")
        assert geo_loopback.country == "Internal Network"
        assert geo_loopback.ip_classification == "loopback"
        assert geo_loopback.intel_status == "internal"

        geo_private = get_geolocation("192.168.1.100")
        assert geo_private.country == "Internal Network"
        assert geo_private.ip_classification == "private"
        assert geo_private.intel_status == "internal"

        geo_reserved = get_geolocation("203.0.113.24")
        assert geo_reserved.ip_classification == "reserved"
        assert geo_reserved.intel_status == "unavailable"

        mock_client.assert_not_called()

    # 2. Public IP resolved via external intelligence provider (mocked HTTP)
    fake_resp = MagicMock()
    fake_resp.raise_for_status.return_value = None
    fake_resp.json.return_value = {
        "status": "success",
        "country": "United States",
        "regionName": "California",
        "city": "Mountain View",
        "lat": 37.422,
        "lon": -122.084,
        "isp": "Google LLC",
        "org": "Google LLC",
        "as": "AS15169 Google LLC",
        "asname": "GOOGLE",
        "reverse": "dns.google",
        "proxy": False,
        "hosting": True,
        "query": "8.8.8.8",
    }
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value.get.return_value = fake_resp

    with patch("ip_intel.httpx.Client", return_value=mock_ctx):
        geo_pub = get_geolocation("8.8.8.8")
        assert geo_pub.country == "United States"
        assert geo_pub.city == "Mountain View"
        assert geo_pub.asn == "AS15169"
        assert geo_pub.isp == "Google LLC"
        assert geo_pub.is_hosting is True
        assert geo_pub.is_vpn_or_proxy is False
        assert geo_pub.intel_status == "verified"

    # 3. Graceful fallback when external intelligence service fails (never fabricates fake data)
    clear_ip_intel_cache()
    with patch("ip_intel.httpx.Client", side_effect=RuntimeError("Network unreachable")):
        geo_fail = get_geolocation("8.8.8.8")
        assert geo_fail.country == "Unavailable"
        assert geo_fail.latitude == 0.0
        assert geo_fail.longitude == 0.0
        assert geo_fail.intel_status == "unavailable"

    print("All Phase 9 tests passed.")


if __name__ == "__main__":
    test_geolocation()
