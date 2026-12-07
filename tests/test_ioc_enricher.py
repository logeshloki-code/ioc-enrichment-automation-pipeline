import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ioc_enricher.engine import EnrichmentEngine, read_indicators
from ioc_enricher.indicators import classify_indicator, defang_indicator
from ioc_enricher.providers import AbuseIPDBProvider, ShodanProvider, VirusTotalProvider
from ioc_enricher.http_client import RateLimitedSession


class IndicatorTests(unittest.TestCase):
    def test_classifies_ipv4_domain_url_and_hash(self):
        self.assertEqual(classify_indicator("198.51.100.1")[1], "ipv4")
        self.assertEqual(classify_indicator("Example.COM")[0], "example.com")
        self.assertEqual(classify_indicator("https://example.com/a")[1], "url")
        self.assertEqual(classify_indicator("00000000000000000000000000000000")[1], "md5")

    def test_rejects_invalid_indicator(self):
        with self.assertRaises(ValueError):
            classify_indicator("not a valid indicator")

    def test_defangs_domain_and_url(self):
        self.assertEqual(defang_indicator("example.com", "domain"), "example[.]com")
        self.assertEqual(defang_indicator("https://example.com/a", "url"), "hxxps://example[.]com/a")
        self.assertEqual(defang_indicator("2001:db8::1", "ipv6"), "2001[:]db8[:][:]1")

    def test_virustotal_adapter_maps_api_response(self):
        provider = VirusTotalProvider("unit-test-key", 0)
        payload = {"data": {"attributes": {"reputation": 12, "last_analysis_stats": {"malicious": 2, "harmless": 70}}}}
        with patch.object(provider.http, "get", return_value=payload) as mocked_get:
            result = provider.query("example.com", "domain")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["data"]["reputation"], 12)
        self.assertIn("/domains/example.com", mocked_get.call_args.args[0])

    def test_shodan_adapter_maps_host_response(self):
        provider = ShodanProvider("unit-test-key", 0)
        payload = {"ip_str": "8.8.8.8", "org": "Example ISP", "ports": [53, 443], "vulns": {"CVE-2024-0001": {}}}
        with patch.object(provider.http, "get", return_value=payload):
            result = provider.query("8.8.8.8", "ipv4")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["data"]["ports"], [53, 443])
        self.assertEqual(result["data"]["vulnerabilities"], ["CVE-2024-0001"])

    def test_abuseipdb_adapter_maps_public_ip_response(self):
        provider = AbuseIPDBProvider("unit-test-key", 0)
        payload = {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0}}
        with patch.object(provider.http, "get", return_value=payload):
            result = provider.query("8.8.8.8", "ipv4")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["data"]["abuse_confidence_score"], 0)

    def test_http_client_retries_rate_limit(self):
        client = RateLimitedSession("TestProvider", min_interval=0, max_retries=1)
        rate_limited = SimpleNamespace(status_code=429, headers={"Retry-After": "0"})
        success = SimpleNamespace(status_code=200, headers={}, json=lambda: {"ok": True})
        with patch.object(client.session, "get", side_effect=[rate_limited, success]) as mocked_get, \
             patch("ioc_enricher.http_client.time.sleep"):
            payload = client.get("https://api.example.test/lookup")
        self.assertEqual(payload, {"ok": True})
        self.assertEqual(mocked_get.call_count, 2)

    def test_private_ip_not_sent_to_abuseipdb(self):
        result = AbuseIPDBProvider("dummy-key", 0).query("192.168.1.10", "ipv4")
        self.assertEqual(result["status"], "not_applicable_private_ip")

    def test_non_ip_not_sent_to_shodan(self):
        result = ShodanProvider("dummy-key", 0).query("example.com", "domain")
        self.assertEqual(result["status"], "not_applicable")


class PipelineTests(unittest.TestCase):
    def test_reader_deduplicates_and_ignores_comments(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "iocs.txt"
            path.write_text("# comment\nExample.com\nexample.com\n198.51.100.1\n", encoding="utf-8")
            self.assertEqual(read_indicators(path), ["example.com", "198.51.100.1"])

    def test_missing_keys_are_reported_without_network_calls(self):
        providers = [VirusTotalProvider(None, 0), ShodanProvider(None, 0), AbuseIPDBProvider(None, 0)]
        report = EnrichmentEngine(providers).run(["example.com"])
        statuses = [r["status"] for r in report["results"][0]["provider_results"]]
        self.assertEqual(statuses, ["skipped_missing_api_key", "not_applicable", "not_applicable"])
        self.assertEqual(report["provider_lookup_count"], 0)


if __name__ == "__main__":
    unittest.main()
