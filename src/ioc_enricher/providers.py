"""VirusTotal, Shodan and AbuseIPDB API adapters."""
from __future__ import annotations

import base64
import ipaddress
import os
from typing import Any
from urllib.parse import quote

from .http_client import RateLimitedSession


class Provider:
    name = "Provider"

    def __init__(self, api_key: str | None, min_interval: float = 1.0):
        self.api_key = api_key.strip() if api_key else ""
        self.http = RateLimitedSession(self.name, min_interval=min_interval)

    def lookup(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        raise NotImplementedError

    def query(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        if not self.api_key:
            return {"provider": self.name, "status": "skipped_missing_api_key"}
        try:
            data = self.lookup(indicator, ioc_type)
            return {"provider": self.name, "status": "ok", "data": data}
        except Exception as exc:  # isolate provider failures so remaining sources still run
            return {"provider": self.name, "status": "error", "error": str(exc)[:240]}


class VirusTotalProvider(Provider):
    name = "VirusTotal"
    BASE = "https://www.virustotal.com/api/v3"

    def lookup(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        if ioc_type in {"ipv4", "ipv6"}:
            path = f"ip_addresses/{quote(indicator, safe='')}"
        elif ioc_type == "domain":
            path = f"domains/{quote(indicator, safe='')}"
        elif ioc_type == "url":
            url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
            path = f"urls/{url_id}"
        elif ioc_type in {"md5", "sha1", "sha256"}:
            path = f"files/{indicator}"
        else:
            return {"message": "IOC type is not supported by this adapter."}
        payload = self.http.get(f"{self.BASE}/{path}", headers={"x-apikey": self.api_key})
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return {
            "reputation": attributes.get("reputation"),
            "last_analysis_stats": {
                key: stats.get(key) for key in ("malicious", "suspicious", "harmless", "undetected") if key in stats
            },
            "last_analysis_date": attributes.get("last_analysis_date"),
            "categories": attributes.get("categories"),
            "meaningful_name": attributes.get("meaningful_name"),
        }


class ShodanProvider(Provider):
    name = "Shodan"
    BASE = "https://api.shodan.io"

    def lookup(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        if ioc_type not in {"ipv4", "ipv6"}:
            return {"not_applicable": f"Shodan host lookup is not used for {ioc_type}."}
        payload = self.http.get(
            f"{self.BASE}/shodan/host/{quote(indicator, safe='')}",
            params={"key": self.api_key},
        )
        return {
            "ip": payload.get("ip_str"),
            "organization": payload.get("org"),
            "isp": payload.get("isp"),
            "country": payload.get("country_name"),
            "hostnames": payload.get("hostnames", [])[:20],
            "ports": payload.get("ports", [])[:50],
            "vulnerabilities": sorted((payload.get("vulns") or {}).keys())[:50],
            "last_update": payload.get("last_update"),
        }

    def query(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        if ioc_type not in {"ipv4", "ipv6"}:
            return {"provider": self.name, "status": "not_applicable"}
        return super().query(indicator, ioc_type)


class AbuseIPDBProvider(Provider):
    name = "AbuseIPDB"
    BASE = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str | None, min_interval: float = 1.0, max_age_days: int = 90):
        super().__init__(api_key, min_interval)
        self.max_age_days = max_age_days

    def lookup(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        if ioc_type not in {"ipv4", "ipv6"}:
            return {"not_applicable": f"AbuseIPDB check is not used for {ioc_type}."}
        address = ipaddress.ip_address(indicator)
        if not address.is_global:
            return {"not_applicable_private_ip": "AbuseIPDB lookup is limited to globally routable IP addresses."}
        payload = self.http.get(
            self.BASE,
            headers={"Key": self.api_key, "Accept": "application/json"},
            params={"ipAddress": indicator, "maxAgeInDays": self.max_age_days, "verbose": ""},
        )
        data = payload.get("data", {})
        return {
            "ip_address": data.get("ipAddress"),
            "is_public": data.get("isPublic"),
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "total_reports": data.get("totalReports"),
            "last_reported_at": data.get("lastReportedAt"),
            "is_tor": data.get("isTor"),
        }

    def query(self, indicator: str, ioc_type: str) -> dict[str, Any]:
        if ioc_type not in {"ipv4", "ipv6"}:
            return {"provider": self.name, "status": "not_applicable"}
        try:
            if not ipaddress.ip_address(indicator).is_global:
                return {"provider": self.name, "status": "not_applicable_private_ip"}
        except ValueError:
            return {"provider": self.name, "status": "not_applicable"}
        return super().query(indicator, ioc_type)


def build_providers(min_interval: float = 1.0, abuseipdb_max_age: int = 90) -> list[Provider]:
    return [
        VirusTotalProvider(os.getenv("VT_API_KEY"), min_interval),
        ShodanProvider(os.getenv("SHODAN_API_KEY"), min_interval),
        AbuseIPDBProvider(os.getenv("ABUSEIPDB_API_KEY"), min_interval, abuseipdb_max_age),
    ]
