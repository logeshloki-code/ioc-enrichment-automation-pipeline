"""IOC validation, classification, canonicalization and defanging."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

HASH_PATTERNS = {
    32: re.compile(r"^[A-Fa-f0-9]{32}$"),
    40: re.compile(r"^[A-Fa-f0-9]{40}$"),
    64: re.compile(r"^[A-Fa-f0-9]{64}$"),
}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def classify_indicator(value: str) -> tuple[str, str]:
    """Return (canonical_value, type); raise ValueError for unsupported inputs."""
    candidate = value.strip()
    if not candidate:
        raise ValueError("Indicator cannot be blank.")

    try:
        address = ipaddress.ip_address(candidate)
        return str(address), "ipv4" if address.version == 4 else "ipv6"
    except ValueError:
        pass

    if len(candidate) in HASH_PATTERNS and HASH_PATTERNS[len(candidate)].fullmatch(candidate):
        return candidate.lower(), {32: "md5", 40: "sha1", 64: "sha256"}[len(candidate)]

    if candidate.lower().startswith(("http://", "https://")):
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Invalid HTTP(S) URL: {candidate}")
        # Preserve path/query while normalizing scheme and hostname casing.
        netloc = parsed.netloc.lower()
        canonical = parsed._replace(scheme=parsed.scheme.lower(), netloc=netloc).geturl()
        return canonical, "url"

    domain = candidate.rstrip(".").lower()
    if DOMAIN_RE.fullmatch(domain):
        return domain, "domain"

    raise ValueError(f"Unsupported IOC format: {candidate}")


def defang_indicator(value: str, ioc_type: str) -> str:
    """Return a display-safe form suitable for reports and documentation."""
    if ioc_type == "ipv6":
        return value.replace(":", "[:]")
    if ioc_type in {"ipv4", "domain", "url"}:
        safe = value.replace(".", "[.]")
        if safe.startswith("https://"):
            safe = "hxxps://" + safe[len("https://"):]
        elif safe.startswith("http://"):
            safe = "hxxp://" + safe[len("http://"):]
        return safe
    return value
