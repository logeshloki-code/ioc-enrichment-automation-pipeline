"""Small HTTP helper with per-provider rate limiting and bounded retries."""
from __future__ import annotations

import time
from typing import Any

import requests


class ProviderHTTPError(RuntimeError):
    """A sanitized API error that never includes response bodies or secret URLs."""


class RateLimitedSession:
    def __init__(self, provider: str, min_interval: float = 1.0, max_retries: int = 2, timeout: float = 15.0):
        self.provider = provider
        self.min_interval = max(0.0, min_interval)
        self.max_retries = max(0, max_retries)
        self.timeout = timeout
        self.session = requests.Session()
        self._last_request = 0.0

    def get(self, url: str, **kwargs: Any) -> dict[str, Any]:
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            try:
                response = self.session.get(url, timeout=self.timeout, **kwargs)
                self._last_request = time.monotonic()
            except requests.RequestException as exc:
                if attempt < self.max_retries:
                    time.sleep(min(2 ** attempt, 4))
                    continue
                raise ProviderHTTPError(f"{self.provider}: network request failed ({exc.__class__.__name__}).") from None

            if response.status_code == 429 or response.status_code >= 500:
                if attempt < self.max_retries:
                    retry_after = response.headers.get("Retry-After", "")
                    try:
                        delay = min(max(float(retry_after), 0.0), 10.0) if retry_after else min(2 ** attempt, 4)
                    except ValueError:
                        delay = min(2 ** attempt, 4)
                    time.sleep(delay)
                    continue
            if response.status_code >= 400:
                raise ProviderHTTPError(f"{self.provider}: API returned HTTP {response.status_code}.")
            try:
                payload = response.json()
            except ValueError:
                raise ProviderHTTPError(f"{self.provider}: API returned invalid JSON.") from None
            if not isinstance(payload, dict):
                raise ProviderHTTPError(f"{self.provider}: API returned an unexpected response format.")
            return payload
        raise ProviderHTTPError(f"{self.provider}: request retry limit reached.")
