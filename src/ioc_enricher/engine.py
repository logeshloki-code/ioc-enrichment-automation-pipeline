"""Input handling and orchestration for IOC enrichment."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .indicators import classify_indicator, defang_indicator


def read_indicators(path: Path) -> list[str]:
    if not path.exists() or not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    accepted: list[str] = []
    seen: set[str] = set()
    invalid: list[str] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            canonical, _ = classify_indicator(value)
        except ValueError:
            invalid.append(f"line {line_number}")
            continue
        if canonical not in seen:
            seen.add(canonical)
            accepted.append(canonical)
    if invalid:
        raise ValueError("Unsupported indicator format on " + ", ".join(invalid) + ". Correct or remove invalid lines and rerun.")
    if not accepted:
        raise ValueError("No valid indicators found in the input file.")
    return accepted


class EnrichmentEngine:
    def __init__(self, providers: Iterable[Any]):
        self.providers = list(providers)

    def run(self, indicators: list[str]) -> dict[str, Any]:
        results = []
        lookup_count = 0
        error_count = 0
        for raw_indicator in indicators:
            canonical, ioc_type = classify_indicator(raw_indicator)
            provider_results = []
            for provider in self.providers:
                result = provider.query(canonical, ioc_type)
                provider_results.append(result)
                if result.get("status") in {"ok", "error"}:
                    lookup_count += 1
                if result.get("status") == "error":
                    error_count += 1
            results.append({
                "indicator": defang_indicator(canonical, ioc_type),
                "ioc_type": ioc_type,
                "provider_results": provider_results,
            })
        return {
            "project": "ioc-enrichment-automation-pipeline",
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "indicator_count": len(results),
            "provider_lookup_count": lookup_count,
            "provider_error_count": error_count,
            "results": results,
            "disclaimer": "Enrichment only. No scanning, exploitation, or remediation actions were performed.",
        }
