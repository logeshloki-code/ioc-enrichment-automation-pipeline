#!/usr/bin/env python3
"""Convenience entry point for the IOC enrichment pipeline."""
from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from ioc_enricher.engine import EnrichmentEngine, read_indicators  # noqa: E402
from ioc_enricher.providers import build_providers  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate, defang, and enrich IOCs with threat-intelligence APIs.")
    parser.add_argument("--input", required=True, help="Text file with one IOC per line")
    parser.add_argument("--output", default="reports/enrichment.json", help="Output JSON report")
    parser.add_argument("--delay", type=float, default=1.0, help="Minimum seconds between calls to each provider")
    parser.add_argument("--max-age", type=int, default=90, help="AbuseIPDB lookback period in days")
    args = parser.parse_args()

    if args.delay < 0 or args.max_age < 1 or args.max_age > 365:
        parser.error("--delay must be >= 0 and --max-age must be between 1 and 365")

    try:
        indicators = read_indicators(Path(args.input))
        providers = build_providers(min_interval=args.delay, abuseipdb_max_age=args.max_age)
        report = EnrichmentEngine(providers).run(indicators)
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Indicators accepted : {report['indicator_count']}")
        print(f"Provider lookups    : {report['provider_lookup_count']}")
        print(f"Provider errors     : {report['provider_error_count']}")
        print(f"Report written      : {output_path}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
