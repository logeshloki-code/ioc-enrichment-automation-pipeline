# IOC Enrichment Automation Pipeline

A defensive command-line tool that validates and classifies indicators of compromise (IPv4/IPv6, domains, HTTP(S) URLs, and MD5/SHA-1/SHA-256 hashes), queries VirusTotal, Shodan, and AbuseIPDB when API keys are configured, and writes a structured JSON report with defanged indicators.

## Features

- Reads indicators from a text file, skips comments and blank lines, and removes duplicates.
- Validates and canonicalizes supported IOC types.
- Uses fixed provider API endpoints; submitted indicator text is never treated as an arbitrary request URL.
- Applies per-provider request spacing, timeouts, and bounded retries for rate limits and transient server errors.
- Handles missing API keys without failing the whole run.
- Skips provider lookups for unsupported indicator types and private/non-global IP addresses where applicable.
- Defangs values in reports and returns structured JSON results.
- Includes offline unit tests with mocked provider responses; tests do not call real APIs.

> **Scope and privacy:** This tool performs enrichment and reporting only. It does not scan, exploit, execute samples, or block/remediate. API queries disclose the submitted indicator to the provider. Only submit indicators you are authorized to share.

## Requirements

- Python 3.10+
- `requests` (installed from `requirements.txt`)
- Optional API keys: VirusTotal, Shodan, AbuseIPDB

## Install

```bash
python -m venv .venv

# Windows PowerShell
.venv\\Scripts\\Activate.ps1

# macOS / Linux
source .venv/bin/activate

python -m pip install -r requirements.txt
```

## Configure provider keys

Set only the keys you have. Never commit real keys.

**Windows PowerShell:**

```powershell
$env:VT_API_KEY="your_virustotal_key"
$env:SHODAN_API_KEY="your_shodan_key"
$env:ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

**macOS / Linux:**

```bash
export VT_API_KEY="your_virustotal_key"
export SHODAN_API_KEY="your_shodan_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

`.env.example` documents the variable names. The application does not auto-load `.env`; export the variables in your shell or use a trusted local secret manager. `.env` is ignored by Git.

## Run offline (no API keys required)

```bash
python enrich.py --input data/sample_iocs.txt --output reports/enrichment.json
```

Without keys, the tool still validates and defangs the five documentation-only sample indicators and reports provider states such as `skipped_missing_api_key` and `not_applicable`. No live lookups are claimed.

## Run with configured providers

```bash
python enrich.py --input data/sample_iocs.txt --output reports/enrichment.json --delay 1.5 --max-age 90
```

- `--delay`: minimum seconds between requests to the same provider (default `1.0`).
- `--max-age`: AbuseIPDB lookback period in days (default `90`, allowed `1–365`).

## Provider coverage

| IOC type | VirusTotal | Shodan | AbuseIPDB |
|---|---|---|---|
| IPv4 / IPv6 | Yes | Yes | Globally routable IPs only |
| Domain | Yes | Not queried | Not queried |
| HTTP(S) URL | Yes | Not queried | Not queried |
| MD5 / SHA-1 / SHA-256 | Yes | Not queried | Not queried |

Provider states include `ok`, `skipped_missing_api_key`, `not_applicable`, `not_applicable_private_ip`, and `error`. Endpoint access and quotas depend on each provider's account and terms.

## Project structure

```text
.
├── data/sample_iocs.txt
├── examples/sample_enrichment_no_keys.json
├── reports/.gitkeep
├── src/ioc_enricher/
│   ├── __init__.py
│   ├── engine.py
│   ├── http_client.py
│   ├── indicators.py
│   └── providers.py
├── tests/test_ioc_enricher.py
├── .env.example
├── enrich.py
├── requirements.txt
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests use mocked API responses and require no API keys or network calls.

## Suggested portfolio demonstration

1. Run the sample with no keys and show validation, de-duplication, defanging, and skipped-provider states.
2. Configure one provider key locally and query only a benign indicator that you are authorized to submit.
3. Explain the JSON report and provider status/error handling.
4. Capture a terminal screenshot with API keys and private data hidden.

## Official API references

- [VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [Shodan REST API](https://developer.shodan.io/api)
- [AbuseIPDB API v2](https://docs.abuseipdb.com/)

## Security notes

- Never submit confidential, customer-owned, or internal indicators to third-party services without authorization.
- Keep API keys in environment variables or a secret manager. Never put credentials in source code, screenshots, commits, or issue reports.
- Review provider terms, quotas, and data-handling policies before using live lookups.

## License

MIT. See `LICENSE`.