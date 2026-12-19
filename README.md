# IOC Enrichment & Triage Tool

A Python command-line tool that speeds up SOC alert triage. Give it a list of IOCs (IPs, domains, file hashes) from an alert and it enriches each one with **VirusTotal** and **AbuseIPDB**, assigns a triage verdict, and writes a report.

## Why this exists
During L1 triage, analysts look up the same IOCs by hand across several threat-intel sites. This tool does the lookups in one run, applies consistent verdict logic, and produces a report that can be attached to a ticket or escalation.

## Features
- Detects IOC type automatically (IPv4/IPv6, domain, MD5/SHA1/SHA256)
- Accepts defanged IOCs (`hxxp://evil[.]com`) and URLs
- VirusTotal enrichment for IPs, domains and hashes; AbuseIPDB confidence score for IPs
- Verdicts: `malicious`, `suspicious`, `clean`, `unknown`, each with a suggested next step
- 24-hour local cache to avoid repeat lookups and save API quota
- Free-tier friendly: delay between VirusTotal calls and retry on rate limits
- CSV or JSON output

## Setup
```bash
git clone https://github.com/skmuneeb/ioc-enrichment-triage.git
cd ioc-enrichment-triage
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

export VT_API_KEY="your_virustotal_key"             # Windows: set VT_API_KEY=...
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
```
Free API keys: [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com). Keys are read from environment variables and are never stored in the code.

## Usage
```bash
python ioc_enrich.py sample_iocs.txt                    # CSV report: ioc_report.csv
python ioc_enrich.py sample_iocs.txt -o report.json     # JSON report
python ioc_enrich.py iocs.txt --delay 0                 # paid VT key: no delay
python ioc_enrich.py iocs.txt --no-cache                # force fresh lookups
```

## Verdict logic
| Verdict | Condition | Suggested action |
|---|---|---|
| malicious | VT malicious detections >= 3 or AbuseIPDB score >= 75 | Escalate to L2, block/contain |
| suspicious | VT malicious/suspicious >= 1 or AbuseIPDB score >= 25 | Investigate context further |
| unknown | No intel found | Rely on alert context |
| clean | No detections | Close if context is benign |

Thresholds are simple on purpose so they are easy to explain and tune. Threat intel alone is never proof: always check the asset, user and surrounding activity.

## Example console output
Illustrative values using reserved documentation addresses:
```
[malicious ] 203.0.113.50
[clean     ] example.com
[unknown   ] 198.51.100.7
[skip] not-an-ioc: not a valid IP, domain or hash

Report saved to ioc_report.csv | {'malicious': 1, 'suspicious': 0, 'clean': 1, 'unknown': 1}
```
The CSV report has one row per IOC with columns: `ioc, type, verdict, vt_malicious, vt_suspicious, vt_harmless, vt_undetected, vt_reputation, abuse_score, abuse_reports, country, isp, triage_note, checked_at`.

## Tests
```bash
pytest
```

## Limitations and future work
- Add URL and email-header lookups
- Add Splunk/Sentinel-friendly export formats
- Add Shodan and other enrichment sources
- Batch mode with parallel lookups for paid API tiers

## Disclaimer
For defensive and educational use. Respect each API's terms of service and rate limits.
