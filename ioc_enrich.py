#!/usr/bin/env python3
"""IOC Enrichment & Triage Tool.

Reads a file of IOCs (IPs, domains, file hashes), enriches them with
VirusTotal and AbuseIPDB, assigns a triage verdict, and writes a CSV/JSON report.

API keys are read from environment variables:
    VT_API_KEY          VirusTotal API key
    ABUSEIPDB_API_KEY   AbuseIPDB API key
"""
import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_FILE = Path(".ioc_cache.json")
CACHE_TTL = 24 * 3600  # seconds
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
HEX_RE = re.compile(r"^[a-f0-9]+$", re.I)


def refang(ioc: str) -> str:
    """Convert defanged IOCs (hxxp, [.]) back to normal form."""
    return (ioc.strip().replace("[.]", ".").replace("(.)", ".")
            .replace("hxxp", "http").replace("[:]", ":"))


def classify(ioc: str):
    """Return 'ip', 'domain', 'hash' or None."""
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if len(ioc) in HASH_LENGTHS and HEX_RE.match(ioc):
        return "hash"
    if DOMAIN_RE.match(ioc):
        return "domain"
    return None


def load_iocs(path: str):
    seen, iocs = set(), []
    for line in Path(path).read_text().splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        value = refang(line).lower()
        if value.startswith("http"):  # reduce URLs to the host
            value = re.sub(r"^https?://", "", value).split("/")[0].split(":")[0]
        if value not in seen:
            seen.add(value)
            iocs.append(value)
    return iocs


def load_cache():
    if CACHE_FILE.exists():
        try:
            return json.loads(CACHE_FILE.read_text())
        except json.JSONDecodeError:
            return {}
    return {}


def save_cache(cache):
    CACHE_FILE.write_text(json.dumps(cache, indent=2))


def vt_lookup(ioc, kind, api_key, retries=3):
    path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
    for attempt in range(retries):
        r = requests.get(f"{VT_BASE}/{path}/{ioc}", headers={"x-apikey": api_key}, timeout=30)
        if r.status_code == 429:  # rate limited: back off and retry
            time.sleep(30 * (attempt + 1))
            continue
        if r.status_code == 404:
            return {"vt_found": False}
        r.raise_for_status()
        attrs = r.json()["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        return {
            "vt_found": True,
            "vt_malicious": stats.get("malicious", 0),
            "vt_suspicious": stats.get("suspicious", 0),
            "vt_harmless": stats.get("harmless", 0),
            "vt_undetected": stats.get("undetected", 0),
            "vt_reputation": attrs.get("reputation"),
        }
    raise RuntimeError("VirusTotal rate limit: retries exhausted")


def abuse_lookup(ip, api_key):
    r = requests.get(
        ABUSE_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=30,
    )
    r.raise_for_status()
    d = r.json()["data"]
    return {
        "abuse_score": d.get("abuseConfidenceScore"),
        "abuse_reports": d.get("totalReports"),
        "country": d.get("countryCode"),
        "isp": d.get("isp"),
    }


def verdict(row):
    """Simple, explainable triage logic. Tune thresholds to your environment."""
    mal = row.get("vt_malicious") or 0
    sus = row.get("vt_suspicious") or 0
    abuse = row.get("abuse_score") or 0
    if mal >= 3 or abuse >= 75:
        return "malicious", "Escalate to L2: block/contain and check for related activity"
    if mal >= 1 or sus >= 1 or abuse >= 25:
        return "suspicious", "Investigate further: check context, asset and user activity"
    if row.get("vt_found") is False and row.get("abuse_score") is None:
        return "unknown", "No intel found: rely on alert context"
    return "clean", "No action from intel alone; close if context is benign"


def enrich(ioc, kind, vt_key, abuse_key):
    row = {"ioc": ioc, "type": kind}
    if vt_key:
        row.update(vt_lookup(ioc, kind, vt_key))
    if kind == "ip" and abuse_key:
        row.update(abuse_lookup(ioc, abuse_key))
    row["verdict"], row["triage_note"] = verdict(row)
    return row


FIELDS = ["ioc", "type", "verdict", "vt_malicious", "vt_suspicious", "vt_harmless",
          "vt_undetected", "vt_reputation", "abuse_score", "abuse_reports",
          "country", "isp", "triage_note", "checked_at"]


def write_report(rows, out):
    if out.lower().endswith(".json"):
        Path(out).write_text(json.dumps(rows, indent=2))
    else:
        with open(out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)


def main():
    p = argparse.ArgumentParser(description="Enrich IOCs with VirusTotal and AbuseIPDB.")
    p.add_argument("input", help="text file with one IOC per line")
    p.add_argument("-o", "--output", default="ioc_report.csv", help="report path (.csv or .json)")
    p.add_argument("--no-cache", action="store_true", help="ignore the local 24h cache")
    p.add_argument("--delay", type=float, default=15.0,
                   help="seconds between VirusTotal calls (free tier: 4 requests/min)")
    args = p.parse_args()

    vt_key = os.getenv("VT_API_KEY")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY")
    if not vt_key and not abuse_key:
        sys.exit("Set VT_API_KEY and/or ABUSEIPDB_API_KEY environment variables.")

    cache = {} if args.no_cache else load_cache()
    rows = []
    for ioc in load_iocs(args.input):
        kind = classify(ioc)
        if kind is None:
            print(f"[skip] {ioc}: not a valid IP, domain or hash")
            continue
        cached = cache.get(ioc)
        if cached and time.time() - cached["ts"] < CACHE_TTL:
            row = cached["row"]
            print(f"[cache] {ioc}")
        else:
            try:
                row = enrich(ioc, kind, vt_key, abuse_key)
            except (requests.RequestException, RuntimeError) as e:
                print(f"[error] {ioc}: {e}")
                continue
            row["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            cache[ioc] = {"ts": time.time(), "row": row}
            save_cache(cache)
            print(f"[{row['verdict']:<10}] {ioc}")
            if vt_key:
                time.sleep(args.delay)
        rows.append(row)

    write_report(rows, args.output)
    counts = {v: sum(r["verdict"] == v for r in rows) for v in ("malicious", "suspicious", "clean", "unknown")}
    print(f"\nReport saved to {args.output} | {counts}")


if __name__ == "__main__":
    main()
