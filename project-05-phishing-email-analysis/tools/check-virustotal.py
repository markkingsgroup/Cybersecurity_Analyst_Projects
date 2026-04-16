#!/usr/bin/env python3
"""
check-virustotal.py — IOC Enrichment with VirusTotal & AbuseIPDB
Project 05: Phishing Email Analysis and IOC Extraction
MarkKings Group LLC | By Akam Dasi

PURPOSE: Takes an IOC list file (from extract-iocs.py output),
         queries VirusTotal and AbuseIPDB APIs, and outputs an
         enriched CSV report for the analyst.

USAGE:
    python3 check-virustotal.py --ioc-file iocs.txt --output enriched-iocs.csv

API KEYS:
    Set as environment variables or in a .env file:
    VIRUSTOTAL_API_KEY=your_key_here
    ABUSEIPDB_API_KEY=your_key_here

NOTE: Free VirusTotal API = 4 requests/minute, 500/day.
      The script automatically throttles to respect rate limits.

WARNING: FOR AUTHORIZED ANALYSIS ONLY.
"""

import os
import sys
import csv
import time
import json
import hashlib
import argparse
import requests
from datetime import datetime
from urllib.parse import quote


# ============================================================
# CONFIGURATION
# ============================================================

VT_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY', '')
ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY', '')

VT_BASE_URL = 'https://www.virustotal.com/api/v3'
ABUSEIPDB_BASE_URL = 'https://api.abuseipdb.com/api/v2'

# Rate limiting: Free VT API = 4 requests/minute
VT_RATE_LIMIT_DELAY = 16  # seconds between requests (safe for free tier)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def load_env():
    """Load API keys from .env file if not in environment."""
    env_file = os.path.join(os.path.dirname(__file__), '..', '.env')
    if os.path.exists(env_file):
        with open(env_file, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    key, value = line.split('=', 1)
                    os.environ.setdefault(key.strip(), value.strip())
    global VT_API_KEY, ABUSEIPDB_API_KEY
    VT_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY', '')
    ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY', '')


def vt_headers():
    return {'x-apikey': VT_API_KEY, 'Accept': 'application/json'}


def check_ip_virustotal(ip_address):
    """Query VirusTotal for an IP address."""
    if not VT_API_KEY:
        return {'error': 'No VT API key configured'}

    url = f'{VT_BASE_URL}/ip_addresses/{ip_address}'
    try:
        resp = requests.get(url, headers=vt_headers(), timeout=15)
        if resp.status_code == 200:
            data = resp.json().get('data', {}).get('attributes', {})
            last_analysis = data.get('last_analysis_stats', {})
            return {
                'ioc_type': 'IP',
                'ioc_value': ip_address,
                'vt_malicious': last_analysis.get('malicious', 0),
                'vt_suspicious': last_analysis.get('suspicious', 0),
                'vt_harmless': last_analysis.get('harmless', 0),
                'vt_undetected': last_analysis.get('undetected', 0),
                'vt_total': sum(last_analysis.values()),
                'vt_country': data.get('country', 'Unknown'),
                'vt_asn': data.get('asn', 'Unknown'),
                'vt_as_owner': data.get('as_owner', 'Unknown'),
                'vt_reputation': data.get('reputation', 0),
                'vt_categories': str(list(data.get('categories', {}).values())[:3]),
                'vt_url': f'https://www.virustotal.com/gui/ip-address/{ip_address}',
                'verdict': 'MALICIOUS' if last_analysis.get('malicious', 0) > 0 else
                           'SUSPICIOUS' if last_analysis.get('suspicious', 0) > 0 else 'CLEAN',
            }
        elif resp.status_code == 404:
            return {'ioc_type': 'IP', 'ioc_value': ip_address, 'verdict': 'NOT_FOUND',
                    'vt_malicious': 0, 'vt_url': f'https://www.virustotal.com/gui/ip-address/{ip_address}'}
        elif resp.status_code == 401:
            return {'error': 'Invalid or expired VirusTotal API key'}
        else:
            return {'error': f'VT API returned status {resp.status_code}'}
    except requests.RequestException as e:
        return {'error': str(e)}


def check_domain_virustotal(domain):
    """Query VirusTotal for a domain."""
    if not VT_API_KEY:
        return {'error': 'No VT API key configured'}

    url = f'{VT_BASE_URL}/domains/{domain}'
    try:
        resp = requests.get(url, headers=vt_headers(), timeout=15)
        if resp.status_code == 200:
            data = resp.json().get('data', {}).get('attributes', {})
            last_analysis = data.get('last_analysis_stats', {})
            return {
                'ioc_type': 'Domain',
                'ioc_value': domain,
                'vt_malicious': last_analysis.get('malicious', 0),
                'vt_suspicious': last_analysis.get('suspicious', 0),
                'vt_harmless': last_analysis.get('harmless', 0),
                'vt_undetected': last_analysis.get('undetected', 0),
                'vt_total': sum(last_analysis.values()),
                'vt_registrar': data.get('registrar', 'Unknown'),
                'vt_creation_date': data.get('creation_date', 'Unknown'),
                'vt_reputation': data.get('reputation', 0),
                'vt_categories': str(list(data.get('categories', {}).values())[:3]),
                'vt_url': f'https://www.virustotal.com/gui/domain/{domain}',
                'verdict': 'MALICIOUS' if last_analysis.get('malicious', 0) > 0 else
                           'SUSPICIOUS' if last_analysis.get('suspicious', 0) > 0 else 'CLEAN',
            }
        else:
            return {'ioc_type': 'Domain', 'ioc_value': domain,
                    'verdict': f'API_ERROR_{resp.status_code}',
                    'vt_malicious': 0,
                    'vt_url': f'https://www.virustotal.com/gui/domain/{domain}'}
    except requests.RequestException as e:
        return {'error': str(e)}


def check_url_virustotal(url_to_check):
    """Query VirusTotal for a URL."""
    if not VT_API_KEY:
        return {'error': 'No VT API key configured'}

    # VT v3 URL lookup requires base64url encoding of the URL
    import base64
    url_id = base64.urlsafe_b64encode(url_to_check.encode()).decode().strip('=')

    url = f'{VT_BASE_URL}/urls/{url_id}'
    try:
        resp = requests.get(url, headers=vt_headers(), timeout=15)
        if resp.status_code == 200:
            data = resp.json().get('data', {}).get('attributes', {})
            last_analysis = data.get('last_analysis_stats', {})
            return {
                'ioc_type': 'URL',
                'ioc_value': url_to_check[:100] + ('...' if len(url_to_check) > 100 else ''),
                'vt_malicious': last_analysis.get('malicious', 0),
                'vt_suspicious': last_analysis.get('suspicious', 0),
                'vt_harmless': last_analysis.get('harmless', 0),
                'vt_undetected': last_analysis.get('undetected', 0),
                'vt_total': sum(last_analysis.values()),
                'vt_categories': str(list(data.get('categories', {}).values())[:3]),
                'vt_url': f'https://www.virustotal.com/gui/url/{url_id}',
                'verdict': 'MALICIOUS' if last_analysis.get('malicious', 0) > 0 else
                           'SUSPICIOUS' if last_analysis.get('suspicious', 0) > 0 else 'CLEAN',
            }
        else:
            return {'ioc_type': 'URL', 'ioc_value': url_to_check[:80],
                    'verdict': f'NOT_FOUND', 'vt_malicious': 0,
                    'vt_url': f'https://www.virustotal.com/gui/url/{url_id}'}
    except requests.RequestException as e:
        return {'error': str(e)}


def check_ip_abuseipdb(ip_address):
    """Query AbuseIPDB for an IP."""
    if not ABUSEIPDB_API_KEY:
        return {}

    try:
        resp = requests.get(
            f'{ABUSEIPDB_BASE_URL}/check',
            headers={
                'Key': ABUSEIPDB_API_KEY,
                'Accept': 'application/json',
            },
            params={
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': True,
            },
            timeout=10
        )
        if resp.status_code == 200:
            data = resp.json().get('data', {})
            return {
                'abuseipdb_score': data.get('abuseConfidenceScore', 0),
                'abuseipdb_reports': data.get('totalReports', 0),
                'abuseipdb_country': data.get('countryCode', 'Unknown'),
                'abuseipdb_isp': data.get('isp', 'Unknown'),
                'abuseipdb_usage_type': data.get('usageType', 'Unknown'),
                'abuseipdb_url': f'https://www.abuseipdb.com/check/{ip_address}',
            }
    except requests.RequestException:
        pass
    return {}


def load_iocs_from_file(filepath):
    """Load IOCs from extract-iocs.py output file."""
    iocs = {'ips': [], 'domains': [], 'urls': [], 'emails': [],
            'sha256': [], 'md5': []}

    if not os.path.exists(filepath):
        print(f"[ERROR] IOC file not found: {filepath}")
        sys.exit(1)

    with open(filepath, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if ':' in line:
                ioc_type, ioc_value = line.split(':', 1)
                ioc_type = ioc_type.lower()
                if ioc_type == 'ip' and ioc_value:
                    iocs['ips'].append(ioc_value)
                elif ioc_type == 'domain' and ioc_value:
                    iocs['domains'].append(ioc_value)
                elif ioc_type == 'url' and ioc_value:
                    iocs['urls'].append(ioc_value)
                elif ioc_type == 'email' and ioc_value:
                    iocs['emails'].append(ioc_value)
                elif ioc_type == 'sha256' and ioc_value:
                    iocs['sha256'].append(ioc_value)
                elif ioc_type == 'md5' and ioc_value:
                    iocs['md5'].append(ioc_value)

    return iocs


def main():
    load_env()

    parser = argparse.ArgumentParser(
        description='IOC Enrichment with VirusTotal — MarkKings Group LLC | Akam Dasi'
    )
    parser.add_argument('--ioc-file', '-i', required=True,
                        help='IOC list file from extract-iocs.py')
    parser.add_argument('--output', '-o', default='enriched-iocs.csv',
                        help='Output CSV file (default: enriched-iocs.csv)')
    parser.add_argument('--skip-urls', action='store_true',
                        help='Skip URL lookups (faster, saves API quota)')
    args = parser.parse_args()

    print(f"\n{'=' * 60}")
    print(f"  IOC Enrichment — MarkKings Group LLC | By Akam Dasi")
    print(f"  Project 05: Phishing Email Analysis")
    print(f"{'=' * 60}")

    if not VT_API_KEY:
        print("\n[WARN] No VirusTotal API key found.")
        print("  Set VIRUSTOTAL_API_KEY in environment or .env file.")
        print("  Get a free key at: https://www.virustotal.com/gui/my-apikey")
        print("  Continuing without VT enrichment...\n")

    iocs = load_iocs_from_file(args.ioc_file)
    total = len(iocs['ips']) + len(iocs['domains']) + (0 if args.skip_urls else len(iocs['urls']))
    print(f"\n[*] Loaded IOCs: {len(iocs['ips'])} IPs, {len(iocs['domains'])} domains, "
          f"{len(iocs['urls'])} URLs")
    print(f"[*] Total lookups to perform: {total}")
    print(f"[*] Rate limit delay: {VT_RATE_LIMIT_DELAY}s between requests")
    print(f"[*] Estimated time: ~{total * VT_RATE_LIMIT_DELAY // 60} minutes")
    print()

    results = []
    processed = 0

    # Process IPs
    for ip in iocs['ips']:
        print(f"[{processed+1}/{total}] Checking IP: {ip}")
        result = check_ip_virustotal(ip)
        abuseipdb_data = check_ip_abuseipdb(ip)
        result.update(abuseipdb_data)
        result['checked_at'] = datetime.now().isoformat()
        results.append(result)
        processed += 1

        verdict = result.get('verdict', 'UNKNOWN')
        vt_mal = result.get('vt_malicious', 0)
        abuse_score = result.get('abuseipdb_score', 'N/A')
        print(f"  Verdict: {verdict} | VT Malicious: {vt_mal} | AbuseIPDB Score: {abuse_score}%")

        if processed < total:
            time.sleep(VT_RATE_LIMIT_DELAY)

    # Process Domains
    for domain in iocs['domains']:
        print(f"[{processed+1}/{total}] Checking Domain: {domain}")
        result = check_domain_virustotal(domain)
        result['checked_at'] = datetime.now().isoformat()
        results.append(result)
        processed += 1

        verdict = result.get('verdict', 'UNKNOWN')
        vt_mal = result.get('vt_malicious', 0)
        print(f"  Verdict: {verdict} | VT Malicious: {vt_mal}")

        if processed < total:
            time.sleep(VT_RATE_LIMIT_DELAY)

    # Process URLs (optional)
    if not args.skip_urls:
        for url in iocs['urls'][:10]:  # Limit to first 10 to save API quota
            print(f"[{processed+1}/{total}] Checking URL: {url[:60]}...")
            result = check_url_virustotal(url)
            result['checked_at'] = datetime.now().isoformat()
            results.append(result)
            processed += 1

            verdict = result.get('verdict', 'UNKNOWN')
            vt_mal = result.get('vt_malicious', 0)
            print(f"  Verdict: {verdict} | VT Malicious: {vt_mal}")

            if processed < total:
                time.sleep(VT_RATE_LIMIT_DELAY)

    # Write results to CSV
    if results:
        fieldnames = set()
        for r in results:
            fieldnames.update(r.keys())
        fieldnames = sorted(fieldnames)

        # Ensure key columns come first
        priority_cols = ['ioc_type', 'ioc_value', 'verdict', 'vt_malicious',
                         'vt_suspicious', 'vt_total', 'abuseipdb_score',
                         'abuseipdb_country', 'vt_url', 'checked_at']
        ordered = [c for c in priority_cols if c in fieldnames]
        ordered += [c for c in fieldnames if c not in priority_cols]

        with open(args.output, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=ordered, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(results)

        print(f"\n{'=' * 60}")
        print(f"  Enrichment Complete")
        print(f"{'=' * 60}")
        print(f"  IOCs checked: {len(results)}")
        malicious = sum(1 for r in results if r.get('verdict') == 'MALICIOUS')
        suspicious = sum(1 for r in results if r.get('verdict') == 'SUSPICIOUS')
        print(f"  Malicious:    {malicious}")
        print(f"  Suspicious:   {suspicious}")
        print(f"  Clean:        {len(results) - malicious - suspicious}")
        print(f"\n  Results saved to: {args.output}")
        print(f"  Organization: MarkKings Group LLC | Analyst: Akam Dasi")
    else:
        print("\n[!] No IOCs were processed.")


if __name__ == '__main__':
    main()
