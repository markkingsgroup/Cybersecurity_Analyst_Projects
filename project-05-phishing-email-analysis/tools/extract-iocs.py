#!/usr/bin/env python3
"""
extract-iocs.py — Phishing Email IOC Extractor
Project 05: Phishing Email Analysis and IOC Extraction
MarkKings Group LLC | By Akam Dasi

PURPOSE: Parse an .eml file or raw email headers text file,
         extract all Indicators of Compromise (IOCs) including
         URLs, IP addresses, domains, email addresses, and
         compute file attachment hashes.

USAGE:
    python3 extract-iocs.py <email_file> [--output iocs.txt]

REQUIREMENTS:
    pip install requests dnspython

WARNING: FOR AUTHORIZED ANALYSIS ONLY.
         Do not access/click any extracted URLs directly.
"""

import re
import sys
import os
import hashlib
import json
import argparse
import email
import email.policy
from email import policy
from datetime import datetime
from urllib.parse import urlparse, unquote
from ipaddress import ip_address, AddressValueError


# ============================================================
# IOC EXTRACTION PATTERNS
# ============================================================

# URL pattern (http, https, ftp)
URL_PATTERN = re.compile(
    r'(?:https?|ftp)://'
    r'(?:[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+'
    r'(?:\.[A-Za-z]{2,})'
    r'[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]*)',
    re.IGNORECASE
)

# Defanged URLs (e.g., hxxp://example[.]com)
DEFANGED_URL_PATTERN = re.compile(
    r'hxxps?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%\.\[\]]+',
    re.IGNORECASE
)

# IP address pattern (IPv4 only)
IP_PATTERN = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)

# Domain pattern (basic)
DOMAIN_PATTERN = re.compile(
    r'\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+(?:com|net|org|io|xyz|info|biz|co|gov|edu|uk|de|ru|cn|nl|fr|au|ca|jp|in|br|us|tk|ml|ga|cf|gq|top|club|online|site|website|live|shop|store)\b',
    re.IGNORECASE
)

# Email address pattern
EMAIL_PATTERN = re.compile(
    r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'
)

# MD5 hash
MD5_PATTERN = re.compile(r'\b[0-9a-fA-F]{32}\b')

# SHA256 hash
SHA256_PATTERN = re.compile(r'\b[0-9a-fA-F]{64}\b')


# ============================================================
# PRIVATE IP RANGES (to flag but not necessarily block)
# ============================================================
PRIVATE_RANGES = [
    ('10.0.0.0', '10.255.255.255'),
    ('172.16.0.0', '172.31.255.255'),
    ('192.168.0.0', '192.168.255.255'),
    ('127.0.0.0', '127.255.255.255'),
]


def is_private_ip(ip_str):
    """Check if an IP address is in a private/reserved range."""
    try:
        ip = ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except (AddressValueError, ValueError):
        return False


def refang_url(url):
    """Convert defanged URL back to normal."""
    return url.replace('hxxp', 'http').replace('[.]', '.').replace('[dot]', '.').replace('(dot)', '.')


def extract_from_received_headers(content):
    """Extract originating IPs from Received: header chain."""
    received_ips = []
    received_pattern = re.compile(
        r'Received:.*?\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]',
        re.DOTALL | re.IGNORECASE
    )
    for match in received_pattern.finditer(content):
        ip = match.group(1)
        if not is_private_ip(ip):
            received_ips.append(ip)
    return list(set(received_ips))


def parse_email_headers(content):
    """Parse key email headers from raw content."""
    headers = {}
    header_patterns = {
        'From': re.compile(r'^From:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'To': re.compile(r'^To:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'Subject': re.compile(r'^Subject:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'Return-Path': re.compile(r'^Return-Path:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'Reply-To': re.compile(r'^Reply-To:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'X-Originating-IP': re.compile(r'^X-Originating-IP:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'Message-ID': re.compile(r'^Message-ID:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'X-Mailer': re.compile(r'^X-Mailer:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'Received-SPF': re.compile(r'^Received-SPF:\s*(.+)$', re.MULTILINE | re.IGNORECASE),
        'Authentication-Results': re.compile(r'^Authentication-Results:\s*([\s\S]+?)(?=\n\S)', re.MULTILINE | re.IGNORECASE),
        'DKIM-Signature': re.compile(r'^DKIM-Signature:', re.MULTILINE | re.IGNORECASE),
    }
    for key, pattern in header_patterns.items():
        match = pattern.search(content)
        if match:
            headers[key] = match.group(1).strip() if match.lastindex >= 1 else 'PRESENT'
    return headers


def extract_iocs(content):
    """Main IOC extraction function."""
    iocs = {
        'urls': [],
        'defanged_urls': [],
        'ips': {'external': [], 'internal': []},
        'domains': [],
        'email_addresses': [],
        'md5_hashes': [],
        'sha256_hashes': [],
        'received_chain_ips': [],
    }

    # Extract URLs
    urls = URL_PATTERN.findall(content)
    iocs['urls'] = sorted(set(urls))

    # Extract defanged URLs
    defanged = DEFANGED_URL_PATTERN.findall(content)
    iocs['defanged_urls'] = sorted(set([refang_url(u) for u in defanged]))

    # Extract IPs
    all_ips = IP_PATTERN.findall(content)
    for ip in set(all_ips):
        if is_private_ip(ip):
            iocs['ips']['internal'].append(ip)
        else:
            iocs['ips']['external'].append(ip)
    iocs['ips']['external'] = sorted(set(iocs['ips']['external']))
    iocs['ips']['internal'] = sorted(set(iocs['ips']['internal']))

    # Extract originating IPs from Received headers
    iocs['received_chain_ips'] = extract_from_received_headers(content)

    # Extract domains (filter out ones already found in URLs)
    domains = DOMAIN_PATTERN.findall(content)
    # Filter: skip common safe domains
    safe_domains = {'google.com', 'microsoft.com', 'outlook.com', 'office.com',
                    'yahoo.com', 'gmail.com', 'amazon.com', 'cloudflare.com'}
    iocs['domains'] = sorted(set(d.lower() for d in domains
                                 if d.lower() not in safe_domains))

    # Extract email addresses
    emails = EMAIL_PATTERN.findall(content)
    # Filter: skip common safe addresses
    iocs['email_addresses'] = sorted(set(e for e in emails
                                         if not e.endswith('@gmail.com')
                                         and not e.endswith('@microsoft.com')))

    # Extract hashes
    iocs['md5_hashes'] = sorted(set(MD5_PATTERN.findall(content)))
    iocs['sha256_hashes'] = sorted(set(SHA256_PATTERN.findall(content)))

    return iocs


def hash_attachments_from_eml(filepath):
    """Parse .eml file and hash any attachments."""
    attachment_hashes = []
    try:
        with open(filepath, 'rb') as f:
            msg = email.message_from_bytes(f.read(), policy=email.policy.default)

        for part in msg.walk():
            if part.get_content_maintype() == 'multipart':
                continue
            if part.get('Content-Disposition') is None:
                continue

            filename = part.get_filename()
            if filename:
                payload = part.get_payload(decode=True)
                if payload:
                    sha256 = hashlib.sha256(payload).hexdigest()
                    md5 = hashlib.md5(payload).hexdigest()
                    size = len(payload)
                    attachment_hashes.append({
                        'filename': filename,
                        'size_bytes': size,
                        'sha256': sha256,
                        'md5': md5,
                    })
    except Exception as e:
        pass  # File may not be valid .eml

    return attachment_hashes


def print_section(title, items, indent=2):
    """Print a formatted section."""
    print(f"\n{'=' * 50}")
    print(f"  {title}")
    print('=' * 50)
    if isinstance(items, list):
        if items:
            for item in items:
                print(f"{'  ' * indent}{item}")
        else:
            print(f"{'  ' * indent}(none found)")
    elif isinstance(items, dict):
        for k, v in items.items():
            print(f"{'  ' * indent}{k}: {v}")


def write_ioc_file(iocs, output_path, headers):
    """Write extracted IOCs to a flat text file suitable for blocklist use."""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with open(output_path, 'w') as f:
        f.write(f"# IOC Extraction Report\n")
        f.write(f"# Generated: {timestamp}\n")
        f.write(f"# Analyst: Akam Dasi — MarkKings Group LLC\n")
        f.write(f"# Project 05: Phishing Email Analysis\n\n")

        f.write("# ---- EMAIL METADATA ----\n")
        for k, v in headers.items():
            f.write(f"# {k}: {v}\n")
        f.write("\n")

        f.write("# ---- EXTERNAL IPs (Originating/Body) ----\n")
        for ip in sorted(set(iocs['ips']['external'] + iocs['received_chain_ips'])):
            f.write(f"ip:{ip}\n")

        f.write("\n# ---- DOMAINS ----\n")
        for domain in iocs['domains']:
            f.write(f"domain:{domain}\n")

        f.write("\n# ---- URLs ----\n")
        for url in iocs['urls'] + iocs['defanged_urls']:
            f.write(f"url:{url}\n")

        f.write("\n# ---- EMAIL ADDRESSES ----\n")
        for em in iocs['email_addresses']:
            f.write(f"email:{em}\n")

        f.write("\n# ---- FILE HASHES ----\n")
        for h in iocs['sha256_hashes']:
            f.write(f"sha256:{h}\n")
        for h in iocs['md5_hashes']:
            f.write(f"md5:{h}\n")

    print(f"\n[+] IOC list saved to: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description='Extract IOCs from phishing email files — MarkKings Group LLC | Akam Dasi'
    )
    parser.add_argument('email_file', help='Path to .eml file or raw headers text file')
    parser.add_argument('--output', '-o', default='iocs.txt',
                        help='Output file for extracted IOCs (default: iocs.txt)')
    parser.add_argument('--json', action='store_true',
                        help='Also output IOCs as JSON')
    args = parser.parse_args()

    if not os.path.exists(args.email_file):
        print(f"[ERROR] File not found: {args.email_file}")
        sys.exit(1)

    print(f"\n{'=' * 60}")
    print(f"  IOC Extractor — MarkKings Group LLC | By Akam Dasi")
    print(f"  Project 05: Phishing Email Analysis")
    print(f"{'=' * 60}")
    print(f"\n[*] Analyzing: {args.email_file}")

    # Read the file
    with open(args.email_file, 'r', encoding='utf-8', errors='replace') as f:
        content = f.read()

    print(f"[*] File size: {len(content):,} characters")

    # Parse email headers
    headers = parse_email_headers(content)
    print_section("EMAIL HEADER ANALYSIS", headers)

    # Extract IOCs
    iocs = extract_iocs(content)

    # Hash attachments if it's an .eml
    attachment_hashes = []
    if args.email_file.endswith('.eml'):
        attachment_hashes = hash_attachments_from_eml(args.email_file)

    # Print results
    print_section("EXTERNAL IPs (from body)", iocs['ips']['external'])
    print_section("ORIGINATING IPs (Received headers)", iocs['received_chain_ips'])
    print_section("INTERNAL/PRIVATE IPs (FYI)", iocs['ips']['internal'])
    print_section("DOMAINS", iocs['domains'])
    print_section("URLs", iocs['urls'])
    if iocs['defanged_urls']:
        print_section("DEFANGED URLs (re-fanged)", iocs['defanged_urls'])
    print_section("EMAIL ADDRESSES", iocs['email_addresses'])
    if iocs['sha256_hashes']:
        print_section("SHA256 HASHES", iocs['sha256_hashes'])
    if iocs['md5_hashes']:
        print_section("MD5 HASHES", iocs['md5_hashes'])

    if attachment_hashes:
        print_section("ATTACHMENT HASHES", [])
        for att in attachment_hashes:
            print(f"  File: {att['filename']} ({att['size_bytes']} bytes)")
            print(f"    SHA256: {att['sha256']}")
            print(f"    MD5:    {att['md5']}")

    # Summary count
    total_iocs = (len(iocs['urls']) + len(iocs['defanged_urls']) +
                  len(iocs['ips']['external']) + len(iocs['received_chain_ips']) +
                  len(iocs['domains']) + len(iocs['email_addresses']) +
                  len(iocs['sha256_hashes']) + len(iocs['md5_hashes']))

    print(f"\n{'=' * 60}")
    print(f"  SUMMARY: {total_iocs} unique IOCs extracted")
    print(f"{'=' * 60}")

    # Write output
    write_ioc_file(iocs, args.output, headers)

    if args.json:
        json_output = args.output.replace('.txt', '.json')
        with open(json_output, 'w') as f:
            json.dump({'headers': headers, 'iocs': iocs, 'attachments': attachment_hashes},
                      f, indent=2)
        print(f"[+] JSON output saved to: {json_output}")

    print("\n[*] Next step: Run check-virustotal.py with the iocs.txt file")
    print(f"    python3 tools/check-virustotal.py --ioc-file {args.output}")


if __name__ == '__main__':
    main()
