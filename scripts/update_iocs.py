#!/usr/bin/env python3
"""Rebuild UniFi ARTEX lists from seven public feeds; stdlib only."""
import csv
import io
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
LIST_DIR = ROOT / 'lists'
SOURCES = {
    'cipher_csv': 'https://raw.githubusercontent.com/CipherCortex/artex-iocs/main/iocs.csv',
    'talos_txt': 'https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt',
    'dn_ip': 'https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/firewall/ip_block_all.txt',
    'dn_fw_domains': 'https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/firewall/domains_block.txt',
    'dn_dns_domains': 'https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/dns/domains_block.txt',
    'dn_hosts': 'https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/dns/hosts_block.txt',
    'dn_urls': 'https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/firewall/urls_block.txt',
}
DOMAIN_RE = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$', re.I)
IPV4_TOKEN = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')


def fetch(name, url):
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'unifi-artex-ioc-builder/2.0'})
            with urllib.request.urlopen(request, timeout=45) as response:
                payload = response.read(12_000_001)
            if len(payload) > 12_000_000:
                raise ValueError(f'{name}: oversized feed')
            text = payload.decode('utf-8-sig')
            if not text.strip():
                raise ValueError(f'{name}: empty feed')
            return text
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 4:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 4:
                raise
        time.sleep(min(45, 2 ** (attempt + 1)))
    raise RuntimeError(f'{name}: download failed')


def domain(value):
    value = value.strip().lower().rstrip('.')
    # DNS names only, not URLs, wildcards, or IP literals.
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        pass
    return value if DOMAIN_RE.fullmatch(value) else None


def address(value):
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
        # Exclude non-public networks and ranges crossing reserved space.
        if not network.network_address.is_global or not network.broadcast_address.is_global:
            return None
        return network
    except ValueError:
        return None


def new_set():
    return {'ips': set(), 'domains': set()}


def parse_cipher(text):
    out = new_set()
    reader = csv.DictReader(io.StringIO(text))
    columns = {str(c).strip().lower(): c for c in (reader.fieldnames or [])}
    kind_col = next((columns[k] for k in ('type', 'ioc_type', 'indicator_type') if k in columns), None)
    val_col = next((columns[k] for k in ('value', 'indicator', 'ioc') if k in columns), None)
    if not kind_col or not val_col:
        raise ValueError(f'Cipher CSV schema changed: {reader.fieldnames}')
    for row in reader:
        kind = (row.get(kind_col) or '').strip().lower()
        value = (row.get(val_col) or '').strip()
        if kind in ('ipv4', 'ipv6', 'ip', 'ip_address', 'ip-address', 'cidr'):
            ip = address(value)
            if ip and (kind not in ('ipv4', 'ipv6') or ip.version == int(kind[-1])):
                out['ips'].add(ip)
        elif kind in ('domain', 'hostname', 'fqdn'):
            d = domain(value)
            if d:
                out['domains'].add(d)
    return out


def parse_talos(text):
    out = new_set()
    match = re.search(r'(?im)^\s*ARTEX IPs\s*:', text)
    if not match:
        raise ValueError('Cisco Talos ARTEX IPs section missing')
    section = text[match.end():]
    # The published file uses an ARTEX IP heading followed by whitespace-separated IPs.
    # Stop at next labelled section; do not ingest other campaigns.
    stop = re.search(r'(?m)^\s*[A-Za-z][A-Za-z0-9 /_()\-]{2,70}:\s*$', section)
    if stop:
        section = section[:stop.start()]
    for token in IPV4_TOKEN.findall(section):
        ip = address(token)
        if ip and ip.version == 4:
            out['ips'].add(ip)
    return out


def parse_ip_lines(text):
    out = new_set()
    for line in text.splitlines():
        value = line.split('#', 1)[0].strip()
        if not value:
            continue
        ip = address(value)
        if ip:
            out['ips'].add(ip)
    return out


def parse_domains(text):
    out = new_set()
    for line in text.splitlines():
        value = line.split('#', 1)[0].strip()
        if not value:
            continue
        d = domain(value)
        if d:
            out['domains'].add(d)
    return out


def parse_hosts(text):
    out = new_set()
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) < 2:
            continue
        try:
            sink = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        if str(sink) not in ('0.0.0.0', '127.0.0.1', '::', '::1'):
            continue
        for value in fields[1:]:
            d = domain(value)
            if d:
                out['domains'].add(d)
    return out


def parse_urls(text):
    out = new_set()
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith('#'):
            continue
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in ('http', 'https'):
                continue
            hostname = parsed.hostname
            if not hostname:
                continue
            ip = address(hostname)
            if ip:
                out['ips'].add(ip)
            else:
                d = domain(hostname)
                if d:
                    out['domains'].add(d)
        except ValueError:
            continue
    return out


def compact_networks(networks):
    """Drop exact duplicates and covered subnets; NEVER merge adjacent networks."""
    result = []
    for version in (4, 6):
        candidates = sorted((n for n in networks if n.version == version),
                            key=lambda n: (n.prefixlen, int(n.network_address)))
        seen = set()
        for n in candidates:
            if any(n.supernet(new_prefix=p) in seen for p in range(n.prefixlen)):
                continue
            seen.add(n)
            result.append(n)
    return result


def sorted_networks(networks, version):
    return sorted((n for n in networks if n.version == version),
                  key=lambda n: (int(n.network_address), n.prefixlen))


def write_staged(path, lines):
    staged = path.with_name(path.name + '.new')
    staged.write_text(''.join(x + '\n' for x in lines), encoding='utf-8')
    return staged


def main():
    parsers = {
        'cipher_csv': parse_cipher,
        'talos_txt': parse_talos,
        'dn_ip': parse_ip_lines,
        'dn_fw_domains': parse_domains,
        'dn_dns_domains': parse_domains,
        'dn_hosts': parse_hosts,
        'dn_urls': parse_urls,
    }
    parsed = {}
    for name, url in SOURCES.items():
        parsed[name] = parsers[name](fetch(name, url))
        if not (parsed[name]['ips'] or parsed[name]['domains']):
            raise ValueError(f'{name}: zero valid indicators; refusing update')

    # Compare all domain representations independently, on every run.
    domain_sources = ['dn_fw_domains', 'dn_dns_domains', 'dn_hosts']
    comparison = {}
    for name in domain_sources:
        others = set().union(*(parsed[k]['domains'] for k in domain_sources if k != name))
        comparison[name] = {
            'total': len(parsed[name]['domains']),
            'unique_vs_other_two': len(parsed[name]['domains'] - others),
            'missing_from_this_vs_other_two': len(others - parsed[name]['domains']),
        }
    union_domains = set().union(*(p['domains'] for p in parsed.values()))
    union_ips = set().union(*(p['ips'] for p in parsed.values()))
    compacted = compact_networks(union_ips)
    ipv4 = sorted_networks(compacted, 4)
    ipv6 = sorted_networks(compacted, 6)

    # Conservative integrity checks; never publish an unexpectedly empty blocklist.
    if len(ipv4) < 100 or len(union_domains) < 10:
        raise ValueError('Unexpectedly small output; refusing to overwrite active lists')
    if len(ipv4) > 100_000 or len(ipv6) > 100_000 or len(union_domains) > 100_000:
        raise ValueError('Output exceeds configured 100,000-entry safety limit')

    LIST_DIR.mkdir(parents=True, exist_ok=True)
    outputs = {
        LIST_DIR / 'artex-ipv4.txt': [str(n.network_address) if n.prefixlen == 32 else str(n) for n in ipv4],
        LIST_DIR / 'artex-ipv6.txt': [str(n.network_address) if n.prefixlen == 128 else str(n) for n in ipv6],
        LIST_DIR / 'artex-domains.txt': sorted(union_domains),
    }
    report = {
        'generated_utc': datetime.now(timezone.utc).isoformat(),
        'sources': SOURCES,
        'per_source': {name: {'ip_entries': len(p['ips']), 'domains': len(p['domains'])}
                       for name, p in parsed.items()},
        'domain_comparison': comparison,
        'url_hosts': {'ip_entries': len(parsed['dn_urls']['ips']), 'domains': len(parsed['dn_urls']['domains']),
                      'ip_entries_not_in_other_feeds': len(parsed['dn_urls']['ips'] - set().union(
                          *(p['ips'] for k, p in parsed.items() if k != 'dn_urls'))),
                      'domains_not_in_other_feeds': len(parsed['dn_urls']['domains'] - set().union(
                          *(p['domains'] for k, p in parsed.items() if k != 'dn_urls')))},
        'deduplication': {'unique_raw_ip_or_cidr_entries': len(union_ips),
                          'covered_ip_or_cidr_entries_removed': len(union_ips) - len(compacted),
                          'unique_domains': len(union_domains)},
        'counts': {p.name: len(lines) for p, lines in outputs.items()},
        'warning': 'Broad blocking: source-listed URL hosts, shared IPs, and lower-confidence IOCs may cause false positives. Review firewall logs.',
    }
    staged = {p: write_staged(p, lines) for p, lines in outputs.items()}
    audit_path = ROOT / 'audit.json'
    staged[audit_path] = write_staged(audit_path, [json.dumps(report, indent=2, sort_keys=True)])
    for path, tmp in staged.items():
        tmp.replace(path)
    print(json.dumps(report['counts'], sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(f'ERROR: {error}', file=sys.stderr)
        sys.exit(1)
