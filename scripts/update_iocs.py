#!/usr/bin/env python3
"""Build UniFi plain-text IOC lists from ARTEX feeds. Python standard library only."""
import csv, io, ipaddress, json, os, re, sys, urllib.request
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCES={
 'cipher_csv':'https://raw.githubusercontent.com/CipherCortex/artex-iocs/main/iocs.csv',
 'talos_txt':'https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt',
}
IPV4=re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
DOMAIN=re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$',re.I)

def fetch(url):
 req=urllib.request.Request(url,headers={'User-Agent':'unifi-artex-feed-builder/1.0'})
 with urllib.request.urlopen(req,timeout=35) as r:
  data=r.read(12_000_001)
 if len(data)>12_000_000: raise ValueError('Feed exceeds size limit')
 return data.decode('utf-8-sig')

def ip_ok(value, version):
 try:
  ip=ipaddress.ip_address(value.strip())
  return str(ip) if ip.version==version and ip.is_global else None
 except ValueError: return None

def domain_ok(value):
 value=value.strip().lower().rstrip('.')
 return value if DOMAIN.fullmatch(value) else None

def parse_cipher(text):
 reader=csv.DictReader(io.StringIO(text))
 if not reader.fieldnames: raise ValueError('Cipher CSV missing header')
 cols={x.strip().lower():x for x in reader.fieldnames}
 typecol=next((cols[x] for x in ('type','ioc_type','indicator_type') if x in cols),None)
 valcol=next((cols[x] for x in ('value','indicator','ioc') if x in cols),None)
 if not typecol or not valcol: raise ValueError('Unexpected Cipher CSV schema: '+str(reader.fieldnames))
 result={4:set(),6:set(),'domain':set()}
 for row in reader:
  kind=(row.get(typecol) or '').strip().lower(); value=(row.get(valcol) or '').strip()
  if kind in ('ipv4','ip','ip_address','ip-address'):
   v=ip_ok(value,4)
   if v: result[4].add(v)
  elif kind=='ipv6':
   v=ip_ok(value,6)
   if v: result[6].add(v)
  elif kind in ('domain','hostname','fqdn'):
   v=domain_ok(value)
   if v: result['domain'].add(v)
 return result

def parse_talos(text):
 # Talos file includes labelled sections; only ingest the explicitly labelled ARTEX IP section.
 m=re.search(r'(?im)^\s*ARTEX IPs\s*:\s*',text)
 if not m: raise ValueError('ARTEX IPs section not found in Talos feed')
 tail=text[m.end():]
 # Stop at next heading/label; prevent accidental import of unrelated campaigns.
 end=re.search(r'(?m)^\s*[A-Za-z][A-Za-z0-9 /_()\-]{2,70}:\s*$',tail)
 if end: tail=tail[:end.start()]
 result=set()
 for token in IPV4.findall(tail):
  v=ip_ok(token,4)
  if v: result.add(v)
 return result

def write_atomic(path, values):
 tmp=path.with_suffix(path.suffix+'.tmp')
 tmp.write_text(''.join(x+'\n' for x in values),encoding='utf-8')
 os.replace(tmp,path)

def main():
 # Fetch and validate all feeds before touching published lists.
 cipher=parse_cipher(fetch(SOURCES['cipher_csv']))
 talos=parse_talos(fetch(SOURCES['talos_txt']))
 merged={4:cipher[4]|talos,6:cipher[6],'domain':cipher['domain']}
 if not merged[4] or not merged['domain']:
  raise ValueError('Critical list empty; retaining previous published lists')
 lists=ROOT/'lists'; lists.mkdir(exist_ok=True)
 outputs={'artex-ipv4.txt':sorted(merged[4],key=lambda x:int(ipaddress.IPv4Address(x))),
          'artex-ipv6.txt':sorted(merged[6],key=lambda x:int(ipaddress.IPv6Address(x))),
          'artex-domains.txt':sorted(merged['domain'])}
 for name,values in outputs.items():
  # Empty IPv6 output is valid but should not be linked to an active UniFi policy.
  write_atomic(lists/name,values)
 report={'sources':SOURCES,'counts':{k:len(v) for k,v in outputs.items()},
         'cipher_counts':{str(k):len(v) for k,v in cipher.items()},'talos_ipv4':len(talos),
         'policy':'All source-listed public IPv4/IPv6 and valid domain indicators; not a verified-malicious-only list.'}
 write_atomic(ROOT/'audit.json',[json.dumps(report,indent=2,sort_keys=True)])
 print(json.dumps(report['counts']))

if __name__=='__main__':
 try: main()
 except Exception as e:
  print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
