# UniFi ARTEX IOC lists

This repository fetches ARTEX indicators from CipherCortex and Cisco Talos every 12 hours and generates UniFi-compatible newline-delimited lists. It does **not** modify the UniFi gateway.

## Setup
1. Create a **public** GitHub repository named `unifi-threat-intelligence` and upload these files, retaining their paths. Public visibility is needed for unauthenticated UniFi raw URLs.
2. In GitHub, Actions > Update ARTEX IOC lists > Run workflow. Check that it succeeds and that the three `lists/` files and `audit.json` are populated. In Settings > Actions > General, grant workflow **Read and write permissions** if commits are denied.
3. In UniFi Network 11.1.65 (web UI), create Dynamic Network Lists for IPv4, IPv6 and Domain using:
   - `https://raw.githubusercontent.com/USERNAME/unifi-threat-intelligence/main/lists/artex-ipv4.txt`
   - `https://raw.githubusercontent.com/USERNAME/unifi-threat-intelligence/main/lists/artex-ipv6.txt`
   - `https://raw.githubusercontent.com/USERNAME/unifi-threat-intelligence/main/lists/artex-domains.txt`
   Replace USERNAME. Do not enable an empty IPv6 list. Confirm each list imports successfully before creating blocking policies.
4. Create outbound block policies from each relevant client zone (Internal, IoT, Hotspot, DMZ) to External, using the IPv4/IPv6 lists as **destination** match. Create inbound block policies External to exposed DMZ using lists as **source** match; keep default-deny inbound rules. For domain list, use the Domain network list as a destination in an outbound block policy if offered by your UI; test a controlled domain before relying on it as DNS blocking.
5. Review logs for false positives, especially on DMZ, and maintain explicit exceptions where necessary. Check IPv6 separately.

## Feed policy and cautions
- CipherCortex: `https://github.com/CipherCortex/artex-iocs` (CSV).
- Cisco Talos: `https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt` (only the ARTEX IPs section).
- Includes **all** listed publicly routable IPs and syntactically valid domains, not just high-confidence malicious entries. ARTEX console hosts may be benign or reassigned. Review before blocking broadly.
- The script excludes non-global IPs and duplicates; it does not expand IPs to entire subnets or import hashes, URLs, ports, or behavioural indicators.
- Feed fetch/parse failures cause the workflow to fail before publishing new lists. Previous committed lists remain. The audit report includes counts and source names, not per-IOC provenance.
- UniFi dynamic-list import limits and refresh timing depend on UniFi OS and hardware. Verify imports in your own controller.
- Use a test device/zone first; never replace your default-deny firewall or DNS controls with these lists.

## Local build
`python3 scripts/update_iocs.py` (standard library; internet required).
