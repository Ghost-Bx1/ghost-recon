# Ghost-Recon

<div align="center">

[![Ghost-Recon](https://img.shields.io/badge/Ghost--Recon-Reconnaissance-red?style=for-the-badge)](https://github.com/Ghost-Bx1/ghost-recon)

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey?style=flat-square)
![Category](https://img.shields.io/badge/Category-Reconnaissance-blue?style=flat-square)
![Version](https://img.shields.io/badge/Version-3.0.0-green?style=flat-square)
![By Gh0st-Bx1](https://img.shields.io/badge/By-Gh0st--Bx1-black?style=flat-square&logo=github)

</div>

> Offensive reconnaissance framework - DNS, SSL, WAF, subdomain enumeration, cloud provider detection, GraphQL discovery, source map hunting, and dork generation with Maltego-like entity relationship graph visualization.

---

## Overview

Ghost-Recon runs a comprehensive passive and active reconnaissance sweep against a domain or IP. All modules can be run individually or combined with `--completo` for a full profile of the target. Results are exported to JSON and an interactive HTML report with a D3.js force-directed entity graph.

| Module          | Description                                                                        |
|-----------------|------------------------------------------------------------------------------------|
| `--dns`         | A, AAAA, MX, NS, TXT, SOA, CAA records + zone transfer detection                  |
| `--whois`       | Registrar, creation date, expiry, status, nameservers                              |
| `--ssl`         | Certificate validity, issuer, SANs, protocol version, cipher suite                 |
| `--http`        | HTTP fingerprinting: status, server header, redirects, cookie security flags       |
| `--waf`         | WAF/CDN detection: Cloudflare, AWS WAF, Akamai, Imperva, F5, Azure Front Door, GCP Armor, Alibaba, Citrix ADC, HAProxy, Palo Alto and more |
| `--tech`        | Technology identification: CMS, frameworks, languages, web servers (50+ signatures including Flask, FastAPI, Svelte, Astro, Remix, Caddy, Kibana, Keycloak, Strapi, Vercel, Netlify, Portainer, MinIO) |
| `--headers`     | Security header audit: HSTS, CSP, X-Frame-Options, Permissions-Policy and more    |
| `--portas`      | TCP port scan with banner grabbing (80+ common ports including Docker, K8s, Kafka, Consul, Prometheus) |
| `--subdomains`  | DNS brute-force with 150+ built-in entries or custom wordlist                      |
| `--email`       | SPF, DKIM (14 selectors), DMARC, MTA-STS with security score + MX provider detection |
| `--ct`          | Certificate transparency logs via crt.sh                                           |
| `--asn`         | ASN lookup and BGP prefix enumeration                                              |
| `--takeover`    | Subdomain takeover vulnerability detection                                         |
| `--cloud`       | Cloud provider detection: Cloudflare, AWS, GCP, Azure, Vercel, Netlify, Fastly    |
| `--graphql`     | GraphQL endpoint discovery (14 paths) with introspection attempt                   |
| `--sourcemaps`  | JavaScript source map (.js.map) hunting and extraction                             |
| `--dorks`       | Auto-generated Google, Bing, GitHub, and Shodan dork queries                       |
| `--completo`    | Run all modules                                                                    |

---

## What's New in v3.0.0

- **Maltego-like D3.js force graph** - interactive entity relationship visualization in HTML reports
- **Multi-tab HTML report** - Achados (Findings), Mapa (Graph), Entidades, Dorks, Sumario tabs
- **Professional dark theme** - `#0a0e17` background with cyan/pink/teal severity accents
- **4 new modules** - `--cloud`, `--graphql`, `--sourcemaps`, `--dorks`
- **50+ technology signatures** - Flask, FastAPI, Svelte, Astro, Remix, Caddy, Kibana, Keycloak, Strapi, Vercel, Netlify, Portainer, MinIO, Prometheus and more
- **80+ port coverage** - Docker daemon, Kubernetes API, Kafka, Consul, Elasticsearch, Prometheus
- **14 WAF vendors** - Azure Front Door, GCP Armor, Alibaba Cloud WAF, Citrix ADC, HAProxy, Palo Alto added
- **Cookie security analysis** - Secure, HttpOnly, SameSite flag auditing
- **MX provider detection** - Google Workspace, Microsoft 365, Proofpoint, Mimecast identification

---

## Requirements

```
Python 3.8+
requests        (optional - stdlib fallback available)
dnspython       (optional - improves DNS resolution)
```

---

## Installation

### Quick install (recommended)

```bash
git clone https://github.com/Ghost-Bx1/ghost-recon
cd ghost-recon
bash install.sh
```

### Manual install

```bash
git clone https://github.com/Ghost-Bx1/ghost-recon
cd ghost-recon
pip install requests dnspython
```

### install.sh options

```
bash install.sh                  # check deps, install if missing
bash install.sh --auto-install   # auto-install all missing deps
bash install.sh --uninstall      # remove installed wrapper and links
bash install.sh --quiet          # suppress output
bash install.sh --help           # show help
```

The installer checks:
- Python 3.8+ availability (tries python3, python3.12, python3.11, python3.10, python3.9, python3.8)
- Optional pip packages (requests, dnspython)
- System tools: curl, dig, whois, nmap, jq, openssl, git
- Network connectivity and DNS resolution
- Syntax validation via py_compile
- Creates a `ghost-recon` wrapper in `/usr/local/bin` (root) or `~/.local/bin` (user)

---

## Usage

```bash
# Quick recon (HTTP + WAF + tech + headers)
python ghost-recon.py -d example.com --http --waf --tech --headers

# Full sweep
python ghost-recon.py -d example.com --completo

# DNS and SSL only
python ghost-recon.py -d example.com --dns --ssl

# Subdomain brute-force (aggressive thread count)
python ghost-recon.py -d example.com --subdomains --threads 50

# Subdomain brute-force with custom wordlist
python ghost-recon.py -d example.com --subdomains --wordlist /path/list.txt

# Port scan (default ports)
python ghost-recon.py -d example.com --portas

# Port scan - specific ports
python ghost-recon.py -d example.com --portas --portas-lista "22,80,443,3306,6379"

# Email security check (SPF/DKIM/DMARC)
python ghost-recon.py -d example.com --email

# Certificate transparency (up to 200 certs)
python ghost-recon.py -d example.com --ct --ct-limite 200

# Cloud provider detection
python ghost-recon.py -d example.com --cloud

# GraphQL discovery
python ghost-recon.py -d example.com --graphql

# JS source map hunting
python ghost-recon.py -d example.com --sourcemaps

# Generate dorks
python ghost-recon.py -d example.com --dorks

# Full sweep with JSON output
python ghost-recon.py -d example.com --completo --output result.json

# Full sweep with HTML report (Maltego-like graph)
python ghost-recon.py -d example.com --completo --html report.html

# Stealth mode with proxy
python ghost-recon.py -d example.com --completo --stealth --proxy http://127.0.0.1:8080

# Verbose with rate limiting
python ghost-recon.py -d example.com --completo --verbose --rate-limit 5
```

---

## HTML Report

The `--html` flag generates an interactive multi-tab report:

- **Achados** - severity-graded finding cards (alta/media/baixa) with evidence
- **Mapa** - D3.js v7 force-directed entity graph (Maltego-like) with drag, zoom, tooltips and link labels
- **Entidades** - filterable entity table by type (domain, ip, subdomain, dns, asn, service, tech, waf, cve, cloud, email, graphql, sourcemap)
- **Dorks** - copy-to-clipboard Google, Bing, GitHub and Shodan queries
- **Sumario** - executive summary with stat pills

---

## Reference

| Flag                | Description                                          |
|---------------------|------------------------------------------------------|
| `-d DOMAIN`         | Target domain or IP                                  |
| `--completo`        | Run all modules                                      |
| `--dns`             | DNS enumeration                                      |
| `--whois`           | WHOIS lookup                                         |
| `--ssl`             | SSL/TLS certificate analysis                         |
| `--http`            | HTTP fingerprinting                                  |
| `--waf`             | WAF/CDN detection                                    |
| `--tech`            | Technology identification                            |
| `--headers`         | Security header audit                                |
| `--portas`          | TCP port scan                                        |
| `--subdomains`      | Subdomain brute-force                                |
| `--email`           | SPF/DKIM/DMARC verification                          |
| `--ct`              | Certificate transparency logs                        |
| `--asn`             | ASN and BGP prefix lookup                            |
| `--takeover`        | Subdomain takeover detection                         |
| `--cloud`           | Cloud provider detection                             |
| `--graphql`         | GraphQL endpoint discovery                           |
| `--sourcemaps`      | JS source map hunting                                |
| `--dorks`           | Generate recon dork queries                          |
| `--portas-lista`    | Comma-separated port list                            |
| `--portas-top50`    | Top 50 ports only                                    |
| `--wordlist FILE`   | Custom wordlist for subdomain brute-force            |
| `--ct-limite N`     | Max CT certificates to retrieve (default: 200)       |
| `--output FILE`     | Save results to JSON                                 |
| `--html FILE`       | Save interactive HTML report                         |
| `--threads N`       | Thread count (default: 50)                           |
| `--timeout N`       | Per-connection timeout in seconds (default: 3.0)     |
| `--rate-limit N`    | Max HTTP requests per second                         |
| `--proxy URL`       | HTTP/HTTPS/SOCKS5 proxy                              |
| `--stealth`         | Randomize User-Agent                                 |
| `--verbose`         | Verbose output                                       |

---

## Ghost Toolkit

| Tool | Description |
|------|-------------|
| [ghost-ad](https://github.com/Ghost-Bx1/ghost-ad) | Active Directory - LDAP, Kerberoasting, AS-REP Roasting, BloodHound-lite |
| [ghost-cloud](https://github.com/Ghost-Bx1/ghost-cloud) | Cloud Security - AWS, Azure and GCP misconfiguration scanner |
| [ghost-fuzz](https://github.com/Ghost-Bx1/ghost-fuzz) | Web Fuzzing - directory brute-force, parameter fuzzing, vhost enumeration |
| [ghost-osint](https://github.com/Ghost-Bx1/ghost-osint) | OSINT - domain, email and IP intelligence from public sources |
| [ghost-privesc](https://github.com/Ghost-Bx1/ghost-privesc) | Privilege Escalation - Linux privesc checker, 17 vectors, GTFOBins |
| [ghost-recon](https://github.com/Ghost-Bx1/ghost-recon) | Reconnaissance - DNS, SSL, WAF, subdomain enumeration, cloud detection, GraphQL, source maps |
| [ghost-report](https://github.com/Ghost-Bx1/ghost-report) | Reporting - pentest report generator from any ghost-* JSON output |
| [ghost-scan](https://github.com/Ghost-Bx1/ghost-scan) | Port Scanner - async TCP/UDP scanner with banner grabbing and CVE correlation |
| [ghost-shell](https://github.com/Ghost-Bx1/ghost-shell) | Payload Generation - reverse shell and web shell generator, 25+ languages |
| [ghost-spray](https://github.com/Ghost-Bx1/ghost-spray) | Credential Attacks - password spraying, stuffing, default credential testing |
| [ghost-wifi](https://github.com/Ghost-Bx1/ghost-wifi) | WiFi Attacks - monitor mode, deauth, WPA/WPA2 capture, PMKID, WPS, Evil Twin |

---

## Disclaimer

For use in authorized environments only. Penetration testing, CTF competitions, and offensive security research with explicit permission from the environment owner. The author is not responsible for misuse.

---

**By [Gh0st-Bx1](https://github.com/Ghost-Bx1)**
