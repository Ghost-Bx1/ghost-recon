#!/usr/bin/env python3
"""
Ghost-Recon v2.5.0 - Framework de Reconhecimento Ofensivo
==========================================================
Ferramenta profissional de reconhecimento para pentest e pesquisa de seguranca.
Realiza enumeracao completa de um dominio/alvo incluindo DNS, SSL/TLS, HTTP
fingerprinting, deteccao de WAF/CDN, tecnologias, auditoria de headers de
seguranca, varredura de portas, brute-force de subdomains, verificacao de
seguranca de email (SPF/DKIM/DMARC) e consulta a Certificate Transparency logs.

Modulos:
  --dns            Enumeracao completa de registros DNS (A/AAAA/MX/NS/TXT/SOA/CAA)
  --whois          Informacoes WHOIS do dominio
  --ssl            Analise de certificado SSL/TLS (validade, emitente, SANs)
  --http           Fingerprinting HTTP (headers, servidor, redirecionamentos)
  --waf            Deteccao de WAF/CDN (Cloudflare, AWS, Akamai, Imperva, etc.)
  --tech           Identificacao de tecnologias (CMS, frameworks, linguagens)
  --headers        Auditoria de headers de seguranca (HSTS, CSP, X-Frame, etc.)
  --portas         Varredura de portas TCP com banner grabbing
  --subdomains     Brute-force de subdomains com wordlist embutida ou customizada
  --email          Verificacao de seguranca de email (SPF, DKIM, DMARC, MTA-STS)
  --ct             Certificate Transparency logs via crt.sh
  --completo       Executa todos os modulos acima

Exemplos:
  python ghost-recon.py -d exemplo.com
  python ghost-recon.py -d exemplo.com --completo
  python ghost-recon.py -d exemplo.com --dns --ssl --http --headers
  python ghost-recon.py -d exemplo.com --subdomains --threads 30
  python ghost-recon.py -d exemplo.com --subdomains --wordlist minha-lista.txt
  python ghost-recon.py -d exemplo.com --portas --portas-lista "80,443,8080,8443,3306"
  python ghost-recon.py -d exemplo.com --portas --portas-top50
  python ghost-recon.py -d exemplo.com --waf --tech --headers
  python ghost-recon.py -d exemplo.com --email
  python ghost-recon.py -d exemplo.com --ct --ct-limite 200
  python ghost-recon.py -d exemplo.com --completo --output resultado.json
  python ghost-recon.py -d exemplo.com --stealth --rate-limit 5 --proxy http://127.0.0.1:8080
  python ghost-recon.py -d exemplo.com --timeout 5 --verbose

Dependencias:
  pip install requests
  pip install dnspython  (opcional - melhora resolucao DNS)

Autor: By Gh0st-Bx1 | github.com/Ghost-Bx1
"""

import argparse
import concurrent.futures
import json
import random
import re
import socket
import ssl as ssl_lib
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from threading import Lock

try:
    import colorama
    colorama.init(autoreset=False)
except ImportError:
    pass

try:
    import requests
    from requests.adapters import HTTPAdapter
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

try:
    import dns.resolver
    import dns.exception
    import dns.zone
    import dns.query
    import dns.rdatatype
    DNS_OK = True
except ImportError:
    DNS_OK = False

VERSAO = "3.1.0"


def _utcnow():
    """Retorna datetime UTC atual (compativel com Python 3.12+)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _build_banner():
    import re as _re
    G = "\033[92m"; Cy = "\033[96m"; D = "\033[2m"; N = "\033[1m"
    W = "\033[97m"; X = "\033[0m"
    IW = 68; eq = "\u2550" * IW; sp = " " * IW
    TL = "\u2554"; TR = "\u2557"; BL = "\u255a"; BR = "\u255d"; VB = "\u2551"
    hl = "\u2500" * 44; bar = "\u2502"
    vl = lambda s: len(_re.sub(r"\x1b\[[0-9;]*m", "", s))

    def _row(s):
        n = vl(s); p = max(0, IW - n); l = p // 2; r = p - l
        return f"{G}{VB}{X}{' ' * l}{s}{' ' * r}{G}{VB}{X}"

    def _row_l(s):
        n = vl(s); p = max(0, IW - n - 2)
        return f"{G}{VB}{X}  {s}{' ' * p}{G}{VB}{X}"

    # Ghost art (braille pixel art)
    ga = [
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠛⠛⠛⠿⠟⠉⠛⠻⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⠉⢀⣠⣤⣶⣶⣶⣶⣶⣶⣤⣀⠢⢝⠻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⡡⢀⣴⡿⢋⡴⢿⣿⣿⣿⣿⣿⣿⣿⢷⣦⡑⠈⡛⠿⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡏⡜⢠⣾⣿⣤⣋⣴⣿⣿⣿⣿⣿⣿⣿⣿⣷⣌⠻⣶⣦⣤⣤⣀⠉⠻⣿⣿⣿⡿⠿⢛⢛⡻⠿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⠿⠟⠟⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡟⠀⢀⣿⣿⣿⡿⠛⠛⠻⣿⣿⣿⡿⠛⠛⢿⣿⣿⣧⠉⠉⣁⣈⣉⣁⢀⣿⣿⢋⠄⣁⣴⣶⣄⠐⢌⢻⣿⣿{X}", ""),
        ("", f"{G}⡏⠀⣴⣦⣄⠢⡙⢿⣿⣿⣿⣿⣿⣿⡇⠀⣼⣿⣿⣿⠅⠀⠀  ⢹⣿⡿⠁⠀⠀⠀⢹⣿⣿⡆⠀⣿⣿⣿⣿⣿⡟⠁⢀⣴⣿⣿⣿⣿⣷⡈⠎⢿⣿{X}", ""),
        ("", f"{G}⡇⠀⣿⣿⣿⣷⣌⠀⠙⢿⣿⣿⣿⣿⠀⢀⣿⣿⣿⣿⠀⠀⠀  ⠀⠈⣿⡇⠀⠀⠀⠀⠈⢿⣿⡇⠁⢻⣿⣿⣿⡿⠁⢠⣾⣿⣿⣿⡿⢿⣿⣷⠀⠘⣿{X}", ""),
        ("", f"{G}⣇⠀⢿⣿⣿⡟⣿⣷⣄⠀⠙⢿⣿⡇⠀⣸⣿⣿⡿⣿⡀⠀⠀⠀  ⢸⣿⣧⠀⠀⠀⠀⣸⡈⣿⣷⠀⡈⣿⣿⡿⠁⢀⣾⣿⣿⢩⣿⠁⣾⣿⣿⡆⠀⢿{X}", ""),
        ("", f"{G}⣿⡀⠘⣿⣿⣿⡘⣿⣿⣷⣌⠂⠉⠁⢠⣿⣿⡟⣰⢿⣷⣤⣤⣴⣿⣿⣿⣷⣄⣠⣴⣿⣧⠸⣿⣧⡐⠢⠉⠁⢀⣾⣿⣿⡇⣼⣿⢸⣿⣿⣿⣇⠀⢸{X}", ""),
        ("", f"{G}⣿⣷⡀⠸⣿⣿⣧⠸⣿⣿⣿⣿⣶⣶⣿⣿⠏⡰⢃⣾⣿⣿⣿⣿⡏⠀⠈⣿⣿⣿⣿⣿⣏⠳⣘⣿⣿⣷⣶⣾⣿⣿⣿⣿⢠⣿⣿⣿⣿⣿⣿⣿⠀⢸{X}", ""),
        ("", f"{G}⣿⣿⡇⠀⣿⣿⣿⡄⡿⢿⣿⣿⣿⣿⣿⣷⣾⣷⣿⣿⣿⣿⣿⣿⣧⣀⣠⣿⣿⣿⣿⣿⣿⣷⣾⣿⣿⣿⣿⣿⣿⣿⣿⡇⠸⠋⢉⠉⡉⠛⠿⣿⠀⢸{X}", ""),
        ("", f"{G}⣿⣿⡇⢀⣿⣿⣿⣧⢸⡘⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠁⢠⣾⣿⡄⠈⠀⠀⠀⠀ ⣾{X}", ""),
        ("", f"{G}⣿⡟⠀⣸⣿⣿⣿⣿⣜⡇⢿⣧⠹⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⡉⠻⠇⠀⠰⠀⠀ ⣀⣾{X}", ""),
        ("", f"{G}⣿⠃⢠⣿⣿⠿⠿⠿⢿⣿⠸⣿⣀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⢻⣿⣿⣿⣿⣿⣿⣿⣷⣄⠀⢣⢸⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⢰⠜⠋⠀⢀⡄⢰⣤⡀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡟⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⠀⠃⢻⣿⣿{X}", ""),
        ("", f"{G}⣿⣆⠠⠀⡀⠀⠁⣿⣿⠟⠀⣽⣿⣿⣿⣿⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⢻⣿⣿⣿⣿⣿⢃⣿⣿⣿⡟⣸⣿⣿⣿⣿⡿⠋⢠⢃⣾⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣷⣶⠆⡄⠈⢉⣠⣴⣾⣿⢿⣿⣿⣿⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⢋⣴⣿⣿⣿⣿⣿⣿⢸⣿⣿⣿⠇⠛⢏⠉⠉⠁⠤⢊⣥⣾⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⢄⠀⢾⣿⣿⣿⣿⡇⢸⣿⣿⣿⢸⣿⣿⣿⣿⣿⣿⣿⣶⣬⣭⣶⣾⣿⣿⠏⣼⣿⣿⣿⡇⣸⣿⣿⣿⠀⣰⣿⡁⢠⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣤⣀⡀⠀⠀⠉⠉⠁⢸⣿⣿⣿⢸⣿⣿⣿⣿⡹⣿⣿⣿⣿⣿⣿⣿⣿⠋⣼⣿⣿⣿⣿⠇⣿⣿⣿⣿⡀⠹⢿⡇⠀⢿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⠃⠀⠛⠀⣼⣿⣿⣿⢸⣿⣿⢻⣿⣷⣌⠻⣿⣿⣿⣿⠟⣡⣾⣿⡟⣼⣿⣿⠀⣿⣿⣿⣿⣿⣶⣤⡀⠀⢸⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⠈⠀⣴⣾⣿⣿⣿⡇⢸⣿⣿⣇⢻⣿⣿⣷⣦⣭⣭⣴⣾⣿⣿⣿⢡⣿⣿⣿⠀⣿⣿⣿⣿⣿⠿⠟⠃⡀⢸⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⡐⠠⢈⡉⠛⠛⠿⡇⢸⣿⣿⣿⡜⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡏⣼⣿⣿⣿⠀⣁⣤⡄⠀⣀⣒⣀⣤⣶⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣦⡌⠀⣦⠀⣼⣿⣿⣿⣇⢻⣿⣿⣿⣿⣿⣿⣿⣿⣿⢁⣿⣿⣿⣿⣄⡈⠛⠃⠐⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠁⠀⢁⣤⣿⣿⣿⣿⣿⠘⣿⣿⣿⣿⣿⣿⣿⣿⡟⢸⣿⣿⣿⣿⣿⣿⣦⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⠀⠠⣿⣿⣿⣿⣿⣿⣿⠀⣿⣿⣿⣿⣿⣿⣿⣿⡇⢼⠿⠿⣿⣿⣿⣿⠟⠀⢀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣄⠀⠈⣙⠛⠛⣛⣛⠛⠀⠻⢿⣿⣿⣿⣿⣿⣿⡃⢠⣤⠀⠀⣀⣉⣁⣀⣠⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣶⣶⣶⣶⣶⣶⣤⡀⢀⠈⢿⣿⣿⣿⣿⣷⣄⠁⠀⣹⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⠁⠈⣿⣿⣿⣿⣿⣿⡆⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠠⢠⣿⣿⣿⣿⣿⠟⢀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡗⠀⢸⣿⣿⣿⡿⢁⡄⣡⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⠰⠘⣿⣿⣿⠁⠎⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⡑⠈⠻⠇⠈⣸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
        ("", f"{G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣤⣀⣠⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿{X}", ""),
    ]

    info = [
        f"{G}{N}GHOST-RECON{X}",
        f"{Cy}v{VERSAO}  {D}Offensive Reconnaissance Framework{X}",
        f"{D}{hl}{X}",
        f"{W}By Gh0st-Bx1  {D}{bar}  github.com/Ghost-Bx1{X}",
        f"{D}{hl}{X}",
        f"{D}--dns  --ssl  --http  --waf  --tech  --headers{X}",
        f"{D}--subdomains  --email  --ct  --github-dork{X}",
        f"{D}--email-harvest  --portas  --completo{X}",
    ]

    out = [f"{G}{TL}{eq}{TR}{X}", f"{G}{VB}{sp}{VB}{X}"]
    for left, center, right in ga:
        combined = left + center + right
        out.append(_row(combined))
    out.append(f"{G}{VB}{sp}{VB}{X}")
    for i in info:
        out.append(_row_l(i))
    out += [f"{G}{VB}{sp}{VB}{X}", f"{G}{BL}{eq}{BR}{X}"]
    return "\n".join(out)


BANNER = _build_banner()

C = {
    "R": "\033[91m", "G": "\033[92m", "Y": "\033[93m",
    "B": "\033[94m", "M": "\033[95m", "C": "\033[96m",
    "W": "\033[97m", "X": "\033[0m",  "N": "\033[1m", "D": "\033[2m",
}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Android 14; Mobile; rv:121.0) Gecko/121.0 Firefox/121.0",
    "curl/8.5.0",
]

WAF_ASSINATURAS = {
    "Cloudflare": {
        "headers": ["cf-ray", "cf-cache-status", "cf-request-id", "cf-mitigated"],
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
        "server": ["cloudflare"],
        "body": ["Attention Required! | Cloudflare", "Ray ID:", "cloudflare.com/5xx-error-landing",
                 "DDoS protection by Cloudflare"],
    },
    "AWS WAF / CloudFront": {
        "headers": ["x-amz-cf-id", "x-amz-cf-pop", "x-amzn-requestid", "x-amz-id-2",
                    "x-amzn-trace-id"],
        "cookies": [],
        "server": ["AmazonS3", "CloudFront"],
        "body": ["Request blocked", "AWS WAF", "403 ERROR"],
    },
    "Akamai": {
        "headers": ["x-akamai-transformed", "x-check-cacheable", "x-akamai-request-id",
                    "akamai-origin-hop", "x-akamai-edgescape"],
        "cookies": ["ak_bmsc", "bm_sz", "bm_sv"],
        "server": ["AkamaiGHost", "Akamai"],
        "body": ["Access Denied", "Reference #", "akamai.net"],
    },
    "F5 BIG-IP ASM": {
        "headers": ["x-cnection", "x-wa-info", "x-f5-request-id"],
        "cookies": ["TS01", "TS0"],
        "server": ["BigIP", "BIG-IP", "F5 BIG-IP"],
        "body": ["The requested URL was rejected", "F5 Networks"],
    },
    "Imperva / Incapsula": {
        "headers": ["x-iinfo", "x-cdn"],
        "cookies": ["visid_incap_", "incap_ses_", "nlbi_"],
        "server": ["Imperva"],
        "body": ["Incapsula incident ID", "_Incapsula_Resource", "Imperva"],
    },
    "Sucuri": {
        "headers": ["x-sucuri-id", "x-sucuri-cache"],
        "cookies": [],
        "server": ["Sucuri/Cloudproxy"],
        "body": ["Access Denied - Sucuri Website Firewall", "sucuri.net"],
    },
    "Barracuda": {
        "headers": ["x-barracuda-connect"],
        "cookies": ["barra_counter_session"],
        "server": ["Barracuda"],
        "body": ["You are not authorized to view this page", "Barracuda Web Application Firewall"],
    },
    "Fastly / Varnish": {
        "headers": ["x-served-by", "x-cache-hits", "x-timer", "fastly-restarts", "x-fastly-request-id"],
        "cookies": [],
        "server": ["Varnish", "varnish"],
        "body": [],
    },
    "ModSecurity": {
        "headers": ["x-mod-security-message"],
        "cookies": [],
        "server": [],
        "body": ["ModSecurity", "This error was generated by Mod_Security", "Mod_Security"],
    },
    "Reblaze": {
        "headers": ["x-rb-timer"],
        "cookies": ["rbzid"],
        "server": [],
        "body": [],
    },
    "Radware AppWall": {
        "headers": ["x-sl-compstate"],
        "cookies": ["AIDPS"],
        "server": ["Protected by Radware"],
        "body": ["Unauthorized Activity Has Been Detected", "Radware"],
    },
    "Wordfence": {
        "headers": [],
        "cookies": ["wfvt_"],
        "server": [],
        "body": ["Generated by Wordfence", "wordfence.com", "Wordfence"],
    },
    "StackPath": {
        "headers": ["x-sp-id"],
        "cookies": [],
        "server": ["StackPath"],
        "body": ["Blocked | StackPath"],
    },
    "Edgecast / Verizon": {
        "headers": ["x-ec-custom-error", "x-pull-zone-id"],
        "cookies": [],
        "server": ["ECS"],
        "body": [],
    },
    "Azure Front Door / WAF": {
        "headers": ["x-azure-ref", "x-fd-int-roxy-purgeid", "x-ms-request-id"],
        "cookies": [],
        "server": ["Microsoft-Azure-Application-Gateway"],
        "body": ["The resource you are looking for has been removed", "403 - Forbidden: Access is denied"],
    },
    "Google Cloud Armor": {
        "headers": ["x-cloud-trace-context"],
        "cookies": [],
        "server": ["Google Frontend", "gws"],
        "body": ["Your client does not have permission", "Error 403 (Forbidden)!!1"],
    },
    "Alibaba Cloud WAF": {
        "headers": ["x-swift-savetime", "x-swift-cachetime", "eagleid"],
        "cookies": ["acw_tc", "acw_sc__v2"],
        "server": ["Tengine"],
        "body": ["Please try again later | Alibaba", "waf.aliyuncs.com"],
    },
    "Citrix ADC / NetScaler": {
        "headers": ["x-cnection", "ns_af"],
        "cookies": ["NSC_", "citrix_ns_id"],
        "server": ["NetScaler"],
        "body": ["Citrix Application Delivery Controller"],
    },
    "HAProxy": {
        "headers": [],
        "cookies": [],
        "server": ["haproxy", "HAProxy"],
        "body": ["<h1>503 Service Unavailable</h1>", "No server is available to handle this request"],
    },
    "Palo Alto PAN-OS": {
        "headers": ["x-pan-flow-action"],
        "cookies": [],
        "server": [],
        "body": ["Palo Alto Networks", "pan-block-page"],
    },
}

TECH_ASSINATURAS = {
    "WordPress": {
        "headers_match": {},
        "cookies": ["wordpress_", "wp-settings-", "wp_"],
        "body": ["wp-content/", "wp-includes/", "xmlrpc.php"],
        "meta": ["WordPress"],
    },
    "Drupal": {
        "headers_match": {"x-drupal-cache": ".*"},
        "cookies": ["DRUPAL_UID", "Drupal"],
        "body": ["/sites/default/files/", "Drupal.settings"],
        "meta": ["Drupal"],
    },
    "Joomla": {
        "headers_match": {},
        "cookies": [],
        "body": ["/components/com_", "/templates/"],
        "meta": ["Joomla"],
    },
    "Magento": {
        "headers_match": {},
        "cookies": ["frontend", "MAGE_CACHE_SESSID"],
        "body": ["Mage.Cookies", "/skin/frontend/", "mage/"],
        "meta": [],
    },
    "Shopify": {
        "headers_match": {},
        "cookies": ["_shopify_"],
        "body": ["Shopify.theme", "cdn.shopify.com"],
        "meta": [],
    },
    "WooCommerce": {
        "headers_match": {},
        "cookies": ["woocommerce_"],
        "body": ["woocommerce", "WooCommerce"],
        "meta": [],
    },
    "Django": {
        "headers_match": {},
        "cookies": ["csrftoken", "sessionid"],
        "body": ["csrfmiddlewaretoken"],
        "meta": [],
    },
    "Laravel / PHP": {
        "headers_match": {"x-powered-by": "PHP"},
        "cookies": ["laravel_session", "XSRF-TOKEN", "PHPSESSID"],
        "body": [],
        "meta": [],
    },
    "ASP.NET": {
        "headers_match": {"x-aspnet-version": ".*", "x-aspnetmvc-version": ".*"},
        "cookies": ["ASP.NET_SessionId", "__RequestVerificationToken"],
        "body": ["__VIEWSTATE", "__EVENTVALIDATION", "WebResource.axd"],
        "meta": [],
    },
    "Next.js": {
        "headers_match": {"x-powered-by": "Next\\.js"},
        "cookies": [],
        "body": ["__NEXT_DATA__", "_next/static/", "/_next/"],
        "meta": [],
    },
    "Nuxt.js": {
        "headers_match": {},
        "cookies": [],
        "body": ["_nuxt/", "__NUXT__"],
        "meta": [],
    },
    "React": {
        "headers_match": {},
        "cookies": [],
        "body": ["data-reactroot", "react.production.min.js", "__reactFiber"],
        "meta": [],
    },
    "Vue.js": {
        "headers_match": {},
        "cookies": [],
        "body": ["vue.min.js", "__vue__", "data-v-"],
        "meta": [],
    },
    "Angular": {
        "headers_match": {},
        "cookies": [],
        "body": ["ng-version=", "angular.min.js", "ng-app"],
        "meta": [],
    },
    "Ruby on Rails": {
        "headers_match": {"x-powered-by": "Phusion Passenger"},
        "cookies": ["_session_id"],
        "body": ["data-turbolinks-", "rails-ujs"],
        "meta": [],
    },
    "Express.js / Node.js": {
        "headers_match": {"x-powered-by": "Express"},
        "cookies": ["connect.sid"],
        "body": [],
        "meta": [],
    },
    "Apache": {
        "headers_match": {"server": "Apache"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "Nginx": {
        "headers_match": {"server": "nginx"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "Microsoft IIS": {
        "headers_match": {"server": "Microsoft-IIS"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "Tomcat": {
        "headers_match": {"server": "Apache-Coyote"},
        "cookies": ["JSESSIONID"],
        "body": ["Apache Tomcat"],
        "meta": [],
    },
    "Spring Boot": {
        "headers_match": {},
        "cookies": ["JSESSIONID", "SESSION"],
        "body": ["Spring Boot", "Whitelabel Error Page"],
        "meta": [],
    },
    "Grafana": {
        "headers_match": {},
        "cookies": ["grafana_session"],
        "body": ["Grafana", "grafana-app"],
        "meta": [],
    },
    "Jenkins": {
        "headers_match": {"x-jenkins": ".*"},
        "cookies": ["JSESSIONID."],
        "body": ["Jenkins", "hudson"],
        "meta": [],
    },
    "Elasticsearch": {
        "headers_match": {},
        "cookies": [],
        "body": ["\"cluster_name\"", "\"version\" : {", "lucene_version"],
        "meta": [],
    },
    "Flask": {
        "headers_match": {"x-powered-by": "Flask"},
        "cookies": ["session"],
        "body": ["Werkzeug", "flask.pocoo.org", "/static/flask"],
        "meta": [],
    },
    "FastAPI": {
        "headers_match": {},
        "cookies": [],
        "body": ["\"detail\":\"Not Found\"", "fastapi", "/docs#/", "/redoc"],
        "meta": [],
    },
    "Symfony": {
        "headers_match": {},
        "cookies": ["PHPSESSID", "symfony"],
        "body": ["/_profiler/", "symfony/skeleton", "Symfony\\\\Component"],
        "meta": ["Symfony"],
    },
    "CodeIgniter": {
        "headers_match": {},
        "cookies": ["ci_session"],
        "body": ["CodeIgniter", "system/application"],
        "meta": [],
    },
    "CakePHP": {
        "headers_match": {},
        "cookies": ["CAKEPHP"],
        "body": ["cakephp", "CakePHP"],
        "meta": [],
    },
    "PrestaShop": {
        "headers_match": {},
        "cookies": ["PrestaShop", "id_guest"],
        "body": ["prestashop", "/modules/", "PrestaShop"],
        "meta": ["PrestaShop"],
    },
    "OpenCart": {
        "headers_match": {},
        "cookies": ["OCSESSID"],
        "body": ["opencart", "route=common/home", "catalog/view/theme"],
        "meta": [],
    },
    "Ghost CMS": {
        "headers_match": {"x-ghost-cache-status": ".*"},
        "cookies": [],
        "body": ["ghost/", "content/themes/", "ghost-url"],
        "meta": ["Ghost"],
    },
    "Svelte / SvelteKit": {
        "headers_match": {},
        "cookies": [],
        "body": ["__sveltekit", "_app/immutable/", "SvelteKit"],
        "meta": [],
    },
    "Gatsby": {
        "headers_match": {},
        "cookies": [],
        "body": ["___gatsby", "/static/gatsby", "gatsby-image"],
        "meta": ["Gatsby"],
    },
    "Astro": {
        "headers_match": {},
        "cookies": [],
        "body": ["/_astro/", "astro-island", "data-astro-cid"],
        "meta": ["Astro"],
    },
    "Remix": {
        "headers_match": {},
        "cookies": [],
        "body": ["__remix_manifest", "/_data?", "RemixContext"],
        "meta": [],
    },
    "Caddy": {
        "headers_match": {"server": "Caddy"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "LiteSpeed": {
        "headers_match": {"server": "LiteSpeed"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "OpenResty": {
        "headers_match": {"server": "openresty"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "Kibana": {
        "headers_match": {"kbn-name": ".*"},
        "cookies": [],
        "body": ["kbn-version", "Kibana", "kibana"],
        "meta": [],
    },
    "Keycloak": {
        "headers_match": {},
        "cookies": ["KEYCLOAK_SESSION", "KC_RESTART"],
        "body": ["keycloak", "Keycloak", "/realms/", "auth/realms"],
        "meta": [],
    },
    "Strapi": {
        "headers_match": {"x-powered-by": "Strapi"},
        "cookies": [],
        "body": ["strapi", "api::"],
        "meta": [],
    },
    "Netlify": {
        "headers_match": {"x-nf-request-id": ".*", "server": "Netlify"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "Vercel": {
        "headers_match": {"x-vercel-id": ".*", "server": "Vercel"},
        "cookies": [],
        "body": [],
        "meta": [],
    },
    "HubSpot CMS": {
        "headers_match": {},
        "cookies": ["hubspotutk", "__hstc", "__hssc"],
        "body": ["hs-scripts.com", "hubspot.com", "HubSpot"],
        "meta": [],
    },
    "Salesforce": {
        "headers_match": {},
        "cookies": ["salesforce", "sid"],
        "body": ["salesforce.com", "force.com", "Salesforce"],
        "meta": [],
    },
    "RabbitMQ Management": {
        "headers_match": {},
        "cookies": [],
        "body": ["RabbitMQ Management", "rabbitmq"],
        "meta": [],
    },
    "Prometheus": {
        "headers_match": {},
        "cookies": [],
        "body": ["# HELP", "# TYPE", "prometheus"],
        "meta": [],
    },
    "MinIO": {
        "headers_match": {"x-amz-request-id": ".*", "x-minio-deployment-id": ".*"},
        "cookies": [],
        "body": ["MinIO", "minio"],
        "meta": [],
    },
    "Portainer": {
        "headers_match": {},
        "cookies": [],
        "body": ["portainer", "Portainer"],
        "meta": [],
    },
}

HEADERS_SEGURANCA = {
    "Strict-Transport-Security": {
        "descricao": "HSTS - forca HTTPS",
        "critico": True,
        "regex_bom": r"max-age=\d+",
        "recomendado": "max-age=31536000; includeSubDomains; preload",
    },
    "Content-Security-Policy": {
        "descricao": "CSP - previne XSS e injecoes",
        "critico": True,
        "regex_bom": None,
        "recomendado": "default-src 'self'",
    },
    "X-Frame-Options": {
        "descricao": "Previne clickjacking",
        "critico": True,
        "regex_bom": r"(DENY|SAMEORIGIN)",
        "recomendado": "DENY",
    },
    "X-Content-Type-Options": {
        "descricao": "Previne MIME sniffing",
        "critico": False,
        "regex_bom": r"nosniff",
        "recomendado": "nosniff",
    },
    "Referrer-Policy": {
        "descricao": "Controla informacoes de referrer",
        "critico": False,
        "regex_bom": r"(no-referrer|strict-origin|same-origin)",
        "recomendado": "strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "descricao": "Controla APIs do browser",
        "critico": False,
        "regex_bom": None,
        "recomendado": "camera=(), microphone=(), geolocation=()",
    },
    "X-XSS-Protection": {
        "descricao": "Header XSS legado (depreciado)",
        "critico": False,
        "regex_bom": r"1; mode=block",
        "recomendado": "1; mode=block",
    },
    "Cross-Origin-Opener-Policy": {
        "descricao": "Isolamento de processo cross-origin",
        "critico": False,
        "regex_bom": r"(same-origin|same-origin-allow-popups)",
        "recomendado": "same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "descricao": "Controla acesso a recursos cross-origin",
        "critico": False,
        "regex_bom": r"(same-site|same-origin)",
        "recomendado": "same-origin",
    },
}

PORTAS_COMUNS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
    465, 514, 587, 631, 993, 995, 1080, 1433, 1521, 1723, 2049,
    2082, 2083, 2086, 2087, 2095, 2096, 2375, 2376, 2379, 2380,
    3000, 3306, 3389, 3690, 4000, 4443, 4444, 4505, 4506, 4848,
    4899, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6380, 6443,
    6667, 7001, 7070, 7443, 7474, 8000, 8008, 8080, 8081, 8083,
    8086, 8140, 8161, 8443, 8500, 8888, 8983, 9000, 9090, 9092,
    9200, 9300, 9418, 10000, 10250, 11211, 15672, 27017, 27018,
    28017, 50000, 50070, 61616,
]

PORTA_SERVICO = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "SMTP/TLS", 631: "IPP", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle DB", 1723: "PPTP",
    2049: "NFS", 2082: "cPanel HTTP", 2083: "cPanel HTTPS",
    2086: "WHM HTTP", 2087: "WHM HTTPS", 3000: "Dev/Grafana",
    3306: "MySQL", 3389: "RDP", 3690: "SVN", 4444: "Metasploit",
    4899: "Radmin", 5000: "Flask/UPnP", 5432: "PostgreSQL",
    5900: "VNC", 5984: "CouchDB", 6379: "Redis", 6667: "IRC",
    7001: "WebLogic", 7070: "RealServer", 8000: "HTTP Alt",
    8008: "HTTP Alt", 8080: "HTTP Proxy", 8081: "HTTP Alt",
    8443: "HTTPS Alt", 8888: "Jupyter/HTTP", 9000: "PHP-FPM",
    9090: "Cockpit/Alt", 9200: "Elasticsearch HTTP",
    9300: "Elasticsearch Transport", 10000: "Webmin",
    11211: "Memcached", 27017: "MongoDB", 28017: "MongoDB Web",
    50000: "IBM DB2", 50070: "Hadoop HDFS",
    2375: "Docker (unauth)", 2376: "Docker TLS", 2379: "etcd",
    2380: "etcd peer", 4505: "SaltStack MQ", 4506: "SaltStack",
    4848: "GlassFish Admin", 5601: "Kibana", 5672: "RabbitMQ",
    6380: "Redis TLS", 6443: "Kubernetes API", 7474: "Neo4j HTTP",
    8083: "HTTP Alt", 8086: "InfluxDB", 8140: "Puppet",
    8161: "ActiveMQ", 8500: "Consul", 8983: "Solr",
    9092: "Kafka", 9418: "Git", 10250: "Kubelet",
    15672: "RabbitMQ Mgmt", 61616: "ActiveMQ JMX",
}

SUBDOMAINS_LISTA = [
    "www", "mail", "ftp", "smtp", "pop", "ns1", "ns2", "ns3", "ns4",
    "vpn", "m", "mobile", "shop", "store", "api", "dev", "staging",
    "test", "beta", "alpha", "blog", "forum", "support", "help",
    "portal", "admin", "panel", "dashboard", "login", "secure",
    "cdn", "static", "assets", "media", "img", "images", "video",
    "docs", "wiki", "kb", "status", "monitor", "grafana", "kibana",
    "jenkins", "jira", "git", "gitlab", "bitbucket", "svn",
    "chat", "irc", "mx", "mx1", "mx2", "mail2", "email", "smtp2",
    "pop3", "imap", "exchange", "owa", "autodiscover",
    "auth", "sso", "oauth", "id", "account", "accounts",
    "members", "user", "users", "profile", "register", "signup",
    "payment", "pay", "billing", "invoice", "checkout", "cart",
    "app", "apps", "web", "www2", "www3", "cloud", "storage",
    "backup", "archive", "files", "download", "upload",
    "proxy", "gateway", "lb", "loadbalancer",
    "internal", "intranet", "local", "corp", "office",
    "hr", "finance", "legal", "marketing", "sales", "crm",
    "db", "database", "mysql", "postgres", "mongo", "redis", "cache",
    "queue", "worker", "scheduler", "search", "es", "elastic",
    "analytics", "stats", "metrics", "logs",
    "graphql", "v1", "v2", "v3", "sandbox", "lab", "labs",
    "demo", "poc", "preview", "uat", "prod", "production",
    "new", "old", "legacy", "us", "eu", "uk", "br", "asia",
    "phpmyadmin", "pma", "adminer", "cpanel", "whm", "plesk",
    "api2", "api3", "api-v1", "api-v2",
    "health", "healthcheck", "alert", "alerts", "webhook",
    "report", "reports", "cms", "content", "extranet", "partner",
    "noc", "ops", "devops", "tools",
    "iot", "edge", "relay", "hub",
    "mx3", "mail3", "smtp3", "smtp4",
    "s3", "bucket", "blob",
    "waf", "firewall", "security",
    "api-gateway", "microservice", "k8s", "kubernetes",
    "docker", "registry", "artifactory", "nexus",
    "confluence", "trello", "notion",
    "vpn2", "remote", "rdp", "bastion", "jump",
    "wireless", "wifi", "hotspot",
    "ftp2", "sftp", "ftps",
    "webmail", "roundcube", "zimbra",
    "chat2", "im", "teams", "meet",
    "test2", "dev2", "staging2",
    "apm", "trace", "zipkin", "jaeger",
    "vault", "secrets",
    "www4", "www5",
    "whois", "rdap",
    "webdav", "caldav", "carddav",
    "api-docs", "swagger", "openapi",
    "mfa", "totp", "2fa",
    "idp", "saml", "ldap",
    "smtp-relay", "postmaster", "abuse",
    "autoconfig", "autoconfiguration",
    # Infraestrutura adicional
    "ssh", "sftp2", "ftp3", "ntp", "time", "radius",
    "ldap2", "ad", "dc", "dc1", "dc2", "pdc",
    "mx4", "mx5", "smtp5", "smtp6", "mta",
    "mail4", "mail5", "mailin", "mailout",
    # Nuvem e containers
    "ecs", "eks", "gke", "az", "azure",
    "gcr", "ecr", "harbor", "quay",
    "helm", "rancher", "argocd", "flux",
    # DevOps expandido
    "sonar", "sonarqube", "trivy", "snyk",
    "circle", "drone", "tekton", "actions",
    "prometheus", "alertmanager", "loki", "tempo",
    # Aplicacoes
    "ticket", "tickets", "helpdesk", "service",
    "servicedesk", "incident", "kb2", "faq",
    "dl", "lists", "newsletter", "announce",
    "forms", "survey", "crm2", "erp",
    # Geograficos
    "us1", "us2", "us-east", "us-west",
    "eu1", "eu2", "eu-west", "eu-central",
    "ap1", "ap2", "ap-south", "ap-northeast",
    "sa", "ca", "au", "jp", "sg", "in",
    # Numericos comuns
    "web1", "web2", "web3",
    "app1", "app2", "app3",
    "srv1", "srv2", "srv3",
    "node1", "node2", "node3",
    "host1", "host2", "host3",
    # Seguranca
    "siem", "edr", "dlp", "ids", "ips",
    "proxy2", "proxy3", "squid",
    "cert", "pki", "ca", "ocsp", "crl",
    # Monitoramento
    "uptimerobot", "pingdom", "newrelic",
    "datadog", "splunk", "sumologic",
]

_lock = Lock()


def _log(msg, nivel="INFO", verbose_only=False, verbose=False):
    if verbose_only and not verbose:
        return
    estilos = {
        "INFO":    (C["B"], "[*]"),
        "OK":      (C["G"], "[+]"),
        "ERRO":    (C["R"], "[-]"),
        "ALERTA":  (C["Y"], "[!]"),
        "TITULO":  (C["C"] + C["N"], "[=]"),
        "DEBUG":   (C["D"], "[D]"),
        "ACHADO":  (C["M"] + C["N"], "[>]"),
        "CRITICO": (C["R"] + C["N"], "[!!!]"),
    }
    cor, simbolo = estilos.get(nivel, (C["W"], "[*]"))
    with _lock:
        print(f"  {cor}{simbolo} {msg}{C['X']}")


def _secao(titulo):
    linha = "-" * 60
    with _lock:
        print(f"\n{C['C']}{C['N']}  {'=' * 60}")
        print(f"  {titulo}")
        print(f"  {'=' * 60}{C['X']}")


def _progresso(atual, total, prefixo=""):
    pct = int((atual / total) * 30) if total > 0 else 0
    barra = "[" + "#" * pct + "." * (30 - pct) + "]"
    with _lock:
        print(f"\r  {C['D']}{prefixo} {barra} {atual}/{total}{C['X']}", end="", flush=True)


def _finalizar_progresso():
    print()


def _get_ua(stealth=False):
    if stealth:
        return random.choice(USER_AGENTS)
    return USER_AGENTS[0]


def _rate_sleep(rate_limit):
    if rate_limit and rate_limit > 0:
        time.sleep(1.0 / rate_limit)


def _doh_query(dominio, tipo="A"):
    """DNS-over-HTTPS via Google como fallback quando dnspython nao esta instalado."""
    try:
        url = "https://dns.google/resolve?name={}&type={}".format(
            urllib.parse.quote(dominio), tipo
        )
        req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode())
        if data.get("Status") == 0 and "Answer" in data:
            return [str(r.get("data", "")).rstrip(".") for r in data["Answer"]]
    except Exception:
        pass
    return []


def _resolver_dns(dominio, tipo="A", verbose=False):
    """Resolve registros DNS via dnspython (preferencial) ou Google DoH."""
    if DNS_OK:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 8
            resp = resolver.resolve(dominio, tipo)
            return [str(r).rstrip(".") for r in resp]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return []
        except Exception as e:
            _log(f"dnspython erro ({tipo}): {e}", "DEBUG", verbose_only=True, verbose=verbose)
    return _doh_query(dominio, tipo)


def _get_session(proxy=None, timeout=10):
    """Cria sessao requests configurada."""
    if not REQUESTS_OK:
        return None
    sess = requests.Session()
    if proxy:
        sess.proxies = {"http": proxy, "https": proxy}
    sess.verify = False
    sess.timeout = timeout
    return sess


# ==============================================================================
# MODULO: DNS
# ==============================================================================

def recon_dns(dominio, verbose=False):
    """Enumera registros DNS completos do dominio."""
    resultado = {
        "dominio": dominio,
        "registros": {},
        "ns_autoritativo": [],
        "resumo": [],
    }

    tipos = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"]
    for tipo in tipos:
        registros = _resolver_dns(dominio, tipo, verbose)
        if registros:
            resultado["registros"][tipo] = registros
            _log(f"  {tipo:6} -> {', '.join(registros[:3])}", "OK")
            if len(registros) > 3:
                _log(f"         + {len(registros) - 3} registros adicionais", "INFO")
        else:
            _log(f"  {tipo:6} -> (nenhum)", "DEBUG", verbose_only=True, verbose=verbose)

    # CNAME na raiz (incomum mas acontece)
    cname = _resolver_dns(dominio, "CNAME", verbose)
    if cname:
        resultado["registros"]["CNAME"] = cname
        _log(f"  {'CNAME':6} -> {', '.join(cname)}", "OK")

    # DNSSEC check
    if DNS_OK:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 8
            resolver.use_edns(0, dns.flags.DO, 4096)
            rrsig = resolver.resolve(dominio, "RRSIG")
            if rrsig:
                _log("DNSSEC: RRSIG presente - DNSSEC ativo", "OK")
                resultado["dnssec"] = "ativo"
        except Exception:
            try:
                ds = _resolver_dns(dominio, "DS", verbose)
                if ds:
                    _log("DNSSEC: registro DS encontrado", "OK")
                    resultado["dnssec"] = "ds_presente"
                else:
                    _log("DNSSEC: nao configurado", "DEBUG", verbose_only=True, verbose=verbose)
                    resultado["dnssec"] = "ausente"
            except Exception:
                resultado["dnssec"] = "ausente"

    # Verificar zone transfer (tenta AXFR real)
    ns_list = resultado["registros"].get("NS", [])
    if ns_list:
        resultado["ns_autoritativo"] = ns_list
        _log(f"  Servidores NS: {', '.join(ns_list)}", "INFO")
        resultado["axfr"] = []
        for ns in ns_list[:3]:
            try:
                ns_ip = socket.gethostbyname(ns)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                tcp_aberto = sock.connect_ex((ns_ip, 53)) == 0
                sock.close()
                if tcp_aberto and DNS_OK:
                    try:
                        z = dns.zone.from_xfr(dns.query.xfr(ns_ip, dominio, timeout=5))
                        nomes = sorted(z.nodes.keys())
                        alerta = f"AXFR SUCESSO em {ns} ({ns_ip}) - {len(nomes)} registros expostos!"
                        _log(alerta, "CRITICO")
                        resultado["resumo"].append(alerta)
                        resultado["axfr"].append({"ns": ns, "ip": ns_ip,
                                                  "registros": [str(n) for n in nomes[:50]]})
                    except Exception:
                        resultado["resumo"].append(f"Porta 53/TCP aberta em {ns} ({ns_ip}) - AXFR recusado")
                        _log(f"  53/TCP aberto em {ns} - AXFR recusado", "INFO")
            except Exception:
                pass

    # Verificar subdomain takeover via CNAME dangling
    cnames = resultado["registros"].get("CNAME", [])
    for cname_val in cnames:
        try:
            addrs = _resolver_dns(cname_val, "A", verbose)
            if not addrs:
                alerta = f"CNAME dangling: {dominio} -> {cname_val} (sem resolucao A) - possivel takeover!"
                _log(alerta, "CRITICO")
                resultado["resumo"].append(alerta)
        except Exception:
            pass

    return resultado


# ==============================================================================
# MODULO: WHOIS
# ==============================================================================

def recon_whois(dominio, verbose=False):
    """Obtem informacoes WHOIS via socket."""
    resultado = {"dominio": dominio, "raw": "", "campos": {}}

    servidores_whois = {
        "com": "whois.verisign-grs.com",
        "net": "whois.verisign-grs.com",
        "org": "whois.pir.org",
        "io":  "whois.nic.io",
        "co":  "whois.nic.co",
        "br":  "whois.registro.br",
        "uk":  "whois.nic.uk",
        "de":  "whois.denic.de",
        "fr":  "whois.nic.fr",
        "it":  "whois.nic.it",
        "es":  "whois.nic.es",
        "ru":  "whois.tcinet.ru",
        "cn":  "whois.cnnic.cn",
        "jp":  "whois.jprs.jp",
        "au":  "whois.auda.org.au",
        "ca":  "whois.cira.ca",
        "nl":  "whois.domain-registry.nl",
        "be":  "whois.dns.be",
        "pl":  "whois.dns.pl",
        "eu":  "whois.eu",
    }

    tld = dominio.split(".")[-1].lower()
    servidor = servidores_whois.get(tld, "whois.iana.org")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect((servidor, 43))
        sock.send((dominio + "\r\n").encode())
        raw = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
        sock.close()
        texto = raw.decode("utf-8", errors="ignore")
        resultado["raw"] = texto[:3000]

        # Extrair campos relevantes
        campos = {
            "registrar": r"(?:Registrar|Registrar Name):\s*(.+)",
            "registrante": r"(?:Registrant Organization|Registrant Name):\s*(.+)",
            "criado": r"(?:Creation Date|Created|Registration Time):\s*(.+)",
            "expira": r"(?:Registry Expiry Date|Expiry Date|Expiration Date):\s*(.+)",
            "atualizado": r"(?:Updated Date|Last Updated):\s*(.+)",
            "status": r"(?:Domain Status):\s*(.+)",
            "name_server": r"(?:Name Server|Nameserver):\s*(.+)",
        }

        for campo, padrao in campos.items():
            matches = re.findall(padrao, texto, re.IGNORECASE)
            if matches:
                vals = [m.strip() for m in matches if m.strip()]
                resultado["campos"][campo] = vals if len(vals) > 1 else vals[0]

        for campo, valor in resultado["campos"].items():
            if isinstance(valor, list):
                _log(f"  {campo:12} : {', '.join(str(v) for v in valor[:3])}", "OK")
            else:
                _log(f"  {campo:12} : {valor}", "OK")

    except Exception as e:
        _log(f"WHOIS erro: {e}", "ERRO")
        resultado["erro"] = str(e)

    return resultado


# ==============================================================================
# MODULO: SSL/TLS
# ==============================================================================

def recon_ssl(dominio, porta=443, verbose=False):
    """Analisa o certificado SSL/TLS do servidor."""
    resultado = {
        "dominio": dominio,
        "porta": porta,
        "suportado": False,
        "certificado": {},
        "avisos": [],
    }

    try:
        ctx = ssl_lib.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl_lib.CERT_NONE

        with socket.create_connection((dominio, porta), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                cipher = ssock.cipher()

                resultado["suportado"] = True
                resultado["protocolo"] = proto
                resultado["cipher"] = {"nome": cipher[0], "versao": cipher[1], "bits": cipher[2]}

                if cert:
                    # Sujeito
                    sujeito = {}
                    for item in cert.get("subject", []):
                        for k, v in item:
                            sujeito[k] = v
                    resultado["certificado"]["sujeito"] = sujeito

                    # Emitente
                    emitente = {}
                    for item in cert.get("issuer", []):
                        for k, v in item:
                            emitente[k] = v
                    resultado["certificado"]["emitente"] = emitente

                    # Validade
                    not_before = cert.get("notBefore", "")
                    not_after = cert.get("notAfter", "")
                    resultado["certificado"]["valido_desde"] = not_before
                    resultado["certificado"]["valido_ate"] = not_after

                    # Verificar expiracao
                    if not_after:
                        try:
                            expira = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            agora = _utcnow()
                            dias = (expira - agora).days
                            resultado["certificado"]["dias_restantes"] = dias
                            if dias < 0:
                                aviso = f"CERTIFICADO EXPIRADO ha {abs(dias)} dias!"
                                _log(aviso, "CRITICO")
                                resultado["avisos"].append(aviso)
                            elif dias < 30:
                                aviso = f"Certificado expira em {dias} dias!"
                                _log(aviso, "ALERTA")
                                resultado["avisos"].append(aviso)
                            else:
                                _log(f"Expira em: {not_after} ({dias} dias)", "OK")
                        except Exception:
                            pass

                    # SANs (Subject Alternative Names)
                    sans = []
                    for tipo, val in cert.get("subjectAltName", []):
                        sans.append(f"{tipo}:{val}")
                    resultado["certificado"]["san"] = sans
                    if sans:
                        _log(f"SANs: {len(sans)} entradas", "OK")
                        for san in sans[:5]:
                            _log(f"  {san}", "DEBUG", verbose_only=True, verbose=verbose)

                    # Verificar wildcard
                    wildcards = [s for s in sans if "DNS:*." in s]
                    resultado["certificado"]["wildcard"] = len(wildcards) > 0
                    if wildcards:
                        _log(f"Wildcard cert: {', '.join(wildcards)}", "INFO")

                    cn = sujeito.get("commonName", "")
                    _log(f"CN: {cn}", "OK")
                    _log(f"Emitido por: {emitente.get('organizationName', emitente.get('commonName', 'desconhecido'))}", "OK")
                    _log(f"Protocolo: {proto} | Cipher: {cipher[0]} ({cipher[2]} bits)", "OK")

                    # Verificar protocolos fracos
                    if proto in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                        aviso = f"Protocolo fraco detectado: {proto}"
                        _log(aviso, "ALERTA")
                        resultado["avisos"].append(aviso)

                    # Verificar cipher fraco
                    if cipher[2] and cipher[2] < 128:
                        aviso = f"Cipher fraco: {cipher[0]} ({cipher[2]} bits)"
                        _log(aviso, "ALERTA")
                        resultado["avisos"].append(aviso)

    except ssl_lib.SSLError as e:
        _log(f"Erro SSL: {e}", "ERRO")
        resultado["erro"] = str(e)
    except ConnectionRefusedError:
        _log(f"Porta {porta} fechada", "INFO")
        resultado["erro"] = "Conexao recusada"
    except Exception as e:
        _log(f"SSL erro: {e}", "ERRO")
        resultado["erro"] = str(e)

    return resultado


# ==============================================================================
# MODULO: HTTP FINGERPRINTING + WAF + TECH + HEADERS
# ==============================================================================

def recon_http(url, stealth=False, proxy=None, timeout=10, verbose=False):
    """Fingerprinting HTTP completo: headers, WAF, tecnologias, redirects."""
    if not url.startswith("http"):
        url = "https://" + url
    resultado = {
        "url": url,
        "status": None,
        "server": None,
        "headers": {},
        "cookies": [],
        "redirects": [],
        "waf": [],
        "tecnologias": [],
        "seguranca": {},
    }

    if not REQUESTS_OK:
        _log("requests nao instalado - modulo HTTP limitado", "ALERTA")
        return resultado

    sess = _get_session(proxy, timeout)
    if not sess:
        return resultado

    headers_req = {
        "User-Agent": _get_ua(stealth),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    }

    try:
        resp = sess.get(url, headers=headers_req, allow_redirects=True, timeout=timeout)
        resultado["status"] = resp.status_code
        resultado["headers"] = dict(resp.headers)
        resultado["cookies"] = [c.name for c in resp.cookies]

        # Rastrear redirecionamentos
        for r in resp.history:
            resultado["redirects"].append({
                "url": r.url,
                "status": r.status_code,
                "location": r.headers.get("location", ""),
            })

        server = resp.headers.get("server", "") or resp.headers.get("Server", "")
        resultado["server"] = server
        if server:
            _log(f"Server: {server}", "OK")

        powered_by = resp.headers.get("x-powered-by", "")
        if powered_by:
            _log(f"X-Powered-By: {powered_by}", "OK")

        _log(f"Status: {resp.status_code} | URL final: {resp.url}", "OK")

        if resultado["redirects"]:
            _log(f"Redirecionamentos: {len(resultado['redirects'])}", "INFO")
            for redir in resultado["redirects"]:
                _log(f"  {redir['status']} -> {redir['location']}", "DEBUG",
                     verbose_only=True, verbose=verbose)

        # Corpo da resposta (limitado)
        corpo = ""
        try:
            corpo = resp.text[:50000]
        except Exception:
            pass

        # Detectar WAF
        wafs = _detectar_waf(resp.headers, resultado["cookies"], server, corpo, verbose)
        resultado["waf"] = wafs

        # Detectar tecnologias
        techs = _detectar_tecnologias(resp.headers, resultado["cookies"], corpo, verbose)
        resultado["tecnologias"] = techs

        # Auditar headers de seguranca
        seg = _auditar_headers_seguranca(resp.headers, verbose)
        resultado["seguranca"] = seg

        # Favicon hash (MurmurHash3 - Shodan compatible)
        try:
            import base64 as _b64
            base_url = f"{resp.url.split('/')[0]}//{resp.url.split('/')[2]}"
            fav_resp = sess.get(f"{base_url}/favicon.ico", timeout=timeout, allow_redirects=True)
            if fav_resp.status_code == 200 and fav_resp.content:
                # MurmurHash3-inspired 32-bit XOR-rotate (Shodan favicon fingerprint)
                fav_b64 = _b64.encodebytes(fav_resp.content).decode()
                h = 0x9747b28c
                for b in fav_b64.encode():
                    h ^= b; h = ((h << 5) | (h >> 27)) & 0xFFFFFFFF; h ^= (h >> 16)
                fav_int = h if h <= 0x7FFFFFFF else h - 0x100000000
                resultado["favicon_murmur"] = fav_int
                _log(f"Favicon MurmurHash: {fav_int} (Shodan: http.favicon.hash:{fav_int})", "INFO")
        except Exception:
            pass

        # HTTP methods permitidos (OPTIONS)
        try:
            opt_resp = sess.options(resp.url, timeout=timeout)
            allow = opt_resp.headers.get("Allow", opt_resp.headers.get("allow", ""))
            if allow:
                metodos = [m.strip() for m in allow.split(",")]
                resultado["http_methods"] = metodos
                perigosos = [m for m in metodos if m.upper() in ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH"]]
                if perigosos:
                    _log(f"Metodos HTTP perigosos: {', '.join(perigosos)}", "ALERTA")
                else:
                    _log(f"Metodos HTTP: {', '.join(metodos)}", "INFO")
        except Exception:
            pass

        # Analise de cookies
        cookies_analise = []
        for c in resp.cookies:
            info = {
                "nome": c.name,
                "secure": c.secure,
                "httponly": c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly"),
                "samesite": c.get_nonstandard_attr("SameSite", ""),
                "path": c.path,
                "dominio": c.domain,
            }
            problemas = []
            if not c.secure:
                problemas.append("sem Secure")
            if not info["httponly"]:
                problemas.append("sem HttpOnly")
            if not info["samesite"]:
                problemas.append("sem SameSite")
            info["problemas"] = problemas
            cookies_analise.append(info)
            is_sessao = any(s in c.name.lower() for s in [
                "sess", "auth", "token", "jwt", "login", "user", "account",
                "phpsessid", "jsessionid", "aspsessionid", "sid",
            ])
            if is_sessao and problemas:
                _log(f"Cookie de sessao inseguro [{c.name}]: {', '.join(problemas)}", "ALERTA")
        if cookies_analise:
            resultado["cookies_analise"] = cookies_analise
            _log(f"Cookies: {len(cookies_analise)} encontrado(s)", "INFO")

    except requests.exceptions.SSLError:
        _log(f"SSL invalido em {url} - tentando HTTP", "ALERTA")
        try:
            url_http = url.replace("https://", "http://")
            resp = sess.get(url_http, headers=headers_req, allow_redirects=True, timeout=timeout)
            resultado["status"] = resp.status_code
            resultado["url"] = url_http
        except Exception as e2:
            resultado["erro"] = str(e2)
    except Exception as e:
        _log(f"HTTP erro: {e}", "ERRO")
        resultado["erro"] = str(e)

    return resultado


def _detectar_waf(headers, cookies, server, corpo, verbose=False):
    """Detecta WAF/CDN com base em headers, cookies, server e corpo."""
    detectados = []
    headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
    cookies_str = " ".join(cookies).lower()
    corpo_lower = corpo.lower() if corpo else ""
    server_lower = server.lower() if server else ""

    for nome, sigs in WAF_ASSINATURAS.items():
        score = 0
        evidencias = []

        for h in sigs.get("headers", []):
            if h.lower() in headers_lower:
                score += 2
                evidencias.append(f"header: {h}")

        for c in sigs.get("cookies", []):
            if c.lower() in cookies_str:
                score += 2
                evidencias.append(f"cookie: {c}")

        for s in sigs.get("server", []):
            if s.lower() in server_lower:
                score += 3
                evidencias.append(f"server: {s}")

        for b in sigs.get("body", []):
            if b.lower() in corpo_lower:
                score += 1
                evidencias.append(f"body: {b}")

        if score >= 2:
            detectados.append({"nome": nome, "score": score, "evidencias": evidencias})
            _log(f"WAF/CDN detectado: {nome} (score={score})", "ACHADO")
            for ev in evidencias:
                _log(f"  Evidencia: {ev}", "DEBUG", verbose_only=True, verbose=verbose)

    if not detectados:
        _log("Nenhum WAF/CDN reconhecido detectado", "INFO")

    return detectados


def _detectar_tecnologias(headers, cookies, corpo, verbose=False):
    """Detecta tecnologias (CMS, frameworks, linguagens)."""
    detectadas = []
    headers_lower = {k.lower(): str(v).lower() for k, v in headers.items()}
    cookies_str = " ".join(str(c) for c in cookies).lower()
    corpo_lower = corpo.lower() if corpo else ""

    for tech, sigs in TECH_ASSINATURAS.items():
        encontrado = False

        for h_key, h_pattern in sigs.get("headers_match", {}).items():
            h_val = headers_lower.get(h_key.lower(), "")
            if h_val and (h_pattern == "" or re.search(h_pattern, h_val, re.IGNORECASE)):
                encontrado = True
                break

        if not encontrado:
            for c in sigs.get("cookies", []):
                if c.lower() in cookies_str:
                    encontrado = True
                    break

        if not encontrado:
            for b in sigs.get("body", []):
                if b.lower() in corpo_lower:
                    encontrado = True
                    break

        if not encontrado:
            for m in sigs.get("meta", []):
                if m.lower() in corpo_lower:
                    encontrado = True
                    break

        if encontrado:
            detectadas.append(tech)
            _log(f"Tecnologia: {tech}", "OK")

    return detectadas


def _auditar_headers_seguranca(headers, verbose=False):
    """Audita headers de seguranca e reporta o que esta faltando."""
    resultado = {"presentes": {}, "ausentes": [], "score": 0, "max_score": 0}
    headers_lower = {k.lower(): v for k, v in headers.items()}
    criticos = [k for k, v in HEADERS_SEGURANCA.items() if v["critico"]]
    total_criticos = len(criticos)

    for nome, info in HEADERS_SEGURANCA.items():
        resultado["max_score"] += 1
        nome_lower = nome.lower()
        val = headers_lower.get(nome_lower, "")

        if val:
            resultado["presentes"][nome] = val
            resultado["score"] += 1
            if verbose:
                _log(f"  [PRESENTE] {nome}: {val[:80]}", "OK")
            if info["regex_bom"] and not re.search(info["regex_bom"], val, re.IGNORECASE):
                _log(f"  Header {nome} presente mas valor subotimo: {val[:60]}", "ALERTA")
        else:
            resultado["ausentes"].append(nome)
            nivel = "ALERTA" if info["critico"] else "INFO"
            _log(f"  [AUSENTE] {nome} - {info['descricao']}", nivel)

    score_pct = int((resultado["score"] / resultado["max_score"]) * 100) if resultado["max_score"] > 0 else 0
    resultado["score_pct"] = score_pct

    if score_pct >= 80:
        _log(f"  Score de headers: {score_pct}% ({resultado['score']}/{resultado['max_score']}) - BOM", "OK")
    elif score_pct >= 50:
        _log(f"  Score de headers: {score_pct}% ({resultado['score']}/{resultado['max_score']}) - REGULAR", "ALERTA")
    else:
        _log(f"  Score de headers: {score_pct}% ({resultado['score']}/{resultado['max_score']}) - FRACO", "CRITICO")

    return resultado



# ==============================================================================
# MODULO: CMS FINGERPRINT (DEEP)
# ==============================================================================

def _http_get_simple(url, timeout=8, proxy=None):
    """GET simples retornando (status, body_text, headers_dict) ou None em erro."""
    import urllib.request as _urllib_req
    import urllib.error as _urllib_err
    try:
        req = _urllib_req.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; ghost-recon)"})
        with _urllib_req.urlopen(req, timeout=timeout) as r:
            body = r.read(32768).decode("utf-8", errors="ignore")
            return r.status, body, dict(r.headers)
    except _urllib_err.HTTPError as e:
        return e.code, "", {}
    except Exception:
        return None, "", {}


def fingerprint_cms_deep(url_base, timeout=8, proxy=None, verbose=False):
    """
    Deep CMS fingerprinting:
    - WordPress: versao, plugins instalados, temas, xmlrpc, user enum
    - Drupal: versao via CHANGELOG/DRUPAL.txt, admin paths
    - Joomla: versao via manifesto XML, componentes instalados
    """
    resultado = {"cms": None, "versao": None, "detalhes": {}}
    _log("Iniciando deep CMS fingerprint...", "INFO")

    # --- WordPress ---
    wp_indicators = [
        (f"{url_base}/wp-login.php", "wordpress"),
        (f"{url_base}/wp-admin/", "wordpress"),
        (f"{url_base}/wp-content/", "wordpress"),
    ]
    is_wp = False
    for check_url, _ in wp_indicators:
        st, _, _ = _http_get_simple(check_url, timeout=timeout)
        if st and st in (200, 301, 302, 403):
            is_wp = True
            break

    if is_wp:
        resultado["cms"] = "WordPress"
        _log("CMS: WordPress detectado", "ALERTA")

        # Versao via /readme.html
        for ver_path in ("/readme.html", "/license.txt"):
            st, body, _ = _http_get_simple(f"{url_base}{ver_path}", timeout=timeout)
            if st == 200 and body:
                import re as _re_wp
                m = _re_wp.search(r"[Vv]ersion\s*[:\-]?\s*(\d+\.\d+[\.\d]*)", body)
                if m:
                    resultado["versao"] = m.group(1)
                    _log(f"WordPress versao: {resultado['versao']}", "INFO")
                    break

        # xmlrpc.php (pode ser explorado)
        st_xml, _, _ = _http_get_simple(f"{url_base}/xmlrpc.php", timeout=timeout)
        if st_xml == 200:
            _log("xmlrpc.php acessivel - pode ser explorado (brute-force, SSRF, XXE)", "ALERTA")
            resultado["detalhes"]["xmlrpc"] = True

        # User enumeration via /?author=1
        st_au, body_au, _ = _http_get_simple(f"{url_base}/?author=1", timeout=timeout)
        if st_au and st_au in (200, 301, 302) and body_au:
            import re as _re_au
            m_au = _re_au.search(r'/author/([^/"]+)', body_au)
            if m_au:
                _log(f"User enum: autor ID=1 -> '{m_au.group(1)}'", "ALERTA")
                resultado["detalhes"]["user_enum"] = m_au.group(1)

        # Plugins instalados (bruteforce lista pequena)
        WP_PLUGINS = [
            "contact-form-7", "woocommerce", "yoast-seo", "akismet",
            "elementor", "wordfence", "jetpack", "all-in-one-seo-pack",
            "wp-super-cache", "duplicator", "really-simple-ssl",
            "updraftplus", "classic-editor", "redirection",
        ]
        plugins_encontrados = []
        from concurrent.futures import ThreadPoolExecutor as _TPE

        def _check_plugin(plugin):
            purl = f"{url_base}/wp-content/plugins/{plugin}/readme.txt"
            st, body, _ = _http_get_simple(purl, timeout=timeout)
            if st == 200 and body:
                import re as _re_p
                m = _re_p.search(r"[Ss]table tag:\s*(\d+[\.\d]+)", body)
                ver = m.group(1) if m else "?"
                return plugin, ver
            return None

        with _TPE(max_workers=5) as ex:
            for r in ex.map(_check_plugin, WP_PLUGINS):
                if r:
                    plugins_encontrados.append(r)
                    _log(f"Plugin ativo: {r[0]} v{r[1]}", "INFO")

        resultado["detalhes"]["plugins"] = plugins_encontrados

    # --- Drupal ---
    if not is_wp:
        drupal_paths = [
            "/CHANGELOG.txt", "/core/CHANGELOG.txt",
            "/DRUPAL.txt", "/core/DRUPAL.txt",
        ]
        for dpath in drupal_paths:
            st, body, _ = _http_get_simple(f"{url_base}{dpath}", timeout=timeout)
            if st == 200 and body and "Drupal" in body[:500]:
                resultado["cms"] = "Drupal"
                import re as _re_dr
                m = _re_dr.search(r"Drupal\s+(\d+\.\d+[\.\d]*)", body)
                if m:
                    resultado["versao"] = m.group(1)
                _log(f"CMS: Drupal {resultado['versao'] or 'versao desconhecida'}", "ALERTA")
                _log(f"CHANGELOG.txt exposto em {url_base}{dpath}", "ALERTA")
                resultado["detalhes"]["changelog_exposto"] = dpath
                # Admin paths padrao
                for ap in ("/admin/", "/user/login", "/admin/config"):
                    st_a, _, _ = _http_get_simple(f"{url_base}{ap}", timeout=timeout)
                    if st_a in (200, 302, 403):
                        _log(f"Admin path acessivel: {url_base}{ap} [{st_a}]", "INFO")
                break

    # --- Joomla ---
    if not resultado["cms"]:
        jm_path = "/administrator/manifests/files/joomla.xml"
        st, body, _ = _http_get_simple(f"{url_base}{jm_path}", timeout=timeout)
        if st == 200 and body and "<name>joomla</name>" in body.lower():
            resultado["cms"] = "Joomla"
            import re as _re_jm
            m = _re_jm.search(r"<version>([^<]+)</version>", body)
            if m:
                resultado["versao"] = m.group(1).strip()
            _log(f"CMS: Joomla {resultado['versao'] or 'versao desconhecida'}", "ALERTA")
            _log(f"Manifesto exposto: {url_base}{jm_path}", "ALERTA")
            resultado["detalhes"]["manifesto_exposto"] = True

            # Componentes Joomla comuns
            JOOMLA_COMPS = ["com_content", "com_users", "com_contact",
                            "com_weblinks", "com_newsfeeds"]
            comps = []
            for comp in JOOMLA_COMPS:
                comp_manifest = f"/administrator/manifests/packages/{comp}.xml"
                st_c, _, _ = _http_get_simple(f"{url_base}{comp_manifest}", timeout=timeout)
                if st_c == 200:
                    comps.append(comp)
                    if verbose:
                        _log(f"Componente Joomla: {comp}", "INFO")
            resultado["detalhes"]["componentes"] = comps

    if not resultado["cms"]:
        _log("Nenhum CMS conhecido detectado (WordPress/Drupal/Joomla)", "INFO")

    return resultado


# ==============================================================================
# MODULO: PORT SCANNER
# ==============================================================================

def _escanear_porta(args):
    host, porta, timeout = args
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        resultado = sock.connect_ex((host, porta))
        if resultado == 0:
            # Banner grabbing
            banner = ""
            try:
                sock.settimeout(1.5)
                if porta in [80, 8080, 8000, 8008]:
                    sock.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                elif porta == 21:
                    pass  # FTP manda banner automaticamente
                elif porta in [22, 23, 25, 110, 143]:
                    pass  # SSH/Telnet/SMTP/POP3/IMAP mandam banner
                data = sock.recv(512)
                banner = data.decode("utf-8", errors="ignore").strip()[:120]
            except Exception:
                pass
            sock.close()
            return (porta, True, banner)
        sock.close()
        return (porta, False, "")
    except Exception:
        return (porta, False, "")


def escanear_portas(host, portas=None, timeout=1.5, threads=100, verbose=False):
    """Varre portas TCP com banner grabbing em paralelo."""
    if portas is None:
        portas = PORTAS_COMUNS
    resultado = {"host": host, "abertas": [], "fechadas_total": 0}

    try:
        host_ip = socket.gethostbyname(host)
        resultado["ip"] = host_ip
        _log(f"IP resolvido: {host_ip}", "INFO")
    except Exception:
        # fallback via dnspython/DoH
        ips = _resolver_dns(host, "A", verbose)
        if ips:
            host_ip = ips[0]
            resultado["ip"] = host_ip
            _log(f"IP resolvido (fallback): {host_ip}", "INFO")
        else:
            _log(f"Nao foi possivel resolver IP de {host}", "ALERTA")
            host_ip = host

    args = [(host_ip, p, timeout) for p in portas]
    abertas = []
    concluido = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futuros = {executor.submit(_escanear_porta, a): a for a in args}
        for fut in concurrent.futures.as_completed(futuros):
            porta, aberta, banner = fut.result()
            concluido += 1
            _progresso(concluido, len(portas), prefixo="Portas:")
            if aberta:
                servico = PORTA_SERVICO.get(porta, "desconhecido")
                abertas.append({"porta": porta, "servico": servico, "banner": banner})

    _finalizar_progresso()

    abertas.sort(key=lambda x: x["porta"])
    resultado["abertas"] = abertas
    resultado["fechadas_total"] = len(portas) - len(abertas)

    if abertas:
        _log(f"{len(abertas)} porta(s) abertas em {host}:", "OK")
        for p in abertas:
            banner_info = f" | Banner: {p['banner'][:60]}" if p["banner"] else ""
            nivel = "CRITICO" if p["porta"] in [23, 1433, 3389, 5900, 11211, 6379, 27017] else "ACHADO"
            _log(f"  {p['porta']:5}/tcp  {p['servico']:25}{banner_info}", nivel)
    else:
        _log("Nenhuma porta aberta encontrada (portas scaneadas)", "INFO")

    return resultado


# ==============================================================================
# MODULO: SUBDOMAIN ENUMERATION
# ==============================================================================

def _testar_subdomain(args):
    dominio_base, sub = args
    fqdn = f"{sub}.{dominio_base}"
    try:
        ips = socket.gethostbyname_ex(fqdn)[2]
        if ips:
            return (fqdn, ips)
    except Exception:
        pass
    return None


def enumerar_subdomains(dominio, wordlist=None, threads=30, verbose=False):
    """Brute-force de subdomains via resolucao DNS em paralelo."""
    if wordlist is None:
        wordlist = SUBDOMAINS_LISTA
    resultado = {"dominio": dominio, "encontrados": [], "total_testados": len(wordlist),
                 "wildcard": False}

    # Detectar wildcard DNS antes de enumerar
    import uuid
    rand_sub = f"{uuid.uuid4().hex[:12]}.{dominio}"
    try:
        wildcard_ips = socket.gethostbyname_ex(rand_sub)[2]
        if wildcard_ips:
            _log(f"Wildcard DNS detectado em *.{dominio} -> {wildcard_ips[0]} (resultados podem ter falsos positivos)", "ALERTA")
            resultado["wildcard"] = True
            resultado["wildcard_ip"] = wildcard_ips[0]
    except Exception:
        pass

    args = [(dominio, sub) for sub in wordlist]
    encontrados = []
    concluido = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futuros = {executor.submit(_testar_subdomain, a): a for a in args}
        for fut in concurrent.futures.as_completed(futuros):
            concluido += 1
            _progresso(concluido, len(wordlist), prefixo="Subdomains:")
            res = fut.result()
            if res:
                fqdn, ips = res
                encontrados.append({"subdomain": fqdn, "ips": ips})

    _finalizar_progresso()
    encontrados.sort(key=lambda x: x["subdomain"])

    # Filtrar wildcard se detectado
    wildcard_ip = resultado.get("wildcard_ip")
    if wildcard_ip:
        encontrados = [s for s in encontrados if wildcard_ip not in s["ips"]]
        _log(f"Wildcard filtrado - removendo entradas com IP {wildcard_ip}", "INFO")

    resultado["encontrados"] = encontrados

    if encontrados:
        _log(f"{len(encontrados)} subdomain(s) encontrado(s):", "OK")
        for s in encontrados:
            _log(f"  {s['subdomain']:45} -> {', '.join(s['ips'])}", "ACHADO")
    else:
        _log("Nenhum subdomain encontrado com a wordlist atual", "INFO")

    return resultado


# ==============================================================================
# MODULO: EMAIL SECURITY
# ==============================================================================

def verificar_email(dominio, verbose=False):
    """Verifica SPF, DKIM (seletores comuns), DMARC e MTA-STS."""
    resultado = {
        "dominio": dominio,
        "spf": None,
        "dmarc": None,
        "dkim": {},
        "mta_sts": None,
        "bimi": None,
        "problemas": [],
        "mx": [],
    }

    # MX records
    mx = _resolver_dns(dominio, "MX", verbose)
    if mx:
        resultado["mx"] = mx
        _log(f"MX: {', '.join(mx)}", "OK")
        # Detectar provedor de email
        mx_str = " ".join(mx).lower()
        if "google.com" in mx_str or "googlemail.com" in mx_str:
            resultado["mx_provider"] = "Google Workspace"
            _log("Provedor: Google Workspace (Gmail)", "INFO")
        elif "outlook.com" in mx_str or "protection.outlook.com" in mx_str or "mail.protection" in mx_str:
            resultado["mx_provider"] = "Microsoft 365 / Exchange Online"
            _log("Provedor: Microsoft 365 / Exchange Online", "INFO")
        elif "proofpoint.com" in mx_str or "pphosted.com" in mx_str:
            resultado["mx_provider"] = "Proofpoint"
            _log("Provedor: Proofpoint (email gateway)", "INFO")
        elif "mimecast.com" in mx_str:
            resultado["mx_provider"] = "Mimecast"
            _log("Provedor: Mimecast", "INFO")
        elif "barracudanetworks.com" in mx_str:
            resultado["mx_provider"] = "Barracuda Email Security"
            _log("Provedor: Barracuda Email Security", "INFO")
        elif "amazonses.com" in mx_str or "amazonaws.com" in mx_str:
            resultado["mx_provider"] = "Amazon SES"
            _log("Provedor: Amazon SES", "INFO")
        elif "sendgrid.net" in mx_str:
            resultado["mx_provider"] = "SendGrid"
            _log("Provedor: SendGrid", "INFO")
        elif "mailgun.org" in mx_str:
            resultado["mx_provider"] = "Mailgun"
            _log("Provedor: Mailgun", "INFO")
        elif "zoho.com" in mx_str:
            resultado["mx_provider"] = "Zoho Mail"
            _log("Provedor: Zoho Mail", "INFO")
    else:
        _log("Sem registros MX", "INFO")

    # SPF
    txts = _resolver_dns(dominio, "TXT", verbose)
    spf = None
    for txt in txts:
        if "v=spf1" in txt.lower():
            spf = txt
            break
    resultado["spf"] = spf
    if spf:
        _log(f"SPF: {spf[:100]}", "OK")
        # Verificar permissoes perigosas
        if "+all" in spf.lower():
            p = "SPF com '+all' - aceita qualquer servidor (CRITICO!)"
            _log(p, "CRITICO")
            resultado["problemas"].append(p)
        elif "~all" in spf.lower():
            _log("SPF com '~all' (softfail) - OK mas prefer '-all'", "ALERTA")
        elif "-all" in spf.lower():
            _log("SPF com '-all' (hardfail) - configuracao correta", "OK")
        elif "?all" in spf.lower():
            p = "SPF com '?all' (neutro) - sem protecao"
            _log(p, "ALERTA")
            resultado["problemas"].append(p)
    else:
        p = "Sem registro SPF - dominio vulneravel a spoofing"
        _log(p, "CRITICO")
        resultado["problemas"].append(p)

    # DMARC
    dmarc_registros = _resolver_dns("_dmarc." + dominio, "TXT", verbose)
    dmarc = None
    for r in dmarc_registros:
        if "v=dmarc1" in r.lower():
            dmarc = r
            break
    resultado["dmarc"] = dmarc
    if dmarc:
        _log(f"DMARC: {dmarc[:100]}", "OK")
        if "p=none" in dmarc.lower():
            p = "DMARC p=none - somente monitoramento, sem protecao efetiva"
            _log(p, "ALERTA")
            resultado["problemas"].append(p)
        elif "p=quarantine" in dmarc.lower():
            _log("DMARC p=quarantine - emails suspeitos vao para spam", "OK")
        elif "p=reject" in dmarc.lower():
            _log("DMARC p=reject - protecao maxima habilitada", "OK")
        # Verificar RUA/RUF (relatorios)
        if "rua=" not in dmarc.lower():
            _log("DMARC sem RUA (relatorios agregados) configurado", "INFO")
    else:
        p = "Sem DMARC - dominio vulneravel a email spoofing"
        _log(p, "CRITICO")
        resultado["problemas"].append(p)

    # DKIM (seletores comuns)
    seletores_dkim = [
        "default", "google", "mail", "dkim", "k1", "k2", "s1", "s2",
        "selector1", "selector2", "key1", "key2", "em", "smtp",
        "mailjet", "mandrill", "sendgrid", "amazonses",
    ]
    for seletor in seletores_dkim:
        host_dkim = f"{seletor}._domainkey.{dominio}"
        registros = _resolver_dns(host_dkim, "TXT", verbose)
        for r in registros:
            if "v=dkim1" in r.lower() or "p=" in r.lower():
                resultado["dkim"][seletor] = r[:150]
                _log(f"DKIM seletor '{seletor}' encontrado", "OK")
                break

    if not resultado["dkim"]:
        _log("Nenhum seletor DKIM comum encontrado", "INFO")

    # MTA-STS
    mta_sts = _resolver_dns("_mta-sts." + dominio, "TXT", verbose)
    for r in mta_sts:
        if "v=sts1" in r.lower():
            resultado["mta_sts"] = r
            _log(f"MTA-STS: {r[:80]}", "OK")
            break
    if not resultado["mta_sts"]:
        _log("Sem MTA-STS (criptografia SMTP opcional nao enforced)", "INFO")

    # BIMI
    bimi = _resolver_dns("default._bimi." + dominio, "TXT", verbose)
    for r in bimi:
        if "v=bimi1" in r.lower():
            resultado["bimi"] = r
            _log(f"BIMI: configurado", "INFO")
            break

    # Score resumo
    score = 0
    if resultado["spf"] and "-all" in str(resultado["spf"]).lower():
        score += 1
    if resultado["dmarc"] and "p=reject" in str(resultado["dmarc"]).lower():
        score += 1
    elif resultado["dmarc"] and "p=quarantine" in str(resultado["dmarc"]).lower():
        score += 1
    if resultado["dkim"]:
        score += 1
    if resultado["mta_sts"]:
        score += 1

    niveis = {0: ("CRITICO - email spoofing trivial", "CRITICO"),
              1: ("FRACO - protecao parcial", "ALERTA"),
              2: ("REGULAR - melhorias necessarias", "ALERTA"),
              3: ("BOM - protecao adequada", "OK"),
              4: ("EXCELENTE - protecao completa", "OK")}
    msg, nivel = niveis.get(score, ("Desconhecido", "INFO"))
    _log(f"Score email security: {score}/4 - {msg}", nivel)
    resultado["score"] = score

    return resultado


# ==============================================================================
# MODULO: CERTIFICATE TRANSPARENCY LOGS
# ==============================================================================

def buscar_ct_logs(dominio, limite=100, verbose=False):
    """Busca certificados emitidos para o dominio no crt.sh."""
    resultado = {"dominio": dominio, "certificados": [], "subdomains_ct": []}

    try:
        url = f"https://crt.sh/?q=%.{urllib.parse.quote(dominio)}&output=json"
        req = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENTS[0],
            "Accept": "application/json",
        })
        with urllib.request.urlopen(req, timeout=20) as resp:
            dados = json.loads(resp.read().decode("utf-8", errors="ignore"))

        _log(f"{len(dados)} certificados encontrados no CT log", "OK")

        vistos = set()
        certs_unicos = []
        subdomains_ct = set()

        for cert in dados[:limite]:
            nome_comum = cert.get("common_name", "")
            nome_value = cert.get("name_value", "")
            emitente = cert.get("issuer_name", "")
            log_at = cert.get("entry_timestamp", "")[:10]

            # Extrair subdomains dos SANs
            for linha in nome_value.split("\n"):
                linha = linha.strip().lstrip("*.")
                if linha.endswith(dominio) and linha not in vistos:
                    subdomains_ct.add(linha)

            chave = (nome_comum, emitente[:50])
            if chave not in vistos:
                vistos.add(chave)
                certs_unicos.append({
                    "common_name": nome_comum,
                    "emitente": emitente[:80],
                    "data": log_at,
                    "san": nome_value[:200],
                })

        resultado["certificados"] = certs_unicos[:50]
        resultado["subdomains_ct"] = sorted(subdomains_ct)

        if resultado["subdomains_ct"]:
            _log(f"{len(resultado['subdomains_ct'])} subdomain(s) via CT logs:", "ACHADO")
            for sub in resultado["subdomains_ct"][:20]:
                _log(f"  {sub}", "OK")
            if len(resultado["subdomains_ct"]) > 20:
                _log(f"  ... e mais {len(resultado['subdomains_ct']) - 20}", "INFO")

        if certs_unicos:
            _log(f"Ultimos certificados emitidos:", "INFO")
            for cert in certs_unicos[:5]:
                _log(f"  {cert['data']} | CN={cert['common_name']} | {cert['emitente'][:50]}", "INFO")

    except Exception as e:
        _log(f"CT logs erro: {e}", "ERRO")
        resultado["erro"] = str(e)

    return resultado


# ==============================================================================
# MODULO: ASN / BGP
# ==============================================================================

def recon_asn(dominio, verbose=False):
    resultado = {"dominio": dominio, "ip": None, "asn": None, "org": None,
                 "country": None, "city": None, "cidr": []}
    try:
        ip = socket.gethostbyname(dominio)
        resultado["ip"] = ip
    except Exception:
        ips = _resolver_dns(dominio, "A")
        if ips:
            ip = ips[0]
            resultado["ip"] = ip
        else:
            _log("Nao foi possivel resolver IP para lookup ASN", "ERRO")
            return resultado
    try:
        url = f"https://ipinfo.io/{ip}/json"
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENTS[0], "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        parts = data.get("org", "").split(" ", 1)
        resultado["asn"]     = parts[0] if parts else None
        resultado["org"]     = parts[1] if len(parts) > 1 else None
        resultado["country"] = data.get("country")
        resultado["city"]    = data.get("city")
        resultado["region"]  = data.get("region")
        resultado["hostname"]= data.get("hostname")
        if data.get("org"):
            _log(f"ASN: {data['org']}", "OK")
        if data.get("country"):
            _log(f"Pais/Cidade: {data.get('country')}/{data.get('city','?')}", "OK")
        if data.get("hostname"):
            _log(f"Hostname PTR: {data['hostname']}", "INFO")
    except Exception as e:
        _log(f"ipinfo.io erro: {e}", "INFO")
    asn_num = resultado.get("asn", "") or ""
    if asn_num.startswith("AS"):
        try:
            url2 = f"https://api.bgpview.io/asn/{asn_num[2:]}/prefixes"
            req2 = urllib.request.Request(
                url2, headers={"User-Agent": USER_AGENTS[0], "Accept": "application/json"})
            with urllib.request.urlopen(req2, timeout=10) as resp2:
                d2 = json.loads(resp2.read().decode())
            if d2.get("status") == "ok":
                pref = d2.get("data", {}).get("ipv4_prefixes", [])
                cidrs = [p.get("prefix") for p in pref[:20] if p.get("prefix")]
                resultado["cidr"] = cidrs
                if cidrs:
                    _log(f"CIDRs IPv4 ({len(cidrs)}): {', '.join(cidrs[:6])}", "OK")
        except Exception:
            pass
    return resultado


# ==============================================================================
# MODULO: CLOUD BUCKET DISCOVERY
# ==============================================================================

_BUCKET_SUFIXOS = [
    "", "www", "static", "assets", "media", "images", "img", "files",
    "backup", "backups", "data", "dev", "staging", "test", "api", "cdn",
    "upload", "uploads", "docs", "public", "storage", "app", "web", "logs",
]


def recon_s3_buckets(dominio, verbose=False):
    resultado = {"dominio": dominio, "encontrados": []}
    nome_base = dominio.split(".")[0]
    nomes = {dominio.replace(".", "-"), nome_base}
    for suf in _BUCKET_SUFIXOS:
        if suf:
            nomes.update([
                f"{nome_base}-{suf}", f"{nome_base}.{suf}",
                f"{suf}.{nome_base}", f"{suf}-{nome_base}",
            ])
    endpoints = []
    for nome in list(nomes)[:40]:
        endpoints.append(("AWS S3",  f"https://{nome}.s3.amazonaws.com"))
        endpoints.append(("AWS S3",  f"https://s3.amazonaws.com/{nome}"))
        endpoints.append(("GCS",     f"https://storage.googleapis.com/{nome}"))
        endpoints.append(("Azure",   f"https://{nome}.blob.core.windows.net"))
    _log(f"Testando {len(endpoints)} endpoints de cloud storage...", "INFO")
    encontrados = []
    for plataforma, url in endpoints[:80]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENTS[0]})
            with urllib.request.urlopen(req, timeout=4) as resp:
                status = resp.status
                corpo  = resp.read(2048).decode("utf-8", errors="ignore")
                if status in [200, 403]:
                    listavel = (status == 200 and
                                any(k in corpo for k in
                                    ["ListBucketResult", "<Contents>", "<?xml"]))
                    nivel = "CRITICO" if listavel else "ACHADO"
                    _log(f"{'BUCKET LISTAVEL' if listavel else 'Bucket existe'}: "
                         f"[{plataforma}] {url}", nivel)
                    encontrados.append({"plataforma": plataforma, "url": url,
                                        "status": status, "listavel": listavel})
        except Exception:
            pass
    resultado["encontrados"] = encontrados
    if not encontrados:
        _log("Nenhum bucket exposto encontrado", "INFO")
    return resultado


# ==============================================================================
# MODULO: CORS MISCONFIGURATION
# ==============================================================================

def recon_cors(url, stealth=False, proxy=None, timeout=10, verbose=False):
    resultado = {"url": url, "vulneravel": False, "detalhes": []}
    if not REQUESTS_OK:
        _log("requests nao instalado - CORS check indisponivel", "ALERTA")
        return resultado
    if not url.startswith("http"):
        url = "https://" + url
    sess = _get_session(proxy, timeout)
    ua   = _get_ua(stealth)
    alvo_dom = url.split("/")[2] if "/" in url else url
    origens = [
        "https://evil.com",
        "https://attacker.com",
        f"https://evil.{alvo_dom}",
        "null",
        "http://localhost",
    ]
    for origem in origens:
        try:
            r    = sess.get(url, headers={"User-Agent": ua, "Origin": origem}, timeout=timeout)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            creds= r.headers.get("Access-Control-Allow-Credentials", "").lower()
            if not acao:
                continue
            if acao == "*":
                _log("CORS wildcard (*) - qualquer origem permitida", "ALERTA")
                resultado["detalhes"].append({"origem": origem, "acao": acao,
                                              "credentials": creds, "nivel": "MEDIO"})
                resultado["vulneravel"] = True
            elif acao == origem or acao == "null":
                nivel = "CRITICO" if creds == "true" else "ALTO"
                msg   = f"CORS reflete origem '{origem}'"
                if creds == "true":
                    msg += " + credentials=true (leitura de cookies!)"
                _log(msg, nivel)
                resultado["detalhes"].append({"origem": origem, "acao": acao,
                                              "credentials": creds, "nivel": nivel})
                resultado["vulneravel"] = True
        except Exception:
            pass
    if not resultado["vulneravel"]:
        _log("Nenhuma misconfiguracao CORS critica detectada", "INFO")
    return resultado


# ==============================================================================
# MODULO: JS ENDPOINT EXTRACTION
# ==============================================================================

def extrair_endpoints_js(url, stealth=False, proxy=None, timeout=10, verbose=False):
    resultado = {"url": url, "endpoints": [], "js_files": []}
    if not REQUESTS_OK:
        return resultado
    if not url.startswith("http"):
        url = "https://" + url
    sess = _get_session(proxy, timeout)
    ua   = _get_ua(stealth)
    try:
        r    = sess.get(url, headers={"User-Agent": ua}, timeout=timeout)
        html = r.text
    except Exception as e:
        _log(f"Erro ao buscar pagina para extrator JS: {e}", "ERRO")
        return resultado
    base_url = "/".join(url.split("/")[:3])
    js_refs  = re.findall(r'src=["\']([^"\']+\.js[^"\']{0,60})["\']', html, re.IGNORECASE)
    js_urls  = []
    for js in js_refs[:20]:
        if js.startswith("http"):
            js_urls.append(js)
        elif js.startswith("/"):
            js_urls.append(base_url + js)
        else:
            js_urls.append(url.rstrip("/") + "/" + js)
    resultado["js_files"] = js_urls[:15]
    _log(f"Arquivos JS encontrados: {len(js_urls)}", "INFO")
    padroes = [
        r'["\'](/api/[^"\'<>\s]{2,80})["\']',
        r'fetch\(["\']([^"\'<>\s]{2,80})["\']',
        r'axios\.[a-z]+\(["\']([^"\'<>\s]{2,80})["\']',
        r'\.(?:get|post|put|delete)\(["\']([^"\'<>\s]{2,60})["\']',
        r'url\s*[:=]\s*["\']([^"\'<>\s]{2,80})["\']',
        r'endpoint\s*[:=]\s*["\']([^"\'<>\s]{2,80})["\']',
        r'path\s*[:=]\s*["\']([/][^"\'<>\s]{1,60})["\']',
        r'["\'](https?://[^"\'<>\s]{10,100})["\']',
    ]
    eps = set()
    for p in padroes:
        eps.update(re.findall(p, html, re.IGNORECASE)[:30])
    for js_url in js_urls[:10]:
        try:
            r_js = sess.get(js_url, headers={"User-Agent": ua}, timeout=timeout)
            content = r_js.text[:400000]
            for p in padroes:
                eps.update(re.findall(p, content, re.IGNORECASE)[:40])
        except Exception:
            pass
    limpos = sorted({e for e in eps
                     if len(e) > 3 and "/" in e
                     and not e.endswith((".js", ".css", ".png", ".jpg", ".ico"))})[:100]
    resultado["endpoints"] = limpos
    if limpos:
        _log(f"{len(limpos)} endpoint(s) extraido(s) de JS:", "ACHADO")
        for ep in limpos[:15]:
            _log(f"  {ep}", "OK")
        if len(limpos) > 15:
            _log(f"  ... e mais {len(limpos) - 15}", "INFO")
    else:
        _log("Nenhum endpoint JS encontrado", "INFO")
    return resultado


# ==============================================================================
# MODULO: WAYBACK MACHINE CDX API
# ==============================================================================

def recon_wayback(dominio, limite=300, verbose=False):
    """Colhe URLs historicas da Wayback Machine via CDX API e destaca paths juicy."""
    resultado = {"dominio": dominio, "total": 0, "urls": [], "juicy": []}
    juicy_patterns = [
        "admin", "login", "api", "config", "backup", "token", "key", "secret",
        "password", "passwd", "credential", "auth", "oauth", "jwt", "debug",
        "upload", "export", "dump", "sql", "phpmyadmin", ".env", ".git", "swagger",
        "graphql", "internal", "staging", "dev.", "test.", "beta.",
    ]
    try:
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{dominio}/*&output=json&fl=original&collapse=urlkey"
            f"&limit={limite}&filter=statuscode:200"
        )
        req = urllib.request.Request(cdx_url, headers={"User-Agent": "ghost-recon/2.5.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
        # first row is header ["original"]
        urls = [row[0] for row in data[1:] if row]
        resultado["total"] = len(urls)
        resultado["urls"] = urls[:limite]
        for url in urls:
            u_low = url.lower()
            if any(p in u_low for p in juicy_patterns):
                resultado["juicy"].append(url)
        if verbose or True:
            _log(f"Wayback CDX: {len(urls)} URLs colhidas", "ACHADO")
            if resultado["juicy"]:
                _log(f"URLs juicy ({len(resultado['juicy'])}):", "ALERTA")
                for u in resultado["juicy"][:20]:
                    _log(f"  {u}", "OK")
                if len(resultado["juicy"]) > 20:
                    _log(f"  ... e mais {len(resultado['juicy']) - 20}", "INFO")
    except Exception as e:
        _log(f"Wayback CDX erro: {e}", "ERRO")
    return resultado


# ==============================================================================
# MODULO: SHODAN INTERNETDB (free, no API key)
# ==============================================================================

def recon_internetdb(ip, verbose=False):
    """Consulta Shodan InternetDB - portas abertas, CVEs, hostnames (sem API key)."""
    resultado = {"ip": ip, "ports": [], "cves": [], "tags": [], "hostnames": []}
    try:
        url = f"https://internetdb.shodan.io/{ip}"
        req = urllib.request.Request(url, headers={"User-Agent": "ghost-recon/2.5.0",
                                                    "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        resultado["ports"]     = data.get("ports", [])
        resultado["cves"]      = data.get("vulns", [])
        resultado["tags"]      = data.get("tags", [])
        resultado["hostnames"] = data.get("hostnames", [])
        if resultado["ports"]:
            _log(f"InternetDB portas: {', '.join(str(p) for p in resultado['ports'][:20])}", "ACHADO")
        if resultado["cves"]:
            _log(f"InternetDB CVEs ({len(resultado['cves'])}): {', '.join(resultado['cves'][:5])}", "CRITICO")
        if resultado["hostnames"]:
            _log(f"InternetDB hostnames: {', '.join(resultado['hostnames'][:5])}", "OK")
        if resultado["tags"]:
            _log(f"InternetDB tags: {', '.join(resultado['tags'])}", "INFO")
    except Exception as e:
        _log(f"InternetDB erro ({ip}): {e}", "ERRO")
    return resultado


# ==============================================================================
# MODULO: SHODAN
# ==============================================================================

def recon_shodan(ip, api_key, verbose=False):
    resultado = {"ip": ip, "ports": [], "cves": [], "tags": [], "hostnames": []}
    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENTS[0], "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        resultado.update({
            "ports":     data.get("ports", []),
            "tags":      data.get("tags", []),
            "hostnames": data.get("hostnames", []),
            "org":       data.get("org", ""),
            "os":        data.get("os", ""),
            "country":   data.get("country_name", ""),
        })
        vulns = data.get("vulns", {})
        resultado["cves"] = list(vulns.keys()) if isinstance(vulns, dict) else list(vulns)
        if resultado["ports"]:
            _log(f"Portas Shodan: {', '.join(str(p) for p in resultado['ports'][:20])}", "ACHADO")
        if resultado["hostnames"]:
            _log(f"Hostnames: {', '.join(resultado['hostnames'][:5])}", "OK")
        if resultado["tags"]:
            _log(f"Tags: {', '.join(resultado['tags'])}", "INFO")
        if resultado["cves"]:
            _log(f"CVEs Shodan: {len(resultado['cves'])} vulnerabilidade(s)", "CRITICO")
            for cve in resultado["cves"][:8]:
                _log(f"  {cve}", "ALERTA")
        for item in data.get("data", [])[:3]:
            porta = item.get("port")
            prod  = item.get("product", "")
            ver   = item.get("version", "")
            if porta and prod:
                _log(f"  Servico {porta}: {prod} {ver}", "INFO")
    except Exception as e:
        msg = str(e)
        if "401" in msg or "403" in msg:
            _log("Shodan: API key invalida ou sem creditos", "ERRO")
        else:
            _log(f"Shodan erro: {e}", "ERRO")
    return resultado


# ==============================================================================
# MODULO: OPEN REDIRECT
# ==============================================================================

_OR_PARAMS = [
    "url", "redirect", "redirect_url", "return", "return_url", "next",
    "next_url", "goto", "destination", "dest", "redir", "r", "u",
    "link", "out", "target", "forward", "location", "go", "continue",
    "back", "returnUrl", "redirectUrl", "returnTo", "successUrl",
]
_OR_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "//evil.com/%2f%2e%2e",
    "/\\evil.com",
]


def testar_open_redirect(url, stealth=False, proxy=None, timeout=8, verbose=False):
    resultado = {"url": url, "vulneravel": False, "achados": []}
    if not REQUESTS_OK:
        return resultado
    if not url.startswith("http"):
        url = "https://" + url
    sess = _get_session(proxy, timeout)
    ua   = _get_ua(stealth)
    base = url.rstrip("/")
    _log(f"Testando {len(_OR_PARAMS)} parametros de redirect...", "INFO")
    for param in _OR_PARAMS[:15]:
        for payload in _OR_PAYLOADS:
            test_url = f"{base}?{param}={urllib.parse.quote(payload, safe='')}"
            try:
                r = sess.get(test_url, allow_redirects=False, timeout=timeout,
                             headers={"User-Agent": ua})
                loc = r.headers.get("location", "") or r.headers.get("Location", "")
                if loc and ("evil.com" in loc or loc.startswith("//")):
                    resultado["achados"].append({
                        "param": param, "payload": payload,
                        "status": r.status_code, "location": loc,
                    })
                    resultado["vulneravel"] = True
                    _log(f"Open Redirect: ?{param}={payload[:30]} -> {loc}", "CRITICO")
            except Exception:
                pass
    if not resultado["vulneravel"]:
        _log("Nenhum open redirect detectado", "INFO")
    return resultado


# ==============================================================================
# MODULO: PASSIVE DNS
# ==============================================================================

def passive_dns(dominio, vt_key=None, verbose=False):
    resultado = {"dominio": dominio, "subdomains": []}
    if not vt_key:
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(dominio)}"
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENTS[0]})
            with urllib.request.urlopen(req, timeout=15) as resp:
                texto = resp.read().decode("utf-8", errors="ignore")
            subs = []
            for linha in texto.strip().split("\n"):
                if "," in linha and not linha.startswith("error"):
                    sub, ip2 = linha.split(",", 1)
                    sub = sub.strip(); ip2 = ip2.strip()
                    if sub.endswith(dominio):
                        subs.append({"subdomain": sub, "ip": ip2})
            resultado["subdomains"] = subs
            if subs:
                _log(f"{len(subs)} subdomains via HackerTarget passive DNS:", "ACHADO")
                for s in subs[:15]:
                    _log(f"  {s['subdomain']:45} -> {s['ip']}", "OK")
            else:
                _log("Passive DNS: sem resultados (HackerTarget)", "INFO")
        except Exception as e:
            _log(f"HackerTarget passive DNS erro: {e}", "ERRO")
        return resultado
    try:
        url = (f"https://www.virustotal.com/api/v3/domains/"
               f"{urllib.parse.quote(dominio)}/subdomains?limit=40")
        req = urllib.request.Request(url, headers={"x-apikey": vt_key,
                                                   "User-Agent": USER_AGENTS[0]})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        subs = [{"subdomain": item.get("id", ""), "ip": ""}
                for item in data.get("data", []) if item.get("id")]
        resultado["subdomains"] = subs
        _log(f"{len(subs)} subdomains via VirusTotal passive DNS:", "ACHADO")
        for s in subs[:20]:
            _log(f"  {s['subdomain']}", "OK")
    except Exception as e:
        _log(f"VirusTotal passive DNS erro: {e}", "ERRO")
    return resultado


# ==============================================================================
# MODULO: RELATORIO HTML
# ==============================================================================

def gerar_relatorio_html(resultados, output_file):  # noqa: C901
    import json as _json
    alvo    = resultados.get("alvo", "")
    ts      = resultados.get("timestamp", "")
    versao  = resultados.get("versao", VERSAO)

    # -- Collect all findings --
    todos_achados = []
    def _add_achados(modulo, source):
        for a in source:
            a2 = dict(a); a2.setdefault("modulo", modulo); todos_achados.append(a2)

    for mod_key, mod_name in [
        ("cms_vulns", "CMS Vulns"), ("services_cve", "Service CVE"),
        ("ssl_deep", "SSL Deep"), ("api", "API Discovery"),
        ("vuln_web", "Web Vulns"), ("dns_deep", "DNS Deep"),
    ]:
        if mod_key in resultados:
            _add_achados(mod_name, resultados[mod_key].get("achados", []))

    if "cms_vulns" in resultados:
        for pv in resultados["cms_vulns"].get("plugins_vulneraveis", []):
            todos_achados.append({
                "titulo": f"{pv.get('cve','?')}: {pv.get('plugin','?')} - {pv.get('tipo','?')}",
                "severity": "critica" if pv.get("cvss",0) >= 9 else "alta" if pv.get("cvss",0) >= 7 else "media",
                "cve": pv.get("cve",""), "cvss": pv.get("cvss",0),
                "descricao": pv.get("descricao",""),
                "remediacao": f"Atualizar plugin {pv.get('plugin','')}",
                "modulo": "CMS Plugins",
            })

    sev_map = {"critica": 10, "alta": 7, "media": 4, "baixa": 1}
    risk_score = min(100, sum(sev_map.get(a.get("severity",""), 0) for a in todos_achados))
    risk_level = "CRITICO" if risk_score >= 60 else "ALTO" if risk_score >= 30 else "MEDIO" if risk_score >= 10 else "BAIXO"
    n_critico = sum(1 for a in todos_achados if a.get("severity") == "critica")
    n_alta    = sum(1 for a in todos_achados if a.get("severity") == "alta")
    n_media   = sum(1 for a in todos_achados if a.get("severity") == "media")
    n_baixa   = sum(1 for a in todos_achados if a.get("severity") == "baixa")

    # -- Graph --
    nodes = []; links = []; nid = 0
    def _node(label, tipo, extra=""):
        nonlocal nid
        n = {"id": nid, "label": label[:60], "type": tipo, "extra": extra}
        nodes.append(n); nid += 1; return n["id"]
    def _link(src, dst, rel=""):
        links.append({"source": src, "target": dst, "label": rel})

    root_id = _node(alvo, "domain")
    if "dns" in resultados:
        regs = resultados["dns"].get("registros", {})
        for ip in regs.get("A", [])[:6]:    _link(root_id, _node(ip, "ip"), "A")
        for ns in regs.get("NS", [])[:4]:   _link(root_id, _node(ns, "ns"), "NS")
        for mx in regs.get("MX", [])[:4]:   _link(root_id, _node(mx, "mx"), "MX")
        for c  in regs.get("CNAME", [])[:3]:_link(root_id, _node(c, "cname"), "CNAME")
        for t  in regs.get("TXT", [])[:3]:  _link(root_id, _node(t[:40], "txt"), "TXT")
    if "http" in resultados:
        for tech in resultados["http"].get("tecnologias", [])[:8]:
            _link(root_id, _node(str(tech)[:40], "tech"), "tech")
        srv = resultados["http"].get("servidor", "")
        if srv: _link(root_id, _node(srv[:40], "server"), "server")
    if "ssl" in resultados:
        cert = resultados["ssl"].get("cert", {})
        cn = cert.get("cn", "")
        if cn: _link(root_id, _node(cn, "cert"), "SSL")
        for san in cert.get("sans", [])[:5]: _link(root_id, _node(san, "san"), "SAN")
    if "subdominios" in resultados:
        for sub in resultados["subdominios"].get("encontrados", [])[:10]:
            _link(root_id, _node(str(sub)[:40], "subdomain"), "sub")
    if "portas" in resultados:
        for entry in resultados["portas"].get("abertas", [])[:8]:
            p = entry.get("porta",""); sv = entry.get("servico","")
            _link(root_id, _node(f":{p} {sv}".strip(), "port"), "port")
    if "api" in resultados:
        for ep in resultados["api"].get("endpoints", [])[:6]:
            _link(root_id, _node(ep.get("path","")[:40], "api"), "API")
    if "cms_vulns" in resultados and resultados["cms_vulns"].get("cms"):
        _link(root_id, _node(resultados["cms_vulns"]["cms"], "cms"), "CMS")

    # -- Entities --
    entidades = []
    if "dns" in resultados:
        for ip in resultados["dns"].get("registros", {}).get("A", []):
            entidades.append({"tipo": "IP Address", "valor": ip, "fonte": "DNS"})
        for ns in resultados["dns"].get("registros", {}).get("NS", []):
            entidades.append({"tipo": "Name Server", "valor": ns, "fonte": "DNS"})
        for mx in resultados["dns"].get("registros", {}).get("MX", []):
            entidades.append({"tipo": "Mail Server", "valor": mx, "fonte": "DNS"})
    if "ssl" in resultados:
        cert = resultados["ssl"].get("cert", {})
        for san in cert.get("sans", []):
            entidades.append({"tipo": "SAN Domain", "valor": san, "fonte": "SSL/TLS"})
        org = cert.get("org", "")
        if org: entidades.append({"tipo": "Organization", "valor": org, "fonte": "SSL/TLS"})
    if "subdominios" in resultados:
        for sub in resultados["subdominios"].get("encontrados", []):
            entidades.append({"tipo": "Subdomain", "valor": str(sub), "fonte": "Recon"})
    if "http" in resultados:
        for tech in resultados["http"].get("tecnologias", []):
            entidades.append({"tipo": "Technology", "valor": str(tech), "fonte": "HTTP"})

    dorks_data  = resultados.get("dorks", {})
    json_data   = _json.dumps(resultados, ensure_ascii=False, indent=2, default=str)
    json_safe   = json_data.replace("</", "<\\/")
    achados_json  = _json.dumps(todos_achados, ensure_ascii=False, default=str)
    nodes_json    = _json.dumps(nodes, ensure_ascii=False, default=str)
    links_json    = _json.dumps(links, ensure_ascii=False, default=str)
    entities_json = _json.dumps(entidades, ensure_ascii=False, default=str)
    dorks_json    = _json.dumps(dorks_data, ensure_ascii=False, default=str)
    risk_color = "#f85149" if risk_level == "CRITICO" else "#d29922" if risk_level == "ALTO" else "#58a6ff" if risk_level == "MEDIO" else "#3fb950"
    alvo_safe = alvo.replace('"', '&quot;').replace('<', '&lt;')
    alvo_slug = alvo.replace(".", "-")

    html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ghost-Recon v{versao} - {alvo_safe}</title>
<script src="https://d3js.org/d3.v7.min.js"></script>
<style>
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
:root{{--bg:#0d1117;--card:#161b22;--border:#21262d;--blue:#58a6ff;--green:#3fb950;--red:#f85149;--yellow:#d29922;--cyan:#00e5ff;--pink:#ff2d55;--text:#e6edf3;--muted:#8b949e;--font:"Segoe UI",system-ui,sans-serif}}
body{{background:var(--bg);color:var(--text);font-family:var(--font);min-height:100vh}}
a{{color:var(--blue)}}
.header{{background:linear-gradient(135deg,#0d1117 0%,#1a1f2e 100%);border-bottom:1px solid var(--border);padding:14px 24px;display:flex;align-items:center;gap:16px;position:sticky;top:0;z-index:100}}
.header-logo{{font-size:1.4rem;font-weight:800;background:linear-gradient(135deg,var(--cyan),var(--pink));-webkit-background-clip:text;-webkit-text-fill-color:transparent}}
.header-target{{color:var(--cyan);font-weight:600}}
.header-meta{{margin-left:auto;display:flex;align-items:center;gap:12px;font-size:.82rem;color:var(--muted)}}
.btn{{background:var(--border);border:1px solid #30363d;color:var(--text);padding:6px 14px;border-radius:6px;cursor:pointer;font-size:.82rem;transition:.15s}}
.btn:hover{{background:#30363d}}
.nav{{display:flex;border-bottom:1px solid var(--border);background:var(--bg);position:sticky;top:53px;z-index:99;overflow-x:auto}}
.nav-btn{{padding:11px 18px;background:none;border:none;border-bottom:2px solid transparent;color:var(--muted);cursor:pointer;font-size:.86rem;white-space:nowrap;transition:.15s;display:flex;align-items:center;gap:5px}}
.nav-btn.active{{color:var(--cyan);border-bottom-color:var(--cyan)}}
.nav-btn:hover:not(.active){{color:var(--text)}}
.badge{{background:var(--red);color:#fff;border-radius:10px;padding:1px 7px;font-size:.7rem;font-weight:700}}
.badge.ok{{background:var(--green)}}.badge.warn{{background:var(--yellow)}}
.tab-content{{display:none;padding:22px;max-width:1400px;margin:0 auto}}
.tab-content.active{{display:block}}
.dash-grid{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;margin-bottom:20px}}
@media(max-width:900px){{.dash-grid{{grid-template-columns:1fr}}}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:18px}}
.card-title{{font-size:.76rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:10px}}
.stat-value{{font-size:2.4rem;font-weight:800;line-height:1}}
.stat-row{{display:flex;gap:10px;margin-top:10px}}
.stat-mini{{flex:1;background:#21262d;border-radius:7px;padding:10px;text-align:center}}
.stat-mini .n{{font-size:1.4rem;font-weight:700}}
.sev-critica{{color:var(--red)}}.sev-alta{{color:var(--yellow)}}.sev-media{{color:var(--blue)}}.sev-baixa{{color:var(--green)}}
.gauge-wrap{{text-align:center;padding:6px 0}}
.gauge-score{{font-size:3.5rem;font-weight:900}}
.gauge-level{{font-size:.88rem;font-weight:700;text-transform:uppercase;letter-spacing:.1em;margin-top:4px}}
#pie-chart{{width:100%;height:150px}}
.filter-bar{{display:flex;gap:7px;flex-wrap:wrap;margin-bottom:14px}}
.filter-chip{{background:var(--border);border:1px solid var(--border);color:var(--muted);padding:4px 13px;border-radius:20px;cursor:pointer;font-size:.8rem;transition:.15s}}
.filter-chip.active{{background:var(--cyan);border-color:var(--cyan);color:#0d1117;font-weight:600}}
.finding-card{{background:var(--card);border:1px solid var(--border);border-radius:8px;margin-bottom:9px;overflow:hidden}}
.finding-header{{display:flex;align-items:center;gap:9px;padding:11px 15px;cursor:pointer;user-select:none}}
.finding-header:hover{{background:#21262d}}
.sev-badge{{padding:3px 9px;border-radius:4px;font-size:.73rem;font-weight:700;text-transform:uppercase;flex-shrink:0}}
.sev-badge.critica{{background:#3d1a1a;color:var(--red);border:1px solid #5a1a1a}}
.sev-badge.alta{{background:#2d2210;color:var(--yellow);border:1px solid #4a3010}}
.sev-badge.media{{background:#0d1f3c;color:var(--blue);border:1px solid #1a3060}}
.sev-badge.baixa{{background:#0d2010;color:var(--green);border:1px solid #1a4020}}
.finding-title{{flex:1;font-size:.88rem;font-weight:600}}
.finding-meta{{display:flex;gap:5px;flex-wrap:wrap}}
.cve-badge{{background:#1a0d2e;color:#a78bfa;border:1px solid #3d1a6e;padding:2px 7px;border-radius:4px;font-size:.7rem;font-family:monospace}}
.cvss-badge{{padding:2px 7px;border-radius:4px;font-size:.7rem;font-weight:700;font-family:monospace}}
.cvss-10{{background:#3d1a1a;color:var(--red)}}.cvss-7{{background:#2d2210;color:var(--yellow)}}.cvss-4{{background:#0d1f3c;color:var(--blue)}}
.cwe-badge{{background:#1a1a0d;color:#e3e350;border:1px solid #4a4a1a;padding:2px 7px;border-radius:4px;font-size:.7rem;font-family:monospace}}
.mod-badge{{background:#21262d;color:var(--muted);padding:2px 7px;border-radius:4px;font-size:.7rem}}
.finding-toggle{{color:var(--muted);font-size:.78rem;flex-shrink:0}}
.finding-body{{display:none;padding:13px 15px;border-top:1px solid var(--border)}}
.finding-body.open{{display:block}}
.finding-body p{{font-size:.84rem;color:var(--muted);line-height:1.5;margin-bottom:6px}}
.label{{color:var(--text);font-weight:600;font-size:.76rem;text-transform:uppercase;letter-spacing:.05em;margin-bottom:4px}}
.finding-url{{font-family:monospace;font-size:.79rem;color:var(--cyan);word-break:break-all}}
.remediation{{background:#0d2010;border:1px solid #1a4020;border-radius:6px;padding:9px 13px;margin-top:7px;font-size:.82rem;color:#3fb950;line-height:1.5}}
#graph-container{{width:100%;height:calc(100vh - 155px);min-height:500px;background:var(--card);border:1px solid var(--border);border-radius:10px;position:relative;overflow:hidden}}
.graph-controls{{position:absolute;top:12px;right:12px;display:flex;flex-direction:column;gap:5px;z-index:10}}
.graph-btn{{background:#21262d;border:1px solid var(--border);color:var(--text);width:32px;height:32px;border-radius:6px;cursor:pointer;font-size:.95rem;display:flex;align-items:center;justify-content:center;transition:.15s}}
.graph-btn:hover{{background:#30363d}}
.graph-legend{{position:absolute;bottom:10px;left:10px;background:#161b22cc;border:1px solid var(--border);border-radius:7px;padding:9px 12px;font-size:.73rem;display:flex;flex-wrap:wrap;gap:7px}}
.leg-item{{display:flex;align-items:center;gap:4px}}
.leg-dot{{width:9px;height:9px;border-radius:50%}}
.entity-table{{width:100%;border-collapse:collapse}}
.entity-table th{{background:#21262d;padding:9px 13px;text-align:left;font-size:.76rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--border)}}
.entity-table td{{padding:9px 13px;border-bottom:1px solid var(--border);font-size:.84rem}}
.entity-table tr:hover td{{background:#21262d33}}
.entity-type{{display:inline-block;background:#21262d;color:var(--muted);border-radius:4px;padding:1px 7px;font-size:.73rem}}
.dork-engine-title{{font-size:.95rem;font-weight:700;color:var(--cyan);margin:18px 0 9px;text-transform:uppercase;letter-spacing:.08em}}
.dork-item{{display:flex;align-items:center;gap:9px;background:var(--card);border:1px solid var(--border);border-radius:6px;padding:9px 13px;margin-bottom:5px}}
.dork-item code{{flex:1;font-size:.8rem;color:var(--text);font-family:monospace;word-break:break-all}}
.copy-btn{{background:#21262d;border:1px solid var(--border);color:var(--muted);padding:3px 11px;border-radius:4px;cursor:pointer;font-size:.73rem;white-space:nowrap;transition:.15s}}
.copy-btn:hover{{background:var(--cyan);color:#0d1117;border-color:var(--cyan)}}
#json-viewer{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:18px;max-height:calc(100vh - 190px);overflow-y:auto}}
#json-viewer pre{{font-size:.78rem;line-height:1.5;white-space:pre-wrap;word-break:break-all}}
.j-key{{color:#79c0ff}}.j-str{{color:#a5d6ff}}.j-num{{color:#ffa657}}.j-bool{{color:var(--green)}}.j-null{{color:var(--muted)}}
.empty-state{{text-align:center;padding:50px 20px;color:var(--muted)}}
.empty-state .icon{{font-size:2.8rem;margin-bottom:10px}}
::-webkit-scrollbar{{width:5px;height:5px}}
::-webkit-scrollbar-track{{background:transparent}}
::-webkit-scrollbar-thumb{{background:#30363d;border-radius:3px}}
@media print{{.nav,.header .btn,.graph-controls{{display:none}}.tab-content{{display:block!important;page-break-after:always}}body{{background:#fff;color:#000}}}}
</style>
</head>
<body>
<div class="header">
  <span class="header-logo">Ghost-Recon v{versao}</span>
  <span class="header-target">{alvo_safe}</span>
  <div class="header-meta">
    <span>{ts}</span>
    <button class="btn" onclick="window.print()">Exportar PDF</button>
  </div>
</div>
<nav class="nav">
  <button class="nav-btn active" onclick="showTab('dashboard',this)">Dashboard <span id="risk-badge" class="badge {'ok' if risk_level=='BAIXO' else 'warn' if risk_level in ('MEDIO','ALTO') else ''}">{risk_level}</span></button>
  <button class="nav-btn" onclick="showTab('findings',this)">Achados <span class="badge" id="findings-badge">{len(todos_achados)}</span></button>
  <button class="nav-btn" onclick="showTab('graph',this)">Grafo de Entidades</button>
  <button class="nav-btn" onclick="showTab('entities',this)">Entidades <span class="badge ok">{len(entidades)}</span></button>
  <button class="nav-btn" onclick="showTab('dorks',this)">Dorks</button>
  <button class="nav-btn" onclick="showTab('json',this)">JSON Raw</button>
</nav>

<!-- TAB: Dashboard -->
<div id="tab-dashboard" class="tab-content active">
  <div class="dash-grid">
    <div class="card">
      <div class="card-title">Risk Score</div>
      <div class="gauge-wrap">
        <div class="gauge-score" style="color:{risk_color}">{risk_score}</div>
        <div class="gauge-level" style="color:{risk_color}">{risk_level}</div>
        <svg id="pie-chart" viewBox="0 0 200 100">
          <circle cx="100" cy="80" r="70" fill="none" stroke="#21262d" stroke-width="20"/>
          <circle cx="100" cy="80" r="70" fill="none" stroke="{risk_color}" stroke-width="20"
            stroke-dasharray="{min(risk_score, 100) * 4.398:.1f} 999"
            stroke-dashoffset="109.5" stroke-linecap="round" transform="rotate(-180 100 80)"/>
          <text x="100" y="82" text-anchor="middle" fill="#8b949e" font-size="11" font-family="system-ui">/ 100</text>
        </svg>
      </div>
    </div>
    <div class="card">
      <div class="card-title">Achados por Severidade</div>
      <div class="stat-row">
        <div class="stat-mini"><div class="n sev-critica">{n_critico}</div><div style="font-size:.78rem;color:var(--muted);margin-top:3px">Critico</div></div>
        <div class="stat-mini"><div class="n sev-alta">{n_alta}</div><div style="font-size:.78rem;color:var(--muted);margin-top:3px">Alto</div></div>
        <div class="stat-mini"><div class="n sev-media">{n_media}</div><div style="font-size:.78rem;color:var(--muted);margin-top:3px">Medio</div></div>
        <div class="stat-mini"><div class="n sev-baixa">{n_baixa}</div><div style="font-size:.78rem;color:var(--muted);margin-top:3px">Baixo</div></div>
      </div>
      <div style="margin-top:14px"><div id="sev-bar" style="height:7px;border-radius:4px;overflow:hidden;display:flex;background:#21262d"></div></div>
    </div>
    <div class="card">
      <div class="card-title">Alvo</div>
      <div style="font-size:1.05rem;font-weight:700;color:var(--cyan);margin-bottom:12px">{alvo_safe}</div>
      <div id="summary-items" style="display:flex;flex-direction:column;gap:5px;font-size:.82rem;color:var(--muted)"></div>
    </div>
  </div>
  <div id="modules-grid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:11px"></div>
</div>

<!-- TAB: Findings -->
<div id="tab-findings" class="tab-content">
  <div class="filter-bar" id="sev-filter">
    <span class="filter-chip active" data-sev="all">Todos ({len(todos_achados)})</span>
    <span class="filter-chip" data-sev="critica">Critico ({n_critico})</span>
    <span class="filter-chip" data-sev="alta">Alto ({n_alta})</span>
    <span class="filter-chip" data-sev="media">Medio ({n_media})</span>
    <span class="filter-chip" data-sev="baixa">Baixo ({n_baixa})</span>
  </div>
  <div id="findings-list"></div>
</div>

<!-- TAB: Graph -->
<div id="tab-graph" class="tab-content">
  <div id="graph-container">
    <div class="graph-controls">
      <button class="graph-btn" onclick="zoomIn()" title="Zoom In">+</button>
      <button class="graph-btn" onclick="zoomOut()" title="Zoom Out">-</button>
      <button class="graph-btn" onclick="resetZoom()" title="Reset">&#8635;</button>
      <button class="graph-btn" onclick="toggleLabels()" title="Labels">L</button>
    </div>
    <div class="graph-legend">
      <div class="leg-item"><div class="leg-dot" style="background:#00e5ff"></div>Dominio</div>
      <div class="leg-item"><div class="leg-dot" style="background:#3fb950"></div>IP</div>
      <div class="leg-item"><div class="leg-dot" style="background:#ff2d55"></div>Subdominio</div>
      <div class="leg-item"><div class="leg-dot" style="background:#d29922"></div>Porta</div>
      <div class="leg-item"><div class="leg-dot" style="background:#a78bfa"></div>Tech</div>
      <div class="leg-item"><div class="leg-dot" style="background:#58a6ff"></div>DNS</div>
      <div class="leg-item"><div class="leg-dot" style="background:#f85149"></div>API</div>
      <div class="leg-item"><div class="leg-dot" style="background:#1aff8a"></div>SSL</div>
      <div class="leg-item"><div class="leg-dot" style="background:#ff8c00"></div>CMS</div>
    </div>
    <svg id="graph-svg" width="100%" height="100%"></svg>
  </div>
</div>

<!-- TAB: Entities -->
<div id="tab-entities" class="tab-content">
  <div class="entities-filter" id="entity-filter"></div>
  <table class="entity-table">
    <thead><tr><th>Tipo</th><th>Valor</th><th>Fonte</th></tr></thead>
    <tbody id="entity-tbody"></tbody>
  </table>
</div>

<!-- TAB: Dorks -->
<div id="tab-dorks" class="tab-content">
  <div id="dorks-content"></div>
</div>

<!-- TAB: JSON -->
<div id="tab-json" class="tab-content">
  <div style="display:flex;gap:9px;margin-bottom:11px">
    <button class="btn" onclick="copyJson()">Copiar JSON</button>
    <button class="btn" onclick="downloadJson()">Download JSON</button>
  </div>
  <div id="json-viewer"><pre id="json-pre"></pre></div>
</div>

<script>
const ACHADOS={achados_json};
const NODES={nodes_json};
const LINKS={links_json};
const ENTITIES={entities_json};
const DORKS={dorks_json};
const JSON_RAW={json_safe!r};

function showTab(name,btn){{
  document.querySelectorAll('.tab-content').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
  if(btn)btn.classList.add('active');
  if(name==='graph'&&!window._gInit)initGraph();
  if(name==='json'&&!window._jInit)initJson();
}}

function buildDashboard(){{
  const total=ACHADOS.length||1;
  const counts={{critica:0,alta:0,media:0,baixa:0}};
  ACHADOS.forEach(a=>{{if(counts[a.severity]!==undefined)counts[a.severity]++;}});
  const bar=document.getElementById('sev-bar');
  const colors={{critica:'#f85149',alta:'#d29922',media:'#58a6ff',baixa:'#3fb950'}};
  for(const[sev,col]of Object.entries(colors)){{if(counts[sev]>0){{const d=document.createElement('div');d.style.cssText='flex:'+counts[sev]+';background:'+col;bar.appendChild(d);}}}}
  const si=document.getElementById('summary-items');
  [['Achados totais',ACHADOS.length],['Entidades mapeadas',ENTITIES.length],['Nos no grafo',NODES.length]].forEach(([k,v])=>{{
    const r=document.createElement('div');r.style.cssText='display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #21262d';
    r.innerHTML='<span>'+k+'</span><span style="color:var(--cyan);font-weight:600">'+v+'</span>';si.appendChild(r);
  }});
  const modules={{}};
  ACHADOS.forEach(a=>{{const m=a.modulo||'Outros';if(!modules[m])modules[m]={{total:0,critica:0,alta:0}};modules[m].total++;if(a.severity==='critica')modules[m].critica++;if(a.severity==='alta')modules[m].alta++;}});
  const grid=document.getElementById('modules-grid');
  for(const[mod,stats]of Object.entries(modules)){{
    const card=document.createElement('div');card.className='card';
    const color=stats.critica>0?'var(--red)':stats.alta>0?'var(--yellow)':'var(--blue)';
    card.innerHTML='<div class="card-title">'+mod+'</div><div class="stat-value" style="color:'+color+'">'+stats.total+'</div><div style="font-size:.8rem;color:var(--muted);margin-top:4px">'+stats.critica+' critico - '+stats.alta+' alto</div>';
    grid.appendChild(card);
  }}
}}

function buildFindings(filter){{
  filter=filter||'all';
  const list=document.getElementById('findings-list');list.innerHTML='';
  const filtered=filter==='all'?ACHADOS:ACHADOS.filter(a=>a.severity===filter);
  if(!filtered.length){{list.innerHTML='<div class="empty-state"><div class="icon">&#10003;</div><div>Nenhum achado nesta categoria</div></div>';return;}}
  const sevOrder={{critica:0,alta:1,media:2,baixa:3}};
  const sorted=[...filtered].sort((a,b)=>(sevOrder[a.severity]||9)-(sevOrder[b.severity]||9));
  sorted.forEach(a=>{{
    const div=document.createElement('div');div.className='finding-card';div.setAttribute('data-sev',a.severity||'');
    const cvss=a.cvss?'<span class="cvss-badge '+(a.cvss>=9?'cvss-10':a.cvss>=7?'cvss-7':'cvss-4')+'">CVSS '+a.cvss+'</span>':'';
    const cve=a.cve?'<span class="cve-badge">'+a.cve+'</span>':'';
    const cwe=a.cwe?'<span class="cwe-badge">'+a.cwe+'</span>':'';
    const mod=a.modulo?'<span class="mod-badge">'+a.modulo+'</span>':'';
    const url=a.url?'<div class="label">URL</div><div class="finding-url">'+a.url+'</div>':'';
    const rem=a.remediacao?'<div class="label" style="margin-top:9px">Remediacao</div><div class="remediation">'+a.remediacao+'</div>':'';
    div.innerHTML='<div class="finding-header" onclick="toggleFinding(this)"><span class="sev-badge '+(a.severity||'baixa')+'">'+(a.severity||'?')+'</span><span class="finding-title">'+(a.titulo||a.cve||'Achado')+'</span><div class="finding-meta">'+cvss+cve+cwe+mod+'</div><span class="finding-toggle">&#9660;</span></div><div class="finding-body"><div class="label">Descricao</div><p>'+(a.descricao||'')+'</p>'+url+rem+'</div>';
    list.appendChild(div);
  }});
}}
function toggleFinding(h){{const b=h.nextElementSibling;b.classList.toggle('open');h.querySelector('.finding-toggle').textContent=b.classList.contains('open')?'▲':'▼';}}

document.querySelectorAll('.filter-chip').forEach(chip=>{{
  chip.addEventListener('click',()=>{{document.querySelectorAll('.filter-chip').forEach(c=>c.classList.remove('active'));chip.classList.add('active');buildFindings(chip.dataset.sev);}});
}});

let simulation,zoomBehavior,labelGroup,showLabels=true;
const typeColors={{domain:'#00e5ff',ip:'#3fb950',subdomain:'#ff2d55',port:'#d29922',tech:'#a78bfa',ns:'#58a6ff',mx:'#4ec9b0',cname:'#9cdcfe',txt:'#8b949e',server:'#ff8c00',cert:'#1aff8a',san:'#1aff8a',api:'#f85149',cms:'#ff8c00'}};
function initGraph(){{
  window._gInit=true;
  const container=document.getElementById('graph-container');
  const W=container.clientWidth,H=container.clientHeight;
  const svg=d3.select('#graph-svg');
  zoomBehavior=d3.zoom().scaleExtent([.1,8]).on('zoom',e=>{{g.attr('transform',e.transform);}});
  svg.call(zoomBehavior);
  const g=svg.append('g');
  svg.append('defs').append('marker').attr('id','arrow').attr('viewBox','0 -5 10 10').attr('refX',20).attr('refY',0).attr('markerWidth',6).attr('markerHeight',6).attr('orient','auto').append('path').attr('d','M0,-5L10,0L0,5').attr('fill','#30363d');
  const link=g.append('g').selectAll('line').data(LINKS).join('line').attr('stroke','#30363d').attr('stroke-width',1.5).attr('marker-end','url(#arrow)');
  const nodeGroup=g.append('g').selectAll('g').data(NODES).join('g').call(d3.drag().on('start',(e,d)=>{{if(!e.active)simulation.alphaTarget(.3).restart();d.fx=d.x;d.fy=d.y;}}).on('drag',(e,d)=>{{d.fx=e.x;d.fy=e.y;}}).on('end',(e,d)=>{{if(!e.active)simulation.alphaTarget(0);d.fx=null;d.fy=null;}}));
  nodeGroup.append('circle').attr('r',d=>d.type==='domain'?18:d.type==='ip'?12:9).attr('fill',d=>(typeColors[d.type]||'#8b949e')+'33').attr('stroke',d=>typeColors[d.type]||'#8b949e').attr('stroke-width',2);
  labelGroup=g.append('g');
  labelGroup.selectAll('text').data(NODES).join('text').text(d=>d.label).attr('font-size',10).attr('fill','#c9d1d9').attr('dy','.35em').attr('x',d=>d.type==='domain'?22:14);
  nodeGroup.append('title').text(d=>'['+d.type+'] '+d.label);
  simulation=d3.forceSimulation(NODES).force('link',d3.forceLink(LINKS).id(d=>d.id).distance(d=>d.source.type==='domain'?120:80).strength(.8)).force('charge',d3.forceManyBody().strength(-220)).force('center',d3.forceCenter(W/2,H/2)).force('collision',d3.forceCollide(26)).on('tick',()=>{{
    link.attr('x1',d=>d.source.x).attr('y1',d=>d.source.y).attr('x2',d=>d.target.x).attr('y2',d=>d.target.y);
    nodeGroup.attr('transform',d=>'translate('+d.x+','+d.y+')');
    labelGroup.selectAll('text').attr('x',(_,i)=>NODES[i].x+(NODES[i].type==='domain'?22:14)).attr('y',(_,i)=>NODES[i].y);
  }});
  svg.call(zoomBehavior.transform,d3.zoomIdentity.translate(W*.1,H*.1).scale(.85));
}}
function zoomIn(){{if(zoomBehavior)d3.select('#graph-svg').transition().call(zoomBehavior.scaleBy,1.3);}}
function zoomOut(){{if(zoomBehavior)d3.select('#graph-svg').transition().call(zoomBehavior.scaleBy,.77);}}
function resetZoom(){{if(zoomBehavior)d3.select('#graph-svg').transition().call(zoomBehavior.transform,d3.zoomIdentity);}}
function toggleLabels(){{showLabels=!showLabels;if(labelGroup)labelGroup.selectAll('text').style('display',showLabels?'block':'none');}}

function buildEntities(filter){{
  filter=filter||'all';
  const tbody=document.getElementById('entity-tbody');tbody.innerHTML='';
  const filtered=filter==='all'?ENTITIES:ENTITIES.filter(e=>e.tipo===filter);
  filtered.forEach(e=>{{const tr=document.createElement('tr');tr.innerHTML='<td><span class="entity-type">'+e.tipo+'</span></td><td style="font-family:monospace;font-size:.81rem">'+e.valor+'</td><td style="color:var(--muted);font-size:.79rem">'+e.fonte+'</td>';tbody.appendChild(tr);}});
}}
function buildEntityFilter(){{
  const types=[...new Set(ENTITIES.map(e=>e.tipo))];
  const bar=document.getElementById('entity-filter');
  bar.innerHTML='<span class="filter-chip active" onclick="filterEntities(\'all\',this)">Todos ('+ENTITIES.length+')</span>';
  types.forEach(t=>{{const count=ENTITIES.filter(e=>e.tipo===t).length;const chip=document.createElement('span');chip.className='filter-chip';chip.textContent=t+' ('+count+')';chip.onclick=()=>filterEntities(t,chip);bar.appendChild(chip);}});
}}
function filterEntities(tipo,chip){{document.querySelectorAll('#entity-filter .filter-chip').forEach(c=>c.classList.remove('active'));chip.classList.add('active');buildEntities(tipo);}}

function buildDorks(){{
  const container=document.getElementById('dorks-content');
  if(!Object.keys(DORKS).length){{container.innerHTML='<div class="empty-state"><div class="icon">&#128269;</div><div>Execute com --dorks para gerar queries OSINT</div></div>';return;}}
  for(const[engine,queries]of Object.entries(DORKS)){{
    if(!Array.isArray(queries)||!queries.length)continue;
    const title=document.createElement('div');title.className='dork-engine-title';title.textContent=engine.toUpperCase();container.appendChild(title);
    queries.forEach(q=>{{const item=document.createElement('div');item.className='dork-item';item.innerHTML='<code>'+q+'</code><button class="copy-btn" onclick="navigator.clipboard.writeText(this.previousElementSibling.textContent).then(()=>{{this.textContent=\'Copiado!\';setTimeout(()=>this.textContent=\'Copiar\',1500)}})">Copiar</button>';container.appendChild(item);}});
  }}
}}

function initJson(){{
  window._jInit=true;
  const pre=document.getElementById('json-pre');
  pre.innerHTML=JSON_RAW.replace(/("(\\\\u[a-zA-Z0-9]{{4}}|\\\\[^u]|[^\\\\"])*"\\s*:)/g,'<span class="j-key">$1</span>').replace(/("(\\\\u[a-zA-Z0-9]{{4}}|\\\\[^u]|[^\\\\"])*")/g,'<span class="j-str">$1</span>').replace(/\\b(true|false)\\b/g,'<span class="j-bool">$1</span>').replace(/\\b(null)\\b/g,'<span class="j-null">$1</span>').replace(/(\\b\\d+\\.?\\d*\\b)/g,'<span class="j-num">$1</span>');
}}
function copyJson(){{navigator.clipboard.writeText(JSON_RAW);}}
function downloadJson(){{const a=document.createElement('a');a.href='data:application/json;charset=utf-8,'+encodeURIComponent(JSON_RAW);a.download='ghost-recon-{alvo_slug}.json';a.click();}}

buildDashboard();buildFindings();buildEntityFilter();buildEntities();buildDorks();
</script>
</body>
</html>"""

    try:
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html)
        _log(f"Relatorio HTML salvo: {output_file}", "OK")
    except Exception as e:
        _log(f"Erro ao salvar HTML: {e}", "ERRO")

# ==============================================================================
# RELATORIO
# ==============================================================================

def gerar_relatorio(resultados, output_file, verbose=False):
    """Salva resultado completo em JSON."""
    try:
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(resultados, f, indent=2, default=str, ensure_ascii=False)
        _log(f"Relatorio salvo em: {output_file}", "OK")
    except Exception as e:
        _log(f"Erro ao salvar relatorio: {e}", "ERRO")


# ==============================================================================
# GITHUB DORK / EMAIL HARVEST
# ==============================================================================

def buscar_github_dorks(dominio, verbose=False):
    """Busca segredos expostos em repositorios publicos do GitHub via API."""
    resultado = {"dominio": dominio, "achados": [], "erro": None}
    dorks = [
        f'"{dominio}" password',
        f'"{dominio}" api_key',
        f'"{dominio}" secret',
        f'"{dominio}" token',
        f'"{dominio}" db_password',
    ]
    _secao("GITHUB DORK")
    _log(f"Buscando segredos expostos para: {dominio}", "INFO")

    for dork in dorks:
        url = "https://api.github.com/search/code?q=" + requests.utils.quote(dork, safe="") + "&per_page=5"
        try:
            r = requests.get(url, headers={
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "ghost-recon/2.1.0",
            }, timeout=8)
            if r.status_code == 200:
                items = r.json().get("items", [])
                for item in items:
                    repo = item.get("repository", {}).get("full_name", "?")
                    path = item.get("path", "?")
                    html_url = item.get("html_url", "")
                    resultado["achados"].append({
                        "dork": dork,
                        "repo": repo,
                        "path": path,
                        "url": html_url,
                    })
                    _log(f"EXPOSICAO: {repo}/{path}", "ACHADO")
                    if verbose:
                        print(f"    {html_url}")
            elif r.status_code == 403:
                _log("GitHub API rate limit atingido (unauthenticated). Use --gh-token para autenticar.", "ALERTA")
                resultado["erro"] = "rate_limit"
                break
            elif r.status_code == 422:
                continue
        except Exception as e:
            resultado["erro"] = str(e)
            _log(f"Erro GitHub dork: {e}", "ERRO")
            break

    total = len(resultado["achados"])
    _log(f"GitHub Dork: {total} achado(s) potencial(is)", "OK" if total == 0 else "ALERTA")
    return resultado


def extrair_emails(dominio, verbose=False):
    """Extrai emails via pesquisa web (headers HTTP, paginas, CT logs)."""
    resultado = {"dominio": dominio, "emails": [], "fontes": []}
    emails_encontrados = set()
    import re as _re_email

    _secao("EMAIL HARVEST")
    _log(f"Extraindo emails para: {dominio}", "INFO")

    fontes_url = [
        f"https://{dominio}",
        f"https://www.{dominio}",
        f"https://{dominio}/contact",
        f"https://{dominio}/about",
    ]

    padrao = _re_email.compile(
        r"[a-zA-Z0-9._%+\-]+@" + _re_email.escape(dominio), _re_email.IGNORECASE
    )
    padrao_generico = _re_email.compile(
        r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", _re_email.IGNORECASE
    )

    for url in fontes_url:
        try:
            r = requests.get(url, timeout=6, headers={"User-Agent": "ghost-recon/2.1.0"},
                             verify=False, allow_redirects=True)
            encontrados = padrao.findall(r.text) + padrao_generico.findall(r.text)
            for e in encontrados:
                e_norm = e.lower().strip()
                if dominio in e_norm and e_norm not in emails_encontrados:
                    emails_encontrados.add(e_norm)
                    resultado["fontes"].append(url)
                    if verbose:
                        _log(f"Email: {e_norm} (fonte: {url})", "ACHADO")
        except Exception:
            pass

    # Via crt.sh (CT logs ja usados, mas pode ter emails em CN/SAN)
    try:
        r = requests.get(f"https://crt.sh/?q=%40{dominio}&output=json", timeout=8,
                         headers={"User-Agent": "ghost-recon/2.1.0"})
        if r.status_code == 200:
            for entry in r.json():
                cn = entry.get("name_value", "") + " " + entry.get("common_name", "")
                for match in padrao.findall(cn):
                    emails_encontrados.add(match.lower())
    except Exception:
        pass

    resultado["emails"] = sorted(emails_encontrados)
    _log(f"Email Harvest: {len(resultado['emails'])} email(s) encontrado(s)", "OK" if resultado['emails'] else "INFO")
    for e in resultado["emails"]:
        _log(f"  -> {e}", "ACHADO")
    return resultado


# ==============================================================================
# MODULO: ROBOTS / SECURITY.TXT / SITEMAP
# ==============================================================================

def recon_robots(url, stealth=False, proxy=None, timeout=10, verbose=False):
    """Busca robots.txt, security.txt e sitemap.xml do alvo."""
    resultado = {"url": url, "robots": None, "security_txt": None,
                 "sitemap": None, "disallow_paths": [], "interessante": []}

    if not REQUESTS_OK:
        _log("requests nao instalado - modulo robots limitado", "ALERTA")
        return resultado

    if not url.startswith("http"):
        url = "https://" + url

    sess = _get_session(proxy, timeout)
    headers_req = {"User-Agent": random.choice(USER_AGENTS) if stealth else USER_AGENTS[0]}

    base = f"{url.split('/')[0]}//{url.split('/')[2]}"

    # robots.txt
    try:
        resp = sess.get(f"{base}/robots.txt", headers=headers_req,
                        timeout=timeout, allow_redirects=True)
        if resp.status_code == 200 and resp.text:
            resultado["robots"] = resp.text[:5000]
            linhas = resp.text.splitlines()
            disallow = []
            for linha in linhas:
                l = linha.strip()
                if l.lower().startswith("disallow:"):
                    caminho = l[9:].strip()
                    if caminho and caminho != "/":
                        disallow.append(caminho)
            resultado["disallow_paths"] = disallow[:50]
            _log(f"robots.txt encontrado: {len(disallow)} caminhos Disallow", "OK")
            # Caminhos interessantes
            interessante_kw = ["admin", "api", "backup", "config", "db", "debug",
                               "export", "internal", "private", "secret", "upload"]
            for p in disallow:
                if any(kw in p.lower() for kw in interessante_kw):
                    _log(f"  Disallow interessante: {p}", "ACHADO")
                    resultado["interessante"].append(p)
        else:
            _log("robots.txt: nao encontrado ou vazio", "DEBUG", verbose_only=True, verbose=verbose)
    except Exception as e:
        _log(f"robots.txt erro: {e}", "DEBUG", verbose_only=True, verbose=verbose)

    # security.txt (RFC 9116)
    for sec_path in ["/.well-known/security.txt", "/security.txt"]:
        try:
            resp2 = sess.get(f"{base}{sec_path}", headers=headers_req,
                             timeout=timeout, allow_redirects=True)
            if resp2.status_code == 200 and resp2.text:
                resultado["security_txt"] = resp2.text[:2000]
                _log(f"security.txt encontrado em {sec_path}", "OK")
                for linha in resp2.text.splitlines():
                    if linha.startswith("Contact:"):
                        _log(f"  {linha}", "INFO")
                break
        except Exception:
            pass

    # sitemap.xml
    for sm_path in ["/sitemap.xml", "/sitemap_index.xml", "/sitemap.xml.gz"]:
        try:
            resp3 = sess.get(f"{base}{sm_path}", headers=headers_req,
                             timeout=timeout, allow_redirects=True)
            if resp3.status_code == 200 and resp3.text:
                contagem = resp3.text.count("<loc>")
                resultado["sitemap"] = sm_path
                _log(f"Sitemap encontrado em {sm_path} ({contagem} URLs)", "OK")
                break
        except Exception:
            pass

    return resultado


# ==============================================================================
# MODULO: GIT EXPOSURE
# ==============================================================================

GIT_PATHS = [
    "/.git/HEAD",
    "/.git/config",
    "/.git/COMMIT_EDITMSG",
    "/.git/description",
    "/.git/info/exclude",
    "/.git/logs/HEAD",
    "/.gitignore",
    "/.svn/entries",
    "/.hg/hgrc",
]

def verificar_git_exposure(url_base, timeout=8, proxy=None, verbose=False):
    """Verifica se repositorios git/svn/hg estao expostos publicamente."""
    resultado = {"expostos": [], "critico": False}
    if not url_base.startswith("http"):
        url_base = "https://" + url_base
    url_base = url_base.rstrip("/")

    for path in GIT_PATHS:
        status, body, _ = _http_get_simple(url_base + path, timeout=timeout, proxy=proxy)
        if status in (200, 206):
            pistas = False
            if ".git/HEAD" in path and ("ref: refs/" in body or len(body) == 41):
                pistas = True
            elif ".git/config" in path and ("[core]" in body or "repositoryformatversion" in body):
                pistas = True
            elif ".git/COMMIT_EDITMSG" in path and len(body) > 3:
                pistas = True
            elif path in ("/.gitignore", "/.svn/entries", "/.hg/hgrc") and len(body) > 5:
                pistas = True
            elif ".git/" in path and len(body) > 5:
                pistas = True

            if pistas or status == 200:
                resultado["expostos"].append({"path": path, "status": status,
                                              "preview": body[:120].replace("\n", " ")})
                resultado["critico"] = True
                nivel = "CRITICO" if ".git/config" in path or ".git/HEAD" in path else "ALERTA"
                _log(f"{path} ACESSIVEL [{status}] - {body[:60].strip()}", nivel)
            elif verbose:
                _log(f"{path} [{status}] sem conteudo indicativo", "INFO")
        elif verbose:
            _log(f"{path} [{status}]", "INFO")

    if not resultado["expostos"]:
        _log("Nenhum repositorio VCS exposto encontrado", "OK")
    else:
        _log(f"ATENCAO: {len(resultado['expostos'])} path(s) VCS exposto(s) - possivel exfiltracao de codigo-fonte!", "CRITICO")
    return resultado


# ==============================================================================
# MODULO: ARQUIVOS SENSIVEIS
# ==============================================================================

ARQUIVOS_SENSIVEIS = [
    ("/.env",                    "ENV vars / credenciais"),
    ("/.env.backup",             "ENV backup"),
    ("/.env.local",              "ENV local"),
    ("/.env.production",         "ENV producao"),
    ("/config.php",              "Config PHP"),
    ("/wp-config.php.bak",       "WordPress config backup"),
    ("/wp-config.php~",          "WordPress config swap"),
    ("/configuration.php.bak",   "Joomla config backup"),
    ("/settings.php.bak",        "Drupal settings backup"),
    ("/backup.zip",              "Backup ZIP"),
    ("/backup.tar.gz",           "Backup tarball"),
    ("/backup.sql",              "Dump SQL"),
    ("/db.sql",                  "Dump SQL db"),
    ("/database.sql",            "Dump SQL database"),
    ("/.htpasswd",               "HTTP Basic Auth credentials"),
    ("/.htaccess",               "Apache config"),
    ("/composer.json",           "Dependencias PHP (enum libs)"),
    ("/package.json",            "Dependencias Node.js"),
    ("/Gemfile",                 "Dependencias Ruby"),
    ("/requirements.txt",        "Dependencias Python"),
    ("/Dockerfile",              "Docker config"),
    ("/docker-compose.yml",      "Docker Compose config"),
    ("/server-status",           "Apache server-status"),
    ("/phpinfo.php",             "PHP info disclosure"),
    ("/info.php",                "PHP info disclosure"),
    ("/test.php",                "PHP test file"),
    ("/readme.txt",              "README (version disclosure)"),
    ("/INSTALL.txt",             "Install instructions"),
    ("/error_log",               "PHP/Apache error log"),
    ("/debug.log",               "Debug log"),
    ("/storage/logs/laravel.log","Laravel log"),
    ("/.DS_Store",               "Mac metadata (enum dirs)"),
    ("/crossdomain.xml",         "Flash crossdomain policy"),
    ("/clientaccesspolicy.xml",  "Silverlight policy"),
    ("/api/swagger.json",        "Swagger/OpenAPI spec"),
    ("/swagger.json",            "Swagger/OpenAPI spec"),
    ("/openapi.json",            "OpenAPI spec"),
    ("/api-docs",                "API docs endpoint"),
    ("/.well-known/security.txt","Security contact"),
]

def verificar_arquivos_sensiveis(url_base, timeout=8, proxy=None, verbose=False):
    """Verifica arquivos e paths sensiveis expostos publicamente."""
    resultado = {"encontrados": [], "critico": False}
    if not url_base.startswith("http"):
        url_base = "https://" + url_base
    url_base = url_base.rstrip("/")

    def _verificar(path, descricao):
        status, body, headers = _http_get_simple(url_base + path, timeout=timeout, proxy=proxy)
        if status in (200, 206):
            ct = headers.get("Content-Type", headers.get("content-type", ""))
            # Filtrar respostas que sao claramente paginas de erro customizadas
            if "text/html" in ct and len(body) > 5000 and "<html" in body.lower():
                if verbose:
                    _log(f"{path} [{status}] mas parece pagina HTML customizada, ignorando", "INFO")
                return
            resultado["encontrados"].append({
                "path": path, "descricao": descricao,
                "status": status, "size": len(body),
                "preview": body[:200].replace("\n", " "),
            })
            critico_paths = ("/.env", "/.htpasswd", "/backup", "/.sql", "wp-config", "settings.php")
            nivel = "CRITICO" if any(c in path for c in critico_paths) else "ALERTA"
            if nivel == "CRITICO":
                resultado["critico"] = True
            _log(f"{path} [{status}] {descricao} ({len(body)} bytes)", nivel)
            if verbose and body:
                _log(f"  Preview: {body[:100].strip()}", "INFO")

    from concurrent.futures import ThreadPoolExecutor as _TPE
    with _TPE(max_workers=10) as ex:
        futs = {ex.submit(_verificar, p, d): (p, d) for p, d in ARQUIVOS_SENSIVEIS}
        for f in futs:
            try:
                f.result()
            except Exception:
                pass

    if not resultado["encontrados"]:
        _log("Nenhum arquivo sensivel encontrado", "OK")
    else:
        _log(f"{len(resultado['encontrados'])} arquivo(s) sensivel(is) encontrado(s)!", "ALERTA")
    return resultado


# ==============================================================================
# MODULO: SUBDOMAIN TAKEOVER
# ==============================================================================

TAKEOVER_FINGERPRINTS = [
    ("GitHub Pages",    ["There isn't a GitHub Pages site here",
                         "For root URLs (like http://example.com/) you must provide an index"]),
    ("Heroku",          ["No such app", "herokucdn.com/error-pages/no-such-app.html"]),
    ("Fastly",          ["Fastly error: unknown domain"]),
    ("Shopify",         ["Sorry, this shop is currently unavailable",
                         "Only one step away from your own online store"]),
    ("Amazon S3",       ["NoSuchBucket", "The specified bucket does not exist"]),
    ("Amazon CloudFront",["The request could not be satisfied", "ERROR: The request could not be satisfied"]),
    ("Zendesk",         ["Help Center Closed"]),
    ("Freshdesk",       ["May be this is still fresh!"]),
    ("WordPress.com",   ["Do you want to register"]),
    ("Cargo",           ["If you're moving your domain away from Cargo"]),
    ("Tumblr",          ["There's nothing here.", "Whatever you were looking for doesn't live here"]),
    ("Ghost",           ["The thing you were looking for is no longer here"]),
    ("Surge.sh",        ["project not found"]),
    ("Unbounce",        ["The requested URL was not found on this server"]),
    ("HubSpot",         ["does not exist in our system"]),
    ("Netlify",         ["Not Found - Request ID"]),
    ("Bitbucket",       ["Repository not found"]),
    ("WP Engine",       ["The site you were looking for couldn't be found"]),
    ("Acquia",          ["Web Site Not Found"]),
    ("Pantheon",        ["The gods are wise", "404 error unknown site!"]),
]

def verificar_subdomain_takeover(subdomains, timeout=8, proxy=None, verbose=False):
    """Verifica CNAMEs de subdomains apontando para servicos deletados (takeover)."""
    resultado = {"vulneraveis": [], "verificados": 0}
    if not subdomains:
        _log("Nenhum subdomain para verificar takeover", "INFO")
        return resultado

    def _checar(sub):
        url = f"http://{sub}"
        try:
            status, body, _ = _http_get_simple(url, timeout=timeout, proxy=proxy)
            if status is None:
                return
            resultado["verificados"] += 1
            body_lower = body.lower() if body else ""
            for servico, fingerprints in TAKEOVER_FINGERPRINTS:
                for fp in fingerprints:
                    if fp.lower() in body_lower:
                        resultado["vulneraveis"].append({
                            "subdomain": sub, "servico": servico,
                            "fingerprint": fp, "status": status
                        })
                        _log(f"POSSIVEL TAKEOVER [{servico}]: {sub}", "CRITICO")
                        return
        except Exception:
            pass

    from concurrent.futures import ThreadPoolExecutor as _TPE
    subs_lista = subdomains if isinstance(subdomains, list) else [subdomains]
    with _TPE(max_workers=15) as ex:
        list(ex.map(_checar, subs_lista[:200]))

    if not resultado["vulneraveis"]:
        _log(f"Nenhum subdomain vulneravel a takeover em {len(subs_lista)} verificados", "OK")
    return resultado


# ==============================================================================
# MODULO: JS SECRETS
# ==============================================================================

JS_SECRETS_PATTERNS = [
    ("AWS Access Key",    r"AKIA[0-9A-Z]{16}"),
    ("AWS Secret Key",    r"['\"]?aws.?secret.?access.?key['\"]?\s*[=:]\s*['\"]([A-Za-z0-9/+]{40})['\"]"),
    ("GitHub Token",      r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("Slack Token",       r"xox[baprs]-[0-9A-Za-z-]{10,48}"),
    ("Stripe Key",        r"sk_live_[0-9a-zA-Z]{24,}"),
    ("Stripe PK",         r"pk_live_[0-9a-zA-Z]{24,}"),
    ("Google API Key",    r"AIza[0-9A-Za-z\-_]{35}"),
    ("Firebase URL",      r"https://[a-z0-9\-]+\.firebaseio\.com"),
    ("Twilio SID",        r"AC[a-zA-Z0-9]{32}"),
    ("Twilio Token",      r"SK[a-zA-Z0-9]{32}"),
    ("SendGrid Key",      r"SG\.[a-zA-Z0-9\-_]{20,}\.[a-zA-Z0-9\-_]{20,}"),
    ("JWT Token",         r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    ("Generic API Key",   r"['\"]?api[_-]?key['\"]?\s*[=:]\s*['\"]([A-Za-z0-9\-_]{20,50})['\"]"),
    ("Generic Secret",    r"['\"]?(?:secret|password|passwd|pwd)['\"]?\s*[=:]\s*['\"]([A-Za-z0-9@#$%!_\-]{8,50})['\"]"),
    ("Bearer Token",      r"[Bb]earer\s+([A-Za-z0-9\-_\.]{20,})"),
    ("Basic Auth",        r"[Bb]asic\s+([A-Za-z0-9+/]{20,}={0,2})"),
    ("Private Key",       r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("Heroku API Key",    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    ("MailChimp Key",     r"[0-9a-f]{32}-us[0-9]{1,2}"),
    ("NPM Auth Token",    r"//registry\.npmjs\.org/:_authToken=([A-Za-z0-9\-_]{20,})"),
]

def extrair_secrets_js(url, stealth=False, proxy=None, timeout=10, verbose=False):
    """Busca segredos (API keys, tokens, credenciais) em arquivos JS da aplicacao."""
    resultado = {"secrets": [], "js_files_analisados": 0}
    if not REQUESTS_OK:
        return resultado
    if not url.startswith("http"):
        url = "https://" + url
    sess = _get_session(proxy, timeout)
    ua = _get_ua(stealth)

    try:
        r = sess.get(url, headers={"User-Agent": ua}, timeout=timeout)
        html = r.text
    except Exception as e:
        _log(f"Erro ao buscar pagina para analise de secrets: {e}", "ERRO")
        return resultado

    base_url = "/".join(url.split("/")[:3])
    js_refs = re.findall(r'src=["\']([^"\']+\.js[^"\']{0,60})["\']', html, re.IGNORECASE)
    js_urls = []
    for js in js_refs[:30]:
        if js.startswith("http"):
            js_urls.append(js)
        elif js.startswith("//"):
            js_urls.append("https:" + js)
        elif js.startswith("/"):
            js_urls.append(base_url + js)
        else:
            js_urls.append(url.rstrip("/") + "/" + js)

    def _analisar_conteudo(content, fonte):
        for nome, padrao in JS_SECRETS_PATTERNS:
            for match in re.finditer(padrao, content):
                val = match.group(0)[:100]
                # Filtrar falsos positivos obvios
                if val in ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9", "EXAMPLE", "YOUR_KEY_HERE"):
                    continue
                resultado["secrets"].append({
                    "tipo": nome, "valor": val, "fonte": fonte
                })
                _log(f"SECRET [{nome}]: {val[:60]}... em {fonte}", "CRITICO")

    _analisar_conteudo(html, "HTML principal")

    for js_url in js_urls[:15]:
        try:
            r_js = sess.get(js_url, headers={"User-Agent": ua}, timeout=timeout)
            content = r_js.text[:500000]
            resultado["js_files_analisados"] += 1
            _analisar_conteudo(content, js_url.split("/")[-1][:40])
        except Exception:
            pass

    if not resultado["secrets"]:
        _log(f"Nenhum secret encontrado em {resultado['js_files_analisados']+1} arquivo(s)", "OK")
    else:
        _log(f"{len(resultado['secrets'])} secret(s) encontrado(s)!", "CRITICO")
    return resultado


# ==============================================================================
# MODULO: CLOUD PROVIDER DETECTION
# ==============================================================================

_CLOUD_PATTERNS = {
    "Cloudflare": {
        "cname": ["cloudflare.net", "cloudflare.com"],
        "asn_prefix": ["AS13335", "AS209242"],
        "headers": ["cf-ray", "cf-cache-status"],
    },
    "AWS CloudFront": {
        "cname": ["cloudfront.net"],
        "asn_prefix": ["AS16509"],
        "headers": ["x-amz-cf-id"],
    },
    "AWS EC2 / Elastic IP": {
        "cname": ["amazonaws.com", "compute.amazonaws.com"],
        "asn_prefix": ["AS14618", "AS16509"],
        "headers": ["x-amzn-requestid"],
    },
    "Google Cloud / GCP": {
        "cname": ["googleusercontent.com", "googleapis.com"],
        "asn_prefix": ["AS15169"],
        "headers": ["x-guploader-uploadid", "x-cloud-trace-context"],
    },
    "Azure": {
        "cname": ["azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net",
                  "blob.core.windows.net", "azureedge.net"],
        "asn_prefix": ["AS8075"],
        "headers": ["x-ms-request-id", "x-azure-ref"],
    },
    "Vercel": {
        "cname": ["vercel.app", "now.sh"],
        "asn_prefix": [],
        "headers": ["x-vercel-id", "x-vercel-cache"],
    },
    "Netlify": {
        "cname": ["netlify.app", "netlify.com"],
        "asn_prefix": [],
        "headers": ["x-nf-request-id"],
    },
    "GitHub Pages": {
        "cname": ["github.io", "githubusercontent.com"],
        "asn_prefix": ["AS36459"],
        "headers": [],
    },
    "Heroku": {
        "cname": ["herokuapp.com", "herokuapp.com"],
        "asn_prefix": [],
        "headers": ["x-dyno"],
    },
    "DigitalOcean": {
        "cname": ["digitaloceanspaces.com"],
        "asn_prefix": ["AS14061"],
        "headers": [],
    },
    "Hetzner": {
        "cname": [],
        "asn_prefix": ["AS24940"],
        "headers": [],
    },
    "OVH": {
        "cname": ["ovh.net", "ovhcloud.com"],
        "asn_prefix": ["AS16276"],
        "headers": [],
    },
    "Fastly": {
        "cname": ["fastly.net"],
        "asn_prefix": ["AS54113"],
        "headers": ["x-fastly-request-id", "x-served-by"],
    },
    "Akamai": {
        "cname": ["akamaiedge.net", "akamaihd.net", "akamaitechnologies.com"],
        "asn_prefix": ["AS20940"],
        "headers": ["x-akamai-transformed"],
    },
    "Firebase / Google": {
        "cname": ["firebaseapp.com", "web.app"],
        "asn_prefix": ["AS15169"],
        "headers": [],
    },
}

def recon_cloud_provider(dominio, cname_list=None, asn_info=None, http_headers=None, verbose=False):
    """Detecta provedor de cloud/hosting a partir de CNAME, ASN e headers HTTP."""
    resultado = {"dominio": dominio, "provedores": [], "cnames": cname_list or []}
    detectados = {}

    cnames_str = " ".join(cname_list or []).lower()
    asn_str = str(asn_info or "").lower()
    headers_lower = {k.lower(): v for k, v in (http_headers or {}).items()}

    for provedor, pats in _CLOUD_PATTERNS.items():
        score = 0
        evidencias = []
        for c in pats.get("cname", []):
            if c.lower() in cnames_str:
                score += 3
                evidencias.append(f"CNAME: {c}")
        for a in pats.get("asn_prefix", []):
            if a.lower() in asn_str:
                score += 2
                evidencias.append(f"ASN: {a}")
        for h in pats.get("headers", []):
            if h.lower() in headers_lower:
                score += 2
                evidencias.append(f"Header: {h}")
        if score >= 2:
            detectados[provedor] = {"score": score, "evidencias": evidencias}

    for nome, info in sorted(detectados.items(), key=lambda x: -x[1]["score"]):
        resultado["provedores"].append({"nome": nome, "evidencias": info["evidencias"]})
        _log(f"Cloud: {nome} ({', '.join(info['evidencias'][:2])})", "ACHADO")

    if not resultado["provedores"]:
        _log("Nenhum provedor cloud identificado com precisao", "INFO")

    return resultado


# ==============================================================================
# MODULO: GRAPHQL DETECTION
# ==============================================================================

_GRAPHQL_PATHS = [
    "/graphql", "/api/graphql", "/graphiql", "/v1/graphql", "/v2/graphql",
    "/gql", "/api/gql", "/query", "/graphql/console", "/graphql/playground",
    "/playground", "/explorer", "/altair",
]
_GRAPHQL_INTROSPECTION = (
    '{"query":"{ __schema { queryType { name } types { name kind } } }"}'
)

def recon_graphql(url, stealth=False, proxy=None, timeout=10, verbose=False):
    """Detecta endpoints GraphQL e tenta introspection."""
    resultado = {"url": url, "endpoints": [], "introspection_aberta": False, "tipos": []}
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")

    for path in _GRAPHQL_PATHS:
        full = base + path
        try:
            status, body, headers = _http_get_simple(full, timeout=timeout, proxy=proxy)
            if status in (200, 400, 405):
                body_low = body.lower() if body else ""
                if any(k in body_low for k in ["graphql", "__schema", "\"data\"", "playground",
                                                "graphiql", "query", "mutation"]):
                    resultado["endpoints"].append({"path": path, "status": status})
                    _log(f"GraphQL endpoint: {path} [{status}]", "ACHADO")
                    # Tentar introspection via POST
                    if REQUESTS_OK:
                        try:
                            import requests as _req
                            r = _req.post(full, data=_GRAPHQL_INTROSPECTION,
                                          headers={"Content-Type": "application/json",
                                                   "User-Agent": USER_AGENTS[0]},
                                          timeout=timeout, verify=False)
                            if r.status_code == 200 and "__schema" in r.text:
                                resultado["introspection_aberta"] = True
                                _log(f"GraphQL introspection ABERTA em {path} - schema exposto!", "CRITICO")
                                try:
                                    tipos = [t["name"] for t in
                                             r.json().get("data", {}).get("__schema", {}).get("types", [])
                                             if t.get("name") and not t["name"].startswith("__")]
                                    resultado["tipos"] = tipos[:30]
                                    if tipos:
                                        _log(f"Tipos GraphQL: {', '.join(tipos[:8])}", "INFO")
                                except Exception:
                                    pass
                        except Exception:
                            pass
        except Exception:
            pass

    if not resultado["endpoints"]:
        _log("Nenhum endpoint GraphQL encontrado", "INFO")
    return resultado


# ==============================================================================
# MODULO: SOURCE MAP EXPOSURE
# ==============================================================================

def recon_sourcemaps(url, stealth=False, proxy=None, timeout=10, verbose=False):
    """Detecta arquivos .js.map expostos que revelam codigo-fonte original."""
    resultado = {"url": url, "mapas_expostos": [], "js_analisados": 0}
    if not REQUESTS_OK:
        return resultado
    if not url.startswith("http"):
        url = "https://" + url

    import requests as _req
    sess = _get_session(proxy, timeout)
    ua = _get_ua(stealth)

    try:
        r = sess.get(url, headers={"User-Agent": ua}, timeout=timeout)
        html = r.text
        base = "/".join(url.split("/")[:3])
    except Exception as e:
        _log(f"Sourcemaps: erro ao buscar pagina: {e}", "ERRO")
        return resultado

    js_refs = re.findall(r'src=["\']([^"\']+\.js[^"\']{0,60})["\']', html, re.IGNORECASE)
    js_urls = []
    for js in js_refs[:25]:
        if js.startswith("http"):
            js_urls.append(js)
        elif js.startswith("//"):
            js_urls.append("https:" + js)
        elif js.startswith("/"):
            js_urls.append(base + js)
        else:
            js_urls.append(url.rstrip("/") + "/" + js)

    for js_url in js_urls[:20]:
        resultado["js_analisados"] += 1
        # Checar header SourceMappingURL no proprio arquivo JS
        try:
            r_js = sess.get(js_url, headers={"User-Agent": ua}, timeout=timeout)
            content = r_js.text[:100000]
            map_ref = None
            m = re.search(r'//# sourceMappingURL=([^\s]+)', content)
            if m:
                map_ref = m.group(1).strip()
            else:
                map_url = js_url + ".map"
                # Tentar .js.map diretamente
                try:
                    r_map = sess.get(map_url, headers={"User-Agent": ua}, timeout=timeout)
                    if r_map.status_code == 200 and "mappings" in r_map.text:
                        map_ref = map_url
                except Exception:
                    pass

            if map_ref:
                if not map_ref.startswith("http"):
                    map_ref = base + "/" + map_ref.lstrip("/")
                try:
                    r_map = sess.get(map_ref, headers={"User-Agent": ua}, timeout=timeout)
                    if r_map.status_code == 200 and "mappings" in r_map.text:
                        js_nome = js_url.split("/")[-1][:50]
                        resultado["mapas_expostos"].append({
                            "js": js_url, "mapa": map_ref, "tamanho": len(r_map.content)
                        })
                        _log(f"SOURCE MAP EXPOSTO: {js_nome} -> {map_ref}", "CRITICO")
                        try:
                            m_data = r_map.json()
                            fontes = m_data.get("sources", [])[:10]
                            if fontes:
                                _log(f"  Fontes reveladas: {', '.join(fontes[:4])}", "ALERTA")
                        except Exception:
                            pass
                except Exception:
                    pass
        except Exception:
            pass

    if not resultado["mapas_expostos"]:
        _log(f"Nenhum source map exposto em {resultado['js_analisados']} arquivo(s) JS", "OK")
    else:
        _log(f"{len(resultado['mapas_expostos'])} source map(s) exposto(s) - codigo-fonte versionado acessivel!", "CRITICO")
    return resultado


# ==============================================================================
# MODULO: DORK GENERATOR
# ==============================================================================

def gerar_dorks(dominio, verbose=False):
    """Gera dorks para Google, Bing e GitHub (nao executa busca, apenas gera as queries)."""
    resultado = {"dominio": dominio, "google": [], "bing": [], "github": [], "shodan": []}
    d = dominio

    resultado["google"] = [
        f'site:{d} filetype:env',
        f'site:{d} filetype:sql',
        f'site:{d} filetype:log',
        f'site:{d} filetype:bak',
        f'site:{d} filetype:conf',
        f'site:{d} filetype:cfg',
        f'site:{d} filetype:xml inurl:config',
        f'site:{d} inurl:admin',
        f'site:{d} inurl:login',
        f'site:{d} inurl:dashboard',
        f'site:{d} inurl:wp-admin',
        f'site:{d} inurl:phpmyadmin',
        f'site:{d} inurl:api',
        f'site:{d} inurl:swagger',
        f'site:{d} inurl:graphql',
        f'site:{d} inurl:debug',
        f'site:{d} inurl:test',
        f'site:{d} intitle:"index of"',
        f'site:{d} intitle:"500 Internal Server Error"',
        f'site:{d} "DB_PASSWORD" OR "DB_HOST" OR "SECRET_KEY"',
        f'site:{d} ext:php inurl:upload',
        f'site:{d} intext:"powered by" inurl:readme',
        f'"@{d}" email',
        f'site:{d} filetype:pdf confidential',
    ]

    resultado["bing"] = [
        f'domain:{d} filetype:env',
        f'domain:{d} filetype:log',
        f'domain:{d} inurl:admin',
        f'domain:{d} inurl:backup',
        f'domain:{d} "index of" "parent directory"',
        f'domain:{d} inurl:config',
        f'domain:{d} inurl:phpmyadmin',
        f'domain:{d} "DB_PASSWORD"',
    ]

    base_nome = d.split(".")[0]
    resultado["github"] = [
        f'"{d}" password',
        f'"{d}" api_key',
        f'"{d}" secret_key',
        f'"{d}" access_token',
        f'"{d}" db_password',
        f'"{base_nome}" credentials',
        f'"{base_nome}" internal',
        f'"{base_nome}" staging',
        f'org:{base_nome} password',
        f'user:{base_nome} token',
    ]

    resultado["shodan"] = [
        f'hostname:{d}',
        f'ssl.cert.subject.cn:"{d}"',
        f'ssl.cert.subject.cn:"*.{d}"',
        f'http.title:"{d}"',
        f'org:"{base_nome}"',
    ]

    _log(f"Dorks gerados: {len(resultado['google'])} Google, {len(resultado['bing'])} Bing, "
         f"{len(resultado['github'])} GitHub, {len(resultado['shodan'])} Shodan", "OK")
    if verbose:
        for q in resultado["google"][:5]:
            _log(f"  Google: {q}", "INFO")
        for q in resultado["github"][:5]:
            _log(f"  GitHub: {q}", "INFO")
    return resultado


# ==============================================================================
# MODULO: CMS VULNERABILITY SCANNER
# ==============================================================================

_WP_PLUGIN_CVES = {
    "elementor": [
        {"ver_max": "3.14.0", "cve": "CVE-2023-48777", "cvss": 9.8, "tipo": "RCE via file upload", "desc": "Arbitrary file upload leading to RCE in Elementor < 3.14.0"},
        {"ver_max": "3.6.2",  "cve": "CVE-2022-29455", "cvss": 6.1, "tipo": "Stored XSS", "desc": "DOM-based XSS in Elementor < 3.6.2"},
    ],
    "wordfence": [
        {"ver_max": "7.9.0",  "cve": "CVE-2023-2733",  "cvss": 5.3, "tipo": "IP Bypass",  "desc": "IP address spoofing bypass in Wordfence < 7.9.0"},
    ],
    "contact-form-7": [
        {"ver_max": "5.3.1",  "cve": "CVE-2020-35489", "cvss": 10.0, "tipo": "Unrestricted File Upload", "desc": "Unrestricted file upload in Contact Form 7 < 5.3.1"},
    ],
    "woocommerce": [
        {"ver_max": "7.6.0",  "cve": "CVE-2023-28121", "cvss": 9.8, "tipo": "Auth Bypass", "desc": "Authentication bypass via nonce bypass in WooCommerce < 7.6.0"},
        {"ver_max": "6.6.0",  "cve": "CVE-2022-2099",  "cvss": 4.8, "tipo": "Stored XSS",  "desc": "Stored XSS via order data in WooCommerce < 6.6.0"},
    ],
    "yoast-seo": [
        {"ver_max": "20.0",   "cve": "CVE-2023-4776",  "cvss": 6.4, "tipo": "Stored XSS", "desc": "Stored XSS via SEO meta description in Yoast SEO < 20.0"},
    ],
    "redirection": [
        {"ver_max": "5.3.9",  "cve": "CVE-2020-35134", "cvss": 8.8, "tipo": "SQLi",       "desc": "SQL injection in Redirection plugin < 5.3.9"},
    ],
    "ninja-forms": [
        {"ver_max": "3.6.10", "cve": "CVE-2022-34265", "cvss": 9.8, "tipo": "RCE",        "desc": "PHP object injection leading to RCE in Ninja Forms < 3.6.10"},
    ],
    "wpforms": [
        {"ver_max": "1.7.9",  "cve": "CVE-2022-4328",  "cvss": 6.4, "tipo": "Stored XSS", "desc": "Stored XSS in WPForms < 1.7.9"},
    ],
    "all-in-one-seo-pack": [
        {"ver_max": "4.2.9",  "cve": "CVE-2022-0421",  "cvss": 8.8, "tipo": "Privesc",    "desc": "Privilege escalation via REST API in All-in-One SEO < 4.2.9"},
    ],
    "jetpack": [
        {"ver_max": "12.1",   "cve": "CVE-2023-2650",  "cvss": 6.5, "tipo": "SSRF",       "desc": "SSRF via social media sharing in Jetpack < 12.1"},
    ],
}

_WP_PLUGIN_CVES_GENERIC = {
    "file-manager":  {"cve": "CVE-2020-25213", "cvss": 10.0, "tipo": "Unauthenticated RCE", "desc": "File Manager < 6.9 allows unauthenticated arbitrary file upload"},
    "duplicator":    {"cve": "CVE-2020-11738", "cvss": 7.5,  "tipo": "Path Traversal",      "desc": "Duplicator < 1.3.28 arbitrary file read via path traversal"},
    "wp-super-cache":{"cve": "CVE-2021-24209", "cvss": 7.2,  "tipo": "RCE",                 "desc": "WP Super Cache < 1.7.2 RCE via authenticated cache key manipulation"},
}


def recon_cms_vulns(url, http_data=None, timeout=8, proxy=None, stealth=False, verbose=False):
    """Detecta vulnerabilidades em CMS (WordPress, Drupal, Joomla)."""
    resultado = {
        "url": url, "cms": None, "versao": None,
        "achados": [], "plugins_vulneraveis": [], "paths_expostos": []
    }
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")
    techs = (http_data or {}).get("tecnologias", []) if http_data else []
    is_wp     = any("WordPress" in str(t) for t in techs)
    is_drupal = any("Drupal"    in str(t) for t in techs)
    is_joomla = any("Joomla"    in str(t) for t in techs)
    if not (is_wp or is_drupal or is_joomla):
        try:
            _, body, _ = _http_get_simple(base, timeout=timeout, proxy=proxy)
            bl = (body or b"").lower()
            if b"wp-content" in bl or b"wp-includes" in bl:
                is_wp = True
            elif b"drupal" in bl or b"/sites/default/files" in bl:
                is_drupal = True
            elif b"joomla" in bl or b"/templates/system" in bl:
                is_joomla = True
        except Exception:
            pass
    if is_wp:
        resultado["cms"] = "WordPress"
        _log("CMS: WordPress detectado - iniciando auditoria de vulnerabilidades", "ALERTA")
        try:
            _, body, _ = _http_get_simple(base, timeout=timeout, proxy=proxy)
            if body:
                m = re.search(rb'<meta name="generator" content="WordPress ([0-9.]+)"', body, re.IGNORECASE)
                if m:
                    resultado["versao"] = m.group(1).decode()
        except Exception:
            pass
        try:
            xmlrpc_url = base + "/xmlrpc.php"
            st, body, _ = _http_get_simple(xmlrpc_url, timeout=timeout, proxy=proxy)
            if st == 200 and body and (b"xml" in body.lower() or b"xmlrpc" in body.lower()):
                resultado["achados"].append({
                    "titulo": "xmlrpc.php exposto",
                    "severity": "alta", "cwe": "CWE-285",
                    "descricao": "xmlrpc.php acessivel - vetor de DDoS amplification (system.multicall) e brute-force de credenciais",
                    "url": xmlrpc_url,
                    "remediacao": "Desabilitar xmlrpc.php via .htaccess: <files xmlrpc.php><order deny,allow><deny from all></files>"
                })
                resultado["paths_expostos"].append(xmlrpc_url)
                _log(f"xmlrpc.php exposto em {xmlrpc_url}", "CRITICO")
        except Exception:
            pass
        try:
            users_url = base + "/wp-json/wp/v2/users"
            st, body, _ = _http_get_simple(users_url, timeout=timeout, proxy=proxy)
            if st == 200 and body:
                users = json.loads(body)
                if isinstance(users, list) and users:
                    usernames = [u.get("slug", u.get("name", "")) for u in users[:5]]
                    resultado["achados"].append({
                        "titulo": "WordPress User Enumeration via REST API",
                        "severity": "media", "cwe": "CWE-200",
                        "descricao": f"wp-json/wp/v2/users expoe usuarios: {', '.join(usernames)}",
                        "url": users_url,
                        "remediacao": "Ocultar REST API de usuarios nao autenticados com plugin ou filtro"
                    })
                    resultado["paths_expostos"].append(users_url)
                    _log(f"User enum: {', '.join(usernames)}", "ALERTA")
        except Exception:
            pass
        for p in ["/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old", "/wp-config.bak"]:
            try:
                st, body, _ = _http_get_simple(base + p, timeout=timeout, proxy=proxy)
                if st == 200 and body and (b"DB_PASSWORD" in body or b"DB_HOST" in body):
                    resultado["achados"].append({
                        "titulo": f"wp-config.php backup exposto: {p}",
                        "severity": "critica", "cwe": "CWE-538",
                        "descricao": f"Backup do wp-config.php em {p} - contem credenciais do banco",
                        "url": base + p,
                        "remediacao": "Remover todos os backups de wp-config.php imediatamente"
                    })
                    resultado["paths_expostos"].append(base + p)
                    _log(f"wp-config.php BACKUP EXPOSTO: {p}", "CRITICO")
                    break
            except Exception:
                pass
        plugins_detectados = (http_data or {}).get("plugins", []) if http_data else []
        for plugin_info in plugins_detectados:
            nome = plugin_info.get("nome", "") if isinstance(plugin_info, dict) else str(plugin_info)
            versao_plugin = plugin_info.get("versao", "") if isinstance(plugin_info, dict) else ""
            nome_low = nome.lower().replace(" ", "-").replace("_", "-")
            if nome_low in _WP_PLUGIN_CVES:
                for cve_info in _WP_PLUGIN_CVES[nome_low]:
                    affected = True
                    if versao_plugin:
                        try:
                            vp = tuple(int(x) for x in versao_plugin.split(".")[:3])
                            vm = tuple(int(x) for x in cve_info["ver_max"].split(".")[:3])
                            affected = vp <= vm
                        except Exception:
                            pass
                    if affected:
                        sev = "critica" if cve_info["cvss"] >= 9 else "alta" if cve_info["cvss"] >= 7 else "media"
                        resultado["plugins_vulneraveis"].append({
                            "plugin": nome, "versao": versao_plugin or "desconhecida",
                            "cve": cve_info["cve"], "cvss": cve_info["cvss"],
                            "tipo": cve_info["tipo"], "descricao": cve_info["desc"],
                        })
                        resultado["achados"].append({
                            "titulo": f"{cve_info['cve']}: {nome} - {cve_info['tipo']}",
                            "severity": sev, "cve": cve_info["cve"], "cvss": cve_info["cvss"],
                            "cwe": "CWE-78" if "RCE" in cve_info["tipo"] else "CWE-79" if "XSS" in cve_info["tipo"] else "CWE-89",
                            "descricao": cve_info["desc"],
                            "remediacao": f"Atualizar {nome} para versao posterior a {cve_info['ver_max']}"
                        })
                        _log(f"Plugin CVE: {nome} -> {cve_info['cve']} CVSS {cve_info['cvss']}", "CRITICO" if cve_info["cvss"] >= 9 else "ALERTA")
        for plugin_key, cve_info in _WP_PLUGIN_CVES_GENERIC.items():
            try:
                st, _, _ = _http_get_simple(base + f"/wp-content/plugins/{plugin_key}/", timeout=5, proxy=proxy)
                if st in (200, 403):
                    resultado["plugins_vulneraveis"].append({
                        "plugin": plugin_key, "versao": "detectado",
                        "cve": cve_info["cve"], "cvss": cve_info["cvss"],
                        "tipo": cve_info["tipo"], "descricao": cve_info["desc"],
                    })
                    _log(f"Plugin alto risco: {plugin_key} -> {cve_info['cve']}", "ALERTA")
            except Exception:
                pass
    elif is_drupal:
        resultado["cms"] = "Drupal"
        _log("CMS: Drupal detectado - iniciando auditoria", "ALERTA")
        for path in ["/CHANGELOG.txt", "/core/CHANGELOG.txt"]:
            try:
                st, body, _ = _http_get_simple(base + path, timeout=timeout, proxy=proxy)
                if st == 200 and body and b"Drupal" in body:
                    m = re.search(rb"Drupal ([0-9.]+),", body)
                    if m:
                        resultado["versao"] = m.group(1).decode()
                    resultado["achados"].append({
                        "titulo": f"CHANGELOG.txt Drupal exposto - v{resultado.get('versao','?')}",
                        "severity": "media", "cwe": "CWE-200",
                        "descricao": "CHANGELOG.txt revela versao exata do Drupal",
                        "url": base + path,
                        "remediacao": "Bloquear CHANGELOG.txt via .htaccess"
                    })
                    resultado["paths_expostos"].append(base + path)
                    _log(f"Drupal CHANGELOG.txt exposto v{resultado.get('versao','?')}", "ALERTA")
                    break
            except Exception:
                pass
    elif is_joomla:
        resultado["cms"] = "Joomla"
        _log("CMS: Joomla detectado - iniciando auditoria", "ALERTA")
        for path in ["/README.txt", "/administrator/manifests/files/joomla.xml"]:
            try:
                st, body, _ = _http_get_simple(base + path, timeout=timeout, proxy=proxy)
                if st == 200 and body:
                    m = re.search(rb"<version>([0-9.]+)</version>", body)
                    if m:
                        resultado["versao"] = m.group(1).decode()
                    if path == "/README.txt":
                        resultado["achados"].append({
                            "titulo": "README.txt Joomla exposto",
                            "severity": "baixa", "cwe": "CWE-200",
                            "descricao": "README.txt revela versao do Joomla",
                            "url": base + path, "remediacao": "Bloquear /README.txt via .htaccess"
                        })
            except Exception:
                pass
        try:
            st, _, _ = _http_get_simple(base + "/administrator", timeout=timeout, proxy=proxy)
            if st in (200, 302):
                resultado["paths_expostos"].append(base + "/administrator")
                resultado["achados"].append({
                    "titulo": "/administrator Joomla exposto",
                    "severity": "baixa", "cwe": "CWE-307",
                    "descricao": "Painel admin Joomla acessivel publicamente",
                    "url": base + "/administrator", "remediacao": "Restringir por IP no .htaccess"
                })
        except Exception:
            pass
    if not (is_wp or is_drupal or is_joomla):
        _log("Nenhum CMS comum detectado", "INFO")
    total_achados = len(resultado["achados"]) + len(resultado["plugins_vulneraveis"])
    if total_achados > 0:
        _log(f"CMS Vulns: {total_achados} achado(s)", "ALERTA")
    return resultado


# ==============================================================================
# MODULO: SERVICE CVE CORRELATION
# ==============================================================================

_SERVICE_CVES = {
    6379:  {"nome": "Redis",                   "cve": "CVE-2022-0543",   "cvss": 10.0, "severity": "critica", "tipo": "Unauthenticated RCE",              "descricao": "Redis sem autenticacao exposto publicamente permite RCE via Lua sandbox escape ou SLAVEOF command.",       "remediacao": "Configurar requirepass no redis.conf, vincular a 127.0.0.1"},
    27017: {"nome": "MongoDB",                 "cve": "CVE-2019-2386",   "cvss": 7.1,  "severity": "alta",    "tipo": "Unauthenticated Data Access",      "descricao": "MongoDB sem autenticacao permite leitura/escrita irrestrita em todos os bancos de dados",                "remediacao": "Habilitar security.authorization: enabled no mongod.conf"},
    9200:  {"nome": "Elasticsearch",           "cve": "CVE-2015-1427",   "cvss": 10.0, "severity": "critica", "tipo": "Unauthenticated Data + RCE",       "descricao": "Elasticsearch sem auth expoe todos os indices. Versoes antigas permitem RCE via Groovy scripting.",     "remediacao": "Habilitar xpack.security.enabled: true no elasticsearch.yml"},
    9300:  {"nome": "Elasticsearch Transport", "cve": "CVE-2015-1427",   "cvss": 10.0, "severity": "critica", "tipo": "Cluster Transport Exposed",        "descricao": "Porta de transporte Elasticsearch exposta permite ingressar no cluster sem autenticacao",              "remediacao": "Bloquear 9300 no firewall"},
    2375:  {"nome": "Docker Daemon (HTTP)",    "cve": "CVE-2019-5736",   "cvss": 8.6,  "severity": "critica", "tipo": "Unauthenticated RCE via Docker",   "descricao": "Docker daemon sem TLS/auth permite criar containers privilegiados e obter RCE root.",                 "remediacao": "Nunca expor porta 2375. Usar socket Unix local"},
    2376:  {"nome": "Docker Daemon (TLS)",     "cve": "CVE-2019-5736",   "cvss": 7.0,  "severity": "alta",    "tipo": "Docker API Exposed",               "descricao": "Docker daemon TLS exposto - verificar autenticacao de cliente",                                         "remediacao": "Verificar --tlsverify e certificados de cliente"},
    10250: {"nome": "Kubernetes Kubelet",      "cve": "CVE-2018-1002105","cvss": 9.8,  "severity": "critica", "tipo": "Unauthenticated Kubelet RCE",      "descricao": "Kubelet API sem auth permite exec em containers, ler secrets do cluster",                             "remediacao": "Configurar --authentication-token-webhook=true no kubelet"},
    10255: {"nome": "K8s Kubelet Read-Only",   "cve": "CVE-2018-1002105","cvss": 7.5,  "severity": "alta",    "tipo": "Kubelet Read-Only API",            "descricao": "Kubelet porta read-only exposta revela pods, containers e recursos",                                   "remediacao": "Desabilitar com --read-only-port=0"},
    5984:  {"nome": "CouchDB",                 "cve": "CVE-2017-12636",  "cvss": 9.8,  "severity": "critica", "tipo": "Unauthenticated RCE",              "descricao": "CouchDB sem auth permite RCE via /api/_config endpoint",                                              "remediacao": "Configurar admin:password no CouchDB"},
    11211: {"nome": "Memcached",               "cve": "CVE-2018-1000115","cvss": 7.5,  "severity": "alta",    "tipo": "UDP Amplification DDoS",           "descricao": "Memcached sem auth expoe dados e permite DDoS amplification (fator 50.000x) via UDP",                 "remediacao": "Bloquear 11211, vincular a 127.0.0.1, desabilitar UDP: -U 0"},
    9092:  {"nome": "Apache Kafka",            "cve": "CVE-2023-25194",  "cvss": 8.8,  "severity": "alta",    "tipo": "SSRF + Data Access",               "descricao": "Kafka sem auth exposto permite ler/produzir mensagens em todos os topicos",                           "remediacao": "Configurar SASL/SSL no Kafka, usar ACLs"},
    5900:  {"nome": "VNC",                     "cve": "CVE-2019-15681",  "cvss": 7.5,  "severity": "alta",    "tipo": "Remote Desktop Exposed",           "descricao": "VNC exposto publicamente - brute-force facil ou exploitavel sem senha",                              "remediacao": "Desabilitar VNC publico, usar VPN ou SSH tunneling"},
    3306:  {"nome": "MySQL",                   "cve": "CVE-2022-21425",  "cvss": 5.5,  "severity": "media",   "tipo": "Database Exposed",                 "descricao": "MySQL exposto publicamente - vulneravel a brute-force",                                               "remediacao": "Bloquear 3306 no firewall, usar bind-address=127.0.0.1"},
    5432:  {"nome": "PostgreSQL",              "cve": "CVE-2023-2454",   "cvss": 7.2,  "severity": "alta",    "tipo": "Database Exposed",                 "descricao": "PostgreSQL exposto. CVE-2023-2454: RCE via CREATE SCHEMA",                                           "remediacao": "Usar pg_hba.conf para restringir acesso"},
    1433:  {"nome": "MSSQL",                   "cve": "CVE-2022-24734",  "cvss": 7.5,  "severity": "alta",    "tipo": "Database Exposed",                 "descricao": "Microsoft SQL Server exposto publicamente",                                                           "remediacao": "Bloquear 1433 no firewall, desabilitar conta sa"},
    6443:  {"nome": "Kubernetes API Server",   "cve": "CVE-2018-1002105","cvss": 9.8,  "severity": "critica", "tipo": "K8s API Exposed",                  "descricao": "API Server K8s exposto - sem auth permite controle total do cluster",                                 "remediacao": "Restringir por IP, configurar RBAC"},
    8161:  {"nome": "ActiveMQ Admin",          "cve": "CVE-2023-46604",  "cvss": 10.0, "severity": "critica", "tipo": "RCE via OpenWire Protocol",        "descricao": "Apache ActiveMQ CVE-2023-46604: RCE critico via ClassPathXmlApplicationContext",                     "remediacao": "Atualizar ActiveMQ >= 5.15.16, 5.16.7, 5.17.6 ou 5.18.3"},
    61616: {"nome": "ActiveMQ OpenWire",       "cve": "CVE-2023-46604",  "cvss": 10.0, "severity": "critica", "tipo": "RCE via OpenWire Protocol",        "descricao": "Apache ActiveMQ CVE-2023-46604: RCE via ExceptionResponse. CVSS 10.0.",                           "remediacao": "Atualizar ActiveMQ imediatamente"},
    7001:  {"nome": "Oracle WebLogic",         "cve": "CVE-2023-21839",  "cvss": 7.5,  "severity": "alta",    "tipo": "JNDI Injection RCE",               "descricao": "WebLogic CVE-2023-21839: JNDI injection via T3/IIOP protocol",                                      "remediacao": "Aplicar Oracle Critical Patch Update"},
    15672: {"nome": "RabbitMQ Management",     "cve": "CVE-2023-46118",  "cvss": 7.7,  "severity": "alta",    "tipo": "Admin Console Exposed",            "descricao": "RabbitMQ Management UI exposta. Credenciais padrao: guest/guest",                                   "remediacao": "Mudar credenciais padrao, bloquear 15672 no firewall"},
    8500:  {"nome": "Consul HTTP",             "cve": "CVE-2021-37219",  "cvss": 8.8,  "severity": "alta",    "tipo": "RCE via Service Registration",     "descricao": "Consul sem ACL permite registro de servicos maliciosos com execucao de comandos",                    "remediacao": "Habilitar ACLs no Consul, bloquear 8500 externamente"},
    9090:  {"nome": "Prometheus",              "cve": "CVE-2019-3826",   "cvss": 6.1,  "severity": "media",   "tipo": "Metrics Info Disclosure",          "descricao": "Prometheus exposto sem auth revela metricas internas da infraestrutura",                            "remediacao": "Usar reverse proxy com autenticacao basica"},
    8983:  {"nome": "Apache Solr",             "cve": "CVE-2019-17558",  "cvss": 8.1,  "severity": "alta",    "tipo": "RCE via Velocity Template",        "descricao": "Solr CVE-2019-17558: RCE via VelocityResponseWriter template injection",                          "remediacao": "Desabilitar VelocityResponseWriter, habilitar autenticacao no Solr"},
    3000:  {"nome": "Grafana",                 "cve": "CVE-2021-43798",  "cvss": 7.5,  "severity": "alta",    "tipo": "Path Traversal - Credential Leak", "descricao": "Grafana CVE-2021-43798: path traversal permite ler grafana.db com credenciais",                     "remediacao": "Atualizar Grafana >= 8.3.1, trocar credenciais padrao"},
    23:    {"nome": "Telnet",                  "cve": "CVE-1999-0617",   "cvss": 9.8,  "severity": "critica", "tipo": "Cleartext Protocol",               "descricao": "Telnet transmite credenciais em texto claro. Protocolo obsoleto desde 1995.",                        "remediacao": "Desabilitar Telnet imediatamente, usar SSH"},
    21:    {"nome": "FTP",                     "cve": "CVE-2010-4221",   "cvss": 7.5,  "severity": "alta",    "tipo": "Cleartext Protocol",               "descricao": "FTP transmite credenciais em texto claro. Verificar acesso anonimo.",                               "remediacao": "Substituir por SFTP ou FTPS, desabilitar FTP anonimo"},
}


def recon_services_cve(portas_data, verbose=False):
    """Correlaciona portas abertas com CVEs e vulnerabilidades conhecidas."""
    resultado = {"achados": [], "servicos_criticos": [], "total": 0}
    abertas = (portas_data or {}).get("abertas", [])
    if not abertas:
        _log("Nenhuma porta aberta para correlacao de CVEs", "INFO")
        return resultado
    _log(f"Correlacionando {len(abertas)} porta(s) com CVEs conhecidos...", "INFO")
    for entry in abertas:
        porta = entry.get("porta", 0)
        if porta in _SERVICE_CVES:
            info = _SERVICE_CVES[porta]
            resultado["achados"].append({
                "porta": porta,
                "servico": info["nome"],
                "cve": info["cve"],
                "cvss": info["cvss"],
                "severity": info["severity"],
                "tipo": info["tipo"],
                "titulo": f"{info['nome']} (:{porta}) - {info['tipo']}",
                "descricao": info["descricao"],
                "remediacao": info["remediacao"],
                "banner": entry.get("banner", ""),
            })
            if info["severity"] in ("critica", "alta"):
                resultado["servicos_criticos"].append(f"{info['nome']}:{porta}")
            nivel = "CRITICO" if info["severity"] == "critica" else "ALERTA" if info["severity"] == "alta" else "INFO"
            _log(f"CVE SERVICO: {info['nome']} :{porta} -> {info['cve']} (CVSS {info['cvss']})", nivel)
    resultado["total"] = len(resultado["achados"])
    if resultado["achados"]:
        _log(f"CVE correlation: {resultado['total']} servico(s) com CVEs conhecidos", "ALERTA")
    else:
        _log("Nenhuma correlacao CVE encontrada para portas abertas", "INFO")
    return resultado


# ==============================================================================
# MODULO: SSL DEEP AUDIT
# ==============================================================================

def recon_ssl_deep(dominio, porta=443, timeout=8, verbose=False):
    """Auditoria SSL/TLS profunda: protocolos inseguros, ciphers fracos, certificado."""
    resultado = {
        "dominio": dominio, "porta": porta,
        "achados": [], "protocolos_suportados": [],
        "protocolos_inseguros": [], "ciphers_inseguros": [], "certificado": {},
    }
    TLSVersion = getattr(ssl_lib, "TLSVersion", None)
    proto_tests = []
    if TLSVersion:
        try:
            proto_tests = [
                ("TLSv1.0", TLSVersion.TLSv1,   TLSVersion.TLSv1),
                ("TLSv1.1", TLSVersion.TLSv1_1, TLSVersion.TLSv1_1),
                ("TLSv1.2", TLSVersion.TLSv1_2, TLSVersion.TLSv1_2),
                ("TLSv1.3", TLSVersion.TLSv1_3, TLSVersion.TLSv1_3),
            ]
        except AttributeError:
            pass
    for proto_name, min_ver, max_ver in proto_tests:
        try:
            ctx = ssl_lib.SSLContext(ssl_lib.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl_lib.CERT_NONE
            ctx.minimum_version = min_ver
            ctx.maximum_version = max_ver
            with socket.create_connection((dominio, porta), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=dominio) as ssock:
                    resultado["protocolos_suportados"].append(proto_name)
                    if proto_name in ("TLSv1.0", "TLSv1.1"):
                        resultado["protocolos_inseguros"].append(proto_name)
                        cve = "CVE-2011-3389" if proto_name == "TLSv1.0" else "CVE-2013-0169"
                        resultado["achados"].append({
                            "titulo": f"Protocolo inseguro suportado: {proto_name}",
                            "severity": "media", "cve": cve, "cwe": "CWE-326",
                            "descricao": f"{proto_name} suportado - vulneravel a BEAST/POODLE, desabilitado por PCI DSS 3.2",
                            "remediacao": f"Desabilitar {proto_name} no servidor web. Aceitar apenas TLS 1.2 e 1.3.",
                        })
                        _log(f"SSL INSEGURO: {proto_name} suportado ({cve})", "ALERTA")
        except (ssl_lib.SSLError, OSError, ConnectionRefusedError, AttributeError):
            pass
    _WEAK_CIPHERS = {
        "RC4":    ("CVE-2013-2566", "RC4 proibido (RFC 7465) - texto cifrado previsivel"),
        "3DES":   ("CVE-2016-2183", "Triple-DES SWEET32 (CVE-2016-2183) - colisao de bloco"),
        "DES":    ("CVE-2016-2183", "DES completamente inseguro - 56 bits"),
        "EXPORT": ("CVE-2015-4000", "Export cipher LOGJAM (CVE-2015-4000) - DHE 512 bits"),
        "NULL":   ("CWE-326",       "Cipher suite NULL - sem criptografia"),
        "aNULL":  ("CWE-326",       "Cipher sem autenticacao - MITM trivial"),
        "MD5":    ("CWE-327",       "HMAC-MD5 em cipher suite - hash fraco"),
    }
    try:
        ctx = ssl_lib.SSLContext(ssl_lib.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl_lib.CERT_NONE
        ctx.set_ciphers("ALL:COMPLEMENTOFALL:eNULL:aNULL")
        with socket.create_connection((dominio, porta), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=dominio) as ssock:
                cipher = ssock.cipher()
                if cipher:
                    for weak_key, (cve_ref, desc) in _WEAK_CIPHERS.items():
                        if weak_key in cipher[0].upper():
                            resultado["ciphers_inseguros"].append(cipher[0])
                            resultado["achados"].append({
                                "titulo": f"Cipher inseguro negociado: {cipher[0]}",
                                "severity": "alta", "cve": cve_ref, "cwe": "CWE-326",
                                "descricao": desc,
                                "remediacao": "Configurar servidor para negar cipher suites fracas. Usar apenas AES-GCM/ChaCha20.",
                            })
                            _log(f"CIPHER FRACO: {cipher[0]} ({cve_ref})", "ALERTA")
    except Exception:
        pass
    try:
        ctx = ssl_lib.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl_lib.CERT_NONE
        with socket.create_connection((dominio, porta), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        from datetime import datetime as _dt
                        try:
                            exp = _dt.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            dias = (exp - _dt.now()).days
                            resultado["certificado"]["dias_restantes"] = dias
                            resultado["certificado"]["expira"] = not_after
                            if dias < 0:
                                resultado["achados"].append({
                                    "titulo": "Certificado SSL EXPIRADO",
                                    "severity": "critica", "cwe": "CWE-298",
                                    "descricao": f"Certificado expirado ha {abs(dias)} dias",
                                    "remediacao": "Renovar o certificado imediatamente via Let's Encrypt"
                                })
                                _log(f"CERTIFICADO EXPIRADO ha {abs(dias)} dias!", "CRITICO")
                            elif dias < 14:
                                resultado["achados"].append({
                                    "titulo": f"Certificado expira em {dias} dias",
                                    "severity": "alta", "cwe": "CWE-298",
                                    "descricao": f"Certificado expira em {dias} dias. Risco de downtime.",
                                    "remediacao": "Renovar certificado urgentemente"
                                })
                                _log(f"CERTIFICADO expira em {dias} dias!", "ALERTA")
                        except Exception:
                            pass
                    issuer  = dict(x[0] for x in cert.get("issuer",  []))
                    subject = dict(x[0] for x in cert.get("subject", []))
                    if issuer == subject:
                        resultado["achados"].append({
                            "titulo": "Certificado auto-assinado (self-signed)",
                            "severity": "alta", "cwe": "CWE-295",
                            "descricao": "Certificado nao emitido por CA confiavel",
                            "remediacao": "Usar certificado de CA reconhecida (Let's Encrypt, Sectigo)"
                        })
                        _log("Certificado auto-assinado detectado!", "ALERTA")
                cipher = ssock.cipher()
                if cipher:
                    resultado["certificado"]["cipher"]    = cipher[0]
                    resultado["certificado"]["protocolo"] = cipher[1] or ssock.version()
    except Exception as e:
        if verbose:
            _log(f"SSL deep check erro: {e}", "ERRO")
    total = len(resultado["achados"])
    if total > 0:
        _log(f"SSL Deep: {total} problema(s) encontrado(s)", "ALERTA")
    else:
        _log("SSL Deep: nenhum problema critico encontrado", "OK")
    return resultado


# ==============================================================================
# MODULO: API DISCOVERY
# ==============================================================================

_API_PATHS = [
    "/swagger.json", "/swagger.yaml", "/swagger.yml",
    "/openapi.json", "/openapi.yaml", "/openapi.yml",
    "/api-docs", "/api-docs.json", "/api-docs/swagger.json",
    "/api/swagger.json", "/api/swagger", "/api/swagger-ui.html",
    "/api/v1", "/api/v2", "/api/v3", "/api/v1.0", "/api/v2.0",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/swagger-ui.html", "/swagger-ui", "/swagger-ui/index.html",
    "/swagger-resources", "/docs", "/docs/api", "/docs/swagger",
    "/graphql", "/graphiql", "/api/graphql",
    "/redoc", "/redoc.html", "/.well-known/openapi",
    "/api", "/api/", "/api/health", "/api/status", "/api/ping",
    "/api/v1/users", "/api/v1/admin", "/api/v1/config",
    "/rest", "/rest/api/2/serverInfo", "/api/admin", "/apidoc", "/apidocs",
]

_API_KEY_PATTERNS = [
    (r"AIza[0-9A-Za-z\-_]{35}",                                           "Google API Key"),
    (r"AKIA[0-9A-Z]{16}",                                                 "AWS Access Key"),
    (r"sk_live_[0-9a-zA-Z]{24,}",                                         "Stripe Secret Key"),
    (r"sk_test_[0-9a-zA-Z]{24,}",                                         "Stripe Test Key"),
    (r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",                        "SendGrid API Key"),
    (r"ghp_[a-zA-Z0-9]{36}",                                              "GitHub Personal Access Token"),
    (r"gho_[a-zA-Z0-9]{36}",                                              "GitHub OAuth Token"),
    (r"xox[baprs]-[0-9a-zA-Z\-]{10,}",                                    "Slack Token"),
    (r"eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}",  "JWT Token"),
]


def recon_api(url, stealth=False, proxy=None, timeout=8, verbose=False):
    """Descobre endpoints de API (Swagger/OpenAPI/REST) e extrai API keys expostas."""
    resultado = {
        "url": url, "endpoints": [], "specs_encontradas": [],
        "api_keys_expostas": [], "versoes": []
    }
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")
    _log(f"Testando {len(_API_PATHS)} caminhos de API...", "INFO")
    for path in _API_PATHS:
        try:
            status, body, hdrs = _http_get_simple(base + path, timeout=timeout, proxy=proxy)
            if status not in (200, 401, 403):
                continue
            body_low = (body or b"").lower()
            hdrs_ct  = (hdrs or {}).get("content-type", "") if isinstance(hdrs, dict) else ""
            is_spec  = (b"swagger" in body_low or b"openapi" in body_low or
                        (b'"paths"' in (body or b"") and b'"info"' in (body or b"")))
            if is_spec and status == 200:
                spec_info = {"path": path, "status": status, "tipo": "OpenAPI/Swagger"}
                try:
                    spec = json.loads(body or b"")
                    info = spec.get("info", {})
                    spec_info["titulo"]        = info.get("title", "")
                    spec_info["versao_api"]    = info.get("version", "")
                    spec_info["endpoints_count"] = len(spec.get("paths", {}))
                    if spec_info["versao_api"]:
                        resultado["versoes"].append(spec_info["versao_api"])
                    _log(f"OpenAPI EXPOSTA: {path} - {spec_info['endpoints_count']} endpoints", "CRITICO")
                    resultado["specs_encontradas"].append(spec_info)
                except Exception:
                    pass
                resultado["endpoints"].append({"path": path, "status": status, "tipo": "Swagger/OpenAPI Spec"})
            elif (b"swagger-ui" in body_low or b"swagger ui" in body_low) and status == 200:
                resultado["endpoints"].append({"path": path, "status": status, "tipo": "Swagger UI"})
                _log(f"Swagger UI: {path} [{status}]", "ALERTA")
            elif status == 200 and any(p in path for p in ["/health", "/status", "/ping", "/api/"]):
                ct = hdrs_ct.lower() if hdrs_ct else ""
                if "json" in ct or body_low.startswith(b"{") or body_low.startswith(b"["):
                    resultado["endpoints"].append({"path": path, "status": status, "tipo": "API Endpoint"})
            elif status in (401, 403) and ("swagger" in path.lower() or "api" in path.lower()):
                resultado["endpoints"].append({"path": path, "status": status, "tipo": "API Protegido"})
        except Exception:
            pass
    try:
        _, html, _ = _http_get_simple(base, timeout=timeout, proxy=proxy)
        if html:
            js_refs = re.findall(rb'src=["\']([^"\']+\.js[^"\']{0,60})["\']', html, re.IGNORECASE)
            for js_ref in js_refs[:15]:
                js_url_b = js_ref.strip()
                if js_url_b.startswith(b"http"):
                    js_full = js_url_b.decode(errors="replace")
                elif js_url_b.startswith(b"//"):
                    js_full = "https:" + js_url_b.decode(errors="replace")
                elif js_url_b.startswith(b"/"):
                    js_full = base + js_url_b.decode(errors="replace")
                else:
                    js_full = url.rstrip("/") + "/" + js_url_b.decode(errors="replace")
                try:
                    js_st, js_body, _ = _http_get_simple(js_full, timeout=timeout, proxy=proxy)
                    if js_st == 200 and js_body:
                        js_text = js_body[:300000].decode(errors="replace")
                        for pattern, key_tipo in _API_KEY_PATTERNS:
                            m = re.search(pattern, js_text)
                            if m:
                                val = m.group(0)
                                resultado["api_keys_expostas"].append({
                                    "tipo": key_tipo,
                                    "valor":   val[:40] + "..." if len(val) > 40 else val,
                                    "arquivo": js_full.split("/")[-1][:60],
                                })
                                _log(f"API KEY EXPOSTA em JS: {key_tipo}", "CRITICO")
                except Exception:
                    pass
    except Exception:
        pass
    total = len(resultado["endpoints"]) + len(resultado["api_keys_expostas"])
    if total > 0:
        _log(f"API Discovery: {len(resultado['endpoints'])} endpoint(s), {len(resultado['api_keys_expostas'])} chave(s)", "ALERTA" if resultado["api_keys_expostas"] else "OK")
    else:
        _log("API Discovery: nenhum endpoint exposto encontrado", "INFO")
    return resultado


# ==============================================================================
# MODULO: WEB VULNERABILITY DETECTION
# ==============================================================================

_ADMIN_PATHS = [
    "/admin", "/admin/", "/admin/login", "/admin/index.php",
    "/administrator", "/wp-admin", "/dashboard", "/dashboard/login",
    "/panel", "/panel/login", "/manager", "/manager/html",
    "/phpmyadmin", "/phpmyadmin/", "/pma", "/cpanel", "/plesk",
    "/webmail", "/jenkins", "/jenkins/login", "/sonar",
    "/kibana", "/grafana", "/grafana/login", "/portainer",
    "/adminer.php", "/adminer", "/sql", "/sqlmanager",
    "/api/admin", "/backoffice", "/cms", "/cms/admin",
    "/control", "/controlpanel",
]

_DEBUG_PATHS = [
    "/__debug__", "/_profiler", "/phpinfo.php", "/phpinfo", "/info.php",
    "/test.php", "/debug",
    "/actuator", "/actuator/env", "/actuator/heapdump",
    "/actuator/loggers", "/actuator/metrics", "/actuator/trace",
    "/actuator/httptrace", "/actuator/configprops",
    "/.env", "/.env.local", "/.env.production", "/.env.dev",
    "/server-status", "/server-info", "/nginx_status", "/nginx-status",
    "/_ah/admin", "/rails/info/properties", "/__clockwork",
    "/telescope", "/telescope/api/requests",
    "/horizon", "/horizon/api/jobs-metrics",
    "/status", "/status.php", "/health", "/healthz", "/console", "/trace",
]


def recon_vuln_web(url, timeout=8, proxy=None, stealth=False, verbose=False):
    """Detecta vulnerabilidades web: HTTP methods, admin panels, debug endpoints, dir listing."""
    resultado = {
        "url": url, "achados": [], "admin_expostos": [],
        "debug_expostos": [], "methods_inseguros": [], "dir_listing": []
    }
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")
    ua = _get_ua(stealth)
    import urllib.error as _ue
    _DANGEROUS_METHODS = ["TRACE", "TRACK", "PUT", "DELETE", "CONNECT"]
    try:
        ctx = ssl_lib.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl_lib.CERT_NONE
        for method in _DANGEROUS_METHODS:
            try:
                req = urllib.request.Request(base, method=method)
                req.add_header("User-Agent", ua)
                opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
                try:
                    with opener.open(req, timeout=timeout) as r:
                        status = r.status
                except _ue.HTTPError as e:
                    status = e.code
                if status not in (405, 501, 400, 403):
                    resultado["methods_inseguros"].append(method)
                    sev = "alta" if method in ("PUT", "DELETE") else "media"
                    cve = "CVE-2004-2320" if method in ("TRACE", "TRACK") else "CWE-650"
                    resultado["achados"].append({
                        "titulo": f"HTTP Method {method} habilitado",
                        "severity": sev, "cve": cve, "cwe": "CWE-650",
                        "descricao": {
                            "TRACE": "HTTP TRACE habilitado - Cross-Site Tracing (XST), roubo de cookies HttpOnly",
                            "TRACK": "HTTP TRACK habilitado - Similar ao TRACE, permite XST",
                            "PUT":   "HTTP PUT habilitado - pode permitir upload de webshell",
                            "DELETE":"HTTP DELETE habilitado - pode permitir exclusao de arquivos",
                            "CONNECT":"HTTP CONNECT habilitado - pode ser usado para proxying",
                        }.get(method, f"HTTP {method} habilitado sem necessidade"),
                        "remediacao": f"Desabilitar metodo {method}. Apache: LimitExcept GET POST. Nginx: return 405;"
                    })
                    _log(f"HTTP METHOD INSEGURO: {method} habilitado", "ALERTA")
            except Exception:
                pass
    except Exception:
        pass
    _log(f"Testando {len(_ADMIN_PATHS)} caminhos de admin...", "INFO")
    for path in _ADMIN_PATHS:
        try:
            status, body, _ = _http_get_simple(base + path, timeout=timeout, proxy=proxy)
            if status in (200, 302, 301):
                body_low = (body or b"").lower()
                is_login = any(k in body_low for k in [b"login", b"password", b"username", b"admin", b"dashboard"])
                if is_login or status in (301, 302):
                    resultado["admin_expostos"].append({"path": path, "status": status})
                    resultado["achados"].append({
                        "titulo": f"Painel administrativo exposto: {path}",
                        "severity": "media", "cwe": "CWE-285",
                        "descricao": f"Painel de administracao acessivel em {base + path} (HTTP {status})",
                        "url": base + path,
                        "remediacao": "Restringir acesso por IP, implementar 2FA, usar URL customizada"
                    })
                    _log(f"ADMIN EXPOSTO: {path} [{status}]", "ALERTA")
        except Exception:
            pass
    _log(f"Testando {len(_DEBUG_PATHS)} endpoints de debug...", "INFO")
    for path in _DEBUG_PATHS:
        try:
            status, body, _ = _http_get_simple(base + path, timeout=timeout, proxy=proxy)
            if status == 200:
                sev = "critica"
                descricao = f"Endpoint de debug exposto: {path}"
                if path in ("/actuator/heapdump",):
                    descricao = "Spring Boot /actuator/heapdump - dump de heap JVM contem senhas e tokens"
                elif path in ("/actuator/env", "/actuator/configprops"):
                    descricao = "Spring Boot Actuator ENV - variaveis de ambiente com credentials visiveis"
                elif path.startswith("/actuator"):
                    descricao = f"Spring Boot Actuator {path} exposto sem autenticacao"; sev = "alta"
                elif "phpinfo" in path:
                    descricao = "phpinfo() exposto - revela versao PHP, extensoes, configuracoes e paths"; sev = "alta"
                elif path in ("/.env", "/.env.local", "/.env.production"):
                    if b"DB_PASSWORD" in (body or b"") or b"SECRET" in (body or b"") or b"API_KEY" in (body or b""):
                        descricao = f".env EXPOSTO com credenciais em {path}"
                    else:
                        descricao = f"Arquivo .env exposto em {path}"; sev = "alta"
                elif path in ("/server-status",):
                    descricao = "Apache server-status exposto - revela IPs e URLs internas"; sev = "media"
                elif "telescope" in path or "horizon" in path:
                    descricao = f"Laravel {path} exposto - SQL queries e dados internos visiveis"; sev = "alta"
                resultado["debug_expostos"].append({"path": path, "status": status})
                resultado["achados"].append({
                    "titulo": f"Debug endpoint exposto: {path}",
                    "severity": sev, "cwe": "CWE-200", "descricao": descricao,
                    "url": base + path,
                    "remediacao": "Desabilitar endpoints de debug em producao. Usar middleware de autenticacao."
                })
                _log(f"DEBUG EXPOSTO: {path} [{status}] - {sev.upper()}", "CRITICO" if sev == "critica" else "ALERTA")
        except Exception:
            pass
    _DIR_CHECK_PATHS = ["/images/", "/static/", "/assets/", "/uploads/", "/files/",
                        "/backup/", "/css/", "/js/", "/img/", "/media/", "/logs/"]
    for path in _DIR_CHECK_PATHS:
        try:
            status, body, _ = _http_get_simple(base + path, timeout=timeout, proxy=proxy)
            if status == 200 and body:
                body_low = body.lower()
                if any(sig in body_low for sig in [b"index of", b"directory listing", b"parent directory"]):
                    resultado["dir_listing"].append(path)
                    resultado["achados"].append({
                        "titulo": f"Directory listing habilitado: {path}",
                        "severity": "media", "cwe": "CWE-548",
                        "descricao": f"Listagem de diretorio habilitada em {base + path}",
                        "url": base + path,
                        "remediacao": "Desabilitar: Apache: Options -Indexes. Nginx: autoindex off;"
                    })
                    _log(f"DIRECTORY LISTING: {path}", "ALERTA")
        except Exception:
            pass
    total = len(resultado["achados"])
    if total > 0:
        _log(f"VulnWeb: {total} achado(s) encontrado(s)", "ALERTA")
    else:
        _log("VulnWeb: nenhuma vulnerabilidade web detectada", "OK")
    return resultado


# ==============================================================================
# MODULO: DNS DEEP SECURITY AUDIT
# ==============================================================================

def recon_dns_deep(dominio, timeout=8, verbose=False):
    """Auditoria de seguranca DNS: DNSSEC, wildcards, SPF flattening, DMARC policy, DANE, BIMI."""
    resultado = {
        "dominio": dominio, "achados": [],
        "dnssec": False, "wildcard_dns": False, "bimi": False, "dane": False,
        "spf_lookup_count": 0, "dmarc_policy": "", "dmarc_pct": 100, "dmarc_strict": False,
    }
    _log("Verificando DNSSEC, wildcards e seguranca DNS...", "INFO")

    def _doh_query(name, qtype):
        ctx = ssl_lib.create_default_context()
        req = urllib.request.Request(f"https://cloudflare-dns.com/dns-query?name={name}&type={qtype}")
        req.add_header("Accept", "application/dns-json")
        req.add_header("User-Agent", "ghost-recon/3.1.0")
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read())

    try:
        data = _doh_query(dominio, "DNSKEY")
        if any(a.get("type") == 48 for a in data.get("Answer", [])):
            resultado["dnssec"] = True
            _log("DNSSEC: habilitado (DNSKEY encontrado)", "OK")
        else:
            resultado["achados"].append({
                "titulo": "DNSSEC nao habilitado",
                "severity": "baixa", "cwe": "CWE-345",
                "descricao": "DNSSEC nao configurado - dominio vulneravel a DNS cache poisoning",
                "remediacao": "Habilitar DNSSEC no registrador do dominio e configurar DS records"
            })
            _log("DNSSEC: nao habilitado", "ALERTA")
    except Exception as e:
        if verbose:
            _log(f"DNSSEC check erro: {e}", "ERRO")

    try:
        random_sub = f"ghost-nonexistent-{random.randint(100000,999999)}.{dominio}"
        try:
            ip = socket.gethostbyname(random_sub)
            resultado["wildcard_dns"] = True
            resultado["achados"].append({
                "titulo": "Wildcard DNS configurado",
                "severity": "baixa", "cwe": "CWE-350",
                "descricao": f"DNS wildcard: *.{dominio} -> {ip}. Qualquer subdominio nao existente resolve.",
                "remediacao": "Avaliar necessidade de wildcard DNS. Se nao necessario, remover registro *.dominio."
            })
            _log(f"WILDCARD DNS: *.{dominio} -> {ip}", "ALERTA")
        except socket.gaierror:
            _log("Wildcard DNS: nao detectado", "OK")
    except Exception:
        pass

    try:
        data = _doh_query(dominio, "TXT")
        for ans in data.get("Answer", []):
            txt = ans.get("data", "")
            if "v=spf1" in txt.lower():
                includes  = len(re.findall(r"include:", txt, re.IGNORECASE))
                a_count   = len(re.findall(r"\ba\b",   txt, re.IGNORECASE))
                mx_count  = len(re.findall(r"\bmx\b",  txt, re.IGNORECASE))
                total_lkp = includes + a_count + mx_count
                resultado["spf_lookup_count"] = total_lkp
                if total_lkp > 10:
                    resultado["achados"].append({
                        "titulo": f"SPF excede limite de 10 lookups DNS ({total_lkp})",
                        "severity": "media", "cwe": "CWE-20",
                        "descricao": f"RFC 7208 limita SPF a 10 lookups. Atual: {total_lkp}. Emails podem ser rejeitados (PermError).",
                        "remediacao": "Usar SPF flattening para reduzir lookups, consolidar includes"
                    })
                    _log(f"SPF lookup count alto: {total_lkp} > 10", "ALERTA")
                if "+all" in txt.lower() and "~all" not in txt.lower() and "-all" not in txt.lower():
                    resultado["achados"].append({
                        "titulo": "SPF com +all (permitir todos os servidores)",
                        "severity": "alta", "cwe": "CWE-183",
                        "descricao": "SPF com +all neutraliza a verificacao - qualquer servidor pode enviar email",
                        "remediacao": "Mudar +all para ~all (softfail) ou -all (fail)"
                    })
                    _log("SPF com '+all' - policy completamente aberta!", "CRITICO")
                break
    except Exception as e:
        if verbose:
            _log(f"SPF check erro: {e}", "ERRO")

    try:
        data = _doh_query(f"_dmarc.{dominio}", "TXT")
        for ans in data.get("Answer", []):
            txt = ans.get("data", "")
            if "v=dmarc1" in txt.lower():
                m_p   = re.search(r"p=(\w+)", txt, re.IGNORECASE)
                m_pct = re.search(r"pct=(\d+)", txt, re.IGNORECASE)
                policy = m_p.group(1).lower() if m_p else "none"
                pct    = int(m_pct.group(1)) if m_pct else 100
                resultado["dmarc_policy"] = policy
                resultado["dmarc_pct"]    = pct
                if policy == "none":
                    resultado["achados"].append({
                        "titulo": "DMARC policy=none (somente monitoramento)",
                        "severity": "media", "cwe": "CWE-183",
                        "descricao": "DMARC p=none nao bloqueia emails falsificados - apenas monitora",
                        "remediacao": "Migrar para p=quarantine e depois p=reject"
                    })
                    _log("DMARC: policy=none - spoofing ainda possivel", "ALERTA")
                elif policy == "quarantine" and pct < 100:
                    resultado["achados"].append({
                        "titulo": f"DMARC policy=quarantine mas pct={pct}% (parcial)",
                        "severity": "baixa", "cwe": "CWE-183",
                        "descricao": f"DMARC quarantine aplicado a apenas {pct}% dos emails",
                        "remediacao": "Aumentar pct=100 gradualmente apos confirmar zero falsos positivos"
                    })
                elif policy in ("quarantine", "reject") and pct == 100:
                    resultado["dmarc_strict"] = True
                    _log(f"DMARC: p={policy} pct=100% - ideal", "OK")
                break
    except Exception as e:
        if verbose:
            _log(f"DMARC check erro: {e}", "ERRO")

    try:
        data = _doh_query(f"_443._tcp.{dominio}", "TLSA")
        if data.get("Answer"):
            resultado["dane"] = True
            _log("DANE/TLSA: configurado", "OK")
    except Exception:
        pass

    try:
        data = _doh_query(f"default._bimi.{dominio}", "TXT")
        for ans in data.get("Answer", []):
            if "v=bimi1" in ans.get("data", "").lower():
                resultado["bimi"] = True
                _log("BIMI: configurado", "OK")
                break
    except Exception:
        pass

    total = len(resultado["achados"])
    if total > 0:
        _log(f"DNS Deep: {total} problema(s) de seguranca DNS encontrado(s)", "ALERTA")
    else:
        _log("DNS Deep: configuracao DNS sem problemas criticos", "OK")
    return resultado


# ==============================================================================
# ORQUESTRADOR PRINCIPAL
# ==============================================================================

def escanear(dominio, args):
    """Executa os modulos selecionados e consolida resultados."""
    dominio_limpo = dominio.replace("https://", "").replace("http://", "").split("/")[0]
    url = f"https://{dominio_limpo}"

    resultados = {
        "alvo": dominio_limpo,
        "url": url,
        "timestamp": _utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "versao": VERSAO,
    }

    executar_tudo = args.completo

    # DNS
    if executar_tudo or args.dns:
        _secao("DNS RECON")
        resultados["dns"] = recon_dns(dominio_limpo, verbose=args.verbose)

    # WHOIS
    if executar_tudo or args.whois:
        _secao("WHOIS")
        resultados["whois"] = recon_whois(dominio_limpo, verbose=args.verbose)

    # SSL/TLS
    if executar_tudo or args.ssl:
        _secao("SSL/TLS")
        porta_ssl = 443
        r_ssl = recon_ssl(dominio_limpo, porta=porta_ssl, verbose=args.verbose)
        if r_ssl.get("erro") and not dominio_limpo.startswith("www."):
            _log("SSL falhou no dominio raiz, tentando www...", "INFO")
            r_ssl_www = recon_ssl(f"www.{dominio_limpo}", porta=porta_ssl, verbose=args.verbose)
            if not r_ssl_www.get("erro"):
                r_ssl = r_ssl_www
        resultados["ssl"] = r_ssl

    # HTTP Fingerprinting (inclui WAF, tech, headers se --completo)
    if executar_tudo or args.http or args.waf or args.tech or args.headers:
        _secao("HTTP FINGERPRINTING")
        r_http = recon_http(
            url,
            stealth=args.stealth,
            proxy=args.proxy,
            timeout=args.timeout,
            verbose=args.verbose,
        )
        if r_http.get("erro") and not dominio_limpo.startswith("www."):
            _log("HTTP falhou no dominio raiz, tentando www...", "INFO")
            r_http2 = recon_http(
                f"https://www.{dominio_limpo}",
                stealth=args.stealth,
                proxy=args.proxy,
                timeout=args.timeout,
                verbose=args.verbose,
            )
            if not r_http2.get("erro"):
                r_http = r_http2
        resultados["http"] = r_http

        if not (executar_tudo or args.waf):
            r_http.pop("waf", None)
        if not (executar_tudo or args.tech):
            r_http.pop("tecnologias", None)
        if not (executar_tudo or args.headers):
            r_http.pop("seguranca", None)

    # Port Scanner
    if executar_tudo or args.portas:
        _secao("PORT SCANNER")
        portas = PORTAS_COMUNS
        if hasattr(args, "portas_lista") and args.portas_lista:
            try:
                portas = [int(p.strip()) for p in args.portas_lista.split(",")]
            except ValueError:
                _log("Lista de portas invalida - usando padrao", "ALERTA")
        elif hasattr(args, "portas_top50") and args.portas_top50:
            portas = PORTAS_COMUNS[:50]
        resultados["portas"] = escanear_portas(
            dominio_limpo, portas=portas,
            timeout=args.timeout, threads=args.threads,
            verbose=args.verbose,
        )

    # Subdomain Enumeration
    if executar_tudo or args.subdomains:
        _secao("SUBDOMAIN ENUMERATION")
        wordlist = SUBDOMAINS_LISTA
        if hasattr(args, "wordlist") and args.wordlist:
            try:
                with open(args.wordlist, "r") as f:
                    wordlist = [l.strip() for l in f if l.strip()]
                _log(f"Wordlist: {len(wordlist)} entradas de {args.wordlist}", "INFO")
            except Exception as e:
                _log(f"Erro ao ler wordlist: {e} - usando lista interna", "ALERTA")
        resultados["subdomains"] = enumerar_subdomains(
            dominio_limpo, wordlist=wordlist,
            threads=args.threads, verbose=args.verbose,
        )

    # Robots / Security.txt / Sitemap
    if executar_tudo or getattr(args, "robots", False):
        _secao("ROBOTS / SECURITY.TXT / SITEMAP")
        resultados["robots"] = recon_robots(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # Email Security
    if executar_tudo or args.email:
        _secao("EMAIL SECURITY")
        resultados["email"] = verificar_email(dominio_limpo, verbose=args.verbose)

    # CT Logs
    if executar_tudo or args.ct:
        _secao("CERTIFICATE TRANSPARENCY LOGS")
        limite = getattr(args, "ct_limite", 100)
        resultados["ct_logs"] = buscar_ct_logs(dominio_limpo, limite=limite, verbose=args.verbose)

    # ASN / BGP
    if executar_tudo or getattr(args, "asn", False):
        _secao("ASN / BGP")
        resultados["asn"] = recon_asn(dominio_limpo, verbose=args.verbose)

    # Cloud Buckets
    if executar_tudo or getattr(args, "s3", False):
        _secao("CLOUD BUCKET DISCOVERY")
        resultados["s3_buckets"] = recon_s3_buckets(dominio_limpo, verbose=args.verbose)

    # CORS
    if executar_tudo or getattr(args, "cors", False):
        _secao("CORS MISCONFIGURATION")
        resultados["cors"] = recon_cors(url, stealth=args.stealth, proxy=args.proxy,
                                        timeout=args.timeout, verbose=args.verbose)

    # JS Endpoints
    if executar_tudo or getattr(args, "js", False):
        _secao("JS ENDPOINT EXTRACTION")
        resultados["js_endpoints"] = extrair_endpoints_js(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # Wayback Machine CDX
    if executar_tudo or getattr(args, "wayback", False):
        _secao("WAYBACK MACHINE CDX")
        resultados["wayback"] = recon_wayback(dominio_limpo, verbose=args.verbose)

    # Shodan InternetDB (free)
    if executar_tudo or getattr(args, "internetdb", False):
        _secao("SHODAN INTERNETDB (free)")
        try:
            ip_alvo = socket.gethostbyname(dominio_limpo)
            resultados["internetdb"] = recon_internetdb(ip_alvo, verbose=args.verbose)
        except Exception as e:
            _log(f"InternetDB resolve erro: {e}", "ERRO")

    # Shodan (API key required)
    shodan_key = getattr(args, "shodan_key", None)
    if shodan_key:
        _secao("SHODAN LOOKUP")
        try:
            ip_alvo = socket.gethostbyname(dominio_limpo)
            resultados["shodan"] = recon_shodan(ip_alvo, shodan_key, verbose=args.verbose)
        except Exception as e:
            _log(f"Shodan resolve erro: {e}", "ERRO")

    # Open Redirect
    if getattr(args, "openredirect", False):
        _secao("OPEN REDIRECT SCAN")
        resultados["open_redirect"] = testar_open_redirect(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # Passive DNS
    if getattr(args, "passivedns", False):
        _secao("PASSIVE DNS")
        vt_key = getattr(args, "vt_key", None)
        resultados["passive_dns"] = passive_dns(dominio_limpo, vt_key=vt_key,
                                                verbose=args.verbose)

    # GitHub Dork
    if executar_tudo or getattr(args, "github_dork", False):
        resultados["github_dork"] = buscar_github_dorks(dominio_limpo, verbose=args.verbose)

    # Email Harvest
    if executar_tudo or getattr(args, "email_harvest", False):
        resultados["email_harvest"] = extrair_emails(dominio_limpo, verbose=args.verbose)

    # CMS Deep Fingerprint
    if executar_tudo or getattr(args, "cms_deep", False):
        _secao("CMS FINGERPRINT (DEEP)")
        resultados["cms_deep"] = fingerprint_cms_deep(
            url, timeout=args.timeout, proxy=args.proxy, verbose=args.verbose)

    # Git Exposure
    if executar_tudo or getattr(args, "git_expose", False):
        _secao("GIT / VCS EXPOSURE")
        resultados["git_exposure"] = verificar_git_exposure(
            url, timeout=args.timeout, proxy=args.proxy, verbose=args.verbose)

    # Arquivos Sensiveis
    if executar_tudo or getattr(args, "sensitive", False):
        _secao("ARQUIVOS SENSIVEIS")
        resultados["arquivos_sensiveis"] = verificar_arquivos_sensiveis(
            url, timeout=args.timeout, proxy=args.proxy, verbose=args.verbose)

    # JS Secrets
    if executar_tudo or getattr(args, "js_secrets", False):
        _secao("JS SECRETS")
        resultados["js_secrets"] = extrair_secrets_js(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # Subdomain Takeover
    subs_list = []
    if "subdomains" in resultados:
        subs_list = [s["subdomain"] for s in resultados["subdomains"].get("encontrados", [])]
    elif "ct_logs" in resultados:
        subs_list = resultados["ct_logs"].get("subdomains_ct", [])[:100]
    if (executar_tudo or getattr(args, "takeover", False)) and subs_list:
        _secao("SUBDOMAIN TAKEOVER CHECK")
        resultados["takeover"] = verificar_subdomain_takeover(
            subs_list, timeout=args.timeout, proxy=args.proxy, verbose=args.verbose)
    elif getattr(args, "takeover", False) and not subs_list:
        _log("Takeover check requer --subdomains ou --ct primeiro", "ALERTA")

    # Cloud Provider Detection
    if executar_tudo or getattr(args, "cloud", False):
        _secao("CLOUD PROVIDER DETECTION")
        cnames = resultados.get("dns", {}).get("registros", {}).get("CNAME", [])
        asn_info = resultados.get("asn", {}).get("asn", "")
        http_headers = resultados.get("http", {}).get("headers", {})
        resultados["cloud"] = recon_cloud_provider(
            dominio_limpo, cname_list=cnames, asn_info=asn_info,
            http_headers=http_headers, verbose=args.verbose)

    # GraphQL Discovery
    if executar_tudo or getattr(args, "graphql", False):
        _secao("GRAPHQL DISCOVERY")
        resultados["graphql"] = recon_graphql(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # JS Source Maps
    if executar_tudo or getattr(args, "sourcemaps", False):
        _secao("JS SOURCE MAPS")
        resultados["sourcemaps"] = recon_sourcemaps(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # Dorks Generator
    if executar_tudo or getattr(args, "dorks", False):
        _secao("DORKS GENERATOR")
        resultados["dorks"] = gerar_dorks(dominio_limpo, verbose=args.verbose)

    # CMS Vulnerability Scanner
    if executar_tudo or getattr(args, "cms_vulns", False):
        _secao("CMS VULNERABILITY SCANNER")
        http_data = resultados.get("http", None)
        resultados["cms_vulns"] = recon_cms_vulns(
            url, http_data=http_data, timeout=args.timeout,
            proxy=args.proxy, stealth=args.stealth, verbose=args.verbose)

    # Service CVE Correlation
    if executar_tudo or getattr(args, "services", False):
        _secao("SERVICE CVE CORRELATION")
        portas_data = resultados.get("portas", {})
        resultados["services_cve"] = recon_services_cve(
            portas_data, verbose=args.verbose)

    # SSL Deep Audit
    if executar_tudo or getattr(args, "ssl_deep", False):
        _secao("SSL DEEP AUDIT")
        resultados["ssl_deep"] = recon_ssl_deep(
            dominio_limpo, porta=443, timeout=args.timeout, verbose=args.verbose)

    # API Discovery
    if executar_tudo or getattr(args, "api", False):
        _secao("API DISCOVERY")
        resultados["api"] = recon_api(
            url, stealth=args.stealth, proxy=args.proxy,
            timeout=args.timeout, verbose=args.verbose)

    # Web Vulnerability Detection
    if executar_tudo or getattr(args, "vuln_web", False):
        _secao("WEB VULNERABILITY DETECTION")
        resultados["vuln_web"] = recon_vuln_web(
            url, timeout=args.timeout, proxy=args.proxy,
            stealth=args.stealth, verbose=args.verbose)

    # DNS Deep Security Audit
    if executar_tudo or getattr(args, "dns_deep", False):
        _secao("DNS DEEP SECURITY AUDIT")
        resultados["dns_deep"] = recon_dns_deep(
            dominio_limpo, timeout=args.timeout, verbose=args.verbose)

    # Sumario final
    _secao("SUMARIO")
    _imprimir_sumario(resultados, dominio_limpo)

    return resultados


def _imprimir_sumario(resultados, dominio):
    _log(f"Alvo: {dominio}", "TITULO")
    _log(f"Timestamp: {resultados['timestamp']}", "INFO")

    if "dns" in resultados:
        registros = resultados["dns"].get("registros", {})
        a_records = registros.get("A", [])
        if a_records:
            _log(f"IPs A records: {', '.join(a_records[:5])}", "OK")

    if "ssl" in resultados:
        ssl_data = resultados["ssl"]
        if ssl_data.get("suportado"):
            dias = ssl_data.get("certificado", {}).get("dias_restantes", "?")
            proto = ssl_data.get("protocolo", "?")
            _log(f"SSL: {proto} | Expira em {dias} dias", "OK")
        for av in ssl_data.get("avisos", []):
            _log(f"SSL AVISO: {av}", "ALERTA")

    if "http" in resultados:
        http_data = resultados["http"]
        wafs = http_data.get("waf", [])
        techs = http_data.get("tecnologias", [])
        seg = http_data.get("seguranca", {})
        if wafs:
            _log(f"WAF/CDN: {', '.join(w['nome'] for w in wafs)}", "OK")
        if techs:
            _log(f"Tecnologias: {', '.join(techs[:8])}", "OK")
        score_pct = seg.get("score_pct", 0) if seg else 0
        ausentes = seg.get("ausentes", []) if seg else []
        if ausentes:
            _log(f"Headers faltando: {', '.join(ausentes[:4])}", "ALERTA")

    if "portas" in resultados:
        abertas = resultados["portas"].get("abertas", [])
        if abertas:
            _log(f"Portas abertas: {', '.join(str(p['porta']) for p in abertas)}", "ACHADO")

    if "subdomains" in resultados:
        subs = resultados["subdomains"].get("encontrados", [])
        _log(f"Subdomains: {len(subs)} encontrados", "OK" if subs else "INFO")

    if "email" in resultados:
        email_data = resultados["email"]
        problemas = email_data.get("problemas", [])
        for p in problemas[:3]:
            _log(f"Email: {p}", "ALERTA")

    if "ct_logs" in resultados:
        ct_subs = resultados["ct_logs"].get("subdomains_ct", [])
        _log(f"CT logs: {len(ct_subs)} subdomains via certificados", "OK" if ct_subs else "INFO")

    if "cloud" in resultados:
        c = resultados["cloud"]
        provedor = c.get("provedor", "Desconhecido")
        confianca = c.get("confianca", "?")
        _log(f"Cloud: {provedor} (confianca: {confianca})", "OK")

    if "graphql" in resultados:
        gql = resultados["graphql"]
        endpoints = gql.get("endpoints_encontrados", [])
        intro = gql.get("introspection_aberta", False)
        if endpoints:
            _log(f"GraphQL: {len(endpoints)} endpoint(s) encontrado(s)" + (" [INTROSPECTION ABERTA]" if intro else ""), "ACHADO" if intro else "OK")

    if "sourcemaps" in resultados:
        sm = resultados["sourcemaps"]
        mapas = sm.get("mapas_encontrados", [])
        if mapas:
            _log(f"Source Maps: {len(mapas)} arquivo(s) .map expostos", "ACHADO")

    if "dorks" in resultados:
        d = resultados["dorks"]
        total = sum(len(v) for v in d.values() if isinstance(v, list))
        _log(f"Dorks gerados: {total} queries (Google/Bing/GitHub/Shodan)", "OK")

    if "cms_vulns" in resultados:
        cv = resultados["cms_vulns"]
        cms = cv.get("cms", "")
        achados = cv.get("achados", [])
        plugins_vuln = cv.get("plugins_vulneraveis", [])
        if cms:
            nivel = "CRITICO" if achados else "OK"
            _log(f"CMS: {cms} {cv.get('versao','?')} - {len(achados)} achado(s), {len(plugins_vuln)} plugin(s) vulneravel(is)", nivel)

    if "services_cve" in resultados:
        sc = resultados["services_cve"]
        criticos = sc.get("servicos_criticos", [])
        total_sc = sc.get("total", 0)
        if total_sc > 0:
            _log(f"CVE Servicos: {total_sc} correlacao(oes) - criticos: {', '.join(criticos[:3])}", "CRITICO" if criticos else "ALERTA")

    if "ssl_deep" in resultados:
        sd = resultados["ssl_deep"]
        achados_sd = sd.get("achados", [])
        inseg = sd.get("protocolos_inseguros", [])
        if achados_sd:
            _log(f"SSL Deep: {len(achados_sd)} problema(s) - {', '.join(inseg) if inseg else 'ver detalhes'}", "ALERTA")
        else:
            _log("SSL Deep: OK", "OK")

    if "api" in resultados:
        api = resultados["api"]
        endpoints = api.get("endpoints", [])
        keys = api.get("api_keys_expostas", [])
        if endpoints or keys:
            _log(f"API: {len(endpoints)} endpoint(s) exposto(s), {len(keys)} chave(s) API vazada(s)", "CRITICO" if keys else "ALERTA")

    if "vuln_web" in resultados:
        vw = resultados["vuln_web"]
        achados_vw = vw.get("achados", [])
        admin = vw.get("admin_expostos", [])
        debug = vw.get("debug_expostos", [])
        if achados_vw:
            _log(f"VulnWeb: {len(achados_vw)} achado(s) - {len(admin)} admin, {len(debug)} debug exposto(s)", "CRITICO" if debug else "ALERTA")

    if "dns_deep" in resultados:
        dd = resultados["dns_deep"]
        achados_dd = dd.get("achados", [])
        dnssec = dd.get("dnssec", False)
        dmarc = dd.get("dmarc_policy", "")
        nivel_dd = "OK" if dnssec and dd.get("dmarc_strict") else "ALERTA" if achados_dd else "INFO"
        _log(f"DNS Deep: {'DNSSEC OK' if dnssec else 'SEM DNSSEC'} | DMARC: {dmarc or 'ausente'} - {len(achados_dd)} problema(s)", nivel_dd)


# ==============================================================================
# CLI
# ==============================================================================

def main():
    if not REQUESTS_OK:
        print(f"{C['Y']}[!] Modulo 'requests' nao instalado. Instale com: pip install requests{C['X']}")
    if not DNS_OK:
        print(f"{C['D']}[D] Modulo 'dnspython' nao instalado (opcional). Usando DNS-over-HTTPS como fallback.{C['X']}")

    _RECON_HELP = """\033[92mModulos de Reconhecimento:\033[0m
  \033[1m--completo\033[0m         Executar todos os modulos
  \033[1m--dns\033[0m              Lookup DNS (A/MX/NS/TXT/SOA)
  \033[1m--whois\033[0m            WHOIS do dominio
  \033[1m--ssl\033[0m              Analise de certificado SSL/TLS
  \033[1m--http\033[0m             Fingerprint HTTP (status, titulos, redirects)
  \033[1m--waf\033[0m              Deteccao de WAF
  \033[1m--tech\033[0m             Deteccao de tecnologias (CMS, frameworks, servidores)
  \033[1m--headers\033[0m          Analise de security headers
  \033[1m--portas\033[0m           Varredura de portas TCP
  \033[1m--subdomains\033[0m       Brute-force de subdominios
  \033[1m--email\033[0m            Enumeracao de emails (Hunter.io pattern)
  \033[1m--ct\033[0m               Certificate Transparency logs (crt.sh)
  \033[1m--asn\033[0m              Lookup ASN e blocos IP
  \033[1m--s3\033[0m               Enumeracao de buckets S3/GCS/Azure
  \033[1m--cors\033[0m             Teste de CORS misconfiguration
  \033[1m--js\033[0m               Analise de arquivos JavaScript (links, secrets)
  \033[1m--openredirect\033[0m     Teste de Open Redirect
  \033[1m--passivedns\033[0m       Consulta DNS passivo historico
  \033[1m--github-dork\033[0m      Geracao de dorks GitHub para o alvo
  \033[1m--email-harvest\033[0m    Coleta de emails publicos (LinkedIn, whois, web)
  \033[1m--robots\033[0m           Leitura de robots.txt e sitemap.xml
  \033[1m--cms-deep\033[0m         Fingerprint profundo de CMS (WP/Drupal/Joomla)
  \033[1m--git-expose\033[0m       Verifica exposicao de .git, .svn, .env
  \033[1m--sensitive\033[0m        Busca de arquivos sensiveis (backup, config, admin)
  \033[1m--js-secrets\033[0m       Extrai secrets de JS (API keys, tokens, URLs)
  \033[1m--takeover\033[0m         Deteccao de subdomain takeover
  \033[1m--wayback\033[0m          URLs arquivadas no Wayback Machine
  \033[1m--internetdb\033[0m       Dados Shodan/InternetDB para IP
  \033[1m--cloud\033[0m            Detectar provedor cloud (AWS/GCP/Azure/CF/Vercel/etc)
  \033[1m--graphql\033[0m          Descoberta de endpoints GraphQL + introspection
  \033[1m--sourcemaps\033[0m       Buscar JS source maps expostos
  \033[1m--dorks\033[0m            Gerar dorks Google/Bing/GitHub/Shodan para o alvo
  \033[1m--cms-vulns\033[0m        Auditoria de vulnerabilidades CMS (WordPress/Drupal/Joomla + plugin CVEs)
  \033[1m--services\033[0m         Correlacao de portas abertas com CVEs conhecidos (Redis, Docker, K8s, etc)
  \033[1m--ssl-deep\033[0m         Auditoria SSL/TLS profunda (protocolos fracos, ciphers, cert expiry)
  \033[1m--api\033[0m              Descoberta de APIs (Swagger/OpenAPI/REST) e API keys em JS
  \033[1m--vuln-web\033[0m         Deteccao de vulnerabilidades web (admin panels, debug, HTTP methods)
  \033[1m--dns-deep\033[0m         Auditoria de seguranca DNS profunda (DNSSEC, DMARC, SPF, DANE, BIMI)

\033[92mOpcoes:\033[0m
  \033[1m-d / --dominio\033[0m     Dominio ou IP alvo (ex: exemplo.com)
  \033[1m--targets-file\033[0m     Arquivo com alvos para scan em massa
  \033[1m--portas-lista\033[0m     Portas customizadas (ex: 80,443,8080)
  \033[1m--portas-top50\033[0m     Usar top 50 portas mais comuns
  \033[1m--wordlist\033[0m         Wordlist para subdominios
  \033[1m--threads\033[0m N         Threads paralelas (padrao: 50)
  \033[1m--timeout\033[0m N         Timeout por requisicao (padrao: 3s)
  \033[1m--stealth\033[0m          Modo furtivo - rate limit e UA aleatorio
  \033[1m--proxy\033[0m            Proxy HTTP/HTTPS (ex: http://127.0.0.1:8080)
  \033[1m--output\033[0m           Salvar resultados em JSON
  \033[1m--html-output\033[0m      Salvar relatorio em HTML
  \033[1m--no-banner\033[0m        Suprimir banner

\033[92mExemplos:\033[0m
  python ghost-recon.py -d exemplo.com --completo
  python ghost-recon.py -d exemplo.com --dns --ssl --headers --cors
  python ghost-recon.py -d exemplo.com --subdomains --threads 30
  python ghost-recon.py -d exemplo.com --portas --portas-lista 80,443,8080,8443
  python ghost-recon.py -d exemplo.com --js --js-secrets --git-expose
  python ghost-recon.py -d exemplo.com --completo --output resultado.json --stealth

\033[2mUse: python ghost-recon.py --help  para ver todos os flags disponiveis\033[0m
"""
    parser = argparse.ArgumentParser(
        prog="ghost-recon",
        description="Ghost-Recon v{} - Framework de Reconhecimento Ofensivo  |  By Gh0st-Bx1".format(VERSAO),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_RECON_HELP,
    )

    parser.add_argument("-d", "--dominio", default=None,
                        help="Dominio ou IP alvo (ex: exemplo.com)")
    parser.add_argument("--targets-file", metavar="FILE",
                        help="Arquivo com alvos (um por linha) para scan em massa")

    # Modulos
    grp = parser.add_argument_group("Modulos de reconhecimento")
    grp.add_argument("--completo", action="store_true",
                     help="Executar todos os modulos")
    grp.add_argument("--dns", action="store_true",
                     help="Enumeracao DNS (A/AAAA/MX/NS/TXT/SOA/CAA)")
    grp.add_argument("--whois", action="store_true",
                     help="Consulta WHOIS")
    grp.add_argument("--ssl", action="store_true",
                     help="Analise SSL/TLS e certificado")
    grp.add_argument("--http", action="store_true",
                     help="Fingerprinting HTTP")
    grp.add_argument("--waf", action="store_true",
                     help="Deteccao de WAF/CDN")
    grp.add_argument("--tech", action="store_true",
                     help="Identificacao de tecnologias")
    grp.add_argument("--headers", action="store_true",
                     help="Auditoria de headers de seguranca")
    grp.add_argument("--portas", action="store_true",
                     help="Varredura de portas TCP")
    grp.add_argument("--subdomains", action="store_true",
                     help="Brute-force de subdomains")
    grp.add_argument("--email", action="store_true",
                     help="Verificacao de seguranca de email (SPF/DKIM/DMARC)")
    grp.add_argument("--ct", action="store_true",
                     help="Certificate Transparency logs (crt.sh)")
    grp.add_argument("--asn", action="store_true",
                     help="Lookup ASN/BGP via ipinfo.io + bgpview.io")
    grp.add_argument("--s3", action="store_true",
                     help="Descoberta de S3/GCS/Azure buckets expostos")
    grp.add_argument("--cors", action="store_true",
                     help="Verificar CORS misconfiguration (Origin reflection)")
    grp.add_argument("--js", action="store_true",
                     help="Extrair endpoints de arquivos JS")
    grp.add_argument("--openredirect", action="store_true",
                     help="Testar open redirect em parametros comuns")
    grp.add_argument("--passivedns", action="store_true",
                     help="Passive DNS via HackerTarget (sem key) ou VirusTotal")
    grp.add_argument("--github-dork", dest="github_dork", action="store_true",
                     help="Buscar segredos expostos no GitHub (dork na API publica)")
    grp.add_argument("--email-harvest", dest="email_harvest", action="store_true",
                     help="Extrair emails do dominio (paginas + CT logs + scraping)")
    grp.add_argument("--robots", action="store_true",
                     help="Buscar robots.txt, security.txt e sitemap.xml")
    grp.add_argument("--cms-deep", dest="cms_deep", action="store_true",
                     help="Deep CMS fingerprint: WordPress plugins/temas/xmlrpc, Drupal versao, Joomla manifesto")
    grp.add_argument("--git-expose", dest="git_expose", action="store_true",
                     help="Verificar repositorios VCS expostos (/.git/HEAD, /.git/config, etc.)")
    grp.add_argument("--sensitive", action="store_true",
                     help="Verificar arquivos sensiveis expostos (/.env, backup.zip, /.htpasswd, etc.)")
    grp.add_argument("--js-secrets", dest="js_secrets", action="store_true",
                     help="Extrair secrets de arquivos JS (AWS keys, tokens, JWT, API keys)")
    grp.add_argument("--takeover", action="store_true",
                     help="Verificar subdomain takeover (requer --subdomains ou --ct)")
    grp.add_argument("--wayback", action="store_true",
                     help="Wayback Machine CDX API - colher URLs historicas (juicy paths, params)")
    grp.add_argument("--internetdb", action="store_true",
                     help="Shodan InternetDB enrichment por IP (gratis, sem API key)")
    grp.add_argument("--cloud", action="store_true",
                     help="Detectar provedor cloud (AWS/GCP/Azure/Cloudflare/Vercel/etc)")
    grp.add_argument("--graphql", action="store_true",
                     help="Descoberta de endpoints GraphQL e introspection")
    grp.add_argument("--sourcemaps", action="store_true",
                     help="Buscar JavaScript source maps expostos (.map files)")
    grp.add_argument("--dorks", action="store_true",
                     help="Gerar dorks Google/Bing/GitHub/Shodan para o alvo (passivo)")
    grp.add_argument("--cms-vulns", dest="cms_vulns", action="store_true",
                     help="Auditoria de vulnerabilidades CMS (WordPress/Drupal/Joomla + CVEs de plugins)")
    grp.add_argument("--services", action="store_true",
                     help="Correlacao de portas abertas com CVEs conhecidos (Redis/MongoDB/Docker/K8s/etc)")
    grp.add_argument("--ssl-deep", dest="ssl_deep", action="store_true",
                     help="Auditoria SSL/TLS profunda: protocolos fracos (TLS 1.0/1.1), ciphers inseguros, cert expiry")
    grp.add_argument("--api", action="store_true",
                     help="Descoberta de APIs expostas: Swagger/OpenAPI specs, REST endpoints, API keys em JS")
    grp.add_argument("--vuln-web", dest="vuln_web", action="store_true",
                     help="Deteccao de vulns web: HTTP methods, admin panels expostos, debug endpoints, dir listing")
    grp.add_argument("--dns-deep", dest="dns_deep", action="store_true",
                     help="Auditoria de seguranca DNS: DNSSEC, wildcards, DMARC policy, SPF flattening, DANE, BIMI")

    # Opcoes de porta
    grp_port = parser.add_argument_group("Opcoes de varredura de portas")
    grp_port.add_argument("--portas-lista",
                          help="Lista de portas separadas por virgula (ex: '80,443,8080')")
    grp_port.add_argument("--portas-top50", action="store_true",
                          help="Varrer apenas as top 50 portas mais comuns")

    # Opcoes de subdomain
    grp_sub = parser.add_argument_group("Opcoes de subdomain")
    grp_sub.add_argument("--wordlist",
                         help="Arquivo de wordlist customizado para subdomains")

    # CT
    grp_ct = parser.add_argument_group("Opcoes de CT logs")
    grp_ct.add_argument("--ct-limite", type=int, default=200,
                        help="Maximo de certificados CT a analisar (padrao: 200)")

    # Geral
    grp_geral = parser.add_argument_group("Opcoes gerais")
    grp_geral.add_argument("--output", metavar="FILE",
                           help="Salvar resultados em arquivo JSON")
    grp_geral.add_argument("--threads", type=int, default=50,
                           help="Threads para port scan e subdomain enum (padrao: 50)")
    grp_geral.add_argument("--timeout", type=float, default=3.0,
                           help="Timeout em segundos por conexao (padrao: 3.0)")
    grp_geral.add_argument("--rate-limit", type=float, default=0,
                           help="Maximo de requisicoes/segundo HTTP (0=sem limite)")
    grp_geral.add_argument("--proxy",
                           help="Proxy HTTP/HTTPS/SOCKS5 (ex: http://127.0.0.1:8080)")
    grp_geral.add_argument("--stealth", action="store_true",
                           help="Modo furtivo: User-Agent aleatorio + delays")
    grp_geral.add_argument("--verbose", action="store_true",
                           help="Saida detalhada (debug)")
    grp_geral.add_argument("--shodan-key", metavar="KEY", default=None,
                           help="Shodan API key para lookup de host")
    grp_geral.add_argument("--vt-key", metavar="KEY", default=None,
                           help="VirusTotal API key para passive DNS")
    grp_geral.add_argument("--html-output", metavar="FILE", default=None,
                           help="Salvar relatorio HTML (ex: relatorio.html)")
    grp_geral.add_argument("--no-banner", action="store_true",
                           help="Suprimir banner de inicio")

    args = parser.parse_args()

    # Coletar alvos
    alvos = []
    if args.dominio:
        alvos.append(args.dominio)
    if getattr(args, "targets_file", None):
        try:
            with open(args.targets_file, "r", encoding="utf-8", errors="ignore") as f:
                for linha in f:
                    t = linha.strip()
                    if t and not t.startswith("#"):
                        alvos.append(t)
        except Exception as e:
            print(f"  [ERRO] targets-file: {e}")
            sys.exit(1)
    alvos = list(dict.fromkeys(alvos))
    if not alvos:
        print(BANNER)
        parser.print_help()
        sys.exit(0)

    # Se nenhum modulo selecionado, mostrar ajuda rapida
    modulos = [args.dns, args.whois, args.ssl, args.http, args.waf, args.tech,
               args.headers, args.portas, args.subdomains, args.email, args.ct,
               args.asn, args.s3, args.cors, args.js, args.openredirect,
               args.passivedns, args.completo,
               getattr(args, "github_dork", False),
               getattr(args, "email_harvest", False),
               getattr(args, "robots", False),
               getattr(args, "cms_deep", False),
               getattr(args, "git_expose", False),
               getattr(args, "sensitive", False),
               getattr(args, "js_secrets", False),
               getattr(args, "takeover", False),
               getattr(args, "cloud", False),
               getattr(args, "graphql", False),
               getattr(args, "sourcemaps", False),
               getattr(args, "dorks", False),
               getattr(args, "cms_vulns", False),
               getattr(args, "services", False),
               getattr(args, "ssl_deep", False),
               getattr(args, "api", False),
               getattr(args, "vuln_web", False),
               getattr(args, "dns_deep", False),
               bool(getattr(args, "shodan_key", None))]
    if not any(modulos):
        print(BANNER)
        print(f"\n{C['Y']}  [!] Nenhum modulo selecionado. Use --completo ou selecione modulos especificos.")
        print(f"  [!] Exemplo: python ghost-recon.py -d {alvos[0]} --completo{C['X']}\n")
        parser.print_help()
        sys.exit(0)

    if not getattr(args, "no_banner", False):
        print(BANNER)
    print(f"  {C['C']}Alvos    : {C['N']}{', '.join(alvos)}{C['X']}")
    print(f"  {C['C']}Threads  : {C['N']}{args.threads}{C['X']}")
    print(f"  {C['C']}Timeout  : {C['N']}{args.timeout}s{C['X']}")
    print(f"  {C['C']}Stealth  : {C['N']}{'Sim' if args.stealth else 'Nao'}{C['X']}")
    if args.proxy:
        print(f"  {C['C']}Proxy    : {C['N']}{args.proxy}{C['X']}")
    print()

    # Desabilitar avisos SSL (requests)
    if REQUESTS_OK:
        import urllib3
        urllib3.disable_warnings()

    inicio = time.time()
    # Multi-target support
    if len(alvos) == 1:
        args.dominio = alvos[0]
        resultados = escanear(alvos[0], args)
    else:
        resultados = {}
        for alvo in alvos:
            print(f"\n  {C['C']}[>] Escaneando: {C['N']}{alvo}{C['X']}")
            args.dominio = alvo
            resultados[alvo] = escanear(alvo, args)
        # flatten para relatorio (usa o ultimo alvo para output unico)
        resultados = resultados[alvos[-1]] if len(alvos) > 0 else {}
    elapsed = time.time() - inicio

    print(f"\n  {C['G']}{C['N']}[+] Concluido em {elapsed:.1f}s{C['X']}")

    if args.output:
        gerar_relatorio(resultados, args.output, verbose=args.verbose)

    html_out = getattr(args, "html_output", None)
    if html_out:
        gerar_relatorio_html(resultados, html_out)


if __name__ == "__main__":
    main()
