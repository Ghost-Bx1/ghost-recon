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

VERSAO = "3.0.0"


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
    alvo = resultados.get("alvo", "")
    ts   = resultados.get("timestamp", "")
    versao = resultados.get("versao", VERSAO)

    # --- Build graph nodes + links ---
    nodes = []
    links = []
    nid = 0

    def _node(label, tipo, extra=""):
        nonlocal nid
        n = {"id": nid, "label": label[:60], "type": tipo, "extra": extra}
        nodes.append(n)
        nid += 1
        return n["id"]

    def _link(src, dst, rel=""):
        links.append({"source": src, "target": dst, "label": rel})

    root_id = _node(alvo, "domain")

    # DNS
    if "dns" in resultados:
        regs = resultados["dns"].get("registros", {})
        for ip in regs.get("A", [])[:6]:
            iid = _node(ip, "ip")
            _link(root_id, iid, "A")
        for ns in regs.get("NS", [])[:4]:
            nns = _node(ns, "dns")
            _link(root_id, nns, "NS")
        for mx in regs.get("MX", [])[:4]:
            mxn = _node(mx, "dns")
            _link(root_id, mxn, "MX")
        for txt in regs.get("TXT", [])[:3]:
            tn = _node(txt[:40], "txt")
            _link(root_id, tn, "TXT")

    # ASN
    if "asn" in resultados:
        d = resultados["asn"]
        asn_val = d.get("asn", "")
        org_val = d.get("org", "")
        if asn_val:
            aid = _node(asn_val, "asn", org_val)
            _link(root_id, aid, "ASN")
        if org_val and asn_val:
            oid = _node(org_val, "org")
            _link(aid, oid, "org")

    # Subdomains
    if "subdomains" in resultados:
        for s in resultados["subdomains"].get("encontrados", [])[:20]:
            sid = _node(s["subdomain"], "subdomain")
            _link(root_id, sid, "sub")
            for ip in s.get("ips", [])[:2]:
                iid = _node(ip, "ip")
                _link(sid, iid, "A")

    # CT Logs subdomains
    if "ct_logs" in resultados:
        for sub in resultados["ct_logs"].get("subdomains_ct", [])[:15]:
            already = any(n["label"] == sub for n in nodes)
            if not already:
                sid = _node(sub, "subdomain")
                _link(root_id, sid, "CT")

    # Ports / Services
    if "portas" in resultados:
        for p in resultados["portas"].get("abertas", [])[:12]:
            lbl = f"{p['porta']}/{p.get('servico','?')}"
            pid = _node(lbl, "service", p.get("banner", "")[:50])
            _link(root_id, pid, "port")

    # Technologies
    if "http" in resultados:
        for t in resultados["http"].get("tecnologias", [])[:8]:
            tid = _node(t, "tech")
            _link(root_id, tid, "tech")
        wafs = resultados["http"].get("waf", [])
        for w in wafs[:3]:
            wid = _node(w.get("nome", "WAF"), "waf")
            _link(root_id, wid, "WAF")

    # Cloud
    if "cloud" in resultados:
        prov = resultados["cloud"].get("provedor")
        if prov and prov != "Desconhecido":
            cid = _node(prov, "cloud")
            _link(root_id, cid, "hosted")

    # Email
    if "email" in resultados:
        mx_prov = resultados["email"].get("mx_provider")
        if mx_prov:
            eid = _node(mx_prov, "email")
            _link(root_id, eid, "MX")

    # CVEs / Shodan
    if "shodan" in resultados:
        for cve in resultados["shodan"].get("cves", [])[:6]:
            cveid = _node(cve, "cve")
            _link(root_id, cveid, "CVE")
    if "internetdb" in resultados:
        for cve in resultados["internetdb"].get("cves", [])[:6]:
            if not any(n["label"] == cve for n in nodes):
                cveid = _node(cve, "cve")
                _link(root_id, cveid, "CVE")

    # GraphQL
    if "graphql" in resultados:
        for ep in resultados["graphql"].get("endpoints_encontrados", [])[:5]:
            gid = _node(ep, "graphql")
            _link(root_id, gid, "GraphQL")

    # Source Maps
    if "sourcemaps" in resultados:
        for m in resultados["sourcemaps"].get("mapas_encontrados", [])[:5]:
            path = m.get("url", m.get("path", ""))[:50]
            smid = _node(path, "sourcemap")
            _link(root_id, smid, "srcmap")

    graph_data = _json.dumps({"nodes": nodes, "links": links}, ensure_ascii=False)

    # --- Build findings cards ---
    achados_html = ""

    def _card(titulo, severidade, corpo, tags=""):
        sev_class = {"alta": "sev-alta", "media": "sev-media", "baixa": "sev-baixa"}.get(severidade, "sev-info")
        sev_label = {"alta": "ALTA", "media": "MEDIA", "baixa": "BAIXA"}.get(severidade, "INFO")
        return (f"<div class='finding-card {sev_class}'>"
                f"<div class='finding-header'><span class='finding-title'>{titulo}</span>"
                f"<span class='sev-badge {sev_class}'>{sev_label}</span></div>"
                f"<div class='finding-body'>{corpo}</div>"
                + (f"<div class='finding-tags'>{tags}</div>" if tags else "")
                + "</div>")

    def _tag(t):
        return f"<span class='tag'>{t}</span>"

    # SSL issues
    if "ssl" in resultados:
        ssl_d = resultados["ssl"]
        avisos = ssl_d.get("avisos", [])
        for av in avisos:
            achados_html += _card("SSL/TLS - Aviso", "media", av, _tag("SSL") + _tag("TLS"))
        cert = ssl_d.get("certificado", {})
        dias = cert.get("dias_restantes", 999)
        if isinstance(dias, int) and dias < 30:
            achados_html += _card("Certificado expirando", "alta",
                f"Certificado expira em <b>{dias}</b> dias ({cert.get('valido_ate','')})",
                _tag("SSL") + _tag("Expirado"))

    # Security headers
    if "http" in resultados:
        seg = resultados["http"].get("seguranca", {}) or {}
        ausentes = seg.get("ausentes", [])
        score = seg.get("score_pct", 100)
        if ausentes:
            sev = "alta" if score < 40 else "media"
            achados_html += _card("Security Headers ausentes", sev,
                f"Score: <b>{score}%</b> | Faltando: {', '.join(ausentes)}",
                _tag("Headers") + _tag("HTTP"))
        cookies = resultados["http"].get("cookies_analise", [])
        for ck in cookies:
            if ck.get("problemas"):
                achados_html += _card(f"Cookie inseguro: {ck['nome']}", "media",
                    "Problemas: " + ", ".join(ck["problemas"]),
                    _tag("Cookie") + _tag("HTTP"))

    # CORS
    if "cors" in resultados and resultados["cors"].get("vulneravel"):
        dets = resultados["cors"].get("detalhes", [])
        corpo = "<br>".join(f"{d.get('origem','')} - {d.get('acao','')}" for d in dets[:5])
        achados_html += _card("CORS Misconfiguration", "alta", corpo,
            _tag("CORS") + _tag("Critical"))

    # Open Redirect
    if "open_redirect" in resultados and resultados["open_redirect"].get("vulneravel"):
        ors = resultados["open_redirect"].get("achados", [])
        corpo = "<br>".join(f"param={o.get('param','')} | {o.get('payload','')}" for o in ors[:4])
        achados_html += _card("Open Redirect", "alta", corpo, _tag("Redirect") + _tag("Critical"))

    # Git exposure
    if "git_exposure" in resultados:
        ge = resultados["git_exposure"]
        exps = ge.get("expostos", [])
        if exps:
            corpo = "<br>".join(e.get("path", e) for e in exps[:8])
            achados_html += _card("VCS Expostos (.git/.svn)", "alta", corpo,
                _tag("Git") + _tag("Exposure"))

    # Sensitive files
    if "arquivos_sensiveis" in resultados:
        afs = resultados["arquivos_sensiveis"].get("encontrados", [])
        if afs:
            corpo = "<br>".join(a.get("path", str(a)) for a in afs[:8])
            achados_html += _card("Arquivos Sensiveis Expostos", "alta", corpo,
                _tag("Sensitive") + _tag("Files"))

    # JS Secrets
    if "js_secrets" in resultados:
        secrets = resultados["js_secrets"].get("secrets", [])
        if secrets:
            corpo = "<br>".join(f"{s.get('tipo','?')}: {s.get('valor','?')[:60]}" for s in secrets[:6])
            achados_html += _card("Secrets em JavaScript", "alta", corpo,
                _tag("JS") + _tag("Secrets") + _tag("Credentials"))

    # Subdomain Takeover
    if "takeover" in resultados:
        vulns = resultados["takeover"].get("vulneraveis", [])
        if vulns:
            corpo = "<br>".join(f"{v.get('subdomain','')} -> {v.get('cname','')}" for v in vulns[:6])
            achados_html += _card("Subdomain Takeover", "alta", corpo,
                _tag("Takeover") + _tag("DNS"))

    # S3 Buckets
    if "s3_buckets" in resultados:
        bs = resultados["s3_buckets"].get("publicos", [])
        if bs:
            corpo = "<br>".join(str(b) for b in bs[:6])
            achados_html += _card("Cloud Buckets Publicos", "alta", corpo,
                _tag("S3") + _tag("Cloud") + _tag("Storage"))

    # GraphQL introspection
    if "graphql" in resultados:
        gql = resultados["graphql"]
        eps = gql.get("endpoints_encontrados", [])
        if gql.get("introspection_aberta"):
            corpo = "Introspection aberta: " + ", ".join(eps[:3])
            achados_html += _card("GraphQL Introspection Aberta", "media", corpo,
                _tag("GraphQL") + _tag("API"))
        elif eps:
            achados_html += _card("GraphQL Descoberto", "baixa",
                "Endpoints: " + ", ".join(eps[:3]), _tag("GraphQL"))

    # Source Maps
    if "sourcemaps" in resultados:
        mapas = resultados["sourcemaps"].get("mapas_encontrados", [])
        if mapas:
            corpo = "<br>".join(m.get("url", "")[:80] for m in mapas[:5])
            achados_html += _card("JavaScript Source Maps Expostos", "media", corpo,
                _tag("SourceMap") + _tag("JS") + _tag("InfoDisc"))

    # CVEs
    cve_list = []
    if "shodan" in resultados:
        cve_list += resultados["shodan"].get("cves", [])
    if "internetdb" in resultados:
        cve_list += resultados["internetdb"].get("cves", [])
    cve_list = list(dict.fromkeys(cve_list))
    if cve_list:
        corpo = ", ".join(cve_list[:10])
        achados_html += _card(f"CVEs detectados ({len(cve_list)})", "alta", corpo,
            _tag("CVE") + _tag("Shodan"))

    if not achados_html:
        achados_html = "<div class='no-findings'>Nenhum achado critico detectado neste scan.</div>"

    # --- Entities tab ---
    def _entity_row(tipo, label, detalhe=""):
        return f"<tr><td class='ent-type ent-{tipo}'>{tipo.upper()}</td><td>{label}</td><td class='ent-detail'>{detalhe}</td></tr>"

    entities_rows = ""
    for n in nodes:
        entities_rows += _entity_row(n["type"], n["label"], n.get("extra", ""))

    entities_html = (
        "<table class='ent-table'><thead><tr><th>Tipo</th><th>Entidade</th><th>Detalhe</th></tr></thead>"
        f"<tbody>{entities_rows}</tbody></table>"
    )

    # --- Dorks tab ---
    dorks_html = ""
    if "dorks" in resultados:
        d = resultados["dorks"]
        for engine, queries in d.items():
            if not isinstance(queries, list):
                continue
            dorks_html += f"<div class='dork-section'><h3 class='dork-engine'>{engine.upper()}</h3><ul class='dork-list'>"
            for q in queries:
                safe_q = q.replace("&", "&amp;").replace("<", "&lt;")
                dorks_html += f"<li><code class='dork-query'>{safe_q}</code><button class='copy-btn' onclick=\"copyDork(this)\">Copiar</button></li>"
            dorks_html += "</ul></div>"
    if not dorks_html:
        dorks_html = "<p class='vazio'>Execute com --dorks para gerar queries.</p>"

    # --- Summary tab ---
    def _sumline(label, val, cls=""):
        return f"<div class='sum-row'><span class='sum-label'>{label}</span><span class='sum-val {cls}'>{val}</span></div>"

    sumario_html = "<div class='sumario-grid'>"
    sumario_html += _sumline("Alvo", alvo)
    sumario_html += _sumline("Scan", ts)
    sumario_html += _sumline("Versao", versao)
    if "dns" in resultados:
        ips = resultados["dns"].get("registros", {}).get("A", [])
        sumario_html += _sumline("IPs", ", ".join(ips[:4]) if ips else "N/D")
    if "ssl" in resultados:
        cert = resultados["ssl"].get("certificado", {})
        dias = cert.get("dias_restantes", "?")
        sumario_html += _sumline("SSL expira em", f"{dias} dias", "ok" if isinstance(dias, int) and dias > 30 else "warn")
    if "http" in resultados:
        techs = resultados["http"].get("tecnologias", [])
        sumario_html += _sumline("Tecnologias", ", ".join(techs[:6]) if techs else "N/D")
        wafs = resultados["http"].get("waf", [])
        sumario_html += _sumline("WAF/CDN", ", ".join(w["nome"] for w in wafs) if wafs else "Nenhum")
    if "portas" in resultados:
        abertas = resultados["portas"].get("abertas", [])
        sumario_html += _sumline("Portas abertas", str(len(abertas)))
    if "subdomains" in resultados:
        subs = resultados["subdomains"].get("encontrados", [])
        sumario_html += _sumline("Subdomains", str(len(subs)))
    if "cloud" in resultados:
        prov = resultados["cloud"].get("provedor", "?")
        sumario_html += _sumline("Cloud", prov)
    sumario_html += "</div>"

    # Total entities / findings count
    n_findings = achados_html.count("finding-card")
    n_entities = len(nodes)

    html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ghost-Recon v{versao} | {alvo}</title>
<script src="https://d3js.org/d3.v7.min.js"></script>
<style>
:root{{
  --bg:#0a0e17;--bg2:#0f1623;--bg3:#151d2e;--border:#1e2d45;
  --cyan:#00e5ff;--pink:#ff2d55;--green:#1aff8a;--yellow:#ffd60a;
  --text:#c8d6e5;--text2:#8899aa;--text3:#556677;
  --sev-alta:#ff2d55;--sev-media:#ffd60a;--sev-baixa:#1aff8a;--sev-info:#00e5ff;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,monospace;background:var(--bg);color:var(--text);min-height:100vh}}
/* Header */
.header{{background:var(--bg2);border-bottom:1px solid var(--border);padding:14px 24px;display:flex;align-items:center;gap:16px}}
.header-logo{{color:var(--cyan);font-size:1.3em;font-weight:700;letter-spacing:.05em;font-family:monospace}}
.header-logo span{{color:var(--pink)}}
.header-target{{color:var(--text);font-size:.95em}}
.header-target b{{color:var(--cyan)}}
.header-ts{{color:var(--text3);font-size:.8em;margin-left:auto}}
.header-stats{{display:flex;gap:12px;margin-left:auto}}
.stat-pill{{background:var(--bg3);border:1px solid var(--border);border-radius:20px;padding:4px 12px;font-size:.8em;color:var(--text2)}}
.stat-pill b{{color:var(--cyan)}}
/* Tabs */
.tabs{{background:var(--bg2);border-bottom:1px solid var(--border);display:flex;padding:0 24px;gap:4px}}
.tab{{padding:10px 18px;font-size:.88em;cursor:pointer;color:var(--text3);border-bottom:2px solid transparent;transition:all .2s;user-select:none}}
.tab:hover{{color:var(--text)}}
.tab.active{{color:var(--cyan);border-bottom-color:var(--cyan)}}
/* Content */
.content{{padding:24px;max-width:1400px;margin:0 auto}}
.tab-pane{{display:none}}
.tab-pane.active{{display:block}}
/* Findings */
.findings-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));gap:14px}}
.finding-card{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:14px;border-left:3px solid var(--border);transition:box-shadow .2s}}
.finding-card:hover{{box-shadow:0 0 16px rgba(0,229,255,.08)}}
.finding-card.sev-alta{{border-left-color:var(--sev-alta)}}
.finding-card.sev-media{{border-left-color:var(--sev-media)}}
.finding-card.sev-baixa{{border-left-color:var(--sev-baixa)}}
.finding-card.sev-info{{border-left-color:var(--sev-info)}}
.finding-header{{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}}
.finding-title{{font-size:.93em;font-weight:600;color:var(--text)}}
.sev-badge{{font-size:.7em;padding:2px 8px;border-radius:12px;font-weight:700;letter-spacing:.05em}}
.sev-alta .sev-badge,.sev-badge.sev-alta{{background:rgba(255,45,85,.2);color:var(--sev-alta);border:1px solid var(--sev-alta)}}
.sev-media .sev-badge,.sev-badge.sev-media{{background:rgba(255,214,10,.15);color:var(--sev-media);border:1px solid var(--sev-media)}}
.sev-baixa .sev-badge,.sev-badge.sev-baixa{{background:rgba(26,255,138,.15);color:var(--sev-baixa);border:1px solid var(--sev-baixa)}}
.finding-body{{font-size:.83em;color:var(--text2);line-height:1.6}}
.finding-tags{{margin-top:8px;display:flex;flex-wrap:wrap;gap:4px}}
.tag{{background:rgba(0,229,255,.08);border:1px solid rgba(0,229,255,.2);color:var(--cyan);padding:1px 7px;border-radius:3px;font-size:.72em}}
.no-findings{{color:var(--sev-baixa);text-align:center;padding:40px;font-size:1em}}
/* Map / D3 */
#graph-container{{background:var(--bg2);border:1px solid var(--border);border-radius:10px;overflow:hidden;position:relative}}
#graph-container svg{{width:100%;height:600px;display:block}}
.node circle{{stroke-width:2;cursor:pointer;transition:r .15s}}
.node text{{fill:var(--text2);font-size:11px;pointer-events:none;font-family:monospace}}
.link{{stroke:rgba(200,214,229,.12);stroke-width:1.2}}
.link-label{{fill:var(--text3);font-size:9px;font-family:monospace}}
.graph-legend{{position:absolute;top:12px;right:12px;background:rgba(10,14,23,.85);border:1px solid var(--border);border-radius:8px;padding:12px 14px}}
.legend-item{{display:flex;align-items:center;gap:8px;font-size:.78em;color:var(--text2);margin-bottom:4px}}
.legend-dot{{width:10px;height:10px;border-radius:50%;flex-shrink:0}}
.graph-toolbar{{display:flex;gap:8px;padding:10px 16px;background:var(--bg3);border-bottom:1px solid var(--border)}}
.graph-btn{{background:var(--bg2);border:1px solid var(--border);color:var(--text2);padding:4px 12px;border-radius:4px;cursor:pointer;font-size:.8em;transition:all .15s}}
.graph-btn:hover{{border-color:var(--cyan);color:var(--cyan)}}
/* Entities */
.ent-table{{width:100%;border-collapse:collapse;font-size:.86em}}
.ent-table th{{background:var(--bg3);color:var(--cyan);padding:8px 10px;text-align:left;border-bottom:1px solid var(--border);font-weight:600;letter-spacing:.03em}}
.ent-table td{{padding:7px 10px;border-bottom:1px solid rgba(30,45,69,.7);vertical-align:top}}
.ent-table tr:hover td{{background:var(--bg3)}}
.ent-type{{font-size:.72em;font-weight:700;padding:2px 7px;border-radius:3px;text-align:center;white-space:nowrap}}
.ent-domain{{background:rgba(0,229,255,.15);color:var(--cyan)}}
.ent-ip{{background:rgba(100,160,255,.15);color:#64a0ff}}
.ent-subdomain{{background:rgba(100,130,255,.15);color:#8294ff}}
.ent-dns{{background:rgba(0,229,255,.12);color:#88ddff}}
.ent-asn{{background:rgba(0,229,255,.12);color:var(--cyan)}}
.ent-org{{background:rgba(255,45,85,.15);color:var(--pink)}}
.ent-service{{background:rgba(100,160,255,.12);color:#64a0ff}}
.ent-tech{{background:rgba(26,255,138,.12);color:var(--green)}}
.ent-waf{{background:rgba(255,214,10,.12);color:var(--yellow)}}
.ent-cve{{background:rgba(255,45,85,.2);color:var(--pink)}}
.ent-cloud{{background:rgba(0,229,255,.12);color:var(--cyan)}}
.ent-email{{background:rgba(255,214,10,.12);color:var(--yellow)}}
.ent-txt{{background:rgba(200,214,229,.08);color:var(--text3)}}
.ent-graphql{{background:rgba(255,45,85,.12);color:#ff88aa}}
.ent-sourcemap{{background:rgba(255,165,0,.12);color:#ffaa44}}
.ent-detail{{color:var(--text3);font-size:.8em}}
/* Dorks */
.dork-section{{margin-bottom:24px}}
.dork-engine{{color:var(--cyan);font-size:.9em;margin-bottom:10px;text-transform:uppercase;letter-spacing:.08em}}
.dork-list{{list-style:none;display:flex;flex-direction:column;gap:6px}}
.dork-list li{{display:flex;align-items:center;gap:10px;background:var(--bg2);border:1px solid var(--border);border-radius:6px;padding:8px 12px}}
.dork-query{{font-size:.82em;color:var(--text);flex:1;word-break:break-all}}
.copy-btn{{background:var(--bg3);border:1px solid var(--border);color:var(--text3);padding:3px 10px;border-radius:4px;cursor:pointer;font-size:.74em;white-space:nowrap;transition:all .15s}}
.copy-btn:hover{{border-color:var(--cyan);color:var(--cyan)}}
/* Sumario */
.sumario-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}}
.sum-row{{background:var(--bg2);border:1px solid var(--border);border-radius:7px;padding:12px 14px;display:flex;flex-direction:column;gap:4px}}
.sum-label{{font-size:.75em;color:var(--text3);text-transform:uppercase;letter-spacing:.06em}}
.sum-val{{font-size:.95em;color:var(--text);font-weight:500}}
.sum-val.ok{{color:var(--green)}}
.sum-val.warn{{color:var(--yellow)}}
.vazio{{color:var(--text3);font-style:italic;font-size:.9em;padding:20px 0}}
</style>
</head>
<body>
<div class="header">
  <div class="header-logo">Ghost<span>-Recon</span></div>
  <div class="header-target">Alvo: <b>{alvo}</b></div>
  <div class="header-stats">
    <span class="stat-pill"><b>{n_findings}</b> achados</span>
    <span class="stat-pill"><b>{n_entities}</b> entidades</span>
  </div>
  <div class="header-ts">{ts}</div>
</div>

<div class="tabs">
  <div class="tab active" onclick="showTab('achados',this)">Achados</div>
  <div class="tab" onclick="showTab('mapa',this)">Mapa</div>
  <div class="tab" onclick="showTab('entidades',this)">Entidades</div>
  <div class="tab" onclick="showTab('dorks',this)">Dorks</div>
  <div class="tab" onclick="showTab('sumario',this)">Sumario</div>
</div>

<div class="content">

  <div class="tab-pane active" id="pane-achados">
    <div class="findings-grid">
      {achados_html}
    </div>
  </div>

  <div class="tab-pane" id="pane-mapa">
    <div id="graph-container">
      <div class="graph-toolbar">
        <button class="graph-btn" onclick="resetZoom()">Reset Zoom</button>
        <button class="graph-btn" onclick="toggleLabels()">Toggle Labels</button>
        <button class="graph-btn" onclick="toggleLinkLabels()">Link Labels</button>
        <span style="margin-left:auto;font-size:.78em;color:var(--text3)">Arraste nos, scroll para zoom, clique para fixar</span>
      </div>
      <svg id="graph-svg"></svg>
      <div class="graph-legend" id="graph-legend"></div>
    </div>
  </div>

  <div class="tab-pane" id="pane-entidades">
    {entities_html}
  </div>

  <div class="tab-pane" id="pane-dorks">
    {dorks_html}
  </div>

  <div class="tab-pane" id="pane-sumario">
    {sumario_html}
  </div>

</div>

<script>
// Tabs
function showTab(id, el) {{
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('pane-' + id).classList.add('active');
  if (id === 'mapa' && !window._graphInit) {{ initGraph(); window._graphInit = true; }}
}}

// Copy dork
function copyDork(btn) {{
  const code = btn.previousElementSibling.textContent;
  navigator.clipboard.writeText(code).then(() => {{
    btn.textContent = 'Copiado!'; btn.style.color = 'var(--green)';
    setTimeout(() => {{ btn.textContent = 'Copiar'; btn.style.color = ''; }}, 1500);
  }}).catch(() => {{
    const ta = document.createElement('textarea');
    ta.value = code; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy'); document.body.removeChild(ta);
    btn.textContent = 'Copiado!'; btn.style.color = 'var(--green)';
    setTimeout(() => {{ btn.textContent = 'Copiar'; btn.style.color = ''; }}, 1500);
  }});
}}

// D3 Force Graph
const GRAPH_DATA = {graph_data};

const NODE_COLORS = {{
  domain:'#00e5ff', ip:'#64a0ff', subdomain:'#8294ff', dns:'#88ddff',
  asn:'#00e5ff', org:'#ff2d55', service:'#64a0ff', tech:'#1aff8a',
  waf:'#ffd60a', cve:'#ff2d55', cloud:'#00e5ff', email:'#ffd60a',
  txt:'#556677', graphql:'#ff88aa', sourcemap:'#ffaa44'
}};

const NODE_RADII = {{
  domain:16, ip:10, subdomain:9, dns:8, asn:11, org:10,
  service:8, tech:8, waf:9, cve:10, cloud:9, email:8,
  txt:7, graphql:8, sourcemap:7
}};

let svg, simulation, linkGroup, nodeGroup, labelGroup, linkLabelGroup;
let showLabels = true, showLinkLabels = false;
let zoom;

function initGraph() {{
  const container = document.getElementById('graph-container');
  const svgEl = document.getElementById('graph-svg');
  const W = container.clientWidth;
  const H = 600;

  svg = d3.select(svgEl).attr('viewBox', [0,0,W,H]);

  zoom = d3.zoom().scaleExtent([0.2, 4]).on('zoom', (e) => {{
    g.attr('transform', e.transform);
  }});
  svg.call(zoom);

  const g = svg.append('g');

  simulation = d3.forceSimulation(GRAPH_DATA.nodes)
    .force('link', d3.forceLink(GRAPH_DATA.links).id(d => d.id).distance(d => {{
      const src = GRAPH_DATA.nodes.find(n => n.id === (d.source.id !== undefined ? d.source.id : d.source));
      const tgt = GRAPH_DATA.nodes.find(n => n.id === (d.target.id !== undefined ? d.target.id : d.target));
      if (!src || !tgt) return 80;
      if (src.type === 'domain' || tgt.type === 'domain') return 100;
      return 70;
    }}))
    .force('charge', d3.forceManyBody().strength(-220))
    .force('center', d3.forceCenter(W/2, H/2))
    .force('collision', d3.forceCollide().radius(d => NODE_RADII[d.type] || 9 + 4));

  linkGroup = g.append('g').attr('class','links');
  linkLabelGroup = g.append('g').attr('class','link-labels');
  nodeGroup = g.append('g').attr('class','nodes');
  labelGroup = g.append('g').attr('class','node-labels');

  const link = linkGroup.selectAll('line')
    .data(GRAPH_DATA.links).join('line').attr('class','link');

  const linklabel = linkLabelGroup.selectAll('text')
    .data(GRAPH_DATA.links).join('text')
    .attr('class','link-label').attr('text-anchor','middle')
    .text(d => d.label).style('display', showLinkLabels ? 'block' : 'none');

  const node = nodeGroup.selectAll('.node')
    .data(GRAPH_DATA.nodes).join('g').attr('class','node')
    .call(d3.drag()
      .on('start', (e, d) => {{ if (!e.active) simulation.alphaTarget(.3).restart(); d.fx=d.x; d.fy=d.y; }})
      .on('drag',  (e, d) => {{ d.fx=e.x; d.fy=e.y; }})
      .on('end',   (e, d) => {{ if (!e.active) simulation.alphaTarget(0); d.fx=null; d.fy=null; }}))
    .on('click', (e, d) => {{
      if (d.fx !== null && d.fx !== undefined) {{ d.fx=null; d.fy=null; }} else {{ d.fx=d.x; d.fy=d.y; }}
      simulation.alpha(.1).restart();
    }});

  node.append('circle')
    .attr('r', d => NODE_RADII[d.type] || 9)
    .attr('fill', d => NODE_COLORS[d.type] || '#888')
    .attr('fill-opacity', .85)
    .attr('stroke', d => NODE_COLORS[d.type] || '#888')
    .attr('stroke-opacity', .4);

  const label = labelGroup.selectAll('text')
    .data(GRAPH_DATA.nodes).join('text')
    .attr('text-anchor','middle').attr('dy','1.4em').attr('font-size',10)
    .attr('fill', d => NODE_COLORS[d.type] || '#8899aa')
    .text(d => d.label.length > 22 ? d.label.slice(0,20) + '..' : d.label)
    .style('display', showLabels ? 'block' : 'none');

  // Tooltip
  const tooltip = d3.select('body').append('div')
    .style('position','fixed').style('background','rgba(10,14,23,.95)')
    .style('border','1px solid #1e2d45').style('border-radius','7px')
    .style('padding','8px 12px').style('font-size','12px')
    .style('color','#c8d6e5').style('pointer-events','none')
    .style('opacity',0).style('z-index',9999).style('max-width','280px');

  node.on('mouseover', (e, d) => {{
    tooltip.html('<b>' + d.label + '</b><br><span style="color:#8899aa">' + d.type + '</span>' + (d.extra ? '<br>' + d.extra : ''))
      .style('opacity',1).style('left',(e.clientX+14)+'px').style('top',(e.clientY-10)+'px');
  }}).on('mousemove', (e) => {{
    tooltip.style('left',(e.clientX+14)+'px').style('top',(e.clientY-10)+'px');
  }}).on('mouseout', () => {{ tooltip.style('opacity',0); }});

  simulation.on('tick', () => {{
    link.attr('x1', d=>d.source.x).attr('y1', d=>d.source.y)
        .attr('x2', d=>d.target.x).attr('y2', d=>d.target.y);
    linklabel.attr('x', d=>(d.source.x+d.target.x)/2).attr('y', d=>(d.source.y+d.target.y)/2);
    node.attr('transform', d=>`translate(${{d.x}},${{d.y}})`);
    label.attr('x', d=>d.x).attr('y', d=>d.y);
  }});

  // Legend
  const legendEl = document.getElementById('graph-legend');
  const typesShown = [...new Set(GRAPH_DATA.nodes.map(n => n.type))];
  legendEl.innerHTML = typesShown.map(t =>
    `<div class="legend-item"><div class="legend-dot" style="background:${{NODE_COLORS[t]||'#888'}}"></div>${{t}}</div>`
  ).join('');
}}

function resetZoom() {{
  if (svg && zoom) svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity);
}}
function toggleLabels() {{
  showLabels = !showLabels;
  if (labelGroup) labelGroup.selectAll('text').style('display', showLabels ? 'block' : 'none');
}}
function toggleLinkLabels() {{
  showLinkLabels = !showLinkLabels;
  if (linkLabelGroup) linkLabelGroup.selectAll('text').style('display', showLinkLabels ? 'block' : 'none');
}}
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
