#!/usr/bin/env python3
"""
Mickey.AI SOC Security Knowledge Base & Advisory Engine.
Enriches vulnerability scan findings with theoretical attack vectors,
OWASP/CWE references, step-by-step prevention guides, and SOC triage priorities.
"""

ADVISORY_DB = {
    # -------------------------------------------------------------
    # INJECTION VULNERABILITIES
    # -------------------------------------------------------------
    "sqli_error": {
        "cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "owasp": "A03:2021 – Injection",
        "severity": "CRITICAL",
        "category": "Database Security / Injection",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Database Exfiltration: Adversaries can extract entire database contents (user credentials, PII, financial data) using UNION-based or error-based exfiltration.\n"
            "• Authentication Bypass: Attackers can inject SQL statements (e.g., ' OR 1=1--) into login forms to bypass authentication without valid credentials.\n"
            "• Data Tampering & Destruction: Injected UPDATE or DELETE queries can alter records, corrupt tables, or drop databases.\n"
            "• Remote Command Execution: In certain database configurations (e.g., xp_cmdshell in MSSQL, INTO OUTFILE in MySQL, pg_read_file in PostgreSQL), attackers can escalate to server-level execution."
        ),
        "prevention": (
            "1. Parameterized Queries (Prepared Statements):\n"
            "   - Python (sqlite3/psycopg2): cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n"
            "   - PHP (PDO): $stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id'); $stmt->execute(['id' => $id]);\n"
            "   - Node.js (pg/mysql2): db.query('SELECT * FROM users WHERE id = $1', [userId])\n"
            "2. Object-Relational Mapping (ORM): Utilize audited ORMs (SQLAlchemy, Django ORM, Prisma, Hibernate) with parameterized input.\n"
            "3. Least Privilege: Restrict database user permissions to only required tables and revoke administrative privileges.\n"
            "4. Web Application Firewall (WAF): Implement SQLi signature filtering and anomaly detection rules at the reverse proxy."
        ),
        "soc_recommendation": "Immediately alert application security team; review database query logs for suspicious patterns; enable database activity monitoring; deploy emergency WAF virtual patch."
    },

    "reflected_xss": {
        "cwe": "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "owasp": "A03:2021 – Injection",
        "severity": "HIGH",
        "category": "Client-Side Security / XSS",
        "soc_priority": "P2 - High",
        "attack_vectors": (
            "• Session Hijacking: Adversaries can steal session cookies or JWT tokens stored in localStorage and impersonate victims.\n"
            "• Credential Phishing: Injected DOM elements can render realistic login prompts to capture passwords.\n"
            "• Keylogging & Form Scraping: Malicious JavaScript can capture keystrokes, form submissions, and credit card numbers.\n"
            "• Forced Client-Side Actions: Attackers can perform unauthorized actions (e.g., changing email/password, initiating funds transfers) under the victim's session."
        ),
        "prevention": (
            "1. Context-Aware Output Encoding: HTML-encode all user input before rendering in web templates.\n"
            "2. Modern Frontend Frameworks: Use React, Vue, or Angular which automatically encode data-bound variables.\n"
            "3. Strict Content Security Policy (CSP): Deploy a strict CSP header without 'unsafe-inline' (e.g., default-src 'self'; script-src 'self' 'nonce-...').\n"
            "4. HttpOnly Cookies: Set HttpOnly flag on authentication cookies to prevent JavaScript access."
        ),
        "soc_recommendation": "Validate user-submitted parameters; inspect reverse proxy logs for encoded script tags (<script>, onload=); review Content Security Policy violations."
    },

    "ssti": {
        "cwe": "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
        "owasp": "A03:2021 – Injection",
        "severity": "CRITICAL",
        "category": "Server-Side Injection / SSTI",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Remote Code Execution (RCE): Attackers can break out of the template sandbox (Jinja2, Twig, Freemarker, Thymeleaf) and execute system commands.\n"
            "• Server Compromise: Read server environment variables, configuration files, and database passwords directly from the runtime context.\n"
            "• Lateral Movement: Use compromised web application node as a pivot into internal network segments."
        ),
        "prevention": (
            "1. Avoid User Input in Template Strings: Never concatenate untrusted input into template definition strings (e.g., render_template_string(f'Hello {user}')).\n"
            "2. Pass Variables into Context: Always pass user input as template variables: render_template('hello.html', user=user_input).\n"
            "3. Sandboxed Execution: Use restricted template environments (e.g., Jinja2 SandboxedEnvironment) and disable dangerous builtins."
        ),
        "soc_recommendation": "Isolate the compromised application container; audit template engine configurations; check for unexpected child processes spawned by web server."
    },

    "cmd_injection": {
        "cwe": "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "owasp": "A03:2021 – Injection",
        "severity": "CRITICAL",
        "category": "System Execution / Command Injection",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Full Server Takeover: Attackers can execute arbitrary operating system commands with the privileges of the web server (e.g., www-data, nginx).\n"
            "• Reverse Shells: Adversaries can establish persistent outbound connections to Command & Control (C2) servers.\n"
            "• Data Exfiltration: Download confidential source code, database dumps, and server keys.\n"
            "• Malware Deployment: Install rootkits, cryptominers, or ransomware across the hosting environment."
        ),
        "prevention": (
            "1. Avoid Shell Invocation: Never pass user input to system shells (system(), exec(), subprocess.Popen(..., shell=True)).\n"
            "2. Use Native APIs: Use language runtime libraries (e.g., Python os/shutil, Node.js fs) instead of invoking shell utilities (e.g., 'rm', 'ping', 'curl').\n"
            "3. Strict Input Whitelisting: If execution is mandatory, validate input against an exact regex whitelist (e.g., ^[a-zA-Z0-9_-]+$) and pass arguments as structured arrays with shell=False."
        ),
        "soc_recommendation": "Immediate incident response triage; inspect process execution logs (auditd, Sysmon) for suspicious shell commands (whoami, id, curl, nc); isolate the web host."
    },

    "lfi": {
        "cwe": "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "owasp": "A01:2021 – Broken Access Control",
        "severity": "CRITICAL",
        "category": "File System / Path Traversal",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Sensitive File Disclosure: Attackers can read sensitive system files (/etc/passwd, /etc/shadow, win.ini), environment secrets (.env), and source code.\n"
            "• Credential Harvesting: Extract cloud instance credentials, SSH private keys, and application configuration files.\n"
            "• Log Poisoning to RCE: By injecting PHP code into web server access logs and including the log file via LFI, adversaries can achieve Remote Code Execution."
        ),
        "prevention": (
            "1. Avoid User-Controlled File Paths: Do not pass parameter values directly to file include or read functions.\n"
            "2. Whitelist File Identifiers: Map user inputs to an internal dictionary/enum rather than filenames (e.g., page_map = {'home': 'home.php', 'about': 'about.php'}).\n"
            "3. Path Canonicalization: Resolve canonical path using os.path.realpath() / realpath() and verify it starts within the intended base directory."
        ),
        "soc_recommendation": "Audit web access logs for dot-dot-slash (../, %2e%2e%2f) sequences; verify file permission hardening on system files; disable PHP allow_url_include."
    },

    "ssrf": {
        "cwe": "CWE-918: Server-Side Request Forgery (SSRF)",
        "owasp": "A10:2021 – Server-Side Request Forgery (SSRF)",
        "severity": "CRITICAL",
        "category": "Network Security / SSRF",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Cloud Instance Credential Theft: Attackers query cloud metadata services (http://169.254.169.254/latest/meta-data/) to steal IAM role tokens and assume cloud administrative control.\n"
            "• Internal Port Scanning: Scan internal microservices, Redis, Elasticsearch, and databases unreachable from the public internet.\n"
            "• Remote Code Execution via Internal APIs: Trigger administrative API endpoints running inside internal private subnets."
        ),
        "prevention": (
            "1. Enforce Strict URL Whitelisting: Restrict outbound HTTP requests to an approved list of domain names and schemes (https only).\n"
            "2. Block Private IP Ranges: Validate destination IP and reject private/reserved ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254).\n"
            "3. IMDSv2 Cloud Hardening: Require token-based IMDSv2 (HTTP PUT token) on AWS EC2 and disable metadata access from web pods in Kubernetes."
        ),
        "soc_recommendation": "Check cloud metadata audit logs (AWS GuardDuty, CloudTrail); monitor egress traffic from web tier to 169.254.169.254; enforce egress firewall rules."
    },

    # -------------------------------------------------------------
    # EXPOSURES & MISCONFIGURATIONS
    # -------------------------------------------------------------
    "git_leak": {
        "cwe": "CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "CRITICAL",
        "category": "Source Code / Information Leak",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Complete Source Code Reconstruction: Attackers use automated tools to download the entire Git repository, commit history, and branches.\n"
            "• Hardcoded Secret Extraction: Disclose database connection strings, JWT secret keys, third-party API keys (Stripe, AWS, Sendgrid), and internal documentation.\n"
            "• Vulnerability Hunting: Review full backend source code offline to discover zero-day application vulnerabilities."
        ),
        "prevention": (
            "1. Block Web Server Access: In Nginx/Apache, configure global rules to deny all access to hidden dot-folders:\n"
            "   - Nginx: location ~ /\\. { deny all; return 404; }\n"
            "   - Apache: <DirectoryMatch \"/\\.\"> Require all denied </DirectoryMatch>\n"
            "2. Clean Deployment Pipelines: Ensure CI/CD build scripts do not copy the .git directory into public web root directories.\n"
            "3. Secret Scanning: Use tools like git-secrets or TruffleHog to detect and purge keys before commits."
        ),
        "soc_recommendation": "Immediately block access to .git on load balancers; rotate all secrets, database credentials, and API keys committed in the repository history."
    },

    "cloud_bucket": {
        "cwe": "CWE-732: Incorrect Permission Assignment for Critical Resource",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "HIGH",
        "category": "Cloud Infrastructure / Storage Exposure",
        "soc_priority": "P2 - High",
        "attack_vectors": (
            "• Data Leakage: Attackers can list and download public bucket contents (customer databases, invoices, backups, log files, PII).\n"
            "• Malicious Overwrite: If write permissions are also public, attackers can inject malicious JavaScript into hosted static assets, leading to stored XSS."
        ),
        "prevention": (
            "1. Enable Cloud Block Public Access: In AWS S3 / GCP Cloud Storage, enable 'Block all public access' at the account and bucket level.\n"
            "2. Enforce Least-Privilege IAM Policies: Restrict bucket access to authenticated IAM roles and signed URLs for end-user uploads/downloads.\n"
            "3. Continuous Cloud Posture Auditing: Use AWS Config / Cloud Asset Inventory to alert on unencrypted or public buckets."
        ),
        "soc_recommendation": "Audit S3 bucket access logs for unauthorized GET/LIST operations; enable S3 Block Public Access; inspect listed files for sensitive data exposure."
    },

    # -------------------------------------------------------------
    # SECURITY HEADERS & SSL/TLS
    # -------------------------------------------------------------
    "missing_hsts": {
        "cwe": "CWE-319: Cleartext Transmission of Sensitive Information",
        "owasp": "A02:2021 – Cryptographic Failures",
        "severity": "MEDIUM",
        "category": "Transport Layer Security / Headers",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• Man-in-the-Middle (MitM) SSL Stripping: Attackers on the same network (public Wi-Fi, malicious ISP) can downgrade HTTPS requests to plain HTTP.\n"
            "• Credential Sniffing: Intercept cleartext login credentials, session cookies, and sensitive API payloads in transit."
        ),
        "prevention": (
            "1. Deploy HSTS Header: Add Strict-Transport-Security with at least 1 year duration and include subdomains:\n"
            "   - Nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
            "   - Apache: Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n"
            "2. Submit Domain to HSTS Preload List: Submit target to https://hstspreload.org so modern browsers enforce HTTPS automatically."
        ),
        "soc_recommendation": "Configure reverse proxy / CDN edge to enforce HSTS headers across all hostnames; ensure automatic HTTP to HTTPS 301 redirection."
    },

    "missing_csp": {
        "cwe": "CWE-1021: Improper Restriction of Rendered UI Layers or Frames",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "HIGH",
        "category": "Client-Side Defense / Headers",
        "soc_priority": "P2 - High",
        "attack_vectors": (
            "• Unrestricted XSS Payload Execution: In the absence of CSP, any injected script executes without restriction.\n"
            "• Unauthorized Data Exfiltration: Injected scripts can send sensitive data to arbitrary attacker-controlled remote endpoints.\n"
            "• Unauthorized Resource Loading: Malicious stylesheets, iframes, and fonts can be loaded from external rogue domains."
        ),
        "prevention": (
            "1. Implement Content-Security-Policy (CSP): Define trusted script and resource sources:\n"
            "   - Header: Content-Security-Policy: default-src 'self'; script-src 'self' https://trustedcdn.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;\n"
            "2. Report-Only Mode for Testing: Test CSP rules using Content-Security-Policy-Report-Only with a report-uri endpoint before enforcing."
        ),
        "soc_recommendation": "Implement and tune CSP headers at CDN or reverse proxy layer; configure CSP violation reporting endpoint to monitor attack attempts."
    },

    "missing_xfo": {
        "cwe": "CWE-1021: Improper Restriction of Rendered UI Layers or Frames ('Clickjacking')",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "category": "UI Layer / Clickjacking",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• Clickjacking & UI Redressing: Attackers can embed the target website in a transparent <iframe> on an attacker-controlled page.\n"
            "• Tricked User Actions: Victims believe they are clicking on the attacker's page, but are actually clicking buttons on the embedded target (e.g., 'Delete Account', 'Confirm Payment')."
        ),
        "prevention": (
            "1. Deploy X-Frame-Options Header:\n"
            "   - Nginx: add_header X-Frame-Options \"DENY\" always; (or \"SAMEORIGIN\")\n"
            "   - Apache: Header always set X-Frame-Options \"DENY\"\n"
            "2. Use CSP frame-ancestors: Content-Security-Policy: frame-ancestors 'none'; (or 'self')."
        ),
        "soc_recommendation": "Ensure X-Frame-Options is set to DENY or SAMEORIGIN across all authenticated web portals."
    },

    "missing_xcto": {
        "cwe": "CWE-16: Configuration",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "category": "Browser Security / MIME Sniffing",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• MIME-Confusion Attacks: Browsers might override the declared Content-Type header and execute non-executable files (e.g., uploaded avatar image containing script tags) as JavaScript.\n"
            "• Cross-Site Scripting via File Uploads: Uploaded text or image files can be interpreted as HTML/JS."
        ),
        "prevention": (
            "1. Add X-Content-Type-Options Header:\n"
            "   - Nginx: add_header X-Content-Type-Options \"nosniff\" always;\n"
            "   - Apache: Header always set X-Content-Type-Options \"nosniff\""
        ),
        "soc_recommendation": "Enforce nosniff header on all static asset servers and API endpoints."
    },

    "ssl_deprecated": {
        "cwe": "CWE-326: Inadequate Encryption Strength",
        "owasp": "A02:2021 – Cryptographic Failures",
        "severity": "CRITICAL",
        "category": "Transport Layer Cryptography",
        "soc_priority": "P1 - Critical Urgent",
        "attack_vectors": (
            "• Protocol Cryptanalysis (POODLE, BEAST, DROWN): Deprecated protocols (TLS 1.0, TLS 1.1, SSLv3) have known architectural vulnerabilities allowing MitM decryption of encrypted traffic.\n"
            "• Compliance Failure: Fails PCI-DSS, HIPAA, and NIST 800-52r2 cryptographic compliance standards."
        ),
        "prevention": (
            "1. Disable TLS 1.0 and TLS 1.1: Configure web servers and load balancers to only accept TLSv1.2 and TLSv1.3:\n"
            "   - Nginx: ssl_protocols TLSv1.2 TLSv1.3;\n"
            "   - Apache: SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"
        ),
        "soc_recommendation": "Update TLS termination profiles on edge reverse proxies/load balancers to only permit TLS 1.2 and TLS 1.3."
    },

    "ssl_weak_cipher": {
        "cwe": "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
        "owasp": "A02:2021 – Cryptographic Failures",
        "severity": "HIGH",
        "category": "Transport Layer Cryptography",
        "soc_priority": "P2 - High",
        "attack_vectors": (
            "• Cryptanalytic Decryption: Weak ciphers (RC4, 3DES, DES, export ciphers, non-PFS ciphers) can be broken computationally by sophisticated adversaries.\n"
            "• Loss of Forward Secrecy: Without Diffie-Hellman Ephemeral (DHE/ECDHE) key exchange, captured traffic can be decrypted retroactively if the server private key is ever exposed."
        ),
        "prevention": (
            "1. Enforce Modern Cipher Suites: Use Mozilla Recommended Modern or Intermediate cipher suites:\n"
            "   - Nginx: ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384';"
        ),
        "soc_recommendation": "Update server cipher suite configurations to enforce Authenticated Encryption with Associated Data (AEAD) with Perfect Forward Secrecy."
    },

    "cookie_no_secure": {
        "cwe": "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "HIGH",
        "category": "Session Management / Cookie Security",
        "soc_priority": "P2 - High",
        "attack_vectors": (
            "• Cleartext Session Leak: If a user sends an unencrypted HTTP request, cookies without the Secure flag are transmitted in plaintext over the wire, allowing eavesdropping and session theft."
        ),
        "prevention": (
            "1. Set Secure Attribute on All Cookies:\n"
            "   - Set-Cookie: session_id=xyz; Secure; HttpOnly; SameSite=Lax\n"
            "   - Framework configs: SESSION_COOKIE_SECURE = True (Django), secure: true (Express.js)"
        ),
        "soc_recommendation": "Audit application cookie generation middleware and enforce Secure flag on all Set-Cookie headers."
    },

    "cookie_no_httponly": {
        "cwe": "CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "category": "Session Management / Cookie Security",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• XSS-Based Token Exfiltration: Any cross-site scripting flaw can read document.cookie and exfiltrate authentication tokens to an attacker."
        ),
        "prevention": (
            "1. Set HttpOnly Attribute on Authentication Cookies:\n"
            "   - Set-Cookie: auth_token=abc123; HttpOnly; Secure; SameSite=Strict"
        ),
        "soc_recommendation": "Configure session cookie configuration to include HttpOnly across all web frameworks."
    },

    "cors_wildcard": {
        "cwe": "CWE-942: Permissive Cross-Domain Policy with Untrusted Domains",
        "owasp": "A01:2021 – Broken Access Control",
        "severity": "MEDIUM",
        "category": "Cross-Origin Security / CORS",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• Cross-Origin Data Harvesting: Any malicious website visited by an authenticated victim can make cross-origin AJAX requests and read sensitive API response payloads."
        ),
        "prevention": (
            "1. Restrict CORS Allowed Origins: Explicitly validate the Origin header against a strict whitelist of approved front-end domains instead of reflecting '*' or 'null'."
        ),
        "soc_recommendation": "Review CORS origin validation logic in backend API gateways and remove wildcard policies on authenticated endpoints."
    },

    "server_header": {
        "cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "category": "Reconnaissance / Information Disclosure",
        "soc_priority": "P4 - Low / Hardening",
        "attack_vectors": (
            "• Targeted Exploit Matching: Disclosing exact web server software and version numbers (e.g., Apache 2.4.49, Nginx 1.14.0) allows attackers to look up known CVEs and deploy targeted exploit payloads."
        ),
        "prevention": (
            "1. Suppress Server Banners:\n"
            "   - Nginx: server_tokens off;\n"
            "   - Apache: ServerTokens Prod; ServerSignature Off\n"
            "   - PHP: expose_php = Off"
        ),
        "soc_recommendation": "Disable version disclosure in web server configuration files."
    },

    "open_redirect": {
        "cwe": "CWE-601: URL Redirection to Untrusted Site ('Open Redirect')",
        "owasp": "A01:2021 – Broken Access Control",
        "severity": "MEDIUM",
        "category": "Authentication / Open Redirect",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• Spear Phishing & Credential Harvesters: Attackers craft phishing links with the legitimate domain name (e.g., https://trusted.com/login?redirect=https://evil.com) to deceive victims into entering credentials on rogue clones.\n"
            "• OAuth Token Theft: Bypasses OAuth redirect_uri validation to leak authentication codes to external attacker servers."
        ),
        "prevention": (
            "1. Use Relative URLs: Force redirect destinations to start with a single forward slash ('/page') and disallow double slashes ('//').\n"
            "2. Destination Whitelisting: Validate full URLs against an explicit whitelist of trusted internal domain names before redirecting."
        ),
        "soc_recommendation": "Review parameter validation for redirect endpoints; ensure WAF blocks off-domain redirection targets."
    },

    "missing_spf": {
        "cwe": "CWE-345: Insufficient Verification of Data Authenticity",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "category": "Email Security / Domain Spoofing",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• Business Email Compromise (BEC): Adversaries can send forged phishing emails appearing directly from @yourdomain.com to employees, clients, or vendors.\n"
            "• Domain Reputation Damage: Rogue spam campaigns spoofing the domain can result in blacklisting by spam filters (Spamhaus, Barracuda)."
        ),
        "prevention": (
            "1. Publish SPF TXT Record: Define authorized outbound mail server IPs in DNS:\n"
            "   - Record: v=spf1 include:_spf.google.com include:mailgun.org ip4:198.51.100.1 -all\n"
            "   - Use hard fail (-all) rather than soft fail (~all) once verified."
        ),
        "soc_recommendation": "Coordinate with IT/DNS administrators to publish an authorized SPF TXT record."
    },

    "missing_dmarc": {
        "cwe": "CWE-345: Insufficient Verification of Data Authenticity",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "category": "Email Security / Domain Spoofing",
        "soc_priority": "P3 - Medium",
        "attack_vectors": (
            "• Direct Domain Email Impersonation: Without DMARC enforcement, receiving mail servers cannot verify whether SPF/DKIM failures should result in message rejection, allowing spoofed emails into inboxes."
        ),
        "prevention": (
            "1. Deploy DMARC TXT Record at _dmarc.domain.com:\n"
            "   - Phase 1 (Monitoring): v=DMARC1; p=none; rua=mailto:dmarc-reports@domain.com\n"
            "   - Phase 2 (Enforcement): v=DMARC1; p=reject; rua=mailto:dmarc-reports@domain.com; aspf=s; adkim=s"
        ),
        "soc_recommendation": "Implement DMARC policy starting with p=none for 30 days of monitoring, then graduate to p=quarantine and p=reject."
    }
}


def enrich_finding(finding: dict) -> dict:
    """
    Enriches a raw scanner finding with theoretical attack vectors,
    OWASP Top 10 mappings, CWE definitions, and actionable SOC prevention guidance.
    """
    fid = finding.get("id", "")
    vuln_type = finding.get("type", "")
    
    # Lookup by ID first, then fallback to match by type
    adv = ADVISORY_DB.get(fid)
    if not adv:
        for k, v in ADVISORY_DB.items():
            if k in fid or k.lower() in vuln_type.lower():
                adv = v
                break

    if adv:
        finding["cwe"] = adv["cwe"]
        finding["owasp"] = adv["owasp"]
        finding["soc_priority"] = adv["soc_priority"]
        finding["category"] = adv["category"]
        finding["attack_vectors"] = adv["attack_vectors"]
        finding["prevention"] = adv["prevention"]
        finding["soc_recommendation"] = adv["soc_recommendation"]
    else:
        # Generic fallback
        sev = finding.get("severity", "INFO")
        finding["cwe"] = "CWE-200: Information Exposure" if sev in ("LOW", "INFO") else "CWE-16: Configuration"
        finding["owasp"] = "A05:2021 – Security Misconfiguration"
        finding["soc_priority"] = "P2 - High" if sev == "HIGH" else ("P1 - Critical" if sev == "CRITICAL" else "P3 - Medium")
        finding["category"] = vuln_type or "General Security Finding"
        finding["attack_vectors"] = f"Adversaries can utilize this {vuln_type} condition to gather intelligence or manipulate application behavior."
        finding["prevention"] = "Review component configuration against OWASP security guidelines and apply vendor security patches."
        finding["soc_recommendation"] = "Review application security posture and verify proper defense-in-depth controls."

    return finding
