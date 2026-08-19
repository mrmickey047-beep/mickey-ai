# 🛡️ Mickey.AI Vulnerability Scanner Web Application

A high-performance web interface and async backend API built for automated vulnerability scanning, reconnaissance, and security audit reporting.

---

## 🚀 Quick Start

### 1. Launch the Web Application
Run the web server from the project directory:

```bash
cd /home/mickey/vulnscanner_web
python3 app.py
```

Open your browser at **[http://localhost:8080](http://localhost:8080)**.

---

## ⚡ Performance & Efficiency Optimizations

1. **HTTP Connection Pooling (`requests.Session` + `urllib3.PoolManager`)**:
   - Reuses TCP handshakes and SSL/TLS sessions across all web vulnerability, endpoint fuzzing, and security header checks, resulting in up to **4x–5x faster scan speeds**.
2. **Parallel Multi-Source OSINT Reconnaissance**:
   - Simultaneously queries Certificate Transparency logs (`crt.sh`, `CertSpotter`), Wayback Machine, CSP headers, and DNS brute-forcing in parallel worker threads.
3. **High-Speed Socket Probing**:
   - Tuned socket timeouts (0.6s) with parallel worker threads for fast port and service enumeration.
4. **Concurrent Vulnerability Testing**:
   - Executes SQLi, XSS, Path Traversal, and Host Header injection checks concurrently across endpoints.
5. **Real-time Server-Sent Events (SSE)**:
   - Non-blocking real-time event streaming to the dashboard UI.

---

## 📋 Features

- **🌐 Interactive Dark SOC Dashboard**: Clean, responsive UI with real-time progress bar, phase indicators, and live console logs.
- **⚡ Real-Time Streaming**: Uses Server-Sent Events (SSE) to stream live terminal logs, port discoveries, and vulnerability findings to the browser without page reloads.
- **🔍 7-Phase Security Analysis**:
  1. Target Domain Resolution & IP Verification
  2. Subdomain Enumeration (crt.sh, CertSpotter, Wayback Machine, CSP, DNS Brute-force)
  3. Network Port & Service Discovery (TCP socket probing)
  4. SSL/TLS Cryptographic Analysis & HTTP Security Headers (HSTS, CSP, XFO, CORS, Cookies)
  5. Administrative Endpoint & Sensitive File Fuzzing
  6. Injection & Flaw Detection (SQLi, XSS, Path Traversal / LFI, Host Header Reflection)
  7. Technology Fingerprinting (Web Server, CMS, Frameworks, CDNs) & Cloud Bucket Exposure Auditing
- **📊 Vulnerability Analytics**:
  - Interactive Severity Distribution Chart (Chart.js)
  - Color-coded severity tags (Critical, High, Medium, Low, Info)
  - Filterable findings table with real-time keyword search and evidence snippets
- **📥 Report Exports**:
  - Download Standalone HTML Reports
  - Export Raw JSON Data
  - Direct Print / PDF format
- **📜 Session Scan History**: Track and revisit past scans conducted during the session.

---

## 🏗️ Project Architecture

```
/home/mickey/vulnscanner_web/
├── app.py              # Async web server (aiohttp) with REST APIs & SSE event streaming
├── scanner_core.py     # High-performance scanner engine with connection pooling & concurrency
├── static/
│   └── index.html      # Modern dashboard UI (Tailwind CSS, Chart.js, FontAwesome)
└── reports/            # Saved HTML and JSON reports per scan ID
```

---

## 📡 REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/scan` | Initiates a new scan (`{"domain": "example.com", "threads": 25, "full_scan": false, "stealth": false}`) |
| `GET` | `/api/scan/{id}/events` | SSE event stream for real-time logs, progress, and updates |
| `GET` | `/api/scan/{id}/status` | Get current scan status and JSON report results |
| `GET` | `/api/scan/{id}/report/html` | View/download standalone HTML security report |
| `GET` | `/api/scan/{id}/report/json` | Download raw JSON security report |
| `GET` | `/api/scans` | List all scans conducted in the session |
