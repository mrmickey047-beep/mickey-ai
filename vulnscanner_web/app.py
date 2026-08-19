#!/usr/bin/env python3
"""
Mickey.AI Web Vulnerability Scanner Backend Server.
Built with aiohttp for async real-time event streaming and REST APIs.
"""

import asyncio
import concurrent.futures
import json
import os
import re
import uuid
from datetime import datetime
from aiohttp import web
from scanner_core import WebScannerRunner

# In-memory storage for active scans and subscribers
SCANS = {}
SUBSCRIBERS = {}  # scan_id -> set of asyncio.Queue

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# Thread pool for running background scanner threads without blocking async event loop
executor = concurrent.futures.ThreadPoolExecutor(max_workers=8)


def clean_domain(domain_input: str) -> str:
    """Sanitizes and extracts the pure hostname from user input."""
    d = domain_input.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0]
    d = d.split(":")[0]
    return d


def notify_subscribers(scan_id: str, event_type: str, data: dict):
    """Pushes an event to all connected SSE clients for a scan."""
    payload = json.dumps({"event": event_type, "data": data})
    if scan_id in SUBSCRIBERS:
        for q in list(SUBSCRIBERS[scan_id]):
            try:
                q.put_nowait(payload)
            except Exception:
                pass


def run_scan_worker(loop, scan_id: str, domain: str, threads: int, full_scan: bool, stealth: bool):
    """Background worker function executed in the thread pool."""
    def callback(evt, data):
        # Dispatch to async event loop safely
        if loop and not loop.is_closed():
            loop.call_soon_threadsafe(notify_subscribers, scan_id, evt, data)

    output_dir = os.path.join(REPORTS_DIR, scan_id)
    runner = WebScannerRunner(
        scan_id=scan_id,
        domain=domain,
        threads=threads,
        full_scan=full_scan,
        stealth=stealth,
        output_dir=output_dir,
        event_callback=callback
    )
    SCANS[scan_id]["runner"] = runner
    results = runner.run()
    SCANS[scan_id]["results"] = results
    SCANS[scan_id]["status"] = results.get("status", "completed")


async def index_handler(request):
    """Serves the main frontend dashboard."""
    index_path = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_path):
        return web.FileResponse(index_path)
    return web.Response(text="Mickey.AI Web Scanner - Frontend not found", status=404)


async def api_start_scan(request):
    """POST /api/scan - Initiates a new scan."""
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    raw_domain = data.get("domain", "")
    domain = clean_domain(raw_domain)
    if not domain or len(domain) < 3 or "." not in domain:
        return web.json_response({"error": "Please provide a valid domain name (e.g., example.com)"}, status=400)

    threads = int(data.get("threads", 25))
    full_scan = bool(data.get("full_scan", False))
    stealth = bool(data.get("stealth", False))

    scan_id = str(uuid.uuid4())[:8]
    SCANS[scan_id] = {
        "scan_id": scan_id,
        "domain": domain,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": "running",
        "progress": 0,
        "current_phase": "Queued",
        "results": None
    }
    SUBSCRIBERS[scan_id] = set()

    # Launch background scan in thread pool
    loop = asyncio.get_running_loop()
    loop.run_in_executor(
        executor, run_scan_worker, loop, scan_id, domain, threads, full_scan, stealth
    )

    return web.json_response({
        "success": True,
        "scan_id": scan_id,
        "domain": domain,
        "message": f"Scan initiated for {domain}"
    })


async def api_scan_events(request):
    """GET /api/scan/{id}/events - SSE Stream for real-time logs and progress."""
    scan_id = request.match_info.get("id")
    if scan_id not in SCANS:
        return web.Response(text="Scan not found", status=404)

    response = web.StreamResponse(
        status=200,
        reason='OK',
        headers={
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
            'Access-Control-Allow-Origin': '*'
        }
    )
    await response.prepare(request)

    q = asyncio.Queue()
    SUBSCRIBERS.setdefault(scan_id, set()).add(q)

    # Initial state push
    initial_data = SCANS[scan_id].get("results") or {
        "progress": SCANS[scan_id].get("progress", 0),
        "phase": SCANS[scan_id].get("current_phase", "Running"),
        "status": SCANS[scan_id].get("status", "running")
    }
    await response.write(f"data: {json.dumps({'event': 'init', 'data': initial_data})}\n\n".encode('utf-8'))

    try:
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=20.0)
                await response.write(f"data: {msg}\n\n".encode('utf-8'))
            except asyncio.TimeoutError:
                # Keepalive comment
                await response.write(b": keepalive\n\n")
    except (asyncio.CancelledError, ConnectionResetError):
        pass
    finally:
        if scan_id in SUBSCRIBERS and q in SUBSCRIBERS[scan_id]:
            SUBSCRIBERS[scan_id].remove(q)

    return response


async def api_scan_status(request):
    """GET /api/scan/{id}/status - Polling endpoint for scan results."""
    scan_id = request.match_info.get("id")
    if scan_id not in SCANS:
        return web.json_response({"error": "Scan not found"}, status=404)

    scan_info = SCANS[scan_id]
    results = scan_info.get("results")
    if results:
        return web.json_response(results)
    
    runner = scan_info.get("runner")
    if runner:
        return web.json_response(runner.results)

    return web.json_response(scan_info)


async def api_scan_report_html(request):
    """GET /api/scan/{id}/report/html - Returns the generated standalone HTML report."""
    scan_id = request.match_info.get("id")
    report_file = os.path.join(REPORTS_DIR, scan_id, "scan_report.html")
    if os.path.exists(report_file):
        return web.FileResponse(report_file)
    return web.Response(text="Report not ready or not found", status=404)


async def api_scan_report_json(request):
    """GET /api/scan/{id}/report/json - Downloads the raw JSON report."""
    scan_id = request.match_info.get("id")
    report_file = os.path.join(REPORTS_DIR, scan_id, "scan_report.json")
    if os.path.exists(report_file):
        return web.FileResponse(report_file, headers={
            'Content-Disposition': f'attachment; filename="mickey_scan_{scan_id}.json"'
        })
    return web.Response(text="Report not ready or not found", status=404)


async def api_list_scans(request):
    """GET /api/scans - Returns list of past/active scans."""
    scan_list = []
    for sid, data in SCANS.items():
        res = data.get("results") or {}
        scan_list.append({
            "scan_id": sid,
            "domain": data.get("domain"),
            "timestamp": data.get("timestamp"),
            "status": data.get("status"),
            "critical_count": res.get("critical_count", 0),
            "high_count": res.get("high_count", 0),
            "medium_count": res.get("medium_count", 0),
            "low_count": res.get("low_count", 0),
            "info_count": res.get("info_count", 0),
            "findings_count": len(res.get("findings", [])),
        })
    scan_list.sort(key=lambda x: x["timestamp"], reverse=True)
    return web.json_response({"scans": scan_list})


def create_app():
    app = web.Application()
    app.router.add_get("/", index_handler)
    app.router.add_post("/api/scan", api_start_scan)
    app.router.add_get("/api/scan/{id}/events", api_scan_events)
    app.router.add_get("/api/scan/{id}/status", api_scan_status)
    app.router.add_get("/api/scan/{id}/report/html", api_scan_report_html)
    app.router.add_get("/api/scan/{id}/report/json", api_scan_report_json)
    app.router.add_get("/api/scans", api_list_scans)
    app.router.add_static("/static", STATIC_DIR)
    return app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"============================================================")
    print(f"🛡️  Mickey.AI Vulnerability Scanner Web Application")
    print(f"⚡  Dashboard running at: http://localhost:{port}")
    print(f"============================================================")
    web.run_app(create_app(), host="0.0.0.0", port=port)
