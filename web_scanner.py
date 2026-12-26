#!/usr/bin/env python3
"""
Port Scanner (educational tool) - web version
=============================================

The same scanner as port_scanner.py, but it runs as a small web server so
you can open it in a browser, or host it on a server for other people.
Still standard library only: nothing to install with pip.

How the pieces fit together:

    Browser (HTML page + JavaScript)
        |  1. POST /api/scan        {"target", "ports", "timeout"}  -> {"id"}
        |  2. GET  /api/scan/<id>?since=N   (asked every 0.4 s)     -> new results
        |  3. POST /api/scan/<id>/stop
        |  4. GET  /api/scan/<id>/report    -> the .txt report download
        v
    This file (http.server)  --->  Scanner from port_scanner.py (PART A)

IMPORTANT: when this runs on a server, the SERVER does the scanning, not
the visitor's computer. A public scanner that anyone can point anywhere
gets abused, and the scans would come from your server's IP address.
So in public mode you must list the targets that are allowed (--allow).

Run it:
    python3 web_scanner.py                        # http://127.0.0.1:8080, just for you
    python3 web_scanner.py --public --allow scanme.nmap.org,192.168.1.10
                                                  # listens on every network card
Hosting platforms (Render, Railway, a VPS...) usually give the port in the
PORT environment variable; this file reads it automatically.
"""

import argparse
import json
import os
import queue
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# Reuse the scanning engine from the desktop app (it never imports tkinter
# at the top, so this works on a server with no screen).
from port_scanner import (DEFAULT_TIMEOUT, COMMON_PORTS_TEXT, Scanner, build_report,
                          clean_target, describe_ports, get_service_name,
                          parse_ports, parse_timeout)

MAX_RUNNING_SCANS = 3        # protect the server: at most this many scans at once
FORGET_AFTER = 30 * 60       # seconds before a finished scan is removed from memory

# Filled in from the command line in main().
ALLOWED_TARGETS = set()      # empty = any target (only allowed in private mode)


# ---------------------------------------------------------------------------
# A "job" = one scan started from the browser
# ---------------------------------------------------------------------------
class Job:
    """
    Wraps a Scanner and collects its messages so the browser can ask
    "what is new since result number N?" again and again.
    """

    def __init__(self, target, ports, timeout):
        self.id = uuid.uuid4().hex
        self.target = target
        self.ports = ports
        self.ip = ""
        self.error = ""
        self.results = []                # list of (port, state, banner) in arrival order
        self.done = False
        self.stopped_early = False
        self.duration = 0.0
        self.started_at = datetime.now()
        self.started_clock = time.time()
        self.lock = threading.Lock()     # several browser requests may read at once
        self.messages = queue.Queue()
        self.scanner = Scanner(target, ports, timeout, self.messages)
        self.scanner.start()

    def collect(self):
        """Move everything the scanner posted into this job's lists."""
        with self.lock:
            while True:
                try:
                    msg = self.messages.get_nowait()
                except queue.Empty:
                    return
                if msg[0] == "resolved":
                    self.ip = msg[2]
                elif msg[0] == "result":
                    self.results.append(msg[1:])
                elif msg[0] == "error":
                    self.error = msg[1]
                elif msg[0] == "done":
                    self.done = True
                    self.stopped_early, self.duration = msg[1], msg[2]

    def status(self, since):
        """Everything the page needs, with only the results it has not seen yet."""
        self.collect()
        with self.lock:
            counts = {"open": 0, "closed": 0, "filtered": 0}
            for _, state, _ in self.results:
                counts[state] += 1
            new = [{"port": p, "state": s, "service": get_service_name(p), "banner": b}
                   for p, s, b in self.results[since:]]
            return {
                "target": self.target, "ip": self.ip, "error": self.error,
                "ports_text": describe_ports(self.ports), "total": len(self.ports),
                "checked": len(self.results), "counts": counts, "new": new,
                "next": len(self.results), "done": self.done,
                "stopped_early": self.stopped_early,
                "elapsed": self.duration if self.done else time.time() - self.started_clock,
            }


JOBS = {}
JOBS_LOCK = threading.Lock()


def forget_old_jobs():
    """Drop finished scans older than FORGET_AFTER so memory does not grow forever."""
    now = time.time()
    with JOBS_LOCK:
        for job_id in [i for i, j in JOBS.items()
                       if j.done and now - j.started_clock > FORGET_AFTER]:
            del JOBS[job_id]


def start_job(data):
    """Check the form values sent by the page and start a scan. Returns a Job."""
    target = clean_target(str(data.get("target", "")))
    if not target:
        raise ValueError("Please enter a website or IP address.")
    if ALLOWED_TARGETS and target.lower() not in ALLOWED_TARGETS:
        raise ValueError("This server only allows scanning: "
                         + ", ".join(sorted(ALLOWED_TARGETS)) + ".")
    ports = parse_ports(str(data.get("ports", "")))
    timeout = parse_timeout(str(data.get("timeout", DEFAULT_TIMEOUT)))
    forget_old_jobs()
    for job in list(JOBS.values()):
        job.collect()                     # refresh "done" before counting
    with JOBS_LOCK:
        if sum(1 for j in JOBS.values() if not j.done) >= MAX_RUNNING_SCANS:
            raise ValueError("The server is busy with other scans. Try again in a minute.")
        job = Job(target, ports, timeout)
        JOBS[job.id] = job
    return job


# ---------------------------------------------------------------------------
# The web server: one method per kind of request
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "PortScanner/2.0"

    # ----- small helpers to send answers -----
    def send_json(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def find_job(self, job_id):
        job = JOBS.get(job_id)
        if job is None:
            self.send_json({"error": "Scan not found (it may have expired)."}, 404)
        return job

    # ----- GET: the page, scan progress, the report -----
    def do_GET(self):
        url = urlparse(self.path)
        parts = [p for p in url.path.split("/") if p]
        if not parts:
            page = PAGE.replace("__COMMON__", COMMON_PORTS_TEXT)
            page = page.replace("__ALLOWED__", json.dumps(sorted(ALLOWED_TARGETS)))
            page = page.replace("__TIMEOUT__", str(DEFAULT_TIMEOUT))
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif len(parts) == 3 and parts[:2] == ["api", "scan"]:
            job = self.find_job(parts[2])
            if job:
                since = int(parse_qs(url.query).get("since", ["0"])[0] or 0)
                self.send_json(job.status(max(0, since)))
        elif len(parts) == 4 and parts[:2] == ["api", "scan"] and parts[3] == "report":
            job = self.find_job(parts[2])
            if job:
                job.collect()
                text = build_report(job.target, job.ip, job.ports, job.results,
                                    job.started_at, job.duration, job.stopped_early)
                body = text.encode()
                name = f"scan_{job.target}_{job.started_at:%Y%m%d_%H%M%S}.txt"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        else:
            self.send_json({"error": "Not found"}, 404)

    # ----- POST: start or stop a scan -----
    def do_POST(self):
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        if parts == ["api", "scan"]:
            try:
                length = min(int(self.headers.get("Content-Length", 0)), 10_000)
                try:
                    data = json.loads(self.rfile.read(length) or b"{}")
                except ValueError:
                    raise ValueError("The request was not valid JSON.")
                if not isinstance(data, dict):
                    raise ValueError("The request was not valid JSON.")
                job = start_job(data)
            except ValueError as err:          # also catches bad JSON
                self.send_json({"error": str(err)}, 400)
                return
            self.send_json({"id": job.id})
        elif len(parts) == 4 and parts[:2] == ["api", "scan"] and parts[3] == "stop":
            job = self.find_job(parts[2])
            if job:
                job.scanner.stop()
                self.send_json({"ok": True})
        else:
            self.send_json({"error": "Not found"}, 404)

    def log_message(self, fmt, *args):
        # Keep the terminal quiet: only print scan starts and errors.
        if "/api/scan/" not in self.path:
            super().log_message(fmt, *args)


# ---------------------------------------------------------------------------
# The page the browser shows (HTML + CSS + JavaScript in one string)
# ---------------------------------------------------------------------------
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Port Scanner</title>
<style>
  :root { --bg:#0b1220; --card:#131c2e; --card2:#1b263b; --border:#26324a;
          --text:#e6ebf5; --muted:#8b97ad; --accent:#38bdf8; --green:#34d399;
          --amber:#fbbf24; --grey:#64748b; --red:#f87171; color-scheme:dark; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text);
         font:15px/1.45 Inter, "Segoe UI", system-ui, sans-serif; }
  .wrap { max-width:1040px; margin:0 auto; padding:28px 20px 40px; }
  header { display:flex; align-items:baseline; gap:12px; flex-wrap:wrap; margin-bottom:18px; }
  h1 { font-size:26px; margin:0; }
  .sub { color:var(--muted); }
  .badge { margin-left:auto; font-size:11px; font-weight:700; letter-spacing:.06em;
           color:var(--accent); background:var(--card2); padding:4px 8px; border-radius:6px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }
  .grid { display:grid; grid-template-columns:3fr 2fr 90px; gap:16px; }
  label { display:block; font-size:11px; font-weight:700; letter-spacing:.06em;
          color:var(--muted); margin-bottom:6px; }
  input { width:100%; padding:11px 12px; border-radius:8px; border:1px solid var(--border);
          background:var(--card2); color:var(--text); font:inherit; }
  input:focus { outline:none; border-color:var(--accent); }
  .mono, td { font-family:"JetBrains Mono", Consolas, Menlo, monospace; }
  .hint { color:var(--muted); font-size:13px; margin-top:6px; }
  .chips { display:flex; gap:6px; margin-top:6px; }
  button { font:inherit; border:0; border-radius:8px; cursor:pointer; padding:10px 16px;
           background:var(--card2); color:var(--text); }
  button:hover:not(:disabled) { background:var(--border); }
  button:disabled { opacity:.45; cursor:default; }
  .chip { font-size:12px; padding:4px 10px; }
  .primary { background:var(--accent); color:#05202e; font-weight:700; padding:11px 22px; }
  .primary:hover:not(:disabled) { background:#7dd3fc; }
  .actions { display:flex; gap:8px; align-items:center; margin-top:18px; flex-wrap:wrap; }
  .warn { margin-left:auto; color:var(--amber); font-size:13px; }
  .error { color:var(--red); margin-top:12px; }
  .stats { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:16px 0; }
  .stat { background:var(--card); border:1px solid var(--border); border-radius:12px;
          padding:12px 18px; border-left:4px solid var(--c); }
  .stat span { font-size:11px; font-weight:700; letter-spacing:.06em; color:var(--muted); }
  .stat b { display:block; font-size:28px; color:var(--c); }
  .top { display:flex; align-items:center; gap:12px; }
  .top h2 { font-size:17px; margin:0; }
  .top label { margin:0 0 0 auto; display:flex; gap:6px; align-items:center;
               font-size:13px; font-weight:400; letter-spacing:0; }
  .top input { width:auto; }
  .status { color:var(--muted); font-size:13px; margin:2px 0 10px; }
  .bar { height:6px; background:var(--card2); border-radius:3px; overflow:hidden; margin-bottom:12px; }
  .bar div { height:100%; width:0; background:var(--accent); transition:width .2s; }
  .table { max-height:420px; overflow:auto; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th { position:sticky; top:0; background:var(--card2); color:var(--muted); text-align:left;
       font-size:11px; letter-spacing:.06em; padding:9px 10px; }
  td { padding:8px 10px; border-bottom:1px solid var(--border); word-break:break-word; }
  tr.open td { color:var(--green); } tr.closed td { color:var(--grey); }
  tr.filtered td { color:var(--amber); }
  .empty { text-align:center; color:var(--muted); padding:48px 0; }
  @media (max-width:720px) { .grid { grid-template-columns:1fr; }
    .stats { grid-template-columns:repeat(2,1fr); } .warn { margin-left:0; } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>◉ Port Scanner</h1>
    <span class="sub">Find which network services a computer is running</span>
    <span class="badge">WEB APP</span>
  </header>

  <form class="card" id="form">
    <div class="grid">
      <div>
        <label for="target">TARGET</label>
        <input id="target" value="scanme.nmap.org" autocomplete="off">
        <div class="hint" id="target-hint">Website, IP address or URL, e.g. scanme.nmap.org</div>
      </div>
      <div>
        <label for="ports">PORTS</label>
        <input id="ports" class="mono" value="1-1024">
        <div class="chips">
          <button type="button" class="chip" data-ports="__COMMON__">Common</button>
          <button type="button" class="chip" data-ports="1-1024">1-1024</button>
          <button type="button" class="chip" data-ports="1-65535">All 65535</button>
        </div>
      </div>
      <div>
        <label for="timeout">TIMEOUT (S)</label>
        <input id="timeout" class="mono" value="__TIMEOUT__">
      </div>
    </div>
    <div class="actions">
      <button class="primary" id="scan" type="submit">▶ Start scan</button>
      <button id="stop" type="button" disabled>■ Stop</button>
      <button id="save" type="button" disabled>⤓ Save report</button>
      <span class="warn">⚠ Only scan computers you own or have permission to test.
        The scan runs from this server.</span>
    </div>
    <div class="error" id="error" hidden></div>
  </form>

  <div class="stats">
    <div class="stat" style="--c:var(--green)"><span>OPEN</span><b id="n-open">–</b></div>
    <div class="stat" style="--c:var(--grey)"><span>CLOSED</span><b id="n-closed">–</b></div>
    <div class="stat" style="--c:var(--amber)"><span>FILTERED</span><b id="n-filtered">–</b></div>
    <div class="stat" style="--c:var(--accent)"><span>TIME</span><b id="n-time">–</b></div>
  </div>

  <div class="card">
    <div class="top">
      <h2 id="title">No scan yet</h2>
      <label><input type="checkbox" id="all"> Show closed and filtered ports too</label>
    </div>
    <div class="status" id="status">Enter a target and press Start scan.</div>
    <div class="bar"><div id="bar"></div></div>
    <div class="table">
      <table>
        <thead><tr><th>PORT</th><th>STATE</th><th>SERVICE</th><th>BANNER / DETAILS</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <div class="empty" id="empty">Results will appear here.</div>
      <div class="status" id="more" hidden></div>
    </div>
  </div>
</div>

<script>
// ----- Shortcuts to page elements -----
const $ = (id) => document.getElementById(id);
const ALLOWED = __ALLOWED__;          // targets this server allows ([] = any)
let job = null, since = 0, results = [];

if (ALLOWED.length) {                 // hosted mode: tell people what they may scan
  $("target").value = ALLOWED[0];
  $("target-hint").textContent = "This server only allows: " + ALLOWED.join(", ");
}
document.querySelectorAll("[data-ports]").forEach((b) =>
  b.onclick = () => { $("ports").value = b.dataset.ports; });

function showError(text) { $("error").hidden = !text; $("error").textContent = text ? "✖ " + text : ""; }

// ----- Draw the table (textContent keeps banners from injecting HTML) -----
const MARK = { open: "● OPEN", closed: "○ closed", filtered: "◐ filtered" };
function drawTable() {
  const showAll = $("all").checked;
  const rows = results.filter((r) => showAll || r.state === "open").sort((a, b) => a.port - b.port);
  const LIMIT = 2000;                  // drawing 65,535 rows would freeze the page
  $("more").hidden = rows.length <= LIMIT;
  $("more").textContent = `Showing the first ${LIMIT.toLocaleString()} of ${rows.length.toLocaleString()} rows.`;
  $("rows").replaceChildren(...rows.slice(0, LIMIT).map((r) => {
    const tr = document.createElement("tr");
    tr.className = r.state;
    for (const text of [r.port, MARK[r.state], r.service, r.banner || "—"]) {
      const td = document.createElement("td"); td.textContent = text; tr.appendChild(td);
    }
    return tr;
  }));
  $("empty").hidden = rows.length > 0;
}
$("all").onchange = drawTable;

// ----- Start a scan -----
$("form").onsubmit = async (event) => {
  event.preventDefault();
  showError("");
  const body = { target: $("target").value, ports: $("ports").value, timeout: $("timeout").value };
  const reply = await fetch("/api/scan", { method: "POST", body: JSON.stringify(body) });
  const data = await reply.json();
  if (!reply.ok) { showError(data.error); return; }
  job = data.id; since = 0; results = [];
  drawTable();
  $("empty").textContent = "Scanning… open ports will appear here.";
  $("scan").disabled = true; $("stop").disabled = false; $("save").disabled = true;
  $("title").textContent = body.target; $("status").textContent = "Looking up the address…";
  poll();
};

// ----- Ask the server what is new; then ask again 0.4 s later -----
// (One request at a time, so the same results are never added twice.)
async function poll() {
  const s = await (await fetch(`/api/scan/${job}?since=${since}`)).json();
  since = s.next;
  results.push(...s.new);
  if (s.error) showError(s.error);
  if (s.ip) $("title").textContent = s.ip === s.target ? s.target : `${s.target} → ${s.ip}`;
  for (const k of ["open", "closed", "filtered"]) $("n-" + k).textContent = s.counts[k].toLocaleString();
  $("n-time").textContent = s.elapsed.toFixed(1) + "s";
  $("bar").style.width = (100 * s.checked / s.total) + "%";
  $("status").textContent = `Scanning ${s.ports_text} · ${s.checked.toLocaleString()} of ${s.total.toLocaleString()} ports checked`;
  if (s.new.length) drawTable();
  if (!s.done) { setTimeout(poll, 400); return; }

  $("scan").disabled = false; $("stop").disabled = true;
  if (!s.ip) {
    $("title").textContent = "Scan did not start"; $("n-time").textContent = "–";
    $("status").textContent = "Fix the problem above and try again.";
    $("empty").textContent = "Results will appear here."; return;
  }
  $("status").textContent = `Scan ${s.stopped_early ? "stopped" : "finished"} in ${s.elapsed.toFixed(1)}s · ` +
    `${s.checked.toLocaleString()} of ${s.total.toLocaleString()} ports checked`;
  $("empty").textContent = "No open ports found in this range.";
  drawTable();
  $("save").disabled = false;
}

$("stop").onclick = () => { fetch(`/api/scan/${job}/stop`, { method: "POST" }); $("stop").disabled = true;
  $("status").textContent = "Stopping… finishing the ports already in progress."; };
$("save").onclick = () => { window.location = `/api/scan/${job}/report`; };
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Program entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Port scanner with a web page.")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8080)),
                        help="port the web page is served on (default: $PORT or 8080)")
    parser.add_argument("--public", action="store_true",
                        help="listen on all network interfaces (for hosting)")
    parser.add_argument("--allow", default="",
                        help="comma-separated targets that may be scanned, "
                             "e.g. scanme.nmap.org,192.168.1.10 (required with --public)")
    args = parser.parse_args()

    ALLOWED_TARGETS.update(t.strip().lower() for t in args.allow.split(",") if t.strip())
    if args.public and not ALLOWED_TARGETS:
        parser.error("--public needs --allow: list the hosts people may scan, "
                     "so strangers cannot use your server to scan the internet.")

    host = "0.0.0.0" if args.public else "127.0.0.1"
    server = ThreadingHTTPServer((host, args.port), Handler)
    print(f"Port Scanner web app running on http://{'<your-server>' if args.public else host}:{args.port}")
    if ALLOWED_TARGETS:
        print("Allowed targets:", ", ".join(sorted(ALLOWED_TARGETS)))
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBye.")


if __name__ == "__main__":
    main()
