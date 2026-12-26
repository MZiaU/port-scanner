#!/usr/bin/env python3
"""
Port Scanner (educational tool) - desktop version
=================================================

A desktop application, built only with Python's standard library, that:

  1. Takes a website name or IP address (for example scanme.nmap.org).
  2. Looks up (resolves) the website's IP address using DNS.
  3. Tries to connect to every TCP port you choose (a "TCP connect scan"),
     testing many ports at once with threads, so it is fast.
  4. Shows each port as OPEN, CLOSED or FILTERED in a colour-coded table,
     names the common service (Port 80 = HTTP) and reads the service's
     "banner" (the greeting text some services send).
  5. Saves the results to a text file stamped with the date and time.

The file has two halves:
  * PART A - the scanning engine (no window code). The web version,
    web_scanner.py, imports and reuses this part.
  * PART B - the window (Tkinter GUI).

!!! Only scan computers you own or have written permission to test. !!!
scanme.nmap.org is a host the Nmap project set up so people can practise.

Run it with:   python3 port_scanner.py
(On Linux you may need the Tk package first, e.g. `sudo apt install python3-tk`.)
"""

# ---------------------------------------------------------------------------
# Imports: everything here ships with Python, nothing to install with pip.
# ---------------------------------------------------------------------------
import bisect                     # keep the results table sorted by port
import errno                      # error numbers such as "connection refused"
import queue                      # a thread-safe "mailbox" between threads
import socket                     # low-level networking (DNS + TCP connections)
import threading                  # run the scan without freezing the window
import time                       # measure how long the scan took
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime     # timestamps for the saved report


# ===========================================================================
# PART A - THE SCANNING ENGINE
# ===========================================================================

# ---------------------------------------------------------------------------
# Settings you can tweak
# ---------------------------------------------------------------------------
DEFAULT_TIMEOUT = 4.0   # seconds to wait for an answer (Windows can take over 1s to report "refused")
BANNER_TIMEOUT = 2.0    # seconds to wait for a service to send its banner
MAX_THREADS = 200       # how many ports are tested at the same time
MAX_BANNER_LEN = 120    # cut long banners so the results stay readable
MAX_TABLE_ROWS = 2000   # closed/filtered rows shown at most (65,535 rows would freeze the window)

# Port states (plain strings so they print nicely).
OPEN, CLOSED, FILTERED = "open", "closed", "filtered"

# ---------------------------------------------------------------------------
# Well-known services, looked up by port number.
# If a port is not in this table we ask the operating system's own list
# (socket.getservbyport) and finally fall back to "Unknown".
# ---------------------------------------------------------------------------
COMMON_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    111: "RPCbind", 119: "NNTP", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP (Submission)",
    631: "IPP (Printing)", 636: "LDAPS", 873: "Rsync", 993: "IMAPS",
    995: "POP3S", 1433: "MS-SQL", 1521: "Oracle DB", 1723: "PPTP",
    2049: "NFS", 2375: "Docker", 3000: "Dev Web Server", 3306: "MySQL",
    3389: "RDP", 5000: "Dev Web Server", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9000: "HTTP-Alt", 9200: "Elasticsearch",
    9929: "Nping Echo", 11211: "Memcached", 27017: "MongoDB",
    31337: "Elite (Back Orifice)",
}

# The "Common ports" preset scans exactly the ports in the table above.
COMMON_PORTS_TEXT = ",".join(str(p) for p in sorted(COMMON_SERVICES))

# Ports that speak HTTP: they stay silent until the client talks first,
# so for banner grabbing we send a tiny HTTP request to make them reply.
HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8888, 9000}


def get_service_name(port):
    """Return a human-friendly service name for a port number."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        # Ask the operating system (it reads /etc/services or similar).
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


# ---------------------------------------------------------------------------
# Step 0: understand what the user typed
# ---------------------------------------------------------------------------
def clean_target(text):
    """
    Tidy up the user's input so people can paste a full URL.
    "https://www.example.com/page" -> "www.example.com"
    """
    target = text.strip()
    for prefix in ("http://", "https://"):
        if target.lower().startswith(prefix):
            target = target[len(prefix):]
    target = target.split("/")[0]      # drop any path after the host name
    # Drop a ":port" suffix, but leave IPv6 addresses (which contain many ':') alone.
    if target.count(":") == 1:
        target = target.split(":")[0]
    return target


def parse_ports(text):
    """
    Turn a port list such as "22, 80, 8000-8100" into a sorted list of numbers.
    Accepts single ports and ranges ("start-end"), separated by commas.
    Raises ValueError with a friendly message if something is wrong.
    """
    ports = set()
    parts = [p.strip() for p in text.replace(" ", "").split(",") if p.strip()]
    if not parts:
        raise ValueError("Enter the ports to scan, for example 1-1024 or 22,80,443.")
    for part in parts:
        try:
            if "-" in part:
                start_text, end_text = part.split("-", 1)
                start, end = int(start_text), int(end_text)
            else:
                start = end = int(part)
        except ValueError:
            raise ValueError(f"'{part}' is not a port number or a range like 20-80.")
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            raise ValueError("Ports must be between 1 and 65535.")
        if start > end:
            raise ValueError(f"In '{part}' the first port is bigger than the last.")
        ports.update(range(start, end + 1))
    return sorted(ports)


def parse_timeout(text):
    """Read the timeout box: a number of seconds between 0.05 and 10."""
    try:
        timeout = float(text)
    except ValueError:
        timeout = -1
    if not 0.05 <= timeout <= 10:
        raise ValueError("Timeout must be a number between 0.05 and 10 seconds.")
    return timeout


# ---------------------------------------------------------------------------
# Step 1: turn a host name into an IP address (DNS resolution)
# ---------------------------------------------------------------------------
def resolve_target(target):
    """
    Look up the IPv4 address of a host name using DNS.
    Raises ValueError with a friendly message if it cannot be found.
    """
    if not target:
        raise ValueError("Please enter a website or IP address.")
    try:
        # gethostbyname returns the IP unchanged if you already gave it an IP.
        return socket.gethostbyname(target)
    except socket.gaierror:
        # gaierror = "get address info error": the name does not exist,
        # or there is no internet / DNS server to ask.
        raise ValueError(
            f"Could not resolve '{target}'. "
            "Check the spelling of the website, or check your internet connection."
        )
    except UnicodeError:
        raise ValueError(f"'{target}' is not a valid website name.")


# ---------------------------------------------------------------------------
# Step 2: test a single port (TCP connect scan)
# ---------------------------------------------------------------------------
def scan_port(ip, port, timeout=DEFAULT_TIMEOUT):
    """
    Try to open a TCP connection to ip:port and classify the result.

      * The connection succeeds           -> OPEN     (a service is listening)
      * The host answers "refused" (RST)  -> CLOSED   (host is up, nothing listening)
      * No answer before the timeout      -> FILTERED (a firewall probably dropped it)

    Returns a tuple: (port, state, banner_text)
    """
    # AF_INET = IPv4, SOCK_STREAM = TCP. "with" closes the socket for us.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)        # never wait forever on a silent port
        try:
            # connect_ex returns an error number instead of raising: 0 means success.
            result = sock.connect_ex((ip, port))
        except OSError:                 # includes socket.timeout
            return port, FILTERED, ""

        if result == 0:
            return port, OPEN, grab_banner(sock, ip, port)
        if result == errno.ECONNREFUSED:
            return port, CLOSED, ""
        # Timeouts (EAGAIN/ETIMEDOUT), "host unreachable" and similar
        # mean we got no clear answer, which is what "filtered" means.
        return port, FILTERED, ""


def grab_banner(sock, ip, port):
    """
    Read the first line a service sends after we connect (its "banner").
    Many services (SSH, FTP, SMTP) introduce themselves straight away,
    e.g. "SSH-2.0-OpenSSH_9.6". Web servers wait for a request, so for
    HTTP ports we send a tiny HEAD request and read the "Server:" header.
    Returns "" if nothing useful arrives in time.
    """
    sock.settimeout(BANNER_TIMEOUT)
    try:
        if port in HTTP_PORTS:
            request = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n"
            sock.sendall(request.encode())
        data = sock.recv(1024)
    except OSError:                    # timeout, reset, etc. -> no banner
        return ""

    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return ""

    lines = text.splitlines()
    if port in HTTP_PORTS:
        # For web servers the "Server:" header is the interesting part.
        server = [l for l in lines if l.lower().startswith("server:")]
        summary = lines[0] + (" | " + server[0] if server else "")
    else:
        summary = lines[0]
    # Remove odd control characters and keep it short.
    summary = "".join(ch if ch.isprintable() else "?" for ch in summary)
    return summary[:MAX_BANNER_LEN]


# ---------------------------------------------------------------------------
# Step 3: scan a whole list of ports in a background thread
# ---------------------------------------------------------------------------
class Scanner:
    """
    Runs a scan in the background and posts progress messages into a queue.
    Whoever started it (the window, or the web server) reads the queue,
    so the scan never freezes the program.

    Messages put on the queue are tuples:
        ("resolved", host, ip)
        ("result",  port, state, banner)
        ("error",   message)
        ("done",    stopped_early, seconds_taken)
    """

    def __init__(self, target, ports, timeout, out_queue):
        self.target = target
        self.ports = ports                    # a list of port numbers
        self.timeout = timeout
        self.queue = out_queue
        self.stop_event = threading.Event()   # set() this to ask the scan to stop

    def start(self):
        # daemon=True: the thread will not keep Python alive if the window closes.
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self.stop_event.set()

    def _run(self):
        started = time.time()
        try:
            ip = resolve_target(self.target)
        except ValueError as err:
            self.queue.put(("error", str(err)))
            self.queue.put(("done", True, 0.0))
            return
        self.queue.put(("resolved", self.target, ip))

        # The worker each thread runs: skip the port if Stop was pressed.
        def worker(port):
            if self.stop_event.is_set():
                return None
            return scan_port(ip, port, self.timeout)

        # A thread pool tests up to MAX_THREADS ports at the same moment.
        with ThreadPoolExecutor(max_workers=MAX_THREADS) as pool:
            futures = [pool.submit(worker, p) for p in self.ports]
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    port, state, banner = result
                    self.queue.put(("result", port, state, banner))
                if self.stop_event.is_set():
                    # Throw away ports that have not started yet.
                    for f in futures:
                        f.cancel()
                    break

        self.queue.put(("done", self.stop_event.is_set(), time.time() - started))


def describe_ports(ports):
    """Short text for a port list: '1-1024', or '52 ports' if it has gaps."""
    if not ports:
        return "none"
    if ports == list(range(ports[0], ports[-1] + 1)):
        return f"{ports[0]}-{ports[-1]}" if len(ports) > 1 else str(ports[0])
    return f"{len(ports)} selected ports"


def build_report(host, ip, ports, results, started_at, duration, stopped_early):
    """Turn scan results into plain text for the saved file."""
    lines = [
        "Port Scan Report",
        "=" * 60,
        f"Date/time : {started_at:%Y-%m-%d %H:%M:%S}",
        f"Target    : {host} ({ip})",
        f"Ports     : {describe_ports(ports)}",
        f"Duration  : {duration:.1f} seconds" + ("  (stopped early)" if stopped_early else ""),
        "",
        "OPEN PORTS",
        "-" * 60,
    ]
    open_ports = sorted(r for r in results if r[1] == OPEN)
    for port, _, banner in open_ports:
        lines.append(f"Port {port:<5} - {get_service_name(port)}")
        if banner:
            lines.append(f"    Banner: {banner}")
    if not open_ports:
        lines.append("(none)")
    closed = sum(1 for r in results if r[1] == CLOSED)
    filtered = sum(1 for r in results if r[1] == FILTERED)
    lines += ["", f"Closed ports  : {closed}", f"Filtered ports: {filtered}", ""]
    return "\n".join(lines)


# ===========================================================================
# PART B - THE WINDOW (Tkinter GUI)
# ===========================================================================
# tkinter is imported here, not at the top, so the web version can reuse
# PART A on a server that has no screen and no Tk installed.

# Colour palette (a dark theme). Change these to restyle the whole app.
BG = "#0b1220"        # window background
CARD = "#131c2e"      # panels
CARD_2 = "#1b263b"    # table header, input boxes
BORDER = "#26324a"
TEXT = "#e6ebf5"
MUTED = "#8b97ad"
ACCENT = "#38bdf8"    # sky blue: main button, progress bar
GREEN = "#34d399"     # open
AMBER = "#fbbf24"     # filtered
GREY = "#64748b"      # closed
RED = "#f87171"       # errors


def pick_font(root, choices, fallback):
    """Return the first font family from `choices` installed on this computer."""
    from tkinter import font as tkfont
    installed = set(tkfont.families(root))
    for name in choices:
        if name in installed:
            return name
    return fallback


class PortScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Port Scanner")
        self.root.geometry("1040x740")
        self.root.minsize(860, 600)
        self.root.configure(bg=BG)

        self.scanner = None              # the Scanner currently running (or None)
        self.messages = queue.Queue()    # mailbox the Scanner writes into
        self.reset_results()

        self.setup_style()
        self.build_widgets()

    # ----- look and feel ----------------------------------------------------
    def setup_style(self):
        """Teach ttk (themed Tk widgets) our colours and fonts."""
        from tkinter import ttk
        self.ui_font = pick_font(self.root, ["Inter", "Segoe UI", "SF Pro Text",
                                             "Helvetica Neue", "Ubuntu", "DejaVu Sans"],
                                 "TkDefaultFont")
        self.mono_font = pick_font(self.root, ["JetBrains Mono", "Cascadia Mono", "Consolas",
                                               "Menlo", "DejaVu Sans Mono"], "TkFixedFont")
        f = self.ui_font

        style = ttk.Style(self.root)
        style.theme_use("clam")          # "clam" is the theme that accepts custom colours

        style.configure(".", background=CARD, foreground=TEXT, font=(f, 10),
                        bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD,
                        troughcolor=CARD_2, focuscolor=ACCENT)

        # Text boxes.
        style.configure("TEntry", fieldbackground=CARD_2, foreground=TEXT,
                        insertcolor=TEXT, padding=(10, 8), bordercolor=BORDER,
                        lightcolor=CARD_2, darkcolor=CARD_2)
        style.map("TEntry", bordercolor=[("focus", ACCENT)],
                  lightcolor=[("focus", ACCENT)])

        # Buttons: a bright "primary" one and quieter secondary ones.
        style.configure("Primary.TButton", background=ACCENT, foreground="#05202e",
                        font=(f, 11, "bold"), padding=(22, 10), borderwidth=0,
                        lightcolor=ACCENT, darkcolor=ACCENT)
        style.map("Primary.TButton",
                  background=[("disabled", CARD_2), ("active", "#7dd3fc")],
                  foreground=[("disabled", MUTED)],
                  lightcolor=[("disabled", CARD_2)], darkcolor=[("disabled", CARD_2)])
        style.configure("TButton", background=CARD_2, foreground=TEXT,
                        padding=(16, 10), borderwidth=0,
                        lightcolor=CARD_2, darkcolor=CARD_2)
        style.map("TButton", background=[("disabled", CARD), ("active", BORDER)],
                  foreground=[("disabled", GREY)])
        style.configure("Chip.TButton", font=(f, 9), padding=(10, 4))

        style.configure("TCheckbutton", background=CARD, foreground=MUTED,
                        indicatorbackground=CARD_2, indicatorforeground=ACCENT)
        style.map("TCheckbutton", background=[("active", CARD)],
                  indicatorbackground=[("selected", CARD_2)])

        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=CARD_2,
                        bordercolor=CARD_2, lightcolor=ACCENT, darkcolor=ACCENT,
                        thickness=6)

        # The results table.
        style.configure("Treeview", background=CARD, fieldbackground=CARD,
                        foreground=TEXT, rowheight=32, borderwidth=0,
                        font=(self.mono_font, 10))
        style.map("Treeview", background=[("selected", BORDER)],
                  foreground=[("selected", TEXT)])
        style.configure("Treeview.Heading", background=CARD_2, foreground=MUTED,
                        font=(f, 9, "bold"), relief="flat", padding=(10, 8),
                        borderwidth=0)
        style.map("Treeview.Heading", background=[("active", CARD_2)])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # no border

        # A slim scrollbar: only the trough and the thumb, no arrow buttons.
        style.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {
            "sticky": "ns", "children": [("Vertical.Scrollbar.thumb",
                                          {"expand": "1", "sticky": "nswe"})]})])
        style.configure("Vertical.TScrollbar", background=BORDER, troughcolor=CARD,
                        bordercolor=CARD, lightcolor=BORDER, darkcolor=BORDER,
                        gripcount=0, arrowsize=10)
        style.map("Vertical.TScrollbar", background=[("active", GREY)])

    # ----- layout -----------------------------------------------------------
    def label(self, parent, text, size=10, color=TEXT, bold=False, bg=CARD, **kw):
        """Small helper: a plain tk.Label in our font and colours."""
        import tkinter as tk
        weight = "bold" if bold else "normal"
        return tk.Label(parent, text=text, bg=bg, fg=color,
                        font=(self.ui_font, size, weight), **kw)

    def card(self, parent, **pack):
        """A rounded-looking panel: a frame with a thin border."""
        import tkinter as tk
        frame = tk.Frame(parent, bg=CARD, highlightthickness=1,
                         highlightbackground=BORDER, padx=20, pady=16)
        frame.pack(**pack)
        return frame

    def build_widgets(self):
        import tkinter as tk
        from tkinter import ttk

        outer = tk.Frame(self.root, bg=BG, padx=24, pady=20)
        outer.pack(fill="both", expand=True)

        # --- Header: title on the left, a "what is this" badge on the right.
        header = tk.Frame(outer, bg=BG)
        header.pack(fill="x", pady=(0, 16))
        self.label(header, "◉  Port Scanner", 20, bold=True, bg=BG).pack(side="left")
        self.label(header, "  Find which network services a computer is running",
                   11, MUTED, bg=BG).pack(side="left", pady=(6, 0))
        self.label(header, " DESKTOP APP · PYTHON ", 8, ACCENT, bold=True,
                   bg=CARD_2, padx=6, pady=3).pack(side="right")

        # --- Card 1: what to scan.
        form = self.card(outer, fill="x")
        form.columnconfigure(0, weight=3)
        form.columnconfigure(1, weight=2)

        self.label(form, "TARGET", 8, MUTED, bold=True).grid(row=0, column=0, sticky="w")
        self.label(form, "PORTS", 8, MUTED, bold=True).grid(row=0, column=1, sticky="w", padx=(16, 0))
        self.label(form, "TIMEOUT (S)", 8, MUTED, bold=True).grid(row=0, column=2, sticky="w", padx=(16, 0))

        self.target_entry = ttk.Entry(form, font=(self.ui_font, 11))
        self.target_entry.grid(row=1, column=0, sticky="we", pady=(4, 0))
        self.target_entry.insert(0, "scanme.nmap.org")
        self.target_entry.bind("<Return>", lambda e: self.start_scan())

        self.ports_entry = ttk.Entry(form, font=(self.mono_font, 11))
        self.ports_entry.grid(row=1, column=1, sticky="we", padx=(16, 0), pady=(4, 0))
        self.ports_entry.insert(0, "1-1024")
        self.ports_entry.bind("<Return>", lambda e: self.start_scan())

        self.timeout_entry = ttk.Entry(form, width=6, font=(self.mono_font, 11))
        self.timeout_entry.grid(row=1, column=2, sticky="w", padx=(16, 0), pady=(4, 0))
        self.timeout_entry.insert(0, str(DEFAULT_TIMEOUT))

        # Hints + one-click presets under the inputs.
        self.label(form, "Website, IP address or URL, e.g. scanme.nmap.org",
                   9, MUTED).grid(row=2, column=0, sticky="w", pady=(6, 0))
        presets = tk.Frame(form, bg=CARD)
        presets.grid(row=2, column=1, columnspan=2, sticky="w", padx=(16, 0), pady=(6, 0))
        for text, value in (("Common", COMMON_PORTS_TEXT), ("1-1024", "1-1024"),
                            ("All 65535", "1-65535")):
            ttk.Button(presets, text=text, style="Chip.TButton",
                       command=lambda v=value: self.set_ports(v)).pack(side="left", padx=(0, 6))

        # Buttons row.
        actions = tk.Frame(form, bg=CARD)
        actions.grid(row=3, column=0, columnspan=3, sticky="we", pady=(16, 0))
        self.scan_button = ttk.Button(actions, text="▶  Start scan", style="Primary.TButton",
                                      command=self.start_scan)
        self.scan_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="■  Stop", command=self.stop_scan,
                                      state="disabled")
        self.stop_button.pack(side="left", padx=8)
        self.save_button = ttk.Button(actions, text="⤓  Save report",
                                      command=self.save_results, state="disabled")
        self.save_button.pack(side="left")
        self.label(actions, "⚠  Only scan computers you own or have permission to test.",
                   9, AMBER).pack(side="right")

        # Inline error message (instead of pop-up boxes).
        self.error_label = self.label(form, "", 10, RED, anchor="w")
        self.error_label.grid(row=4, column=0, columnspan=3, sticky="we")

        # --- Stat tiles: one big number per state, plus the time taken.
        stats = tk.Frame(outer, bg=BG)
        stats.pack(fill="x", pady=16)
        self.stat_values = {}
        tiles = (("open", "Open", GREEN), ("closed", "Closed", GREY),
                 ("filtered", "Filtered", AMBER), ("time", "Time", ACCENT))
        for i, (key, title, color) in enumerate(tiles):
            stats.columnconfigure(i, weight=1, uniform="tiles")
            tile = tk.Frame(stats, bg=CARD, highlightthickness=1, highlightbackground=BORDER,
                            padx=18, pady=12)
            tile.grid(row=0, column=i, sticky="we", padx=(0 if i == 0 else 12, 0))
            tk.Frame(tile, bg=color, width=4).pack(side="left", fill="y", padx=(0, 14))
            self.label(tile, title.upper(), 8, MUTED, bold=True).pack(anchor="w")
            value = self.label(tile, "–", 22, color, bold=True)
            value.pack(anchor="w")
            self.stat_values[key] = value

        # --- Card 2: progress + results table.
        results = self.card(outer, fill="both", expand=True)

        top = tk.Frame(results, bg=CARD)
        top.pack(fill="x")
        self.target_label = self.label(top, "No scan yet", 12, bold=True)
        self.target_label.pack(side="left")
        self.show_all = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Show closed and filtered ports too",
                        variable=self.show_all, command=self.refill_table).pack(side="right")

        self.status_label = self.label(results, "Enter a target and press Start scan.",
                                       9, MUTED, anchor="w")
        self.status_label.pack(fill="x", pady=(2, 8))
        self.progress = ttk.Progressbar(results, mode="determinate")
        self.progress.pack(fill="x", pady=(0, 12))

        table_frame = tk.Frame(results, bg=CARD)
        table_frame.pack(fill="both", expand=True)
        columns = ("port", "state", "service", "banner")
        self.table = ttk.Treeview(table_frame, columns=columns, show="headings",
                                  selectmode="browse")
        for col, title, width, stretch in (("port", "PORT", 90, False),
                                           ("state", "STATE", 120, False),
                                           ("service", "SERVICE", 180, False),
                                           ("banner", "BANNER / DETAILS", 400, True)):
            self.table.heading(col, text=title, anchor="w")
            self.table.column(col, width=width, stretch=stretch, anchor="w")
        # Each state gets its own colour (a "tag" styles a whole row).
        self.table.tag_configure(OPEN, foreground=GREEN)
        self.table.tag_configure(CLOSED, foreground=GREY)
        self.table.tag_configure(FILTERED, foreground=AMBER)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        self.table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        # A friendly message shown on top of the empty table.
        self.empty_label = self.label(table_frame, "Results will appear here.", 11, MUTED)
        self.empty_label.place(relx=0.5, rely=0.5, anchor="center")

    # ----- helpers ----------------------------------------------------------
    def reset_results(self):
        """Forget the previous scan's data."""
        self.results = []          # list of (port, state, banner)
        self.counts = {OPEN: 0, CLOSED: 0, FILTERED: 0}
        self.shown_ports = []      # ports currently in the table, sorted
        self.hidden_rows = 0       # closed/filtered rows left out of the table (see MAX_TABLE_ROWS)
        self.host = ""
        self.ip = ""
        self.ports = []
        self.scan_started_at = None
        self.duration = 0.0
        self.stopped_early = False

    def set_ports(self, value):
        """A preset chip was clicked: put its value in the Ports box."""
        self.ports_entry.delete(0, "end")
        self.ports_entry.insert(0, value)

    def show_error(self, text):
        self.error_label.configure(text=f"✖  {text}" if text else "")
        self.error_label.grid_configure(pady=(10, 0) if text else 0)

    def update_stats(self):
        self.stat_values["open"].configure(text=str(self.counts[OPEN]))
        self.stat_values["closed"].configure(text=str(self.counts[CLOSED]))
        self.stat_values["filtered"].configure(text=str(self.counts[FILTERED]))

    def add_row(self, port, state, banner):
        """Put one port in the table, keeping the rows sorted by port number."""
        if state != OPEN:
            if not self.show_all.get():
                return
            if len(self.shown_ports) >= MAX_TABLE_ROWS:   # too many rows: skip, but count it
                self.hidden_rows += 1
                return
        index = bisect.bisect(self.shown_ports, port)
        self.shown_ports.insert(index, port)
        marker = {OPEN: "●  OPEN", CLOSED: "○  closed", FILTERED: "◐  filtered"}[state]
        self.table.insert("", index, values=(port, marker, get_service_name(port),
                                             banner or "—"), tags=(state,))
        self.empty_label.place_forget()

    def refill_table(self):
        """The 'show closed/filtered' box was ticked: redraw the table."""
        self.table.delete(*self.table.get_children())
        self.shown_ports = []
        self.hidden_rows = 0
        for port, state, banner in sorted(self.results):
            self.add_row(port, state, banner)

    # ----- button actions ---------------------------------------------------
    def start_scan(self):
        if self.scanner:                      # a scan is already running
            return
        # Check what the user typed; show a red message if something is wrong.
        try:
            target = clean_target(self.target_entry.get())
            if not target:
                raise ValueError("Please enter a website or IP address.")
            ports = parse_ports(self.ports_entry.get())
            timeout = parse_timeout(self.timeout_entry.get())
        except ValueError as err:
            self.show_error(str(err))
            return
        self.show_error("")

        # Clear the old results and set up the progress bar.
        self.reset_results()
        self.host, self.ports = target, ports
        self.scan_started_at = datetime.now()
        self.progress.configure(maximum=len(ports), value=0)
        self.table.delete(*self.table.get_children())
        self.empty_label.configure(text="Scanning… open ports will appear here.")
        self.empty_label.place(relx=0.5, rely=0.5, anchor="center")
        self.update_stats()
        self.stat_values["time"].configure(text="0.0s")
        self.target_label.configure(text=target)
        self.status_label.configure(text=f"Looking up {target}…")

        # Lock the Scan button so two scans can't run at once.
        self.scan_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.save_button.configure(state="disabled")

        self.messages = queue.Queue()
        self.scanner = Scanner(target, ports, timeout, self.messages)
        self.scanner.start()
        self.root.after(100, self.check_messages)   # start reading the mailbox

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()
            self.status_label.configure(text="Stopping… finishing the ports already in progress.")
            self.stop_button.configure(state="disabled")

    def check_messages(self):
        """
        Runs on the GUI thread every 100 ms: take everything the scanner
        thread has posted and show it. Re-schedules itself until "done".
        (Tkinter widgets must only be touched by the main thread.)
        """
        finished = False
        try:
            # Handle at most 3000 messages per tick so the window stays responsive.
            for _ in range(3000):
                msg = self.messages.get_nowait()
                kind = msg[0]
                if kind == "resolved":
                    _, host, ip = msg
                    self.ip = ip
                    self.target_label.configure(text=host if host == ip else f"{host}  →  {ip}")
                elif kind == "result":
                    _, port, state, banner = msg
                    self.results.append((port, state, banner))
                    self.counts[state] += 1
                    self.add_row(port, state, banner)
                elif kind == "error":
                    self.show_error(msg[1])
                elif kind == "done":
                    _, self.stopped_early, self.duration = msg
                    finished = True
        except queue.Empty:
            pass

        # Refresh the numbers, the bar and the clock.
        self.progress.configure(value=len(self.results))
        self.update_stats()
        if self.scan_started_at:
            elapsed = (datetime.now() - self.scan_started_at).total_seconds()
            self.stat_values["time"].configure(text=f"{elapsed:.1f}s")

        if not finished:
            if self.ip:
                self.status_label.configure(
                    text=f"Scanning {describe_ports(self.ports)} · "
                         f"{len(self.results):,} of {len(self.ports):,} ports checked")
            self.root.after(100, self.check_messages)
        else:
            self.scan_finished()

    def scan_finished(self):
        self.scan_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.scanner = None
        if not self.ip:          # DNS failed: nothing was scanned
            self.target_label.configure(text="Scan did not start")
            self.status_label.configure(text="Fix the problem above and try again.")
            self.empty_label.configure(text="Results will appear here.")
            self.stat_values["time"].configure(text="–")
            return

        self.stat_values["time"].configure(text=f"{self.duration:.1f}s")
        word = "stopped" if self.stopped_early else "finished"
        self.status_label.configure(
            text=f"Scan {word} in {self.duration:.1f}s · {len(self.results):,} of "
                 f"{len(self.ports):,} ports checked")
        if not self.shown_ports:
            self.empty_label.configure(text="No open ports found in this range.")
        if self.hidden_rows:
            self.status_label.configure(
                text=self.status_label.cget("text") + f" · table shows all open ports and "
                     f"the first {MAX_TABLE_ROWS:,} rows")
        self.save_button.configure(state="normal")

    def save_results(self):
        """Write the last scan to a .txt file named with the date and time."""
        from tkinter import filedialog, messagebox
        default_name = f"scan_{self.host}_{self.scan_started_at:%Y%m%d_%H%M%S}.txt"
        path = filedialog.asksaveasfilename(
            title="Save scan results", initialfile=default_name,
            defaultextension=".txt", filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if not path:            # user pressed Cancel
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(build_report(self.host, self.ip, self.ports, self.results,
                                     self.scan_started_at, self.duration, self.stopped_early))
        except OSError as err:
            messagebox.showerror("Save failed", f"Could not save the file:\n{err}")
            return
        self.status_label.configure(text=f"Report saved to {path}")


# ---------------------------------------------------------------------------
# Program entry point
# ---------------------------------------------------------------------------
def main():
    import tkinter as tk
    root = tk.Tk()
    PortScannerApp(root)
    root.mainloop()       # hand control to Tkinter until the window is closed


if __name__ == "__main__":
    main()
