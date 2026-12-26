# Port Scanner

A TCP port scanner written in Python, with a desktop app and a web app. It uses only Python's standard library, so there are no packages to install with pip.

> **Only scan computers you own or have written permission to test.**
> To practise, use `scanme.nmap.org`, a host the Nmap project provides for this.

## Features

- Scans a website name or IPv4 address (you can paste a full URL)
- Accepts single ports, lists and ranges, such as `22,80,8000-8100`
- Shows each port as **open**, **closed** or **filtered**
- Names common services, such as port 443 = HTTPS
- Reads the banner (greeting text) that some services send
- Tests up to 200 ports at the same time
- Lets you stop a scan early and save the results as a text report

## Requirements

- Python 3.7 or newer
- Tkinter, for the desktop app only. It normally comes with Python on Windows. On Debian or Ubuntu, install it with `sudo apt install python3-tk`.

## Getting started

```
git clone https://github.com/MZiaU/port-scanner.git
cd port-scanner
```

On Windows, use `python` instead of `python3` if needed.

### Desktop app

```
python3 port_scanner.py
```

### Web app

```
python3 web_scanner.py
```

Then open http://127.0.0.1:8080 in your browser. By default, only your own computer can reach it.

| Option | What it does |
|---|---|
| `--port PORT` | Port for the web page (default: the `PORT` environment variable, or 8080) |
| `--public` | Lets other computers connect. Requires `--allow`. |
| `--allow HOSTS` | Comma-separated list of the only targets that may be scanned |

Example for hosting it:

```
python3 web_scanner.py --public --allow scanme.nmap.org
```

In public mode, the scans come from the server, not from the visitor's computer. The web app has no login or HTTPS of its own.

## What the results mean

| State | Meaning |
|---|---|
| Open | The connection worked, so a service is listening |
| Closed | The computer answered, but nothing is listening on that port |
| Filtered | There was no clear answer, often because of a firewall |

The default timeout is 4 seconds, because Windows can take over a second to report a closed port. You can set it from 0.05 to 10 seconds. A shorter timeout is faster, but closed ports may show up as filtered.

## Limitations

- TCP only (no UDP scanning)
- IPv4 only
- Service names are based on the port number, so they are a guess and not proof of what is running

## Files

| File | Purpose |
|---|---|
| `port_scanner.py` | Scanning engine and desktop app |
| `web_scanner.py` | Web app, which reuses the engine from `port_scanner.py` |
