# Linux Network Diagnostic Tool (CLI)

A small Python CLI that runs advanced network diagnostics: ping latency/jitter, DNS resolution, concurrent TCP scans with timing, and HTTP/HTTPS + TLS validation.

> Note: This project is designed for Linux (commands like `ip`, `ss`, `traceroute`). It may run on macOS with reduced functionality / different outputs.

## Features

- **Ping a host** with full stats
  - min / max / avg latency
  - jitter and stddev
  - packet loss %
- **DNS resolution**
- **Concurrent TCP port scan** with per-port connect time
- **HTTP / HTTPS checks**
  - HTTP status code
  - TLS certificate expiry (for HTTPS)
  - per-request latency
- **Structured JSON output**
  - severity per test (OK/WARN/FAIL)
  - overall severity

## Requirements

- Python 3.10+ (works on 3.9+ too)
- Linux tools depending on which checks you run: `ping`, `traceroute` or `tracepath`, `ss`, `ip`, `getent`

## Usage

Run core checks against a host:

```bash
python3 netdiag.py --host 8.8.8.8 --ping --dns --scan --http --https --json
```

## Web dashboard (professional UI)

This repo also includes a lightweight local dashboard UI (no npm) that calls the CLI via a small Python web server.

Start the dashboard:

```bash
python3 web_server.py
```

Then open `http://127.0.0.1:8787` in your browser.

## Notes

- The dashboard runs diagnostics **on your machine**, using your current network connection.
- For best results, run it from your normal Terminal (some IDE sandboxes restrict networking/permissions).

Run specific checks:

```bash
# Ping + DNS only
python3 netdiag.py --host example.com --ping --dns --json

# TCP scan with custom ports + concurrency
python3 netdiag.py --host 8.8.8.8 --scan --ports "22,80,443" --concurrency 200 --json

# HTTP + HTTPS validation
python3 netdiag.py --host example.com --http --https --json
```

## Example JSON (trimmed)

```json
{
  "timestamp": "...",
  "host": "8.8.8.8",
  "platform": "Linux-6.6.0-...",
  "tests": {
    "ping": {
      "severity": 0,
      "packet_loss_pct": 0.0,
      "latency": {
        "min_ms": 8.5,
        "max_ms": 20.1,
        "avg_ms": 12.3,
        "stddev_ms": 1.8,
        "jitter_ms": 11.6
      },
      "duration_ms": 4031.5
    },
    "dns": {
      "severity": 0,
      "duration_ms": 8.8
    }
  },
  "overall_severity": 0
}
```

## Add to GitHub

From this folder:

```bash
git init
git add .
git commit -m "Add netdiag CLI"
```

Then create a GitHub repo and push:

```bash
git branch -M main
git remote add origin <YOUR_REPO_GIT_URL>
git push -u origin main
```

