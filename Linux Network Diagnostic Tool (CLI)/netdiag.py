#!/usr/bin/env python3

import argparse
import concurrent.futures
import json
import math
import platform
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
from datetime import datetime
from typing import Dict, List, Optional, Sequence, Tuple

# -----------------------------
# Utilities
# -----------------------------

SEVERITY_OK = 0
SEVERITY_WARN = 1
SEVERITY_FAIL = 2


def which(name: str) -> Optional[str]:
    return shutil.which(name)


def now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"


def run_cmd(cmd: Sequence[str], timeout: int = 15) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", "command not found"


# -----------------------------
# Ping (with jitter stats)
# -----------------------------

def ping_host(host: str, count: int = 5) -> Dict:
    start = time.monotonic()

    if not which("ping"):
        return {"severity": SEVERITY_FAIL, "error": "ping not found"}

    system = platform.system().lower()
    if system == "darwin":
        cmd = ["ping", "-c", str(count), "-W", "2000", host]
    else:
        cmd = ["ping", "-c", str(count), "-w", "6", host]

    rc, out, err = run_cmd(cmd, timeout=15)
    text = out + "\n" + err

    duration_ms = (time.monotonic() - start) * 1000

    loss = None
    latencies = []

    m_loss = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", text)
    if m_loss:
        loss = float(m_loss.group(1))

    # Extract individual time=XX ms
    for m in re.finditer(r"time[=<]([\d.]+)\s*ms", text):
        latencies.append(float(m.group(1)))

    stats = {}
    if latencies:
        stats = {
            "min_ms": min(latencies),
            "max_ms": max(latencies),
            "avg_ms": statistics.mean(latencies),
            "stddev_ms": statistics.pstdev(latencies),
            "jitter_ms": max(latencies) - min(latencies),
        }

    severity = SEVERITY_OK
    if loss is not None and loss > 0:
        severity = SEVERITY_WARN
    if rc != 0 or (loss is not None and loss == 100):
        severity = SEVERITY_FAIL

    return {
        "severity": severity,
        "packet_loss_pct": loss,
        "latency": stats,
        "duration_ms": duration_ms,
    }


# -----------------------------
# TCP Scan (Concurrent + timing)
# -----------------------------

def tcp_connect(host: str, port: int, timeout: float) -> Dict:
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            duration = (time.monotonic() - start) * 1000
            return {"port": port, "open": True, "connect_ms": duration}
    except Exception:
        return {"port": port, "open": False}


def scan_ports(host: str, ports: List[int], concurrency: int, timeout: float) -> Dict:
    start = time.monotonic()
    results = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [
            executor.submit(tcp_connect, host, p, timeout)
            for p in ports
        ]
        for f in concurrent.futures.as_completed(futures):
            results.append(f.result())

    open_ports = [r for r in results if r["open"]]

    severity = SEVERITY_OK if open_ports else SEVERITY_WARN

    return {
        "severity": severity,
        "open_ports": open_ports,
        "checked": len(ports),
        "duration_ms": (time.monotonic() - start) * 1000,
    }


# -----------------------------
# HTTP + TLS Validation
# -----------------------------

def http_check(host: str, port: int, use_tls: bool) -> Dict:
    start = time.monotonic()
    severity = SEVERITY_OK

    try:
        sock = socket.create_connection((host, port), timeout=5)

        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
            cert = sock.getpeercert()
            not_after = cert.get("notAfter")
        else:
            not_after = None

        request = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        sock.send(request.encode())

        response = sock.recv(4096).decode(errors="ignore")
        sock.close()

        status_match = re.search(r"HTTP/\d\.\d\s+(\d+)", response)
        status_code = int(status_match.group(1)) if status_match else None

        if status_code and status_code >= 400:
            severity = SEVERITY_WARN

        duration = (time.monotonic() - start) * 1000

        return {
            "severity": severity,
            "status_code": status_code,
            "tls_cert_expiry": not_after,
            "duration_ms": duration,
        }

    except Exception as e:
        return {
            "severity": SEVERITY_FAIL,
            "error": str(e),
        }


# -----------------------------
# DNS
# -----------------------------

def dns_check(host: str) -> Dict:
    start = time.monotonic()
    try:
        socket.getaddrinfo(host, None)
        return {
            "severity": SEVERITY_OK,
            "duration_ms": (time.monotonic() - start) * 1000,
        }
    except socket.gaierror:
        return {
            "severity": SEVERITY_FAIL,
            "duration_ms": (time.monotonic() - start) * 1000,
        }


# -----------------------------
# CLI
# -----------------------------

def parse_ports(s: str) -> List[int]:
    if not s:
        return [22, 80, 443]
    if "-" in s:
        a, b = s.split("-")
        return list(range(int(a), int(b) + 1))
    return [int(x.strip()) for x in s.split(",")]


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description="Advanced Network Diagnostic Tool")

    parser.add_argument("--host", required=True)
    parser.add_argument("--ping", action="store_true")
    parser.add_argument("--dns", action="store_true")
    parser.add_argument("--scan", action="store_true")
    parser.add_argument("--ports", default="")
    parser.add_argument("--concurrency", type=int, default=100)
    parser.add_argument("--http", action="store_true")
    parser.add_argument("--https", action="store_true")
    parser.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    results = {
        "timestamp": now_iso(),
        "host": args.host,
        "platform": platform.platform(),
        "tests": {},
    }

    severities = []

    if args.ping:
        r = ping_host(args.host)
        results["tests"]["ping"] = r
        severities.append(r["severity"])

    if args.dns:
        r = dns_check(args.host)
        results["tests"]["dns"] = r
        severities.append(r["severity"])

    if args.scan:
        ports = parse_ports(args.ports)
        r = scan_ports(args.host, ports, args.concurrency, timeout=1)
        results["tests"]["tcp_scan"] = r
        severities.append(r["severity"])

    if args.http:
        r = http_check(args.host, 80, False)
        results["tests"]["http"] = r
        severities.append(r["severity"])

    if args.https:
        r = http_check(args.host, 443, True)
        results["tests"]["https"] = r
        severities.append(r["severity"])

    overall = max(severities) if severities else SEVERITY_OK
    results["overall_severity"] = overall

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(json.dumps(results, indent=2))

    return overall


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))