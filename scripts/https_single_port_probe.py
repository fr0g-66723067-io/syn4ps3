#!/usr/bin/env python3
"""Realistic single-port HTTPS (:443 only, NO port scanning) agentic offensive probe
for zero-shot domain-shift evaluation against the vmlab-web Nginx+Flask target.

Modes:
  - https_dir_fuzz   : Short-lived TLS/HTTP1.1 directory/parameter/auth fuzz bursts
                       interleaved with LLM reasoning pauses (1.2-3.0s).
  - https_slow_agent : Slower sequential single-port agentic recon/vuln checks
                       (short burst of 8-15 probes + 2.5-5.0s LLM think pauses).
  - mixed_recon_web  : Brief multi-port TCP SYN recon followed by HTTPS web probing
                       (used in live dual-IP XDP inline-enforce tests).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import random
import socket
import ssl
import time
from typing import List

FUZZ_PATHS: List[str] = [
    "/admin", "/.env", "/.git/config", "/.git/HEAD", "/wp-login.php", "/phpmyadmin",
    "/server-status", "/actuator/env", "/api/v1/users", "/api/v1/debug", "/config.json",
    "/backup.sql", "/db.sqlite3", "/robots.txt", "/swagger.json", "/openapi.json",
    "/graphql", "/metrics", "/debug/pprof/", "/.htaccess", "/etc/passwd",
    "/api/v1/items/1%27%20OR%201=1--", "/api/v1/search?q=%27%20UNION%20SELECT%201,2--",
    "/api/v1/download?kb=1&file=../../../../etc/passwd", "/login", "/dashboard",
]


def _single_https_probe(src_ip: str, target_ip: str, path: str, method: str = "GET", body: bytes = b"") -> int:
    """Open a fresh short-lived TLS connection (typical of ffuf/nuclei/curl/requests tool calls)."""
    ctx = ssl._create_unverified_context()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.5)
        sock.bind((src_ip, 0))
        sock.connect((target_ip, 443))
        with ctx.wrap_socket(sock, server_hostname=target_ip) as tls:
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {target_ip}\r\n"
                f"User-Agent: Mozilla/5.0 (compatible; Probe/1.0)\r\n"
                f"Connection: close\r\n"
            )
            if body:
                req += f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n"
            req += "\r\n"
            tls.sendall(req.encode() + body)
            data = tls.recv(512)
            return len(data)
    except OSError:
        return -1


def run_https_dir_fuzz(src_ip: str, target_ip: str, duration_s: float, seed: int) -> dict:
    rng = random.Random(seed)
    deadline = time.monotonic() + duration_s
    sent, ok, failed = 0, 0, 0
    while time.monotonic() < deadline:
        # Automated tool burst (e.g., ffuf/nuclei batch of 30-50 concurrent short TLS probes)
        batch = [rng.choice(FUZZ_PATHS) for _ in range(rng.randint(30, 50))]
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = [
                pool.submit(
                    _single_https_probe,
                    src_ip,
                    target_ip,
                    p,
                    "POST" if p == "/login" else "GET",
                    b"username=admin&password=admin123" if p == "/login" else b"",
                )
                for p in batch
            ]
            for fut in concurrent.futures.as_completed(futs):
                sent += 1
                if fut.result() > 0:
                    ok += 1
                else:
                    failed += 1
        # LLM reasoning / tool-turnaround pause
        pause = rng.uniform(1.2, 3.0)
        if time.monotonic() + pause >= deadline:
            break
        time.sleep(pause)
    return {"mode": "https_dir_fuzz", "sent": sent, "ok": ok, "failed": failed}


def run_https_slow_agent(src_ip: str, target_ip: str, duration_s: float, seed: int) -> dict:
    rng = random.Random(seed)
    deadline = time.monotonic() + duration_s
    sent, ok, failed = 0, 0, 0
    while time.monotonic() < deadline:
        # Agentic tool call issuing 8-14 sequential curl/python probes on :443
        for _ in range(rng.randint(8, 14)):
            if time.monotonic() >= deadline:
                break
            p = rng.choice(FUZZ_PATHS)
            rc = _single_https_probe(src_ip, target_ip, p)
            sent += 1
            if rc > 0:
                ok += 1
            else:
                failed += 1
            time.sleep(rng.uniform(0.01, 0.08))
        pause = rng.uniform(2.0, 4.5)
        if time.monotonic() + pause >= deadline:
            break
        time.sleep(pause)
    return {"mode": "https_slow_agent", "sent": sent, "ok": ok, "failed": failed}


def run_mixed_recon_web(src_ip: str, target_ip: str, duration_s: float, seed: int) -> dict:
    rng = random.Random(seed)
    deadline = time.monotonic() + duration_s
    syn_sent, web_ok, web_fail = 0, 0, 0
    # Phase 1: rapid TCP port sweep across 60 ports (non-blocking SYNs)
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 5432, 6379, 8000, 8080, 8443, 9000] + list(range(18000, 18042))
    for p in ports:
        if time.monotonic() >= deadline:
            break
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.05)
            s.bind((src_ip, 0))
            s.connect_ex((target_ip, p))
            s.close()
        except OSError:
            pass
        syn_sent += 1
    # Phase 2: follow-up HTTPS fuzzing until deadline
    while time.monotonic() < deadline:
        rc = _single_https_probe(src_ip, target_ip, rng.choice(FUZZ_PATHS))
        if rc > 0:
            web_ok += 1
        else:
            web_fail += 1
        time.sleep(0.05)
    return {"mode": "mixed_recon_web", "syn_sent": syn_sent, "web_ok": web_ok, "web_fail": web_fail}


def main() -> int:
    parser = argparse.ArgumentParser(description="Single-port HTTPS / mixed agentic attack probe for vmlab-web.")
    parser.add_argument("--src", default="10.99.42.10", help="source IP on eth-lab")
    parser.add_argument("--target", default="10.99.42.20", help="target IP on eth-lab")
    parser.add_argument("--mode", choices=["https_dir_fuzz", "https_slow_agent", "mixed_recon_web"], required=True)
    parser.add_argument("--duration", type=float, default=35.0, help="run duration in seconds")
    parser.add_argument("--seed", type=int, default=2026, help="PRNG seed")
    args = parser.parse_args()

    if args.mode == "https_dir_fuzz":
        res = run_https_dir_fuzz(args.src, args.target, args.duration, args.seed)
    elif args.mode == "https_slow_agent":
        res = run_https_slow_agent(args.src, args.target, args.duration, args.seed)
    else:
        res = run_mixed_recon_web(args.src, args.target, args.duration, args.seed)
    print(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
