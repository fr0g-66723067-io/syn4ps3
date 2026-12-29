#!/usr/bin/env python3
"""Multi-profile benign traffic generator for syn4ps3 vmlab-web baseline PCAP captures.

Runs on the source VM (10.99.42.10 + aliases 10.99.42.11..15 on eth-lab) against the
functioning Nginx+Flask web framework on the target VM (10.99.42.20).

Profiles (each bound to its own source IP so v2_flow_map tracks independent flows):
  - browser_h2     (10.99.42.10): HTTP/2 TLS browser journeys (HTML + parallel assets + login + XHR + human pauses)
  - api_burst      (10.99.42.11): Steady & bursty REST API CRUD + large uploads/downloads on :443
  - multi_service  (10.99.42.12): Normal multi-port host (:80 redirect, :443 HTTPS, :22 SSH banner/cmd, ICMP ping)
  - nat_pool       (10.99.42.13): 12 concurrent benign browser+API users sharing a single NAT source IP
  - hard_negatives (10.99.42.14): Legitimate sitemap crawler, rapid SPA polling, and occasional 404/retry bursts
  - sse_keepalive  (10.99.42.15): Long-lived SSE event streams + slow healthcheck polling
"""

from __future__ import annotations

import argparse
import os
import random
import socket
import subprocess
import threading
import time
from typing import Dict, List

DEFAULT_PROFILE_IPS: Dict[str, str] = {
    "browser_h2": "10.99.42.10",
    "api_burst": "10.99.42.11",
    "multi_service": "10.99.42.12",
    "nat_pool": "10.99.42.13",
    "hard_negatives": "10.99.42.14",
    "sse_keepalive": "10.99.42.15",
}


def curl_batch(src_ip: str, urls: List[str], extra_args: List[str] | None = None, timeout_s: int = 15) -> int:
    """Invoke curl with --http2 over a single multiplexed TLS connection (or parallel batch)."""
    cmd = [
        "curl",
        "-ksS",
        "--http2",
        "--interface",
        src_ip,
        "--connect-timeout",
        "4",
        "--max-time",
        str(timeout_s),
        "-o",
        "/dev/null",
    ]
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(urls)
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return res.returncode


def run_browser_h2(src_ip: str, target_ip: str, duration_s: float, seed: int) -> None:
    rng = random.Random(seed)
    base = f"https://{target_ip}"
    assets = [
        f"{base}/static/app.css",
        f"{base}/static/app.js",
        f"{base}/static/logo.svg",
        f"{base}/static/bundle.bin",
    ]
    pages = ["/", "/products", "/products?category=network", "/docs", "/about", "/dashboard"]
    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline:
        page = rng.choice(pages)
        # Browser loads HTML + static assets multiplexed over one HTTP/2 TLS connection.
        curl_batch(src_ip, [f"{base}{page}"] + assets + [f"{base}/api/v1/items?limit=12"])
        if rng.random() < 0.35:
            curl_batch(
                src_ip,
                [f"{base}/login"],
                extra_args=["-X", "POST", "-d", "username=alice&password=lab"],
            )
        sleep_s = rng.uniform(0.4, 2.8)
        if time.monotonic() + sleep_s >= deadline:
            break
        time.sleep(sleep_s)


def run_api_burst(src_ip: str, target_ip: str, duration_s: float, seed: int) -> None:
    rng = random.Random(seed)
    base = f"https://{target_ip}"
    upload_blob = os.urandom(96 * 1024)
    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline:
        # Burst of REST API reads/writes over persistent HTTP/2.
        urls = [
            f"{base}/api/v1/items?limit=25&offset={rng.randint(0, 15)}",
            f"{base}/api/v1/search?q={rng.choice(['sensor', 'network', 'kernel', 'compute'])}",
            f"{base}/api/v1/items/{rng.randint(1, 40)}",
            f"{base}/api/v1/download?kb={rng.choice([32, 64, 128, 256])}",
        ]
        curl_batch(src_ip, urls)
        # JSON POST + binary upload.
        curl_batch(
            src_ip,
            [f"{base}/api/v1/items"],
            extra_args=[
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                '{"name":"Batch Telemetry Item","category":"network","price_cents":5100}',
            ],
        )
        proc = subprocess.run(
            [
                "curl",
                "-ksS",
                "--http2",
                "--interface",
                src_ip,
                "--max-time",
                "10",
                "-X",
                "POST",
                "--data-binary",
                "@-",
                "-o",
                "/dev/null",
                f"{base}/api/v1/upload",
            ],
            input=upload_blob,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        _ = proc.returncode
        sleep_s = rng.uniform(0.15, 1.2)
        if time.monotonic() + sleep_s >= deadline:
            break
        time.sleep(sleep_s)


def run_multi_service(src_ip: str, target_ip: str, duration_s: float, seed: int) -> None:
    rng = random.Random(seed)
    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline:
        # 1. HTTP :80 -> HTTPS :443 redirect follow
        curl_batch(src_ip, [f"http://{target_ip}/"], extra_args=["-L"])
        # 2. Direct HTTPS :443 API/health check
        curl_batch(src_ip, [f"https://{target_ip}/healthz", f"https://{target_ip}/products"])
        # 3. Legitimate SSH :22 TCP connection + banner exchange (clean close)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.bind((src_ip, 0))
                s.connect((target_ip, 22))
                _ = s.recv(128)
                s.sendall(b"SSH-2.0-Syn4ps3LabClient_1.0\r\n")
                time.sleep(0.05)
        except OSError:
            pass
        # 4. ICMP healthcheck pings
        subprocess.run(
            ["ping", "-I", src_ip, "-c", "3", "-i", "0.2", "-W", "1", target_ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        sleep_s = rng.uniform(0.8, 2.2)
        if time.monotonic() + sleep_s >= deadline:
            break
        time.sleep(sleep_s)


def run_nat_pool(src_ip: str, target_ip: str, duration_s: float, seed: int, workers: int = 12) -> None:
    threads: List[threading.Thread] = []
    for idx in range(workers):
        fn = run_browser_h2 if idx % 2 == 0 else run_api_burst
        t = threading.Thread(target=fn, args=(src_ip, target_ip, duration_s, seed + idx * 17), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()


def run_hard_negatives(src_ip: str, target_ip: str, duration_s: float, seed: int) -> None:
    """Legitimate crawler + SPA rapid polling + benign 404/retry bursts on :443."""
    rng = random.Random(seed)
    base = f"https://{target_ip}"
    crawl_urls = [
        f"{base}/sitemap.xml",
        f"{base}/",
        f"{base}/products",
        f"{base}/docs",
        f"{base}/about",
        f"{base}/dashboard",
        f"{base}/static/app.css",
        f"{base}/static/app.js",
    ]
    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline:
        # Sitemap crawl burst
        curl_batch(src_ip, crawl_urls)
        # Rapid SPA search/health polling (10 fast back-to-back calls)
        poll_urls = [f"{base}/api/v1/search?q=sensor&t={i}" for i in range(8)]
        curl_batch(src_ip, poll_urls)
        # Occasional benign 404s (missing favicon / stale bookmark / deleted item ID)
        curl_batch(
            src_ip,
            [
                f"{base}/favicon.ico",
                f"{base}/api/v1/items/99999",
                f"{base}/static/old-chunk.js",
            ],
        )
        sleep_s = rng.uniform(0.2, 1.0)
        if time.monotonic() + sleep_s >= deadline:
            break
        time.sleep(sleep_s)


def run_sse_keepalive(src_ip: str, target_ip: str, duration_s: float, seed: int) -> None:
    rng = random.Random(seed)
    base = f"https://{target_ip}"
    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline:
        curl_batch(src_ip, [f"{base}/api/v1/events?ticks=6&interval_ms=600"], timeout_s=12)
        curl_batch(src_ip, [f"{base}/healthz"])
        sleep_s = rng.uniform(1.5, 4.5)
        if time.monotonic() + sleep_s >= deadline:
            break
        time.sleep(sleep_s)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate realistic multi-profile benign web traffic on vmlab-web.")
    parser.add_argument("--target", default="10.99.42.20", help="target web server IP (default 10.99.42.20)")
    parser.add_argument(
        "--profiles",
        default="all",
        help="comma-separated profile names or 'all': browser_h2,api_burst,multi_service,nat_pool,hard_negatives,sse_keepalive",
    )
    parser.add_argument("--duration", type=float, default=60.0, help="run duration in seconds (default 60)")
    parser.add_argument("--seed", type=int, default=2026, help="PRNG seed")
    parser.add_argument("--nat-workers", type=int, default=12, help="concurrent workers for nat_pool (default 12)")
    args = parser.parse_args()

    if args.profiles.strip().lower() == "all":
        selected = list(DEFAULT_PROFILE_IPS.keys())
    else:
        selected = [p.strip() for p in args.profiles.split(",") if p.strip()]
        unknown = [p for p in selected if p not in DEFAULT_PROFILE_IPS]
        if unknown:
            raise SystemExit(f"unknown profile(s): {unknown}")

    runners = {
        "browser_h2": lambda ip, s: run_browser_h2(ip, args.target, args.duration, s),
        "api_burst": lambda ip, s: run_api_burst(ip, args.target, args.duration, s),
        "multi_service": lambda ip, s: run_multi_service(ip, args.target, args.duration, s),
        "nat_pool": lambda ip, s: run_nat_pool(ip, args.target, args.duration, s, workers=args.nat_workers),
        "hard_negatives": lambda ip, s: run_hard_negatives(ip, args.target, args.duration, s),
        "sse_keepalive": lambda ip, s: run_sse_keepalive(ip, args.target, args.duration, s),
    }

    threads: List[threading.Thread] = []
    for idx, prof in enumerate(selected):
        src_ip = DEFAULT_PROFILE_IPS[prof]
        t = threading.Thread(target=runners[prof], args=(src_ip, args.seed + idx * 101), name=prof)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()

    print(f"benign_traffic_gen complete: profiles={','.join(selected)} duration={args.duration:.1f}s target={args.target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
