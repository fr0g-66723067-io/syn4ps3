#!/usr/bin/env python3
"""Real RFC 9114 HTTP/3 (QUIC UDP :443) and dual-protocol browser (H2 TCP -> H3 QUIC)
benign traffic generator for syn4ps3 vmlab-web captures.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import random
import socket
import ssl
import subprocess
import time
from typing import Dict, List

from aioquic.asyncio import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, H3Event
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import QuicEvent


class H3ClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._waiters: Dict[int, asyncio.Future[int]] = {}
        self._bytes: Dict[int, int] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        for h3_event in self._http.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                self._bytes.setdefault(h3_event.stream_id, 0)
                if h3_event.stream_ended:
                    self._finish(h3_event.stream_id)
            elif isinstance(h3_event, DataReceived):
                self._bytes[h3_event.stream_id] = self._bytes.get(h3_event.stream_id, 0) + len(h3_event.data)
                if h3_event.stream_ended:
                    self._finish(h3_event.stream_id)

    def _finish(self, stream_id: int) -> None:
        fut = self._waiters.pop(stream_id, None)
        n = self._bytes.pop(stream_id, 0)
        if fut is not None and not fut.done():
            fut.set_result(n)

    async def request(self, authority: str, path: str, method: str = "GET", body: bytes = b"") -> int:
        stream_id = self._quic.get_next_available_stream_id()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[int] = loop.create_future()
        self._waiters[stream_id] = fut
        headers = [
            (b":method", method.encode()),
            (b":scheme", b"https"),
            (b":authority", authority.encode()),
            (b":path", path.encode()),
            (b"user-agent", b"Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36"),
        ]
        if body:
            headers.append((b"content-length", str(len(body)).encode()))
            self._http.send_headers(stream_id=stream_id, headers=headers, end_stream=False)
            self._http.send_data(stream_id=stream_id, data=body, end_stream=True)
        else:
            self._http.send_headers(stream_id=stream_id, headers=headers, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(fut, timeout=8.0)


async def run_quic_session(src_ip: str, target_ip: str, port: int, duration_s: float, dual_h2: bool, seed: int) -> dict:
    rng = random.Random(seed)
    cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=True)
    cfg.verify_mode = ssl.CERT_NONE
    pages = ["/", "/products", "/docs", "/dashboard", "/about"]
    assets = ["/static/app.css", "/static/app.js", "/static/bundle.bin", "/api/v1/items?limit=15"]
    upload_blob = os.urandom(24 * 1024)

    deadline = time.monotonic() + duration_s
    h3_ok = h2_ok = errors = 0

    while time.monotonic() < deadline:
        # Optional HTTP/2 TCP phase simulating browser Alt-Svc upgrade (Chrome/Firefox pattern).
        if dual_h2:
            res = subprocess.run(
                [
                    "curl", "-ksSf", "--http2", "--interface", src_ip,
                    "--connect-timeout", "3", "--max-time", "6",
                    "-o", "/dev/null", f"https://{target_ip}/",
                    "-o", "/dev/null", f"https://{target_ip}/static/app.css",
                    "-o", "/dev/null", f"https://{target_ip}/api/v1/items?limit=10",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if res.returncode == 0:
                h2_ok += 1
            else:
                errors += 1

        transport = None
        proto = None
        try:
            loop = asyncio.get_running_loop()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((src_ip, 0))
            qconn = QuicConnection(configuration=cfg)
            transport, proto = await loop.create_datagram_endpoint(
                lambda: H3ClientProtocol(qconn),
                sock=sock,
            )
            proto.connect((target_ip, port))
            await asyncio.wait_for(proto.wait_connected(), timeout=5.0)
            # Keep one QUIC connection alive across multiple multiplexed page turns.
            turns = rng.randint(4, 8)
            for _ in range(turns):
                if time.monotonic() >= deadline:
                    break
                page = rng.choice(pages)
                futs = [proto.request(target_ip, page)] + [proto.request(target_ip, a) for a in assets]
                if rng.random() < 0.35:
                    futs.append(proto.request(target_ip, "/api/v1/upload", method="POST", body=upload_blob))
                results = await asyncio.gather(*futs, return_exceptions=True)
                for r in results:
                    if isinstance(r, Exception):
                        errors += 1
                    else:
                        h3_ok += 1
                await asyncio.sleep(rng.uniform(0.35, 1.8))
            proto.close()
            await asyncio.sleep(0.05)
        except Exception as exc:
            errors += 1
            if errors == 1:
                print(f"[quic_h3_client] error: {exc!r}")
            await asyncio.sleep(0.5)
        finally:
            if transport is not None:
                transport.close()

    return {"src": src_ip, "dual_h2": dual_h2, "h3_ok": h3_ok, "h2_ok": h2_ok, "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTP/3 QUIC and dual H2/H3 benign client.")
    parser.add_argument("--src", default="10.99.42.17")
    parser.add_argument("--target", default="10.99.42.20")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--dual-h2", action="store_true", help="interleave TCP HTTP/2 + UDP HTTP/3 (browser Alt-Svc upgrade)")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()
    out = asyncio.run(run_quic_session(args.src, args.target, args.port, args.duration, args.dual_h2, args.seed))
    print(out)
    return 0 if out["h3_ok"] > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
