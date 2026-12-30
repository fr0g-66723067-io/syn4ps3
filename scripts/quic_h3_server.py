#!/usr/bin/env python3
"""RFC 9000 / RFC 9114 HTTP/3 (QUIC over UDP :443) benign baseline server using python3-aioquic.

Coexists with Nginx TCP :443 on the vmlab-web target VM (10.99.42.20:443/udp) and
serves matching HTML/JSON/static payloads for real QUIC/HTTP3 benign baseline captures.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from typing import Dict

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, H3Event
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent

_STATIC_BLOB = (b"SYN4PS3-HTTP3-QUIC-ASSET-0123456789ABCDEF" * 26)[:1024]


class BenignH3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._req_headers: Dict[int, Dict[bytes, bytes]] = {}
        self._req_body: Dict[int, bytearray] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        for h3_event in self._http.handle_event(event):
            self._handle_h3(h3_event)

    def _handle_h3(self, event: H3Event) -> None:
        if isinstance(event, HeadersReceived):
            hdrs = {k.lower(): v for k, v in event.headers}
            self._req_headers[event.stream_id] = hdrs
            self._req_body[event.stream_id] = bytearray()
            if event.stream_ended:
                self._respond(event.stream_id)
        elif isinstance(event, DataReceived):
            buf = self._req_body.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            if event.stream_ended:
                self._respond(event.stream_id)

    def _respond(self, stream_id: int) -> None:
        hdrs = self._req_headers.pop(stream_id, {})
        body_in = bytes(self._req_body.pop(stream_id, b""))
        path = hdrs.get(b":path", b"/").decode("utf-8", errors="replace")

        if path.startswith("/healthz"):
            ctype = b"application/json"
            payload = json.dumps({"status": "ok", "proto": "h3", "ts": int(time.time())}).encode()
        elif path.startswith("/api/v1/items"):
            ctype = b"application/json"
            payload = json.dumps(
                {"proto": "h3", "items": [{"id": i, "sku": f"SYN-{1000+i}"} for i in range(1, 21)], "total": 40}
            ).encode()
        elif path.startswith("/api/v1/upload"):
            ctype = b"application/json"
            payload = json.dumps({"received_bytes": len(body_in), "proto": "h3"}).encode()
        elif path.startswith("/static/bundle.bin"):
            ctype = b"application/octet-stream"
            payload = _STATIC_BLOB * 64
        elif path.startswith("/static/"):
            ctype = b"text/css" if path.endswith(".css") else b"application/javascript"
            payload = b"/* syn4ps3 h3 static asset */\n" * 40
        else:
            ctype = b"text/html; charset=utf-8"
            payload = (
                "<!doctype html><html><head><title>Syn4ps3 H3 Portal</title></head>"
                f"<body><h1>HTTP/3 Page: {path}</h1>" + ("<p>Benign QUIC content block. </p>" * 25) + "</body></html>"
            ).encode()

        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", b"200"),
                (b"content-type", ctype),
                (b"content-length", str(len(payload)).encode()),
                (b"alt-svc", b'h3=":443"; ma=86400'),
            ],
        )
        self._http.send_data(stream_id=stream_id, data=payload, end_stream=True)
        self.transmit()


async def run_server(host: str, port: int, cert: str, key: str) -> None:
    cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False)
    cfg.load_cert_chain(cert, key)
    await serve(host, port, configuration=cfg, create_protocol=BenignH3Protocol)
    await asyncio.Future()


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTP/3 QUIC UDP :443 benign baseline server.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cert", default="/etc/nginx/ssl/lab.crt")
    parser.add_argument("--key", default="/etc/nginx/ssl/lab.key")
    args = parser.parse_args()
    asyncio.run(run_server(args.host, args.port, args.cert, args.key))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
