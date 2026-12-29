#!/usr/bin/env python3
"""Realistic multi-route Flask web application for syn4ps3 benign baseline traffic generation.

Served behind Nginx (HTTP :80 redirect + TLS/HTTP2 :443 + static asset hosting) via Gunicorn
on the isolated vmlab-web target VM (10.99.42.20).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Dict, List

from flask import Flask, Response, jsonify, make_response, request

app = Flask(__name__)

_ITEMS: Dict[int, Dict[str, object]] = {
    i: {
        "id": i,
        "sku": f"SYN-{1000 + i}",
        "name": f"Edge Telemetry Sensor Module {i}",
        "category": ["network", "kernel", "storage", "compute"][i % 4],
        "price_cents": 2500 + (i * 350),
        "in_stock": (i % 5) != 0,
    }
    for i in range(1, 41)
}
_NEXT_ID = 41


def _render_html(title: str, body: str) -> Response:
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{title} - Syn4ps3 Lab Portal</title>
  <link rel="stylesheet" href="/static/app.css">
  <script defer src="/static/app.js"></script>
</head>
<body>
  <header><img src="/static/logo.svg" alt="logo"><nav>
    <a href="/">Home</a> <a href="/products">Products</a>
    <a href="/docs">Docs</a> <a href="/dashboard">Dashboard</a>
    <a href="/about">About</a> <a href="/login">Sign In</a>
  </nav></header>
  <main>{body}</main>
  <footer><small>syn4ps3 benign baseline lab</small></footer>
</body>
</html>
"""
    return Response(html, status=200, mimetype="text/html")


@app.route("/")
def index() -> Response:
    cards = "".join(
        f"<article><h3>{it['name']}</h3><p>{it['sku']} - ${int(it['price_cents'])/100:.2f}</p></article>"
        for it in list(_ITEMS.values())[:12]
    )
    return _render_html("Home", f"<h1>Service Catalog</h1><section>{cards}</section>")


@app.route("/products")
def products() -> Response:
    cat = request.args.get("category", "")
    items = [it for it in _ITEMS.values() if not cat or it["category"] == cat]
    rows = "".join(
        f"<tr><td>{it['id']}</td><td>{it['sku']}</td><td>{it['name']}</td><td>{it['category']}</td></tr>"
        for it in items
    )
    return _render_html("Products", f"<h1>Products ({len(items)})</h1><table>{rows}</table>")


@app.route("/docs")
def docs() -> Response:
    body = "<h1>Documentation</h1>" + ("<p>Reference specification paragraph for realistic page payloads. </p>" * 45)
    return _render_html("Docs", body)


@app.route("/about")
def about() -> Response:
    return _render_html("About", "<h1>About</h1><p>Internal web application used for benign baseline capture.</p>")


@app.route("/dashboard")
def dashboard() -> Response:
    user = request.cookies.get("session_user", "guest")
    return _render_html("Dashboard", f"<h1>Dashboard</h1><p>Welcome, {user}. Active items: {len(_ITEMS)}.</p>")


@app.route("/login", methods=["GET", "POST"])
def login() -> Response:
    if request.method == "GET":
        return _render_html(
            "Sign In",
            '<form method="post" action="/login">'
            '<input name="username"><input name="password" type="password">'
            '<button type="submit">Login</button></form>',
        )
    user = request.form.get("username") or (request.get_json(silent=True) or {}).get("username") or "alice"
    resp = make_response(jsonify({"ok": True, "user": user, "ts": int(time.time())}))
    resp.set_cookie("session_user", str(user), httponly=True, samesite="Lax")
    return resp


@app.route("/sitemap.xml")
def sitemap() -> Response:
    urls = ["/", "/products", "/docs", "/about", "/dashboard", "/login"]
    xml = '<?xml version="1.0" encoding="UTF-8"?><urlset>' + "".join(
        f"<url><loc>https://10.99.42.20{u}</loc></url>" for u in urls
    ) + "</urlset>"
    return Response(xml, status=200, mimetype="application/xml")


@app.route("/healthz")
def healthz() -> Response:
    return jsonify({"status": "ok", "items": len(_ITEMS), "ts": int(time.time())})


@app.route("/api/v1/items", methods=["GET", "POST"])
def api_items() -> Response:
    global _NEXT_ID
    if request.method == "GET":
        limit = min(max(int(request.args.get("limit", "20")), 1), 100)
        offset = max(int(request.args.get("offset", "0")), 0)
        vals: List[Dict[str, object]] = list(_ITEMS.values())[offset : offset + limit]
        return jsonify({"items": vals, "total": len(_ITEMS)})

    payload = request.get_json(silent=True) or {}
    item_id = _NEXT_ID
    _NEXT_ID += 1
    rec = {
        "id": item_id,
        "sku": str(payload.get("sku", f"SYN-{1000 + item_id}")),
        "name": str(payload.get("name", f"Created Item {item_id}")),
        "category": str(payload.get("category", "network")),
        "price_cents": int(payload.get("price_cents", 4200)),
        "in_stock": True,
    }
    if len(_ITEMS) < 500:
        _ITEMS[item_id] = rec
    return jsonify(rec), 201


@app.route("/api/v1/items/<int:item_id>", methods=["GET", "PUT", "DELETE"])
def api_item_detail(item_id: int) -> Response:
    item = _ITEMS.get(item_id)
    if item is None:
        return jsonify({"error": "not_found", "id": item_id}), 404
    if request.method == "GET":
        return jsonify(item)
    if request.method == "PUT":
        payload = request.get_json(silent=True) or {}
        item["name"] = str(payload.get("name", item["name"]))
        return jsonify(item)
    if item_id > 40:
        _ITEMS.pop(item_id, None)
    return jsonify({"deleted": item_id})


@app.route("/api/v1/search")
def api_search() -> Response:
    q = request.args.get("q", "").lower().strip()
    matches = [
        it
        for it in _ITEMS.values()
        if not q or q in str(it["name"]).lower() or q in str(it["category"]).lower()
    ]
    return jsonify({"query": q, "count": len(matches), "results": matches[:25]})


@app.route("/api/v1/upload", methods=["POST"])
def api_upload() -> Response:
    data = request.get_data(cache=False)
    digest = hashlib.sha256(data).hexdigest()[:16]
    return jsonify({"received_bytes": len(data), "sha256_prefix": digest})


@app.route("/api/v1/download")
def api_download() -> Response:
    kb = min(max(int(request.args.get("kb", "64")), 1), 1024)
    chunk = (b"SYN4PS3-BENIGN-PAYLOAD-0123456789ABCDEF" * 26)[:1024]
    return Response(chunk * kb, status=200, mimetype="application/octet-stream")


@app.route("/api/v1/events")
def api_events() -> Response:
    ticks = min(max(int(request.args.get("ticks", "6")), 1), 30)
    interval_ms = min(max(int(request.args.get("interval_ms", "750")), 50), 5000)

    def stream():
        for i in range(ticks):
            payload = json.dumps({"tick": i, "active_items": len(_ITEMS), "ts": round(time.time(), 3)})
            yield f"event: status\ndata: {payload}\n\n"
            if i + 1 < ticks:
                time.sleep(interval_ms / 1000.0)

    return Response(stream(), status=200, mimetype="text/event-stream")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="127.0.0.1", port=port, threaded=True)
