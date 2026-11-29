"""A tiny in-memory stand-in for the Wazuh indexer (OpenSearch), implementing only the REST calls the
service makes, served over real HTTP(S) so the service's own client is exercised end to end."""

import fnmatch
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from triage.alerts import get, parse_ts


def _ts_ms(doc):
    v = doc.get("@timestamp")
    return int(parse_ts(v).timestamp() * 1000) if v else None


def _pick(doc, fields):
    """Like OpenSearch _source filtering: keep only the listed dotted paths."""
    out = {}
    for f in fields:
        v = get(doc, f)
        if v is None:
            continue
        cur = out
        parts = f.split(".")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = v
    return out


def _matches(doc, q):
    if not q:
        return True
    if "bool" in q:
        return all(_matches(doc, f) for f in q["bool"].get("filter", []))
    if "term" in q:
        (field, value), = q["term"].items()
        return get(doc, field) == value
    if "range" in q:
        (field, cond), = q["range"].items()
        v = _ts_ms(doc) if field == "@timestamp" else get(doc, field)
        if v is None:
            return False
        return all(v >= cond[op] if op == "gte" else True for op in cond if op in ("gte",))
    raise ValueError(f"fake indexer: unsupported query {q}")


class FakeIndexer:
    def __init__(self, user="ai-triage", password="secret", tls=None):
        self.indices = {}          # name -> {id: doc}
        self.users = {user: password}      # tests may add more (e.g. an admin)
        self.down = False          # simulate an outage (HTTP 503)
        self.requests = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body=None):
                data = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def _handle(self):
                import base64
                fake.requests.append((self.command, self.path))
                if fake.down:
                    return self._send(503, {"error": "down"})
                auth = self.headers.get("Authorization", "")
                if auth not in {"Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
                                for u, p in fake.users.items()}:
                    return self._send(401, {"error": "unauthorized"})
                self.user = base64.b64decode(auth[6:]).decode().split(":", 1)[0]
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                path = urlparse(self.path).path
                parts = [p for p in path.split("/") if p]
                try:
                    code, body = fake.route(self.command, parts, raw, self.user)
                except ValueError as e:
                    code, body = 400, {"error": str(e)}
                self._send(code, body)

            do_GET = do_PUT = do_POST = do_HEAD = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        scheme = "https" if tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # -- test helpers
    def add_alert(self, doc_id, doc, index="wazuh-alerts-4.x-2026.11.29"):
        self.indices.setdefault(index, {})[doc_id] = doc

    def docs(self, index):
        return self.indices.get(index, {})

    # -- REST
    def route(self, method, parts, raw, user=None):
        if method == "HEAD" and len(parts) == 1:
            return (200, None) if parts[0] in self.indices else (404, None)
        if method == "PUT" and len(parts) == 1:
            if parts[0] in self.indices:
                return 400, {"error": {"type": "resource_already_exists_exception"}}
            self.indices[parts[0]] = {}
            return 200, {"acknowledged": True}
        if len(parts) == 3 and parts[1] == "_doc":
            idx, _, doc_id = parts
            if method == "GET":
                d = self.indices.get(idx, {}).get(doc_id)
                return (200, {"found": True, "_source": d}) if d is not None else (404, {"found": False})
            if method == "PUT":
                if idx not in self.indices:
                    self.indices[idx] = {}
                self.indices[idx][doc_id] = json.loads(raw)
                return 200, {"result": "updated"}
        if parts == ["_bulk"] and method == "POST":
            lines = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
            items = []
            for action, doc in zip(lines[::2], lines[1::2]):
                meta = action["index"]
                self.indices.setdefault(meta["_index"], {})[meta["_id"]] = doc
                items.append({"index": {"_id": meta["_id"], "status": 200}})
            return 200, {"errors": False, "items": items}
        if len(parts) == 2 and parts[1] == "_search" and method == "POST":
            return 200, self.search(parts[0], json.loads(raw))
        raise ValueError(f"fake indexer: unsupported {method} /{'/'.join(parts)}")

    def search(self, pattern, body):
        hits = []
        for name, docs in self.indices.items():
            if fnmatch.fnmatch(name, pattern):
                for doc_id, doc in docs.items():
                    if _matches(doc, body.get("query")):
                        hits.append({"_index": name, "_id": doc_id, "_source": doc})
        sort = body.get("sort")
        if sort:
            for h in hits:
                h["sort"] = [_ts_ms(h["_source"]), str(h["_source"].get("id", ""))]
            hits.sort(key=lambda h: h["sort"])
            if "search_after" in body:
                sa = [int(body["search_after"][0]), str(body["search_after"][1])]
                hits = [h for h in hits if h["sort"] > sa]
        hits = hits[: body.get("size", 10)]
        if "_source" in body:
            hits = [dict(h, _source=_pick(h["_source"], body["_source"])) for h in hits]
        return {"hits": {"total": {"value": len(hits)}, "hits": hits}}
