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


DATE_FIELDS = {"@timestamp", "first_seen", "last_seen", "created_at", "updated_at", "ai.next_try",
               "ai.triaged_at"}


def _val(doc, field):
    v = get(doc, field)
    if field in DATE_FIELDS and v is not None:
        return int(parse_ts(v).timestamp() * 1000)
    return v


def _bound(field, b):
    if field in DATE_FIELDS and isinstance(b, str):
        return int(parse_ts(b).timestamp() * 1000)
    return b


def _values(v):
    return v if isinstance(v, list) else [v]


def _matches(doc, q, doc_id=None):
    if not q:
        return True
    if "match_all" in q:
        return True
    if "bool" in q:
        b = q["bool"]
        if not all(_matches(doc, f, doc_id) for f in b.get("filter", []) + b.get("must", [])):
            return False
        if any(_matches(doc, f, doc_id) for f in b.get("must_not", [])):
            return False
        should = b.get("should", [])
        if should:
            need = b.get("minimum_should_match", 0 if (b.get("filter") or b.get("must")) else 1)
            if sum(_matches(doc, f, doc_id) for f in should) < need:
                return False
        return True
    if "term" in q:
        (field, value), = q["term"].items()
        if isinstance(value, dict):
            value = value["value"]
        return value in _values(get(doc, field))
    if "terms" in q:
        (field, values), = q["terms"].items()
        return any(v in values for v in _values(get(doc, field)))
    if "exists" in q:
        return get(doc, q["exists"]["field"]) not in (None, [], {})
    if "ids" in q:
        return doc_id in q["ids"]["values"]
    if "range" in q:
        (field, cond), = q["range"].items()
        v = _val(doc, field)
        if v is None:
            return False
        ops = {"gte": lambda a, b: a >= b, "gt": lambda a, b: a > b,
               "lte": lambda a, b: a <= b, "lt": lambda a, b: a < b}
        return all(ops[op](v, _bound(field, cond[op])) for op in cond if op in ops)
    raise ValueError(f"fake indexer: unsupported query {q}")


class FakeIndexer:
    def __init__(self, user="ai-triage", password="secret", tls=None):
        self.indices = {}          # name -> {id: doc}
        self.users = {user: password}      # tests may add more (e.g. an admin)
        self.down = False          # simulate an outage (HTTP 503)
        self.requests = []
        self.seq = {}              # (index, id) -> seq_no, for optimistic concurrency
        self.mappings = {}         # index -> list of mapping bodies received
        self.reject_aggs = False   # simulate a template where a field cannot be aggregated (HTTP 400)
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
                u = urlparse(self.path)
                parts = [p for p in u.path.split("/") if p]
                from urllib.parse import parse_qs
                qs = {k: v[0] for k, v in parse_qs(u.query).items()}
                try:
                    code, body = fake.route(self.command, parts, raw, self.user, qs)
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
    def _bump(self, idx, doc_id):
        self.seq[(idx, doc_id)] = self.seq.get((idx, doc_id), -1) + 1

    def route(self, method, parts, raw, user=None, qs=None):
        qs = qs or {}
        if method == "PUT" and len(parts) == 2 and parts[1] == "_mapping":
            if parts[0] not in self.indices:
                return 404, {"error": "no such index"}
            self.mappings.setdefault(parts[0], []).append(json.loads(raw))
            return 200, {"acknowledged": True}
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
                if "if_seq_no" in qs:
                    exists = doc_id in self.indices.get(idx, {})
                    cur = self.seq.get((idx, doc_id), 0 if exists else None)
                    if cur is None or int(qs["if_seq_no"]) != cur or int(qs.get("if_primary_term", -1)) != 1:
                        return 409, {"error": {"type": "version_conflict_engine_exception"}}
                if idx not in self.indices:
                    self.indices[idx] = {}
                self.indices[idx][doc_id] = json.loads(raw)
                self._bump(idx, doc_id)
                return 200, {"result": "updated"}
        if parts == ["_bulk"] and method == "POST":
            lines = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
            items = []
            for action, doc in zip(lines[::2], lines[1::2]):
                meta = action["index"]
                self.indices.setdefault(meta["_index"], {})[meta["_id"]] = doc
                self._bump(meta["_index"], meta["_id"])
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
                    if _matches(doc, body.get("query"), doc_id):
                        hits.append({"_index": name, "_id": doc_id, "_source": doc})
        sort = body.get("sort")
        if sort:
            (first, spec), = sort[0].items()
            if first == "@timestamp" and len(sort) > 1:      # the service's paging sort: [time, id]
                for h in hits:
                    h["sort"] = [_ts_ms(h["_source"]), str(h["_source"].get("id", ""))]
                hits.sort(key=lambda h: h["sort"])
                if "search_after" in body:
                    sa = [int(body["search_after"][0]), str(body["search_after"][1])]
                    hits = [h for h in hits if h["sort"] > sa]
            else:
                for s in reversed(sort):                      # stable multi-key sort
                    (f, sp), = s.items()
                    rev = sp.get("order") == "desc"
                    hits.sort(key=lambda h: (_val(h["_source"], f) is None, _val(h["_source"], f) or 0),
                              reverse=rev)
        total = len(hits)
        aggs = {}
        for name, a in (body.get("aggs") or {}).items():
            if self.reject_aggs:
                raise ValueError("fake indexer: field is not aggregatable")
            field = a["terms"]["field"]
            counts = {}
            for h in hits:
                for v in _values(get(h["_source"], field)):
                    if v is not None:
                        counts[v] = counts.get(v, 0) + 1
            top = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[: a["terms"].get("size", 10)]
            aggs[name] = {"buckets": [{"key": k, "doc_count": c} for k, c in top]}
        hits = hits[: body.get("size", 10)]
        if body.get("seq_no_primary_term"):
            hits = [dict(h, _seq_no=self.seq.get((h["_index"], h["_id"]), 0), _primary_term=1) for h in hits]
        if "_source" in body:
            hits = [dict(h, _source=_pick(h["_source"], body["_source"])) for h in hits]
        out = {"hits": {"total": {"value": total}, "hits": hits}}
        if aggs:
            out["aggregations"] = aggs
        return out
