"""Minimal client for the Wazuh indexer (OpenSearch) REST API, using only the standard library."""

import base64
import json
import ssl
import urllib.error
import urllib.request


class IndexerError(Exception):
    def __init__(self, status, message):
        super().__init__(f"indexer HTTP {status}: {message}")
        self.status = status


class Indexer:
    def __init__(self, url, user, password, ca_file=None, timeout=30):
        self.url = url.rstrip("/")
        self.timeout = timeout
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": "Basic " + token, "Content-Type": "application/json"}
        if self.url.startswith("https://"):
            # Verify the indexer's certificate against the lab CA and its IP/hostname (never skipped).
            # Python 3.13+ also rejects CA certificates without a "key usage" extension (VERIFY_X509_STRICT);
            # self-made lab CAs often lack it, so only that extra rule is turned off.
            self.ctx = ssl.create_default_context(cafile=ca_file)
            self.ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        else:
            self.ctx = None

    def request(self, method, path, body=None, ok_missing=False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            if ok_missing and e.code == 404:
                return None
            detail = e.read().decode(errors="replace")[:500]
            raise IndexerError(e.code, detail) from None
        except (urllib.error.URLError, OSError) as e:
            raise IndexerError(0, f"cannot reach {self.url}: {e}") from None
        return json.loads(raw) if raw else {}

    # -- helpers used by the service
    def search(self, index, body):
        return self.request("POST", f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true", body)

    def get_doc(self, index, doc_id):
        r = self.request("GET", f"/{index}/_doc/{doc_id}", ok_missing=True)
        return r.get("_source") if r and r.get("found") else None

    def put_doc(self, index, doc_id, doc, refresh=False):
        return self.request("PUT", f"/{index}/_doc/{doc_id}" + ("?refresh=true" if refresh else ""), doc)

    def put_doc_if(self, index, doc_id, doc, seq_no, primary_term):
        """Optimistic write: False if the document changed since it was read (HTTP 409), True if written."""
        q = "?refresh=true"
        if seq_no is not None and primary_term is not None:
            q += f"&if_seq_no={int(seq_no)}&if_primary_term={int(primary_term)}"
        try:
            self.request("PUT", f"/{index}/_doc/{doc_id}{q}", doc)
        except IndexerError as e:
            if e.status == 409:
                return False
            raise
        return True

    def put_mapping(self, index, body):
        return self.request("PUT", f"/{index}/_mapping", body)

    def bulk_put(self, index, docs):
        """docs: list of (id, doc). One request; raises if any document failed."""
        if not docs:
            return
        lines = []
        for doc_id, doc in docs:
            lines.append(json.dumps({"index": {"_index": index, "_id": doc_id}}))
            lines.append(json.dumps(doc))
        data = ("\n".join(lines) + "\n").encode()
        headers = dict(self.headers, **{"Content-Type": "application/x-ndjson"})
        req = urllib.request.Request(self.url + "/_bulk?refresh=true", data=data, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                result = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raise IndexerError(e.code, e.read().decode(errors="replace")[:500]) from None
        except (urllib.error.URLError, OSError) as e:
            raise IndexerError(0, f"cannot reach {self.url}: {e}") from None
        if result.get("errors"):
            first = next((i for i in result.get("items", []) if i.get("index", {}).get("error")), {})
            raise IndexerError(400, f"bulk write failed: {json.dumps(first)[:500]}")

    def ensure_index(self, index, body):
        """Create the index with its mapping if it does not exist yet."""
        if self.request("HEAD", f"/{index}", ok_missing=True) is not None:
            return False
        try:
            self.request("PUT", f"/{index}", body)
        except IndexerError as e:
            if e.status == 400 and "resource_already_exists" in str(e):
                return False      # created meanwhile
            raise
        return True
