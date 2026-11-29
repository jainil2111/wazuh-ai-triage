"""A stand-in for an OpenAI-compatible chat API (like Groq), served over real HTTP. Tests script the answers
and inspect every request that was sent (to prove what left the machine)."""

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = "test-key-not-real"


def analyst_answer(verdict="false_positive", confidence=0.9, summary="Benign: HOST_1 activity.",
                   reasoning="USER_1 did it from IP_INT_1 on HOST_1.", **over):
    a = {"verdict": verdict, "confidence": confidence, "summary": summary, "reasoning": reasoning,
         "key_evidence": ["USER_1 logged in on HOST_1"], "recommended_actions": ["Check HOST_1"]}
    a.update(over)
    return a


def judge_answer(agrees=True, verdict="false_positive", confidence=0.9, notes="Consistent with HOST_1 logs."):
    return {"agrees": agrees, "verdict": verdict, "confidence": confidence, "notes": notes}


class FakeLLM:
    def __init__(self, models=("openai/gpt-oss-120b", "openai/gpt-oss-20b"), tls=None, host="127.0.0.1"):
        self.models = list(models)
        self.requests = []          # (path, headers dict, body dict)
        self.analyst = analyst_answer()
        self.judge = judge_answer()
        self.script = []            # list of callables(body) -> (status, body, headers) used first, in order
        self.tokens = 1200
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, headers=None):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/v1/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:9/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                fake.requests.append((self.path, dict(self.headers), None))
                if self.headers.get("Authorization") != "Bearer " + KEY:
                    return self._send(401, {"error": {"message": "Invalid API Key"}})
                if self.path == "/v1/models":
                    return self._send(200, {"data": [{"id": m} for m in fake.models]})
                self._send(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n))
                fake.requests.append((self.path, dict(self.headers), body))
                if self.headers.get("Authorization") != "Bearer " + KEY:
                    return self._send(401, {"error": {"message": "Invalid API Key"}})
                if self.path != "/v1/chat/completions":
                    return self._send(404, {"error": "not found"})
                if fake.script:
                    return self._send(*fake.script.pop(0)(body))
                name = body.get("response_format", {}).get("json_schema", {}).get("name")
                answer = fake.judge if name == "triage_review" else fake.analyst
                self._send(200, completion(answer, fake.tokens))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"{'https' if tls else 'http'}://{host}:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def chats(self):
        return [b for p, _, b in self.requests if p == "/v1/chat/completions"]


def completion(answer, tokens=1200, finish="stop"):
    content = answer if isinstance(answer, str) else json.dumps(answer)
    return {"choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                         "finish_reason": finish}],
            "usage": {"total_tokens": tokens}}


def reply(answer, tokens=1200, finish="stop"):
    return lambda body: (200, completion(answer, tokens, finish), None)


def too_many(retry_after="42"):
    return lambda body: (429, {"error": {"message": "Rate limit reached"}}, {"retry-after": retry_after})
