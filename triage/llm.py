"""Calling an OpenAI-compatible chat API (Groq by default) within its rate limits, standard library only."""

import http.client
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone


class LLMError(Exception):
    """The call failed; the incident is retried later."""


class RateLimited(LLMError):
    def __init__(self, retry_after, message="rate limited"):
        super().__init__(f"{message} (retry in {retry_after:.0f}s)")
        self.retry_after = retry_after


class BudgetExhausted(LLMError):
    """Our own limit says no; nothing was sent."""

    def __init__(self, model, why, retry_after):
        super().__init__(f"{model}: {why}")
        self.retry_after = retry_after


def estimate_tokens(messages, max_output):
    """Rough upper estimate before sending: about 3 characters per token for JSON-heavy text, plus the
    answer budget. Replaced by the real count from the response once it arrives."""
    chars = sum(len(m["content"]) for m in messages)
    return chars // 3 + 50 + max_output


class Budget:
    """Requests and tokens per minute (sliding 60 s) and per UTC day, per model.

    The day counters are part of the service state, so a restart does not reset them."""

    def __init__(self, limits, fraction, usage=None, clock=time.time):
        self.limits = limits            # model -> {"rpm","rpd","tpm","tpd"}
        self.fraction = fraction
        self.clock = clock
        self.minute = {m: deque() for m in limits}     # model -> deque[(t, tokens)]
        self.day = {}                   # model -> {"day","requests","tokens"}
        self.blocked_until = {}         # model -> epoch seconds (after an HTTP 429)
        for m, u in (usage or {}).items():
            if m in limits and isinstance(u, dict):
                self.day[m] = {"day": u.get("day"), "requests": int(u.get("requests", 0)),
                               "tokens": int(u.get("tokens", 0))}

    def _today(self):
        return datetime.fromtimestamp(self.clock(), tz=timezone.utc).strftime("%Y-%m-%d")

    def _day(self, model):
        d = self.day.get(model)
        if not d or d["day"] != self._today():
            d = self.day[model] = {"day": self._today(), "requests": 0, "tokens": 0}
        return d

    def _cap(self, model, key):
        return int(self.limits[model][key] * self.fraction)

    def check(self, model, tokens):
        """Raise BudgetExhausted if this call would go over a limit."""
        now = self.clock()
        if self.blocked_until.get(model, 0) > now:
            raise BudgetExhausted(model, "the API asked us to wait", self.blocked_until[model] - now)
        win = self.minute[model]
        while win and win[0][0] <= now - 60:
            win.popleft()
        d = self._day(model)
        secs_to_midnight = 86400 - (now % 86400)
        if d["requests"] + 1 > self._cap(model, "rpd"):
            raise BudgetExhausted(model, "daily request limit reached", secs_to_midnight)
        if d["tokens"] + tokens > self._cap(model, "tpd"):
            raise BudgetExhausted(model, "daily token limit reached", secs_to_midnight)
        if tokens > self._cap(model, "tpm"):
            raise BudgetExhausted(model, f"one call needs ~{tokens} tokens, more than the per-minute limit",
                                  secs_to_midnight)
        wait = win[0][0] + 60 - now if win else 0
        if len(win) + 1 > self._cap(model, "rpm"):
            raise BudgetExhausted(model, "per-minute request limit reached", wait)
        if sum(t for _, t in win) + tokens > self._cap(model, "tpm"):
            raise BudgetExhausted(model, "per-minute token limit reached", wait)

    def record(self, model, tokens):
        self.minute[model].append((self.clock(), tokens))
        d = self._day(model)
        d["requests"] += 1
        d["tokens"] += tokens

    def block(self, model, seconds):
        self.blocked_until[model] = self.clock() + seconds

    def usage(self):
        return {m: dict(d) for m, d in self.day.items()}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would resend the Authorization header to wherever it points; refuse it instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl} refused", headers, fp)


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    """Connects over IPv4 only. Networks with a broken IPv6 route would otherwise make every call wait for the
    IPv6 attempt to time out first. The certificate is still verified against the host name."""

    def connect(self):
        err = None
        for *_, addr in socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                sock.connect(addr)
                break
            except OSError as e:
                sock.close()
                err = e
        else:
            raise err or OSError(f"no IPv4 address for {self.host}")
        self.sock = sock
        server_hostname = self.host
        if self._tunnel_host:                       # through an HTTPS proxy (CONNECT), as the standard library does
            self._tunnel()
            server_hostname = self._tunnel_host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class _IPv4HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context):
        super().__init__(context=context)
        self._ctx = context

    def https_open(self, req):
        return self.do_open(_IPv4HTTPSConnection, req, context=self._ctx)


class ChatClient:
    """POST {base_url}/chat/completions. The API key is sent only to base_url, over verified TLS."""

    def __init__(self, base_url, api_key, timeout=60, ca_file=None, force_ipv4=False):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers = {"Authorization": "Bearer " + api_key, "Content-Type": "application/json",
                        "User-Agent": "wazuh-ai-triage"}
        self.ctx = ssl.create_default_context(cafile=ca_file) if self.base_url.startswith("https://") else None
        handlers = [_IPv4HTTPSHandler(self.ctx)] if (force_ipv4 and self.ctx) else \
            [urllib.request.HTTPSHandler(context=self.ctx)] if self.ctx else []
        # proxies from the environment work as usual; redirects are refused so the key never follows one
        self.opener = urllib.request.build_opener(_NoRedirect, *handlers)

    def _open(self, req):
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300]
            if e.code == 429:
                try:
                    wait = float(e.headers.get("retry-after") or 60)
                except ValueError:
                    wait = 60.0
                raise RateLimited(wait, f"HTTP 429: {detail}") from None
            if e.code in (401, 403):
                raise LLMError(f"HTTP {e.code}: the API key was rejected - check {detail[:120]}") from None
            raise LLMError(f"HTTP {e.code}: {detail}") from None
        except (urllib.error.URLError, OSError) as e:
            raise LLMError(f"cannot reach {self.base_url}: {e}") from None
        except json.JSONDecodeError:
            raise LLMError("the API answered with something that is not JSON") from None

    def chat(self, model, messages, max_output, params=None, schema=None):
        """Returns (content_text, total_tokens, finish_reason)."""
        body = {"model": model, "messages": messages, "temperature": 0, "max_completion_tokens": max_output}
        body.update(params or {})
        if schema:
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": schema["name"], "strict": True,
                                                       "schema": schema["schema"]}}
        req = urllib.request.Request(self.base_url + "/chat/completions", data=json.dumps(body).encode(),
                                     method="POST", headers=self.headers)
        r = self._open(req)
        try:
            choice = r["choices"][0]
            content = choice["message"].get("content") or ""
        except (KeyError, IndexError, TypeError):
            raise LLMError(f"unexpected answer: {json.dumps(r)[:300]}") from None
        tokens = int((r.get("usage") or {}).get("total_tokens") or 0)
        return content, tokens, choice.get("finish_reason")

    def models(self):
        """GET /models: proves the key works without spending tokens."""
        req = urllib.request.Request(self.base_url + "/models", method="GET", headers=self.headers)
        r = self._open(req)
        return sorted(m.get("id") for m in r.get("data", []) if isinstance(m, dict))
