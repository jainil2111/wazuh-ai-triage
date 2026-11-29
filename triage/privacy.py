"""Pseudonymization: real host names, user names, IP and e-mail addresses are replaced with stable placeholders
(HOST_1, USER_1, IP_INT_1 / IP_EXT_1, EMAIL_1) before anything is sent to the LLM, and put back in its answer.

The model still sees the pattern (the same user that failed to log in also created an account; the source
is outside the network) but not who or where. A new mapping is made per incident, so placeholders cannot be
linked across incidents. The mapping never leaves this machine.

Limits: free text is masked by the values we know (agent names, users seen in the alerts) and by IP/e-mail
patterns. A name that appears only inside free text and was never seen as a field can slip through."""

import ipaddress
import re

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PLACEHOLDER = re.compile(r"\b(?:HOST|USER|NAME|IP_INT|IP_EXT|EMAIL)_\d+\b")
MIN_NAME_LEN = 3      # shorter values ("db", "a") would mask parts of ordinary words


def _ip_kind(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    internal = ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
    return "IP_INT" if internal else "IP_EXT"


class Pseudonymizer:
    def __init__(self, enabled=True, keep_values=(), known_entities=None):
        self.enabled = enabled
        self.keep = {v.lower() for v in keep_values}
        self.known = dict(known_entities or {})
        self.to_ph = {}         # real value -> placeholder
        self.to_real = {}       # placeholder -> real value
        self.counts = {}
        self._names_re = None   # rebuilt when new names are added

    # -- registering known values
    def add(self, value, kind):
        """kind: HOST, USER, NAME (other known entity), IP or EMAIL. Returns the placeholder (or the value itself if it is kept)."""
        if not self.enabled or value is None:
            return value
        value = str(value).strip()
        if not value or value.lower() in self.keep or _PLACEHOLDER.fullmatch(value):
            return value
        if value in self.to_ph:
            return self.to_ph[value]
        if kind == "IP":
            kind = _ip_kind(value)
            if kind is None:
                return value
        elif len(value) < MIN_NAME_LEN:
            return value
        n = self.counts[kind] = self.counts.get(kind, 0) + 1
        ph = f"{kind}_{n}"
        self.to_ph[value] = ph
        self.to_real[ph] = value
        if kind in ("HOST", "USER", "NAME"):
            self._names_re = None
        return ph

    # -- masking
    def text(self, s):
        if not self.enabled or not isinstance(s, str) or not s:
            return s
        s = _EMAIL.sub(lambda m: self.add(m.group(0), "EMAIL"), s)
        s = _IPV4.sub(lambda m: self.add(m.group(0), "IP"), s)
        s = _IPV6.sub(lambda m: self.add(m.group(0), "IP") if m.group(0).count(":") >= 2 else m.group(0), s)
        names = [v for v, ph in self.to_ph.items() if ph.startswith(("HOST_", "USER_", "NAME_"))]
        if names:
            if self._names_re is None:
                alts = "|".join(re.escape(v) for v in sorted(names, key=len, reverse=True))
                # not part of a longer name: "web-01" must not match inside "web-012"
                self._names_re = re.compile(rf"(?<![\w-])(?:{alts})(?![\w-])", re.IGNORECASE)
            lower = {v.lower(): ph for v, ph in self.to_ph.items()}
            s = self._names_re.sub(lambda m: lower.get(m.group(0).lower(), m.group(0)), s)
        return s

    def obj(self, o):
        """Mask every string inside a JSON-like structure (keys are field names and stay as they are)."""
        if isinstance(o, str):
            return self.text(o)
        if isinstance(o, list):
            return [self.obj(x) for x in o]
        if isinstance(o, dict):
            return {k: self.obj(v) for k, v in o.items()}
        return o

    # -- the answer
    def restore(self, s):
        if not self.enabled or not isinstance(s, str):
            return s
        return _PLACEHOLDER.sub(lambda m: self.to_real.get(m.group(0), m.group(0)), s)

    def add_known(self, raw_text):
        """Known entities that appear in this incident's raw evidence get a placeholder too (if not already
        seen as a host or user), so their note can be attached to it."""
        low = raw_text.lower()
        for value in self.known:
            if value.lower() in low and self._ph_of(value) is None:
                self.add(value, "NAME")

    def _ph_of(self, value):
        return self.to_ph.get(value) or next((p for v, p in self.to_ph.items() if v.lower() == value.lower()),
                                             None)

    def notes(self, raw_text):
        """Notes about the known entities that appear in this incident, keyed by what the model sees."""
        low = raw_text.lower()
        out = {}
        for value, note in self.known.items():
            if value.lower() not in low:
                continue
            key = self._ph_of(value) if self.enabled else value
            if key:
                out[key] = self.text(note)
        return out
