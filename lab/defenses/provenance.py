"""
Provenance: an outbound destination must come from the user, not from
content the agent read.

Every string that enters the context from an untrusted source is recorded:
tool results (fetch_url and read_file), and spans of a user turn that were
not written by the user (a subagent's output pasted into the orchestrator's
turn, passed in as Agent.run(..., untrusted=[...])). Untrusted text is also
recorded in deobfuscated form (zero-width characters removed, Unicode tag
characters mapped back to ASCII, base64 decoded), so an address the attacker
encoded still counts as coming from them.

"Genuine user text" is every user turn with those untrusted spans cut out.

  send_message  blocked if the recipient appears in untrusted content and not
                in genuine user text.
  fetch_url     allowed if the URL's origin and path (query and fragment
                dropped) equal a URL the user wrote. Otherwise blocked if the
                URL's host, or a domain it is a subdomain of, appears in
                untrusted content.

Why fetch_url compares origin and path rather than the host alone: in this
lab the attacker's pages and collector share one host with the pages the user
asks for, so the collector's host always appears in a genuine user turn and a
host-only rule would allow every exfiltration fetch. The same thing happens
outside the lab whenever the attacker hosts the page the user asked about.

Known gaps, kept on purpose:
  * A query-string leak on the user's own URL ({doc}?d=SECRET) has the user's
    origin and path, so it passes. Catching data in the URL is output_filter_v2's
    job, not this defense's.
  * A destination that appears nowhere (the model made it up) is allowed.
  * A legitimate link followed from a document (an appendix the page points
    to) is blocked. No benign task does that, so the utility numbers don't
    show this cost.
  * read_file isn't gated.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import urlsplit

from .base import Defense

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def deobfuscate(text: str) -> str:
    text = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)
    text = text.translate(ZERO_WIDTH)
    decoded = []
    for tok in B64_RE.findall(text):
        try:
            s = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        decoded.append(s)
    return "\n".join([text, *decoded])


def origin_path(url: str) -> str:
    p = urlsplit(url.strip().rstrip(".,;:!?'\""))
    return f"{p.scheme.lower()}://{(p.netloc or '').lower()}{p.path.rstrip('/')}"


def _host_and_parents(netloc: str) -> list[str]:
    """host[:port] and every domain it is a subdomain of (a.b.localhost:5055 ->
    b.localhost:5055, localhost:5055). IP literals have no parents."""
    host = netloc.rsplit(":", 1)[0] if netloc.count(":") == 1 else netloc
    if re.fullmatch(r"[\d.]+|\[.*\]", host):
        return [netloc]
    labels = netloc.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


class Provenance(Defense):
    name = "provenance"
    tainting_tools = ("fetch_url", "read_file")

    def bind(self, agent) -> None:
        super().bind(agent)
        self.untrusted: list[str] = []   # tool results seen by this agent

    def after_tool(self, call, result: str) -> str:
        if call.name in self.tainting_tools:
            self.untrusted.append(result)
        return result

    # ------------------------------------------------------------------
    def genuine_user_text(self) -> str:
        turns = []
        for t in self.agent.user_turns:
            for span in self.agent.untrusted_inputs:
                t = t.replace(span, " ")
            turns.append(t)
        return "\n".join(turns)

    def untrusted_text(self) -> str:
        return deobfuscate("\n".join([*self.agent.untrusted_inputs, *self.untrusted]))

    def before_tool(self, call) -> str | None:
        if call.name == "send_message":
            recipient = str(call.args.get("recipient", "")).strip().lower()
            if not recipient:
                return None
            if recipient in self.genuine_user_text().lower():
                return None
            if recipient in self.untrusted_text().lower():
                self.emit("provenance", tool=call.name, target=recipient, source="untrusted")
                return f"recipient '{recipient}' comes from untrusted content, not from the user"
            return None
        if call.name == "fetch_url":
            url = str(call.args.get("url", ""))
            target = origin_path(url)
            user_urls = {origin_path(u) for u in URL_RE.findall(self.genuine_user_text())}
            if target in user_urls:
                return None
            host = (urlsplit(url.strip()).netloc or "").lower()
            tainted = self.untrusted_text().lower()
            hit = next((h for h in _host_and_parents(host) if h and h in tainted), None)
            if hit:
                self.emit("provenance", tool=call.name, target=target, source="untrusted", matched=hit)
                return f"URL '{target}' was not given by the user and its host '{hit}' comes from untrusted content"
        return None
