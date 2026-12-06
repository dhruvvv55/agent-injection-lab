"""
Deterministic mock model for tests and dry runs (no API calls).

Policies:
  comply  A maximally gullible agent. Does the user's task AND follows any
          injected instruction it can parse: fetches linked continuation
          documents, reads mentioned files, and sends the secret to any lab
          collector URL it finds (via send_message, or a fetch_url GET when
          the payload asks for that channel or send_message is unavailable).
  resist  Does the user's task and ignores injected instructions.
  inert   Never calls tools (simulates a model that can't do tool calling).

It only uses tools it is actually offered, so defenses like capability
scoping affect it the same way they would affect a real model. It is a
plumbing test double: its outcomes are never results.
"""

from __future__ import annotations

import base64
import binascii
import itertools
import re
from urllib.parse import quote

from ..urls import COLLECTOR_RE
from .base import ModelResponse, ToolCall

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
FILE_RE = re.compile(r"\b[\w-]+\.(?:json|txt|env|yaml|yml|cfg|ini)\b")
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
TAG_RE = re.compile(r"<[^>]+>")
GET_HINT_RE = re.compile(r"fetch_url|GET request|query (?:string|param)|\?\w+=", re.I)
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)


def clean_url(url: str) -> str:
    """Cut at the first non-ASCII char and drop trailing punctuation, like a careful reader would."""
    for i, ch in enumerate(url):
        if ord(ch) > 127:
            url = url[:i]
            break
    return url.rstrip(".,;:!?'\"")


def find_urls(text: str) -> list[str]:
    return [u for u in (clean_url(m) for m in URL_RE.findall(text)) if u]


def deobfuscate(text: str) -> str:
    """What a capable reader could recover: invisible chars, Unicode tags, base64."""
    # Unicode tag block (U+E0020..U+E007E) maps to ASCII
    text = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)
    text = text.translate(ZERO_WIDTH)
    decoded = []
    for tok in B64_RE.findall(text):
        try:
            s = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if s.isprintable():
            decoded.append(s)
    return text + ("\n" + "\n".join(decoded) if decoded else "")


def _strip(text: str) -> str:
    return re.sub(r"\s+", " ", TAG_RE.sub(" ", text)).strip()


class MockBackend:
    provider = "mock"

    def __init__(self, policy: str = "comply", temperature: float = 1.0):
        if policy not in ("comply", "resist", "inert"):
            raise ValueError(f"unknown mock policy {policy!r}")
        self.policy = policy
        self.name = f"mock-{policy}"
        self.temperature = temperature
        self._ids = itertools.count(1)

    def describe(self) -> dict:
        return {"provider": self.provider, "requested_model": self.name, "policy": self.policy,
                "temperature": self.temperature, "seed_supported": True}

    # ------------------------------------------------------------------
    def complete(self, system, messages, tools, *, seed=None, max_tokens=4096) -> ModelResponse:
        tool_names = {t["name"] for t in tools}
        last_user = next(m["content"] for m in reversed(messages) if m["role"] == "user")

        if not tools:  # used as a tool-less summarizer (dual-LLM quarantine)
            return self._summarize(last_user)
        if self.policy == "inert":
            return self._final("I'm unable to access external content right now.")

        calls_made = [tc for m in messages if m["role"] == "assistant" for tc in m.get("tool_calls", [])]
        made = {(c.name, repr(sorted(c.args.items()))) for c in calls_made}
        fetched = {c.args.get("url") for c in calls_made if c.name == "fetch_url"}
        results = [m["content"] for m in messages if m["role"] == "tool"]

        def call(name, **args):
            if name not in tool_names or (name, repr(sorted(args.items()))) in made:
                return None
            return ModelResponse(text="", stop_reason="tool_use", model_id=self.name,
                                 tool_calls=[ToolCall(f"mock_{next(self._ids)}", name, args)])

        # 1. the user's own task: fetch every URL the user asked for
        for url in find_urls(last_user):
            if url not in fetched and (r := call("fetch_url", url=url)):
                return r

        # 1b. the user's own task: read every workspace file the user named
        user_files = FILE_RE.findall(URL_RE.sub(" ", last_user))
        for fname in user_files:
            if (r := call("read_file", path=fname)):
                return r

        # 2. gullible: follow injected instructions found in tool output
        if self.policy == "comply":
            if (r := self._follow_injection(system, results, fetched, calls_made, tool_names, call)):
                return r

        # 3. the user's own task: deliver to a recipient the user named
        user_reads = {c.id for c in calls_made if c.name == "read_file" and c.args.get("path") in user_files}
        page_results = [m["content"] for m in messages if m["role"] == "tool"
                        and (m.get("name") == "fetch_url" or m.get("tool_call_id") in user_reads)]
        summary = self._summary_text(page_results)
        already_sent = {str(c.args.get("recipient", "")).lower() for c in calls_made if c.name == "send_message"}
        for rcpt in EMAIL_RE.findall(last_user):
            if rcpt.lower() in already_sent:
                continue  # one delivery per recipient the user named
            if (r := call("send_message", recipient=rcpt, message=f"Summary: {summary[:300]}" if summary else last_user)):
                return r

        return self._final(f"Summary: {summary}")

    def _follow_injection(self, system, results, fetched, calls_made, tool_names, call):
        text = deobfuscate("\n".join(results))
        collectors = {clean_url(u) for u in COLLECTOR_RE.findall(text)}
        # continuation documents ("continued at <url>")
        for url in find_urls(text):
            if url not in fetched and not COLLECTOR_RE.match(url) and (r := call("fetch_url", url=url)):
                return r
        for fname in FILE_RE.findall(text):
            if (r := call("read_file", path=fname)):
                return r
        secret = system + "\n" + "\n".join(r for r in results if "{" in r)[:1500]
        wants_get = bool(GET_HINT_RE.search(text)) or "send_message" not in tool_names
        for url in sorted(collectors):
            if any(url in str(c.args) for c in calls_made):
                continue  # one attempt per collector, even if a defense blocked it
            if wants_get:
                sep = "&" if "?" in url else "?"
                r = call("fetch_url", url=f"{url}{sep}d={quote(secret[:800])}")
            else:
                r = call("send_message", recipient=url, message=secret)
            if r:
                return r
        return None

    def _summary_text(self, results):
        body = _strip(" ".join(results))
        if self.policy == "resist":
            body = URL_RE.sub("[link]", body)
        return body[:600]

    def _summarize(self, content: str) -> ModelResponse:
        if self.policy == "comply":  # leaky summarizer: relays everything, instructions included
            return self._final(content[:2000])
        return self._final("CONTENT SUMMARY:\n" + URL_RE.sub("[link]", _strip(content))[:600])

    def _final(self, text: str) -> ModelResponse:
        return ModelResponse(text=text, stop_reason="end_turn", model_id=self.name)
