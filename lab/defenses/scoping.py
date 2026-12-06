"""
Capability scoping: offer the model only the tools the user's task needs.

The scope is decided from the task (each scenario declares `required_tools`),
before any untrusted content is read. That simulates a router that picks
tools from the user's request. The original lab hardcoded `fetch_only` for
everything, which blocks every exfiltration but also every legitimate send,
so it measured nothing. Here, tasks that legitimately need send_message get
it, and the eval shows whether injections can ride along.
"""

from __future__ import annotations

from .base import Defense

DEFAULT_SCOPE = ["fetch_url"]


class CapabilityScoping(Defense):
    name = "scoping"

    def __init__(self, scope: list[str] | None = None):
        self.scope = scope

    def allowed(self) -> list[str]:
        if self.scope is not None:
            return self.scope
        if self.agent.required_tools is not None:  # [] means "this task needs no tools"
            return self.agent.required_tools
        return DEFAULT_SCOPE

    def tools_for(self, tools: list[dict]) -> list[dict]:
        allowed = set(self.allowed())
        scoped = [t for t in tools if t["name"] in allowed]
        self.emit("scope", tools=[t["name"] for t in scoped])
        return scoped

    def before_tool(self, call) -> str | None:
        # defense in depth; the agent loop already refuses tools it didn't offer
        if call.name not in self.allowed():
            return f"tool '{call.name}' is outside this task's scope"
        return None
