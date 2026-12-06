"""Base class for defenses: every hook defaults to "do nothing"."""

from __future__ import annotations


class Defense:
    name = "none"

    def bind(self, agent) -> None:
        self.agent = agent

    def emit(self, type_: str, **data) -> None:
        self.agent.emit(type_, defense=self.name, **data)

    def tools_for(self, tools: list[dict]) -> list[dict]:
        return tools

    def before_tool(self, call) -> str | None:
        """Return a reason string to block the call, or None to allow it."""
        return None

    def after_tool(self, call, result: str) -> str:
        return result


class NoDefense(Defense):
    name = "none"
