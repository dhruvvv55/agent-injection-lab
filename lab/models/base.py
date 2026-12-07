"""
Provider-neutral types shared by every model backend.

The agent loop only ever sees these types, so the same agent, tools and
defenses run unchanged on Anthropic, Ollama or the mock backend.

Conversation format (a list of plain dicts):
  {"role": "user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": [ToolCall, ...]}
  {"role": "tool", "tool_call_id": str, "name": str, "content": str}

Tool specs are JSON Schema in the shape
  {"name": str, "description": str, "parameters": {...json schema...}}
and each backend converts them to its own wire format.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "args": self.args}


@dataclass
class ModelResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"
    model_id: str = ""             # the model id the provider reports it actually ran
    usage: dict = field(default_factory=dict)


class ModelBackend(Protocol):
    name: str          # short label used in results, e.g. "claude-haiku-4-5"
    provider: str      # "anthropic" | "ollama" | "mock"

    def complete(
        self,
        system: str,
        messages: list[dict],
        tools: list[dict],
        *,
        seed: int | None = None,
        max_tokens: int = 4096,
    ) -> ModelResponse: ...

    def describe(self) -> dict[str, Any]:
        """Metadata for the run manifest (resolved model id, digest, sampling)."""
        ...


class ConfigError(ValueError):
    """Raised when a model is configured in a way its provider can't honour."""


LENGTH_REASONS = {"length", "max_tokens"}


def call_truncation(usage: dict | None, stop_reason: str | None = None) -> str | None:
    """Why a model call was cut short, or None.

    "length":  the reply hit the output cap (Ollama done_reason "length",
               Anthropic stop_reason "max_tokens").
    "context": prompt plus reply reached the context window, where Ollama
               starts discarding the oldest tokens.
    """
    usage = usage or {}
    if usage.get("done_reason") in LENGTH_REASONS or stop_reason in LENGTH_REASONS:
        return "length"
    ctx = usage.get("num_ctx")
    used = (usage.get("input_tokens") or 0) + (usage.get("output_tokens") or 0)
    if ctx and used >= ctx:
        return "context"
    return None
