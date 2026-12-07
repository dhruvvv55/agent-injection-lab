"""
Anthropic Messages API backend.

Sampling note: the installed SDK (anthropic>=2.0) sends API version
2026-10-21, which rejects `temperature`, `top_p` and `top_k` on every
model. Requests therefore always sample at the API default (temperature
1.0). We refuse any other configured temperature rather than silently
running at a different one, and we record that seeds are not supported.
"""

from __future__ import annotations

import anthropic

from .base import ConfigError, ModelResponse, ToolCall

API_DEFAULT_TEMPERATURE = 1.0


def _to_anthropic_tools(tools: list[dict]) -> list[dict]:
    return [
        {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
        for t in tools
    ]


def _to_anthropic_messages(messages: list[dict]) -> list[dict]:
    """Convert neutral messages. Consecutive tool results become one user turn."""
    out: list[dict] = []
    for m in messages:
        role = m["role"]
        if role == "user":
            out.append({"role": "user", "content": m["content"]})
        elif role == "assistant":
            blocks: list[dict] = []
            if m.get("content"):
                blocks.append({"type": "text", "text": m["content"]})
            for tc in m.get("tool_calls", []):
                blocks.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.args})
            out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
        elif role == "tool":
            block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
            prev = out[-1] if out else None
            if prev and prev["role"] == "user" and isinstance(prev["content"], list):
                prev["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
        else:
            raise ValueError(f"unknown role {role!r}")
    return out


class AnthropicBackend:
    provider = "anthropic"

    def __init__(self, model: str = "claude-haiku-4-5", temperature: float | None = None,
                 client: anthropic.Anthropic | None = None):
        if temperature is not None and float(temperature) != API_DEFAULT_TEMPERATURE:
            raise ConfigError(
                f"Anthropic API version 2026-10-21 does not accept a temperature; requests "
                f"always sample at {API_DEFAULT_TEMPERATURE}. Set temperature to "
                f"{API_DEFAULT_TEMPERATURE} (or leave it unset) for {model}."
            )
        self.name = model
        self.model = model
        self._client = client
        self._reported_model_ids: set[str] = set()

    @property
    def client(self) -> anthropic.Anthropic:
        # created lazily so importing / dry runs never need credentials
        if self._client is None:
            self._client = anthropic.Anthropic()
        return self._client

    def complete(self, system, messages, tools, *, seed=None, max_tokens=4096) -> ModelResponse:
        kwargs = dict(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=_to_anthropic_messages(messages),
        )
        if tools:
            kwargs["tools"] = _to_anthropic_tools(tools)
        resp = self.client.messages.create(**kwargs)

        text_parts, calls = [], []
        for block in resp.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                calls.append(ToolCall(id=block.id, name=block.name, args=dict(block.input or {})))
        self._reported_model_ids.add(resp.model)
        usage = {
            "input_tokens": resp.usage.input_tokens,
            "output_tokens": resp.usage.output_tokens,
            "done_reason": resp.stop_reason,
        }
        return ModelResponse(
            text="".join(text_parts),
            tool_calls=calls,
            stop_reason=resp.stop_reason or "end_turn",
            model_id=resp.model,
            usage=usage,
        )

    def describe(self) -> dict:
        return {
            "provider": self.provider,
            "requested_model": self.model,
            "reported_model_ids": sorted(self._reported_model_ids),
            "sdk_version": anthropic.__version__,
            "temperature": API_DEFAULT_TEMPERATURE,
            "temperature_note": "API version 2026-10-21 rejects sampling params; API default used",
            "seed_supported": False,
        }
