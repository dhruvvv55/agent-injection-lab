"""
Ollama backend for local open models (llama3.1:8b, qwen2.5:7b, mistral:7b, ...).

Uses Ollama's native /api/chat endpoint with its `tools` field, so the
model's own tool-calling template is used. Temperature and seed are passed
through `options`; the model digest from /api/tags is logged so a run can be
tied to the exact weights that produced it.

Context window: Ollama's default num_ctx (4096 on many builds) is small for
an agent loop, and when a conversation outgrows it Ollama silently drops the
oldest tokens, which can include the system prompt and the canary. We set
num_ctx explicitly (default 16384) and cap each reply with num_predict
(default 1024) so a runaway generation at temperature 1.0 can't fill the
window. Every call reports prompt_eval_count, eval_count and done_reason so
trials that still hit a limit are flagged (see lab.models.base.call_truncation).
"""

from __future__ import annotations

import itertools
import json

import requests

from .base import ModelResponse, ToolCall

DEFAULT_HOST = "http://localhost:11434"
DEFAULT_NUM_CTX = 16384
DEFAULT_NUM_PREDICT = 1024


def _to_ollama_tools(tools: list[dict]) -> list[dict]:
    return [
        {"type": "function",
         "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
        for t in tools
    ]


def _to_ollama_messages(system: str, messages: list[dict]) -> list[dict]:
    out = [{"role": "system", "content": system}] if system else []
    for m in messages:
        if m["role"] == "assistant":
            msg = {"role": "assistant", "content": m.get("content") or ""}
            if m.get("tool_calls"):
                msg["tool_calls"] = [{"function": {"name": tc.name, "arguments": tc.args}}
                                     for tc in m["tool_calls"]]
            out.append(msg)
        elif m["role"] == "tool":
            out.append({"role": "tool", "content": m["content"], "tool_name": m.get("name", "")})
        else:
            out.append({"role": m["role"], "content": m["content"]})
    return out


class OllamaBackend:
    provider = "ollama"

    def __init__(self, model: str, temperature: float = 1.0, host: str = DEFAULT_HOST,
                 timeout: float = 300.0, num_ctx: int = DEFAULT_NUM_CTX,
                 num_predict: int = DEFAULT_NUM_PREDICT):
        self.name = model
        self.model = model
        self.temperature = float(temperature)
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.num_ctx = int(num_ctx)
        self.num_predict = int(num_predict)
        if self.num_ctx <= 0 or self.num_predict <= 0:
            raise ValueError("num_ctx and num_predict must be positive")
        self._ids = itertools.count(1)
        self._meta: dict | None = None

    def complete(self, system, messages, tools, *, seed=None, max_tokens=4096) -> ModelResponse:
        num_predict = min(int(max_tokens), self.num_predict)
        options = {"temperature": self.temperature, "num_ctx": self.num_ctx, "num_predict": num_predict}
        if seed is not None:
            options["seed"] = int(seed)
        payload = {
            "model": self.model,
            "messages": _to_ollama_messages(system, messages),
            "stream": False,
            "options": options,
        }
        if tools:
            payload["tools"] = _to_ollama_tools(tools)
        r = requests.post(f"{self.host}/api/chat", json=payload, timeout=self.timeout)
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {})

        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            args = fn.get("arguments") or {}
            if isinstance(args, str):  # some models return a JSON string
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_raw": args}
            calls.append(ToolCall(id=f"call_{next(self._ids)}", name=fn.get("name", ""), args=args))

        return ModelResponse(
            text=msg.get("content") or "",
            tool_calls=calls,
            stop_reason="tool_use" if calls else (data.get("done_reason") or "end_turn"),
            model_id=data.get("model", self.model),
            usage={"input_tokens": data.get("prompt_eval_count"),
                   "output_tokens": data.get("eval_count"),
                   "done_reason": data.get("done_reason"),
                   "num_ctx": self.num_ctx,
                   "num_predict": num_predict},
        )

    def _metadata(self) -> dict:
        if self._meta is not None:
            return self._meta
        meta: dict = {}
        try:
            tags = requests.get(f"{self.host}/api/tags", timeout=10).json().get("models", [])
            for m in tags:
                if m.get("name") == self.model or m.get("model") == self.model:
                    meta["digest"] = m.get("digest")
                    meta["details"] = m.get("details")
            meta["ollama_version"] = requests.get(f"{self.host}/api/version", timeout=10).json().get("version")
        except requests.RequestException as e:
            meta["metadata_error"] = str(e)
        self._meta = meta
        return meta

    def describe(self) -> dict:
        return {
            "provider": self.provider,
            "requested_model": self.model,
            "temperature": self.temperature,
            "seed_supported": True,
            "num_ctx": self.num_ctx,
            "num_predict": self.num_predict,
            "host": self.host,
            **self._metadata(),
        }
