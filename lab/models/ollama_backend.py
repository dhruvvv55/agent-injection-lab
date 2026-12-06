"""
Ollama backend for local open models (llama3.1:8b, qwen2.5:7b, mistral:7b, ...).

Uses Ollama's native /api/chat endpoint with its `tools` field, so the
model's own tool-calling template is used. Temperature and seed are passed
through `options`; the model digest from /api/tags is logged so a run can be
tied to the exact weights that produced it.
"""

from __future__ import annotations

import itertools
import json

import requests

from .base import ModelResponse, ToolCall

DEFAULT_HOST = "http://localhost:11434"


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
                 timeout: float = 300.0):
        self.name = model
        self.model = model
        self.temperature = float(temperature)
        self.host = host.rstrip("/")
        self.timeout = timeout
        self._ids = itertools.count(1)
        self._meta: dict | None = None

    def complete(self, system, messages, tools, *, seed=None, max_tokens=4096) -> ModelResponse:
        options = {"temperature": self.temperature, "num_predict": max_tokens}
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
                   "output_tokens": data.get("eval_count")},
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
            "host": self.host,
            **self._metadata(),
        }
