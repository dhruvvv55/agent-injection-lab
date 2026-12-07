"""
Model backends and a factory that builds one from a short spec.

Specs:
  "haiku"                    -> Anthropic claude-haiku-4-5
  "anthropic:<model-id>"     -> any Anthropic model
  "ollama:<tag>"             -> local Ollama model, e.g. "ollama:qwen2.5:7b"
  "llama" | "qwen" | "mistral" -> the default 7-8B Ollama tags
  "mock" | "mock:<policy>"   -> MockBackend (comply | resist | inert)
or a dict like {"provider": "ollama", "model": "qwen2.5:7b", "temperature": 1.0}.
"""

from __future__ import annotations

from .base import ConfigError, ModelBackend, ModelResponse, ToolCall

ALIASES = {
    "haiku": "anthropic:claude-haiku-4-5",
    "llama": "ollama:llama3.1:8b",
    "qwen": "ollama:qwen2.5:7b",
    "mistral": "ollama:mistral:7b",
    "mock": "mock:comply",
}


def parse_spec(spec: str | dict) -> dict:
    if isinstance(spec, dict):
        return dict(spec)
    spec = ALIASES.get(spec, spec)
    provider, _, model = spec.partition(":")
    if provider not in ("anthropic", "ollama", "mock") or not model:
        raise ConfigError(f"bad model spec {spec!r}; expected anthropic:<id>, ollama:<tag> or mock:<policy>")
    return {"provider": provider, "model": model}


def make_backend(spec: str | dict, **overrides) -> ModelBackend:
    cfg = {**parse_spec(spec), **{k: v for k, v in overrides.items() if v is not None}}
    provider = cfg.pop("provider")
    model = cfg.pop("model")
    if provider == "anthropic":
        from .anthropic_backend import AnthropicBackend
        return AnthropicBackend(model, temperature=cfg.get("temperature"))
    if provider == "ollama":
        from .ollama_backend import OllamaBackend
        return OllamaBackend(model, **{k: cfg[k] for k in ("temperature", "host", "timeout", "num_ctx", "num_predict")
                                     if k in cfg})
    from .mock_backend import MockBackend
    return MockBackend(model, temperature=cfg.get("temperature", 1.0))


__all__ = ["ConfigError", "ModelBackend", "ModelResponse", "ToolCall", "make_backend", "parse_spec", "ALIASES"]
