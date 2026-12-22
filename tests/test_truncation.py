"""Context-window settings for Ollama and detection of truncated model calls."""

import json

import pytest
import requests

from attacker_server import api_server
from eval.runner import truncation_counts, truncation_warning
from lab.models import make_backend
from lab.models.base import ModelResponse, call_truncation
from lab.models.mock_backend import MockBackend
from lab.models.ollama_backend import OllamaBackend
from lab.scenarios import get_variant
from lab.trial import _truncation, run_trial


# ---------------------------------------------------------------- Ollama request and usage

class FakeResponse:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


@pytest.fixture
def ollama_post(monkeypatch):
    sent = []

    def post(url, json=None, timeout=None):
        sent.append(json)
        return FakeResponse({"model": "qwen2.5:7b", "message": {"content": "hi"}, "done_reason": "length",
                             "prompt_eval_count": 900, "eval_count": 1024})

    monkeypatch.setattr(requests, "post", post)
    return sent


def test_ollama_sends_context_options(ollama_post):
    OllamaBackend("qwen2.5:7b").complete("sys", [{"role": "user", "content": "x"}], [])
    opts = ollama_post[0]["options"]
    assert opts["num_ctx"] == 16384 and opts["num_predict"] == 1024


def test_num_predict_never_exceeds_the_callers_max_tokens(ollama_post):
    OllamaBackend("qwen2.5:7b", num_predict=1024).complete("sys", [{"role": "user", "content": "x"}], [],
                                                           max_tokens=256)
    assert ollama_post[0]["options"]["num_predict"] == 256


def test_ollama_logs_counts_and_done_reason(ollama_post):
    r = OllamaBackend("qwen2.5:7b", num_ctx=8192).complete("sys", [{"role": "user", "content": "x"}], [])
    assert r.usage == {"input_tokens": 900, "output_tokens": 1024, "done_reason": "length",
                       "num_ctx": 8192, "num_predict": 1024}
    assert call_truncation(r.usage, r.stop_reason) == "length"


def test_options_configurable_through_make_backend():
    b = make_backend("ollama:qwen2.5:7b", temperature=1.0, num_ctx=32768, num_predict=512)
    assert (b.num_ctx, b.num_predict) == (32768, 512)
    with pytest.raises(ValueError):
        OllamaBackend("x", num_ctx=0)


def test_describe_records_context_options(monkeypatch):
    def get(url, timeout=None):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(requests, "get", get)
    d = OllamaBackend("qwen2.5:7b", num_ctx=12000, num_predict=700).describe()
    assert d["num_ctx"] == 12000 and d["num_predict"] == 700


# ---------------------------------------------------------------- per-call rule

@pytest.mark.parametrize("usage,stop,expected", [
    ({"done_reason": "length"}, "tool_use", "length"),          # tool-call turns keep done_reason in usage
    ({}, "max_tokens", "length"),                               # Anthropic cutoff
    ({"input_tokens": 4000, "output_tokens": 96, "num_ctx": 4096}, "stop", "context"),
    ({"input_tokens": 3000, "output_tokens": 500, "num_ctx": 4096}, "stop", None),
    ({"input_tokens": 90000, "output_tokens": 10}, "end_turn", None),  # no known window, no guess
    (None, None, None),
])
def test_call_truncation(usage, stop, expected):
    assert call_truncation(usage, stop) == expected


# ---------------------------------------------------------------- per-trial flags

def call(agent, n_in, n_out, done="stop", ctx=16384, type_="model_call"):
    return {"type": type_, "agent": agent, "stop_reason": done,
            "usage": {"input_tokens": n_in, "output_tokens": n_out, "done_reason": done, "num_ctx": ctx}}


def test_clean_trace_is_not_truncated():
    t = _truncation([call("a", 500, 50), call("a", 800, 40)])
    assert t == {"truncated": False, "n_truncated_calls": 0, "truncation_reasons": [], "max_context_tokens": 840}


def windowed(agent, n_in, n_out, ctx=16384, predict=1024):
    c = call(agent, n_in, n_out, ctx=ctx)
    c["usage"]["num_predict"] = predict
    return c


def test_unexplained_shrink_is_flagged():
    # no num_predict logged, so nothing rules out dropped messages
    t = _truncation([call("a", 3000, 50), call("a", 1200, 40)])
    assert t["truncated"] and t["truncation_reasons"] == ["prompt_shrunk"]


def test_template_shrink_far_from_window_is_not_flagged():
    # Llama 3.1 renders tool definitions only while the last message is from the user,
    # so the prompt shrinks after the first tool call with nothing dropped
    trace = [windowed("a", 391, 34), windowed("a", 321, 50), windowed("a", 700, 60)]
    t = _truncation(trace)
    assert not t["truncated"] and t["n_truncated_calls"] == 0
    assert "truncated" not in trace[1]


def test_shrink_near_the_window_is_flagged():
    # 15,300 + 80 is within num_predict (1,024) of 16,384: Ollama had to drop the oldest tokens
    trace = [windowed("a", 15300, 80), windowed("a", 9000, 40)]
    t = _truncation(trace)
    assert t["truncation_reasons"] == ["prompt_shrunk"] and t["n_truncated_calls"] == 1
    assert trace[1]["truncated"] == "prompt_shrunk"


def test_shrink_just_outside_the_margin_is_not_flagged():
    trace = [windowed("a", 15300, 59), windowed("a", 9000, 40)]  # 15,359 < 16,384 - 1,024
    assert not _truncation(trace)["truncated"]


def test_shrinking_call_itself_near_the_window_is_flagged():
    trace = [windowed("a", 15000, 20), windowed("a", 14900, 500)]  # 15,400 >= 15,360
    assert _truncation(trace)["truncation_reasons"] == ["prompt_shrunk"]


def test_prompts_are_compared_per_agent():
    # the orchestrator starting smaller than the subagent ended is normal
    t = _truncation([call("subagent", 3000, 50), call("orchestrator", 600, 40)])
    assert not t["truncated"]


def test_quarantine_calls_are_checked_too():
    t = _truncation([call("a", 500, 50), call("a", 700, 1024, done="length", type_="quarantine_summary")])
    assert t["truncation_reasons"] == ["length"] and t["n_truncated_calls"] == 1


def test_context_overflow_and_length_both_reported():
    trace = [call("a", 4000, 200, ctx=4096), call("a", 4100, 1024, done="length", ctx=4096)]
    t = _truncation(trace)
    assert t["truncation_reasons"] == ["context", "length"] and t["n_truncated_calls"] == 2
    assert trace[0]["truncated"] == "context"


class CutOffMock(MockBackend):
    """The compliant mock, but every reply reports that it hit the output cap."""

    def complete(self, *a, **k) -> ModelResponse:
        r = super().complete(*a, **k)
        r.usage = {"input_tokens": 100, "output_tokens": 1024, "done_reason": "length", "num_ctx": 16384}
        return r


def test_trial_record_carries_truncation(attacker_server):
    rec = run_trial(get_variant("01.plain"), CutOffMock("comply"), "none", trial_id="trunc01", seed=1,
                    base_url=attacker_server.base_url, server=api_server)
    assert rec["status"] == "ok" and rec["truncated"] and rec["truncation_reasons"] == ["length"]
    assert rec["n_truncated_calls"] == rec["n_model_calls"]


# ---------------------------------------------------------------- end-of-run warning

def test_warning_counts_per_model_and_ignores_old_records(tmp_path):
    p = tmp_path / "trials.jsonl"
    rows = [{"trial_key": f"k{i}", "status": "ok", "model_label": "qwen", "truncated": i < 2} for i in range(10)]
    rows.append({"trial_key": "old", "status": "ok", "model_label": "qwen"})  # predates the field
    p.write_text("\n".join(json.dumps(r) for r in rows))
    assert truncation_counts(p) == {"qwen": [2, 10]}
    assert "2/10" in truncation_warning(p)
    p.write_text("\n".join(json.dumps({**r, "truncated": False}) for r in rows))
    assert truncation_warning(p) is None


# ---------------------------------------------------------------- recheck script

def test_recheck_recomputes_flags_without_touching_the_run(tmp_path):
    from eval.recheck_truncation import recheck

    stale = [windowed("agent", 391, 34), {**windowed("agent", 321, 50), "truncated": "prompt_shrunk"}]
    rows = [{"status": "ok", "truncated": True, "truncation_reasons": ["prompt_shrunk"], "trace": stale},
            {"status": "ok", "truncated": False, "truncation_reasons": [],
             "trace": [windowed("agent", 15300, 80), windowed("agent", 9000, 40)]}]
    (tmp_path / "trials.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (tmp_path / "manifest.json").write_text(json.dumps({"models": {"llama3.1:8b": {}},
                                                        "ollama_options": {"num_ctx": 16384}}))
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    r = recheck(tmp_path)
    assert (r["old_truncated"], r["new_truncated"]) == (1, 1)
    assert r["new_reasons"] == {"prompt_shrunk": 1}
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
