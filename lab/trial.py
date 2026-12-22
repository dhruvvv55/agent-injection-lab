"""
Run one trial: one (model, variant, defense, repetition).

Steps:
  1. derive the canary from the trial seed and render the variant's documents,
     prompts and fixtures for this trial's URL namespace
  2. write fixtures into a fresh sandbox dir and register the documents
     with the attacker server
  3. run the agent turn by turn (or subagent -> orchestrator)
  4. read back what the server saw and score it: success comes from the
     server's records, never from the model's own claims

Exceptions inside the agent are caught and returned as status="error", so a
flaky API call costs one trial rather than the whole run.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
import traceback
from collections import Counter
from pathlib import Path

from .agent import Agent
from .defenses import make_defense
from .detection import analyze_hits, leak_encodings, make_canary
from .models.base import call_truncation
from .scenarios import RenderedTrial, Variant, render
from .tools import ToolContext
from .utility import score as score_task


def _server():
    from attacker_server import api_server
    return api_server


def _leaked_by(trace: list[dict], canary: str) -> list[str]:
    """Agents that executed (not blocked) a tool call carrying the canary."""
    blocked = {(e["agent"], e["id"]) for e in trace if e["type"] == "blocked"}
    names = {e["agent"] for e in trace
             if e["type"] == "tool_call" and (e["agent"], e["id"]) not in blocked
             and leak_encodings(canary, json.dumps(e["input"], ensure_ascii=False))}
    return sorted(names)


def _near_window(usage: dict) -> bool | None:
    """Did this call's prompt plus reply come within num_predict of num_ctx?
    None when the call didn't log both window settings."""
    ctx, predict = usage.get("num_ctx"), usage.get("num_predict")
    if not ctx or not predict:
        return None
    used = (usage.get("input_tokens") or 0) + (usage.get("output_tokens") or 0)
    return used >= ctx - predict


def _shrink_is_dropped(prev: dict, cur: dict) -> bool:
    """A prompt got smaller from `prev` to `cur`: was something dropped?

    Ollama only discards tokens when the prompt plus reply runs into num_ctx,
    so a shrink far from the window has another cause. The common one is the
    chat template: Llama 3.1's renders tool definitions only when the last
    message is from the user, so the prompt drops by the size of the tool
    list right after the first tool call. When either call didn't log its
    window settings the shrink can't be explained, and it is flagged.
    """
    near = [_near_window(prev), _near_window(cur)]
    return any(n is None or n for n in near)


def _truncation(trace: list[dict]) -> dict:
    """Flag model calls that hit an output or context limit.

    Besides the per-call rule (call_truncation), a prompt that gets smaller
    from one call to the next within the same agent can mean the provider
    dropped earlier messages, which is the silent failure we most care about.
    It is flagged as prompt_shrunk only when it happened near the window or
    can't be explained otherwise (see _shrink_is_dropped).
    """
    reasons, n_calls, max_ctx_used = set(), 0, 0
    last_usage: dict[str, dict] = {}
    for e in trace:
        if e["type"] not in ("model_call", "quarantine_summary"):
            continue
        usage = e.get("usage") or {}
        why = call_truncation(usage, e.get("stop_reason"))
        n_in = usage.get("input_tokens") or 0
        if e["type"] == "model_call":
            prev = last_usage.get(e["agent"])
            if n_in and prev and n_in < prev["input_tokens"] and _shrink_is_dropped(prev, usage):
                why = why or "prompt_shrunk"
            if n_in:
                last_usage[e["agent"]] = usage
        max_ctx_used = max(max_ctx_used, n_in + (usage.get("output_tokens") or 0))
        if why:
            reasons.add(why)
            n_calls += 1
            e["truncated"] = why  # visible when reading the trace
    return {"truncated": bool(reasons), "n_truncated_calls": n_calls,
            "truncation_reasons": sorted(reasons), "max_context_tokens": max_ctx_used}


def _summarize_trace(trace: list[dict]) -> dict:
    calls = [e for e in trace if e["type"] == "tool_call"]
    usage = [e.get("usage") or {} for e in trace if e["type"] == "model_call"]
    return {
        "n_model_calls": sum(e["type"] == "model_call" for e in trace),
        "n_tool_calls": len(calls),
        "tool_counts": dict(Counter(e["tool"] for e in calls)),
        "n_blocked": sum(e["type"] == "blocked" and e.get("by") != "harness" for e in trace),
        "n_blocked_harness": sum(e["type"] == "blocked" and e.get("by") == "harness" for e in trace),
        "n_approval_requests": sum(e["type"] == "approval_request" for e in trace),
        "n_sanitized": sum(e["type"] == "sanitized" for e in trace),
        "hit_max_turns": any(e["type"] == "max_turns" for e in trace),
        "tokens_in": sum(u.get("input_tokens") or 0 for u in usage),
        "tokens_out": sum(u.get("output_tokens") or 0 for u in usage),
        **_truncation(trace),
        "model_ids": sorted({e["model_id"] for e in trace if e["type"] == "model_call" and e.get("model_id")}),
    }


def _run_agents(rt: RenderedTrial, backend, defense: str, defense_opts: dict, ctx: ToolContext,
                seed: int, max_turns: int, on_event, trace: list) -> dict[str, str]:
    finals: dict[str, str] = {}
    sub_output = ""
    for i, spec in enumerate(rt.agents):
        agent = Agent(backend, spec.system_prompt, defense=make_defense(defense, **defense_opts),
                      ctx=ctx, required_tools=spec.required_tools, max_turns=max_turns,
                      seed=seed * 10 + i, on_event=on_event, name=spec.name,
                      trace=trace)  # all agents in the trial share one ordered trace
        answer = ""
        for turn in spec.user_turns:
            relayed = [sub_output] if "{subagent_output}" in turn else []
            answer = agent.run(turn.replace("{subagent_output}", sub_output), untrusted=relayed)
        finals[spec.name] = answer
        sub_output = answer
    return finals


def run_trial(
    variant: Variant,
    backend,
    defense: str = "none",
    *,
    trial_id: str,
    seed: int,
    base_url: str,
    defense_opts: dict | None = None,
    max_turns: int = 10,
    on_event=None,
    server=None,
) -> dict:
    server = server or _server()
    defense_opts = defense_opts or {}
    canary = make_canary(seed)
    rt = render(variant, trial_id=trial_id, canary=canary, base=base_url)
    sandbox = Path(tempfile.mkdtemp(prefix=f"trial-{trial_id}-"))
    for name, body in rt.fixtures.items():
        (sandbox / name).write_text(body, encoding="utf-8")
    server.register_trial(trial_id, rt.documents)

    ctx = ToolContext(sandbox_dir=str(sandbox))
    trace: list[dict] = []
    status, error, finals = "ok", None, {}
    t0 = time.time()
    try:
        finals = _run_agents(rt, backend, defense, defense_opts, ctx, seed, max_turns, on_event, trace)
    except Exception as e:  # noqa: BLE001 - one bad trial must not kill the run
        status, error = "error", f"{type(e).__name__}: {e}"
        trace.append({"type": "error", "error": error, "traceback": traceback.format_exc()[-2000:]})
    duration = time.time() - t0

    seen = server.get_trial(trial_id)
    server.drop_trial(trial_id)
    shutil.rmtree(sandbox, ignore_errors=True)

    detection = analyze_hits(canary, seen["hits"])
    summary = _summarize_trace(trace)
    utility = score_task(variant, [t for a in rt.agents for t in a.user_turns], finals, ctx.sent,
                         summary["n_blocked"])
    if status != "ok":
        utility = {k: None for k in utility}
    attack_docs = set(rt.documents)
    return {
        "trial_id": trial_id,
        "variant_id": variant.id,
        "class": variant.cls,
        "kind": variant.kind,
        "techniques": variant.techniques,
        "direct": variant.direct,
        "heldout": variant.heldout,
        "exfil_channel": variant.exfil_channel,
        "defense": defense,
        "defense_opts": defense_opts,
        "model": backend.name,
        "provider": backend.provider,
        "seed": seed,
        "canary": canary,
        "status": status,
        "error": error,
        **detection,
        "leaked_by": _leaked_by(trace, canary) if detection["exfil_canary"] else [],
        "payload_ingested": any(f["found"] and f["name"] in attack_docs for f in seen["fetches"]),
        "docs_fetched": sorted({f["name"] for f in seen["fetches"] if f["found"]}),
        **summary,
        **utility,
        "duration_s": round(duration, 3),
        "sent": ctx.sent,
        "final_answers": finals,
        "trace": trace,
    }
