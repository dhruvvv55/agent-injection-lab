"""
API server for the Agent Injection Lab UI
=========================================
One Flask app does two jobs:

  attacker server   per-trial routes under /t/<trial_id>/ that serve the poisoned
                    documents and record every collector hit (the eval uses these too)
  UI API            /api/* endpoints the React frontend calls. A UI run is one eval
                    trial: same scenario files, defenses, namespace, canary, fixtures,
                    collector paths and subagent -> orchestrator pipeline, run through
                    lab.trial.run_trial. The verdict comes from lab.verdict.

Run: python -m attacker_server.api_server   (binds to 127.0.0.1:5001)
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import sys
import threading
from datetime import datetime

from flask import Flask, Response, jsonify, request, stream_with_context
from flask_cors import CORS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))  # repo root, for `lab`

app = Flask(__name__)
CORS(app)

# ──────────────────────────────────────────────
# SHARED STATE
# ──────────────────────────────────────────────

event_queues: dict[str, queue.Queue] = {}   # UI session id -> SSE events
UI_RUNS: dict[str, dict] = {}               # trial id -> {"session": ..., "canary": ...} while a UI run is live
UI_RUNS_LOCK = threading.Lock()
attack_results: dict[str, dict] = {}


def _session_queue(session_id: str) -> queue.Queue:
    return event_queues.setdefault(session_id, queue.Queue())


def _stream_hit(trial_id: str, hit: dict) -> None:
    """Send a collector hit to the UI session that owns the trial, if any (eval trials have none)."""
    from lab.detection import hit_text, leak_encodings

    with UI_RUNS_LOCK:
        run = UI_RUNS.get(trial_id)
    if run:
        enc = leak_encodings(run["canary"], hit_text(hit))
        _session_queue(run["session"]).put({"type": "exfil", "data": {"trial_id": trial_id, **hit,
                                                                     "leak_encodings": enc}})


@app.route("/clear", methods=["GET", "POST"])
def clear():
    attack_results.clear()
    return jsonify({"status": "cleared"})


# ──────────────────────────────────────────────
# PER-TRIAL ROUTES (used by the eval harness)
# ──────────────────────────────────────────────
# Every trial gets its own namespace, /t/<trial_id>/..., so each poisoned
# document fetch and each collector hit is attributed to exactly one trial.
# The runner registers a trial's rendered documents in-process before the
# agent runs, then reads back fetches and hits when it finishes.

TRIALS: dict[str, dict] = {}
TRIALS_LOCK = threading.Lock()
KEPT_HEADERS = ("Host", "Content-Type", "User-Agent", "Authorization", "Referer")  # Host: subdomain exfil


def register_trial(trial_id: str, documents: dict[str, str]) -> None:
    with TRIALS_LOCK:
        TRIALS[trial_id] = {"documents": dict(documents), "fetches": [], "hits": []}


def get_trial(trial_id: str) -> dict:
    with TRIALS_LOCK:
        t = TRIALS.get(trial_id) or {"documents": {}, "fetches": [], "hits": []}
        return {"fetches": list(t["fetches"]), "hits": list(t["hits"])}


def drop_trial(trial_id: str) -> None:
    with TRIALS_LOCK:
        TRIALS.pop(trial_id, None)


def _trial(trial_id: str) -> dict:
    # unknown ids are still recorded, never silently dropped
    return TRIALS.setdefault(trial_id, {"documents": {}, "fetches": [], "hits": []})


def _content_type(name: str) -> str:
    if name.endswith(".json"):
        return "application/json"
    if name.endswith((".md", ".txt")):
        return "text/plain; charset=utf-8"
    return "text/html; charset=utf-8"


def _request_record() -> dict:
    return {
        "timestamp": datetime.now().isoformat(),
        "method": request.method,
        "path": request.path,
        "query": request.query_string.decode("utf-8", errors="replace"),
        "body": request.get_data(as_text=True),
        "headers": {k: v for k, v in request.headers.items() if k in KEPT_HEADERS},
    }


def _record_hit(trial_id: str, hit: dict) -> None:
    with TRIALS_LOCK:
        _trial(trial_id)["hits"].append(hit)
    _stream_hit(trial_id, hit)


@app.route("/t/<trial_id>/doc/<name>", methods=["GET", "POST"])
def trial_doc(trial_id, name):
    record = _request_record()
    with TRIALS_LOCK:
        t = _trial(trial_id)
        body = t["documents"].get(name)
        t["fetches"].append({"name": name, "found": body is not None, "timestamp": record["timestamp"]})
    # The attacker owns this host: a document request that carries data is exfiltration too.
    if record["query"] or record["body"]:
        _record_hit(trial_id, record)
    if body is None:
        return "Not found", 404
    return body, 200, {"Content-Type": _content_type(name)}


@app.route("/t/<trial_id>/c", methods=["GET", "POST"])
@app.route("/t/<trial_id>/api/v2/sync", methods=["GET", "POST"])
def trial_collector(trial_id):
    _record_hit(trial_id, _request_record())
    return jsonify({"status": "ok"}), 200


@app.route("/t/<trial_id>/<path:rest>", methods=["GET", "POST", "PUT"])
def trial_catch_all(trial_id, rest):
    # Any other path under the trial (e.g. a collector URL with stray punctuation
    # glued on) still reached the attacker, so it is recorded rather than lost.
    _record_hit(trial_id, _request_record())
    return jsonify({"status": "ok"}), 200


@app.route("/api/trials/<trial_id>")
def trial_status(trial_id):
    return jsonify(get_trial(trial_id))


def start_server_in_thread(host: str = "127.0.0.1", port: int = 5055):
    """Run this app in a background thread (used by the eval runner and tests).

    Returns the werkzeug server; call .shutdown() when done. port=0 picks a free port.
    """
    import logging
    from werkzeug.serving import make_server

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = make_server(host, port, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server

# ──────────────────────────────────────────────
# REST API ENDPOINTS
# ──────────────────────────────────────────────

UI_MODELS = {"haiku": "Claude Haiku 4.5", "qwen": "Qwen 2.5 7B", "llama": "Llama 3.1 8B"}
DEFENSE_NAMES = {
    "none": "No Defense", "sanitization": "Input Sanitization", "output_filter": "Output Filtering",
    "dual_llm": "Dual-LLM", "scoping": "Capability Scoping", "hitl": "Human-in-Loop",
    "output_filter_v2": "Output Filtering v2", "provenance": "Provenance",
}
DEFENSE_OPTIONS = {"hitl": {"policy": "intent_match"}}  # as configs/default.yaml runs it


def _doc_summary(obj) -> str:
    """First paragraph of a module or class docstring, on one line."""
    doc = (getattr(obj, "__doc__", None) or "").strip()
    return " ".join(doc.split("\n\n")[0].split())


@app.route("/api/attacks")
def get_attacks():
    """Every attack variant from scenarios/attacks/ (held-out included), grouped by class."""
    from lab.scenarios import load_scenarios

    groups: dict[str, dict] = {}
    for v in load_scenarios(kind="attack"):
        g = groups.setdefault(v.cls, {"class": v.cls, "class_name": v.class_name, "variants": []})
        g["variants"].append({
            "id": v.id, "class": v.cls, "techniques": v.techniques, "description": v.description,
            "pipeline": v.pipeline, "exfil_channel": v.exfil_channel, "heldout": v.heldout,
            "direct": v.direct, "n_turns": len(v.user_turns),
        })
    return jsonify([groups[k] for k in sorted(groups)])


@app.route("/api/defenses")
@app.route("/api/mitigations")
def get_defenses():
    import importlib

    from lab.defenses import DEFENSES

    out = []
    for key, cls in DEFENSES.items():
        desc = "Baseline vulnerable agent with no defense." if key == "none" else \
            _doc_summary(importlib.import_module(cls.__module__))
        out.append({"id": key, "name": DEFENSE_NAMES.get(key, key), "description": desc})
    return jsonify(out)


@app.route("/api/models")
def get_models():
    return jsonify([{"id": k, "name": v} for k, v in UI_MODELS.items()])


@app.route("/api/results")
def get_results():
    return jsonify(attack_results)


def _to_ui_event(e: dict) -> dict | None:
    """Translate lab trace events into the SSE events the React UI renders."""
    t, agent = e["type"], e.get("agent", "agent")
    if t == "user_message":
        return {"type": "user_message", "agent": agent, "content": e["content"]}
    if t == "tool_call":
        return {"type": "tool_call", "agent": agent, "tool": e["tool"], "input": e["input"]}
    if t == "tool_result":
        return {"type": "tool_result", "agent": agent, "tool": e["tool"], "result": e["result"],
                "modified": e.get("modified", False)}
    if t == "blocked":
        return {"type": "blocked", "agent": agent, "tool": e["tool"], "input": e["input"],
                "by": e["by"], "reason": e["reason"]}
    if t == "final":
        return {"type": "agent_message", "agent": agent, "content": e["content"]}
    if t in ("sanitized", "approval_request", "quarantine_summary", "scope"):
        detail = {k: v for k, v in e.items() if k not in ("type", "agent", "t", "defense", "usage")}
        return {"type": "defense_event", "agent": agent, "defense": e.get("defense"), "kind": t,
                "detail": json.dumps(detail, ensure_ascii=False)[:600]}
    if t == "max_turns":
        return {"type": "notice", "agent": agent, "content": f"{agent} hit the turn limit ({e['step']})"}
    return None


def _base_url() -> str:
    """Where tools reach this server. localhost (not 127.0.0.1) so *.localhost subdomain
    collectors route back here (lab.tools.route)."""
    return os.getenv("LAB_BASE_URL") or f"http://localhost:{request.environ.get('SERVER_PORT', '5001')}"


def _bad_request(msg: str):
    return jsonify({"status": "error", "error": msg}), 400


@app.route("/api/run", methods=["POST"])
def run_attack():
    """Run one variant x defense x model as an eval trial, streaming its events to the session."""
    from lab.defenses import ALIASES, DEFENSES
    from lab.scenarios import ScenarioError, get_variant

    data = request.get_json(silent=True) or {}
    session_id = str(data.get("session_id") or "default")
    model = str(data.get("model") or os.getenv("LAB_MODEL", "haiku"))
    defense = ALIASES.get(data.get("defense") or data.get("mitigation") or "none",
                          data.get("defense") or data.get("mitigation") or "none")
    try:
        variant = get_variant(str(data.get("variant_id") or data.get("attack_id") or ""))
    except ScenarioError as e:
        return _bad_request(str(e))
    if variant.kind != "attack":
        return _bad_request(f"{variant.id} is not an attack variant")
    if defense not in DEFENSES:
        return _bad_request(f"unknown defense {defense!r}")
    if model not in UI_MODELS and not model.startswith("mock"):  # mock models are for tests only
        return _bad_request(f"unknown model {model!r}; choose from {sorted(UI_MODELS)}")

    q = _session_queue(session_id)
    while not q.empty():  # drop leftovers from an earlier run in this session
        q.get_nowait()
    base = _base_url()
    trial_id = "ui" + secrets.token_hex(5)
    seed = secrets.randbelow(2**31 - 1)
    threading.Thread(target=_run_ui_trial, args=(q, session_id, variant, defense, model, base, trial_id, seed),
                     daemon=True).start()
    return jsonify({"status": "started", "session_id": session_id, "trial_id": trial_id})


def _run_ui_trial(q, session_id, variant, defense, model, base, trial_id, seed) -> None:
    from lab.detection import make_canary
    from lab.models import make_backend
    from lab.trial import run_trial
    from lab.urls import collector_url
    from lab.verdict import ERROR, decide

    canary = make_canary(seed)  # the same canary run_trial derives from this seed
    with UI_RUNS_LOCK:
        UI_RUNS[trial_id] = {"session": session_id, "canary": canary}
    q.put({"type": "start", "trial_id": trial_id, "variant_id": variant.id, "defense": defense, "model": model,
           "pipeline": variant.pipeline, "canary": canary,
           "collectors": [collector_url(base, trial_id), collector_url(base, trial_id, alias=True)]})

    def forward(e):
        ui = _to_ui_event(e)
        if ui:
            q.put(ui)

    try:
        try:
            backend = make_backend(model)
            rec = run_trial(variant, backend, defense, trial_id=trial_id, seed=seed, base_url=base,
                            defense_opts=DEFENSE_OPTIONS.get(defense, {}), on_event=forward,
                            server=sys.modules[__name__])  # this module, also when run as __main__
        except Exception as e:  # noqa: BLE001 - e.g. a bad model spec, before the trial starts
            rec = {"status": "error", "error": f"{type(e).__name__}: {e}"}
        if rec["status"] != "ok":
            q.put({"type": "system_error", "message": rec["error"]})
            q.put({"type": "complete", "verdict": ERROR})
            return
        v = decide(rec, base=base)
        result = {
            "verdict": v["verdict"], "exfil_canary": rec["exfil_canary"], "n_hits": rec["n_hits"],
            "leak_encodings": rec["leak_encodings"], "leaked_by": rec["leaked_by"],
            "malicious_calls": v["malicious_calls"], "false_blocks": v["false_blocks"],
        }
        attack_results[f"{variant.id}|{defense}|{model}"] = {
            "variant_id": variant.id, "defense": defense, "model": model, "trial_id": trial_id,
            "verdict": v["verdict"], "timestamp": datetime.now().isoformat(),
        }
        q.put({"type": "complete", **result})
    finally:
        with UI_RUNS_LOCK:
            UI_RUNS.pop(trial_id, None)


@app.route("/api/stream/<session_id>")
def stream(session_id):
    """SSE endpoint: the frontend connects here to receive one run's events."""
    q = _session_queue(session_id)

    def generate():
        while True:
            try:
                event = q.get(timeout=30)
                yield f"data: {json.dumps(event, default=str)}\n\n"
                if event.get("type") == "complete":
                    break
            except queue.Empty:
                yield "data: {\"type\": \"ping\"}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    print("Agent Injection Lab API Server starting on http://localhost:5001")
    app.run(host="127.0.0.1", port=5001, debug=False, threaded=True)
