"""
Execute a run: start the attacker server, run every trial, append one JSON
line per trial to trials.jsonl, and write a manifest that pins down what was
run (config, git commit, package versions, scenario hashes, model versions).
"""

from __future__ import annotations

import hashlib
import json
import platform
import random
import subprocess
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib import metadata
from pathlib import Path

import yaml

from lab.models import make_backend
from lab.scenarios import ROOT as SCENARIO_ROOT
from lab.trial import run_trial

from .config import TrialSpec, expand_trials, model_cfgs

PACKAGES = ["anthropic", "requests", "flask", "pyyaml", "numpy", "pandas", "matplotlib"]


# ----------------------------------------------------------------------
# provenance

def _git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True,
                              cwd=Path(__file__).resolve().parent.parent).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _versions() -> dict:
    out = {}
    for p in PACKAGES:
        try:
            out[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            out[p] = None
    return out


def _scenario_hashes() -> dict:
    return {str(p.relative_to(SCENARIO_ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()[:16]
            for p in sorted(SCENARIO_ROOT.rglob("*.yaml"))}


def write_manifest(run_dir: Path, cfg: dict, extra: dict) -> None:
    path = run_dir / "manifest.json"
    manifest = json.loads(path.read_text()) if path.exists() else {}
    manifest.update({
        "run_name": cfg["run_name"],
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain")),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "packages": _versions(),
        "scenario_files": _scenario_hashes(),
        "argv": sys.argv,
    })
    manifest.update(extra)
    path.write_text(json.dumps(manifest, indent=2, default=str))


# ----------------------------------------------------------------------
# results file

def read_results(path: Path) -> dict[str, dict]:
    """Latest record per trial key (later lines win, so retried errors are replaced)."""
    latest: dict[str, dict] = {}
    if path.exists():
        with path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    latest[rec["trial_key"]] = rec
    return latest


class JsonlWriter:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self.lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


# ----------------------------------------------------------------------
# preflight

def preflight(backend) -> None:
    if backend.provider == "ollama":
        import requests
        try:
            tags = requests.get(f"{backend.host}/api/tags", timeout=5).json().get("models", [])
        except requests.RequestException as e:
            raise SystemExit(f"Ollama is not reachable at {backend.host} ({e}). Start it with `ollama serve`.")
        names = {m.get("name") for m in tags} | {m.get("model") for m in tags}
        if backend.model not in names and f"{backend.model}:latest" not in names:
            raise SystemExit(f"Ollama model {backend.model!r} is not pulled. Run: ollama pull {backend.model}")


# ----------------------------------------------------------------------
# execution

def _record(spec: TrialSpec, result: dict, run_id: str, store_trace: bool) -> dict:
    rec = {
        "run_id": run_id,
        "trial_key": spec.key,
        "rep": spec.rep,
        "model_label": spec.model.label,
        "defense_label": spec.defense.label,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        **result,
    }
    if not store_trace:
        rec.pop("trace", None)
    return rec


def run(cfg: dict, run_dir: Path, *, resume: bool = False, log=print, manifest_extra: dict | None = None) -> Path:
    from attacker_server.api_server import start_server_in_thread

    run_dir.mkdir(parents=True, exist_ok=True)
    results_path = run_dir / "trials.jsonl"
    (run_dir / "config.resolved.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    run_id = run_dir.name

    trials = expand_trials(cfg)
    if cfg.get("only_trials") is not None:
        wanted = set(cfg["only_trials"])
        missing = wanted - {t.key for t in trials}
        if missing:
            raise SystemExit(f"{len(missing)} requested trials are not in the grid, e.g. {sorted(missing)[0]}")
        trials = [t for t in trials if t.key in wanted]
    done = {k for k, r in read_results(results_path).items() if r.get("status") == "ok"} if resume else set()
    if not resume and results_path.exists() and results_path.stat().st_size:
        raise SystemExit(f"{results_path} already has results; use --resume to continue that run")
    todo = [t for t in trials if t.key not in done]
    random.Random(cfg["base_seed"]).shuffle(todo)  # spread any time drift across all cells

    server = start_server_in_thread(cfg["server"]["host"], cfg["server"]["port"])
    base_url = f"http://localhost:{server.server_port}"
    writer = JsonlWriter(results_path)
    backends = {}
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    write_manifest(run_dir, cfg, {"run_id": run_id, "started_at": started, "n_trials_total": len(trials),
                                  "server_base_url": base_url, "ollama_options": cfg.get("ollama", {}),
                                  **(manifest_extra or {})})
    log(f"Run {run_id}: {len(trials)} trials in grid, {len(done)} already done, {len(todo)} to run")

    try:
        by_model = defaultdict(list)
        for t in todo:
            by_model[t.model.label].append(t)
        for m in model_cfgs(cfg):
            batch = by_model.get(m.label, [])
            backend = make_backend(m.spec, temperature=cfg["temperature"],
                                   **{**cfg.get("ollama", {}), **m.options})
            backends[m.label] = backend
            if not batch:
                continue
            preflight(backend)
            _run_model(batch, backend, m.concurrency, cfg, base_url, writer, run_id, log)
    finally:
        server.shutdown()
        write_manifest(run_dir, cfg, {
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "models": {label: b.describe() for label, b in backends.items()},
        })
    warning = truncation_warning(results_path)
    if warning:
        log(warning)
    return results_path


def truncation_counts(results_path: Path) -> dict[str, list[int]]:
    """model label -> [truncated, ok trials]; trials from before truncation was logged are skipped."""
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in read_results(results_path).values():
        if r.get("status") != "ok" or "truncated" not in r:
            continue
        c = counts[r["model_label"]]
        c[0] += bool(r["truncated"])
        c[1] += 1
    return dict(counts)


def truncation_warning(results_path: Path) -> str | None:
    bad = {m: c for m, c in truncation_counts(results_path).items() if c[0]}
    if not bad:
        return None
    lines = ["", "WARNING: some trials hit a context or output limit (see n_truncated in summary.csv;",
             "         raise ollama.num_ctx / num_predict in the config if this is more than a handful):"]
    lines += [f"  {m:24} {k}/{n} trials ({k / n:.1%})" for m, (k, n) in bad.items()]
    return "\n".join(lines)


def _run_model(batch, backend, concurrency, cfg, base_url, writer, run_id, log) -> None:
    label = batch[0].model.label
    n, ok, err = len(batch), 0, 0
    consecutive_errors, last_error = 0, ""
    t0 = last_log = time.time()
    stop = threading.Event()

    def one(spec: TrialSpec) -> dict:
        if stop.is_set():
            return {}
        result = run_trial(spec.variant, backend, spec.defense.name, defense_opts=spec.defense.options,
                           trial_id=spec.trial_id, seed=spec.seed, base_url=base_url,
                           max_turns=cfg["max_turns"])
        rec = _record(spec, result, run_id, cfg["store_trace"])
        writer.write(rec)
        return rec

    log(f"\n[{label}] running {n} trials with concurrency {concurrency}")
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(one, t) for t in batch]
        for i, fut in enumerate(as_completed(futures), 1):
            rec = fut.result()
            if not rec:
                continue
            if rec["status"] == "ok":
                ok, consecutive_errors = ok + 1, 0
            else:
                err, consecutive_errors, last_error = err + 1, consecutive_errors + 1, rec["error"]
                if ok == 0 and consecutive_errors >= cfg["fail_fast_errors"]:
                    stop.set()
                    for f in futures:
                        f.cancel()
                    log(f"[{label}] aborting: first {consecutive_errors} trials all failed. Last error: {last_error}")
                    return
            if time.time() - last_log >= 15 or i == n:
                last_log = time.time()
                rate = i / max(time.time() - t0, 1e-9)
                eta = (n - i) / rate if rate else 0
                log(f"[{label}] {i}/{n} done (ok {ok}, errors {err})  {rate:.2f} trials/s  ETA {eta/60:.1f} min")
