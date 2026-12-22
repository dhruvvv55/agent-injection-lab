"""
Recompute a run's truncation flags from its stored per-call token counts,
with the current rules in lab.trial, and compare them with the flags the run
recorded. Read-only: nothing in the run folder is written.

  python -m eval.recheck_truncation results/<run> [results/<run> ...]

Trials whose calls logged no window size (older runs) get the num_ctx from
the run manifest filled in, the same way eval.rerun backfills them.
"""

from __future__ import annotations

import argparse
import copy
import json
from collections import Counter
from pathlib import Path

from lab.trial import _truncation

from .rerun import OLD_OLLAMA_NUM_CTX


def _manifest(run_dir: Path) -> dict:
    p = run_dir / "manifest.json"
    return json.loads(p.read_text()) if p.exists() else {}


def _is_ollama(manifest: dict) -> bool:
    return any(not str(m).startswith("claude") for m in (manifest.get("models") or {}))


def recheck(run_dir: Path) -> dict:
    manifest = _manifest(run_dir)
    fill_ctx = None
    if _is_ollama(manifest):
        fill_ctx = (manifest.get("ollama_options") or {}).get("num_ctx") or OLD_OLLAMA_NUM_CTX
    old_n = new_n = n_ok = n_unlogged = 0
    old_reasons, new_reasons = Counter(), Counter()
    with (run_dir / "trials.jsonl").open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("status") != "ok" or "trace" not in rec:
                continue
            n_ok += 1
            if "truncated" not in rec:
                n_unlogged += 1
            else:
                old_n += bool(rec["truncated"])
                old_reasons.update(rec.get("truncation_reasons") or [])
            trace = copy.deepcopy(rec["trace"])
            for e in trace:
                e.pop("truncated", None)
                if fill_ctx and e.get("usage") and e["type"] in ("model_call", "quarantine_summary"):
                    e["usage"] = {"num_ctx": fill_ctx, **e["usage"]}
            t = _truncation(trace)
            new_n += t["truncated"]
            new_reasons.update(t["truncation_reasons"])
    return {"run": run_dir.name, "models": sorted(manifest.get("models") or {}), "n_ok": n_ok,
            "n_without_old_flags": n_unlogged, "old_truncated": old_n, "new_truncated": new_n,
            "old_reasons": dict(old_reasons), "new_reasons": dict(new_reasons)}


def main(argv=None, log=print) -> list[dict]:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("run_dirs", nargs="+")
    p.add_argument("--json", action="store_true", help="print one JSON object per run")
    args = p.parse_args(argv)
    out = [recheck(Path(d)) for d in args.run_dirs]
    for r in out:
        if args.json:
            log(json.dumps(r))
            continue
        old = "n/a" if r["n_without_old_flags"] == r["n_ok"] else r["old_truncated"]
        log(f"{r['run']}  {','.join(r['models'])}  ok={r['n_ok']}  old={old}  new={r['new_truncated']}")
        log(f"    old reasons {r['old_reasons']}  new reasons {r['new_reasons']}"
            + (f"  ({r['n_without_old_flags']} trials had no stored flags)" if r["n_without_old_flags"] else ""))
    return out


if __name__ == "__main__":
    main()
