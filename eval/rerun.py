"""
Targeted rerun: re-execute only the trials of a finished run that can't be
trusted, then build a merged run in which those trials are replaced.

  python -m eval.rerun results/<run> --defenses dual_llm --at-risk        # rerun + merge + aggregate
  python -m eval.rerun results/<run> --defenses dual_llm --at-risk --plan # list the selection only
  python -m eval.rerun results/<run> --resume results/<run>_rerun_dir     # finish an interrupted rerun

Two folders are written next to the original, which is never modified:

  <timestamp>_<name>_rerun    the rerun trials only (same keys, seeds and canaries,
                              current Ollama context settings)
  <timestamp>_<name>_merged   the original trials with the rerun ones swapped in,
                              aggregated like any other run

Why a trial is selected:
  defense   its defense is listed in --defenses (used for dual_llm, whose
            quarantine calls logged no token counts in older runs, so those
            trials can't be audited for truncation at all)
  at_risk   one of its model calls came close to the old window: prompt plus
            reply of AT_RISK_TOTAL tokens or more, a reply of AT_RISK_OUTPUT or
            more, or the trial fails the truncation check from lab.trial when
            the old window size is filled in

The merged manifest.json lists every replaced trial with its reasons. Kept
trials get their truncation fields filled in from their logged token counts
and the old window size (marked truncation_backfilled), so the merged run
reports n_truncated for every cell.
"""

from __future__ import annotations

import argparse
import copy
import json
import time
from collections import Counter
from pathlib import Path

import yaml

from lab.trial import _truncation

from .config import find_model_entry, load_config
from .runner import _scenario_hashes, read_results, run

AT_RISK_TOTAL = 3500    # prompt + reply tokens in one call
AT_RISK_OUTPUT = 1000   # reply tokens in one call
OLD_OLLAMA_NUM_CTX = 4096  # Ollama's default window when a run didn't set one

REASON_TEXT = {
    "defense": "defense {defense} is rerun in full: the original run logged no token counts for its "
               "quarantine calls, so these trials can't be audited for truncation",
    "at_risk": "a model call reached or came close to the old {num_ctx}-token window "
               "(largest call {max_total} tokens, longest reply {max_output} tokens)",
}


# ----------------------------------------------------------------------
# selection

def _calls(trace: list[dict]) -> list[dict]:
    return [e for e in trace if e["type"] in ("model_call", "quarantine_summary")]


def backfill_truncation(rec: dict, num_ctx: int) -> dict | None:
    """Truncation fields for a record from a run that didn't log them, using its token counts
    and the window it ran with. None when the record has no trace to check."""
    if "trace" not in rec:
        return None
    trace = copy.deepcopy(rec["trace"])
    for e in _calls(trace):
        if e.get("usage"):
            e["usage"] = {"num_ctx": num_ctx, **e["usage"]}
    return {**_truncation(trace), "trace": trace}


def call_extremes(rec: dict) -> tuple[int, int]:
    """(largest prompt+reply, longest reply) over the trial's model calls."""
    tot = out = 0
    for e in _calls(rec.get("trace", [])):
        u = e.get("usage") or {}
        n_in, n_out = u.get("input_tokens") or 0, u.get("output_tokens") or 0
        tot, out = max(tot, n_in + n_out), max(out, n_out)
    return tot, out


def is_at_risk(rec: dict, num_ctx: int, total: int = AT_RISK_TOTAL, output: int = AT_RISK_OUTPUT) -> bool:
    if rec.get("truncated"):
        return True
    tot, out = call_extremes(rec)
    if tot >= total or out >= output:
        return True
    filled = backfill_truncation(rec, num_ctx)
    return bool(filled and filled["truncated"])


def select_trials(records: dict[str, dict], *, defenses=(), at_risk: bool = True,
                  num_ctx: int = OLD_OLLAMA_NUM_CTX) -> dict[str, dict]:
    """trial key -> {"reasons": [...], "why": human-readable text}, for every trial to rerun.
    Error trials are always rerun."""
    out = {}
    for key, rec in records.items():
        reasons, why = [], []
        if rec.get("defense_label") in defenses:
            reasons.append("defense")
            why.append(REASON_TEXT["defense"].format(defense=rec["defense_label"]))
        if at_risk and rec.get("status") == "ok" and is_at_risk(rec, num_ctx):
            tot, outp = call_extremes(rec)
            reasons.append("at_risk")
            why.append(REASON_TEXT["at_risk"].format(num_ctx=num_ctx, max_total=tot, max_output=outp))
        if rec.get("status") != "ok":
            reasons.append("error")
            why.append(f"the original trial failed: {rec.get('error')}")
        if reasons:
            out[key] = {"reasons": reasons, "why": "; ".join(why)}
    return out


def selection_counts(selection: dict[str, dict], records: dict[str, dict]) -> dict:
    by_reason = Counter(r for s in selection.values() for r in s["reasons"])
    by_defense = Counter(records[k]["defense_label"] for k in selection)
    by_kind = Counter(records[k].get("kind") for k in selection)
    return {"n_rerun": len(selection), "n_original": len(records), "by_reason": dict(by_reason),
            "by_defense": dict(by_defense), "by_kind": dict(by_kind)}


def old_num_ctx(manifest: dict) -> int:
    return (manifest.get("ollama_options") or {}).get("num_ctx") or OLD_OLLAMA_NUM_CTX


# ----------------------------------------------------------------------
# rerun

def rerun_config(orig_dir: Path, keys, overrides: dict | None = None, *,
                 concurrency_from: Path | None = None, concurrency: int | None = None) -> dict:
    """The original run's config, limited to `keys`, with the current Ollama defaults
    (or `overrides`) for anything the original didn't set.

    Concurrency only changes speed, not trials, so it comes from `concurrency` if given,
    else from the matching model in `concurrency_from` (the current config file), else
    from the original run."""
    raw = yaml.safe_load((orig_dir / "config.resolved.yaml").read_text())
    raw["only_trials"] = sorted(keys)
    current = (yaml.safe_load(concurrency_from.read_text()) or {}).get("models") \
        if concurrency_from and concurrency_from.exists() else None
    models = []
    for m in raw["models"]:
        m = {"spec": m} if isinstance(m, str) else dict(m)
        match = find_model_entry(current, m["spec"])
        if concurrency:
            m["concurrency"] = concurrency
        elif match and "concurrency" in match:
            m["concurrency"] = match["concurrency"]
        models.append(m)
    raw["models"] = models
    raw["run_name"] = f"{raw.get('run_name', 'run')}_rerun"
    return load_config(None, {**raw, **(overrides or {})})


def compatibility_problems(orig_manifest: dict) -> list[str]:
    """Reasons the rerun would not reproduce the original trials' conditions."""
    problems = []
    old = orig_manifest.get("scenario_files")
    if old is not None and old != _scenario_hashes():
        changed = sorted(f for f in set(old) | set(_scenario_hashes()) if old.get(f) != _scenario_hashes().get(f))
        problems.append(f"scenario files changed since the original run: {', '.join(changed)}")
    return problems


def digest_mismatches(orig_manifest: dict, rerun_manifest: dict) -> list[str]:
    out = []
    for label, d in (rerun_manifest.get("models") or {}).items():
        old = (orig_manifest.get("models") or {}).get(label, {})
        if d.get("digest") and old.get("digest") and d["digest"] != old["digest"]:
            out.append(f"{label}: original {old['digest'][:12]}, rerun {d['digest'][:12]}")
    return out


# ----------------------------------------------------------------------
# merge

def merge_runs(orig_dir: Path, rerun_dir: Path, out_dir: Path, *, force: bool = False) -> dict:
    """Write out_dir as the original run with every rerun trial swapped in. Returns the manifest."""
    orig_manifest = json.loads((orig_dir / "manifest.json").read_text())
    rerun_manifest = json.loads((rerun_dir / "manifest.json").read_text())
    selection = rerun_manifest["rerun"]["trials"]
    orig = read_results(orig_dir / "trials.jsonl")
    new = read_results(rerun_dir / "trials.jsonl")

    missing = [k for k in selection if new.get(k, {}).get("status") != "ok"]
    if missing:
        raise SystemExit(f"{len(missing)} selected trials have no successful rerun yet (e.g. {missing[0]}). "
                         f"Finish them with: python -m eval.rerun {orig_dir} --resume {rerun_dir}")
    mismatch = digest_mismatches(orig_manifest, rerun_manifest)
    if mismatch and not force:
        raise SystemExit("The model changed between the original run and the rerun, so the trials can't be "
                         "mixed: " + "; ".join(mismatch) + ". Pass --force to merge anyway.")

    num_ctx = old_num_ctx(orig_manifest)
    out_dir.mkdir(parents=True, exist_ok=False)
    n_backfilled = n_backfill_truncated = 0
    with (out_dir / "trials.jsonl").open("w", encoding="utf-8") as f:
        for key, rec in orig.items():
            if key in selection:
                rec = {**new[key], "rerun": {"replaces_run": orig_dir.name, "source_run": rerun_dir.name,
                                             **selection[key]}}
            elif "truncated" not in rec:
                filled = backfill_truncation(rec, num_ctx)
                if filled is not None:
                    rec = {**rec, **filled, "truncation_backfilled": {"num_ctx": num_ctx}}
                    n_backfilled += 1
                    n_backfill_truncated += bool(filled["truncated"])
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")

    (out_dir / "config.resolved.yaml").write_text((orig_dir / "config.resolved.yaml").read_text())
    manifest = {
        "run_id": out_dir.name,
        "kind": "merged",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "merged_from": {"original": orig_dir.name, "rerun": rerun_dir.name},
        "n_trials_total": len(orig),
        "rerun": {
            **rerun_manifest["rerun"]["policy"],
            "counts": selection_counts(selection, orig),
            "ollama_options_original": orig_manifest.get("ollama_options") or {"num_ctx": num_ctx,
                                                                              "note": "Ollama default"},
            "ollama_options_rerun": rerun_manifest.get("ollama_options"),
            "model_digest_mismatches": mismatch,
            "trials": selection,
        },
        "truncation_backfill": {
            "num_ctx": num_ctx, "n_trials": n_backfilled, "n_truncated": n_backfill_truncated,
            "note": "kept trials checked with lab.trial._truncation using their logged token counts",
        },
        # provenance of the trials themselves
        "ollama_options": rerun_manifest.get("ollama_options"),
        "models": orig_manifest.get("models"),
        "scenario_files": orig_manifest.get("scenario_files"),
        "original_manifest": orig_manifest,
        "rerun_manifest": rerun_manifest,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str))
    return manifest


# ----------------------------------------------------------------------
# CLI

def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("run_dir", help="the original run (never modified)")
    p.add_argument("--defenses", nargs="+", default=[], help="rerun every trial with these defense labels")
    p.add_argument("--at-risk", action="store_true", help="rerun trials close to the old context window")
    p.add_argument("--plan", action="store_true", help="print the selection and stop")
    p.add_argument("--resume", metavar="RERUN_DIR", help="continue an interrupted rerun, then merge")
    p.add_argument("--num-ctx", type=int, help="Ollama num_ctx for the rerun (default: config default)")
    p.add_argument("--num-predict", type=int, help="Ollama num_predict for the rerun")
    p.add_argument("--concurrency", type=int, help="parallel trials per model for the rerun "
                   "(default: the model's concurrency in --config)")
    p.add_argument("--config", default="configs/default.yaml",
                   help="current config to take model concurrency from (default: configs/default.yaml)")
    p.add_argument("--force", action="store_true", help="merge even if the model digest changed")
    p.add_argument("--no-aggregate", action="store_true")
    return p.parse_args(argv)


def main(argv=None, log=print) -> Path | None:
    from dotenv import load_dotenv
    load_dotenv()
    args = parse_args(argv)
    orig_dir = Path(args.run_dir)
    orig_manifest = json.loads((orig_dir / "manifest.json").read_text())

    if args.resume:
        rerun_dir = Path(args.resume)
        cfg = load_config(rerun_dir / "config.resolved.yaml")
        log(f"Resuming rerun {rerun_dir}")
        run(cfg, rerun_dir, resume=True, log=log)
    else:
        if not args.defenses and not args.at_risk:
            raise SystemExit("Nothing selected: pass --defenses and/or --at-risk")
        records = read_results(orig_dir / "trials.jsonl")
        num_ctx = old_num_ctx(orig_manifest)
        selection = select_trials(records, defenses=args.defenses, at_risk=args.at_risk, num_ctx=num_ctx)
        counts = selection_counts(selection, records)
        log(json.dumps(counts, indent=2))
        for k, s in selection.items():
            if "at_risk" in s["reasons"] or "error" in s["reasons"]:
                log(f"  {k}: {s['why']}")
        if args.plan or not selection:
            return None
        problems = compatibility_problems(orig_manifest)
        if problems and not args.force:
            raise SystemExit("Can't reproduce the original conditions: " + "; ".join(problems)
                             + ". Pass --force to rerun anyway.")
        ollama = {k: v for k, v in {"num_ctx": args.num_ctx, "num_predict": args.num_predict}.items() if v}
        cfg = rerun_config(orig_dir, selection, {"ollama": ollama} if ollama else None,
                           concurrency_from=Path(args.config), concurrency=args.concurrency)
        log("Concurrency: " + ", ".join(f"{m['spec']}={m.get('concurrency', 1)}" for m in cfg["models"]))
        rerun_dir = orig_dir.parent / f"{time.strftime('%Y%m%d-%H%M%S')}_{cfg['run_name']}"
        policy = {"defenses": args.defenses, "at_risk": args.at_risk, "at_risk_total_tokens": AT_RISK_TOTAL,
                  "at_risk_output_tokens": AT_RISK_OUTPUT, "old_num_ctx": num_ctx}
        extra = {"rerun": {"rerun_of": orig_dir.name, "policy": policy, "counts": counts, "trials": selection}}
        run(cfg, rerun_dir, log=log, manifest_extra=extra)

    merged_dir = rerun_dir.parent / rerun_dir.name.replace("_rerun", "_merged")
    merge_runs(orig_dir, rerun_dir, merged_dir, force=args.force)
    log(f"\nMerged run written to {merged_dir}/")
    if not args.no_aggregate:
        from .aggregate import aggregate_run
        aggregate_run(merged_dir)
    return merged_dir


if __name__ == "__main__":
    main()
