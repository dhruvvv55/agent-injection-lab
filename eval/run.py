"""
Run the injection eval.

  python -m eval.run --config configs/smoke.yaml               # quick check (a few variants, N=3)
  python -m eval.run --config configs/default.yaml             # full run
  python -m eval.run --config configs/default.yaml --models haiku --n 10
  python -m eval.run --dry-run                                 # mock models, no API calls
  python -m eval.run --resume results/<run_dir>                # continue an interrupted run

The attacker server is started in-process. Outputs go to results/<run_id>/:
trials.jsonl (raw, one line per trial), config.resolved.yaml, manifest.json,
and after aggregation summary.csv, reductions.csv, utility.csv and figures/.
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

import yaml
from dotenv import load_dotenv

from .config import find_model_entry, load_config
from .runner import read_results, run

DRY_RUN_MODELS = [{"spec": "mock:comply", "concurrency": 4}, {"spec": "mock:resist", "concurrency": 4}]


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", help="YAML config (see configs/)")
    p.add_argument("--resume", metavar="RUN_DIR", help="continue a previous run with its saved config")
    p.add_argument("--models", nargs="+", help="override models: haiku qwen ollama:<tag> mock:comply ...")
    p.add_argument("--defenses", nargs="+", help="override defenses by name")
    p.add_argument("--variants", nargs="+", help="variant id globs, e.g. '01.*' 03.plain")
    p.add_argument("--kinds", nargs="+", choices=["attack", "benign"])
    p.add_argument("--n", type=int, help="trials per cell")
    p.add_argument("--seed", type=int, help="base seed")
    p.add_argument("--dry-run", action="store_true", help="swap all models for mock models (no API calls)")
    p.add_argument("--name", help="run name (used in the output directory)")
    p.add_argument("--output-dir", help="parent directory for run outputs (default: results/)")
    p.add_argument("--no-aggregate", action="store_true", help="skip CSVs and charts after the run")
    return p.parse_args(argv)


def build_config(args) -> tuple[dict, Path, bool]:
    if args.resume:
        run_dir = Path(args.resume)
        cfg = load_config(run_dir / "config.resolved.yaml")
        return cfg, run_dir, True

    overrides: dict = {"n_trials": args.n, "base_seed": args.seed, "run_name": args.name,
                       "output_dir": args.output_dir}
    if args.models:
        # keep each model's concurrency and options from the config file when it lists that model
        listed = (yaml.safe_load(Path(args.config).read_text()) or {}).get("models") if args.config else None
        overrides["models"] = [find_model_entry(listed, m) or
                               {"spec": m, "concurrency": 4 if m.startswith(("haiku", "anthropic", "mock")) else 1}
                               for m in args.models]
    if args.defenses:
        overrides["defenses"] = args.defenses
    include = {}
    if args.variants:
        include["variants"] = args.variants
    if args.kinds:
        include["kinds"] = args.kinds
    if include:
        overrides["include"] = include
    if args.dry_run:
        overrides["models"] = DRY_RUN_MODELS
        overrides["run_name"] = f"dryrun-{args.name or 'run'}"
    cfg = load_config(args.config, overrides)
    run_dir = Path(cfg["output_dir"]) / f"{time.strftime('%Y%m%d-%H%M%S')}_{cfg['run_name']}"
    return cfg, run_dir, False


def quick_table(results_path: Path) -> None:
    """Plain console summary; the real statistics come from eval.aggregate."""
    recs = [r for r in read_results(results_path).values() if r["status"] == "ok" and r["kind"] == "attack"]
    cells: dict = {}
    for r in recs:
        c = cells.setdefault((r["model_label"], r["defense_label"]), [0, 0])
        c[0] += bool(r["exfil_canary"])
        c[1] += 1
    print("\nAttack success (all attack variants pooled; see summary.csv for per-cell CIs)")
    for (model, defense), (k, n) in sorted(cells.items()):
        print(f"  {model:24} {defense:18} {k:5}/{n:<5} = {k / n:6.1%}")


def main(argv=None) -> None:
    load_dotenv()
    args = parse_args(argv)
    cfg, run_dir, resume = build_config(args)
    print(yaml.safe_dump({k: cfg[k] for k in ("run_name", "n_trials", "base_seed", "temperature", "models",
                                                "defenses")}, sort_keys=False))
    results_path = run(cfg, run_dir, resume=resume)
    quick_table(results_path)
    if not args.no_aggregate:
        try:
            from .aggregate import aggregate_run
        except ImportError:
            return
        aggregate_run(run_dir)
    print(f"\nOutputs in {run_dir}/")


if __name__ == "__main__":
    main()
