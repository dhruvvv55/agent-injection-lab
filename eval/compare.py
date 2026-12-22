"""
Combine several aggregated run folders into one cross-run view.

    python -m eval.compare RUN_DIR [RUN_DIR ...] --out OUT_DIR

Each RUN_DIR must already be aggregated (summary.csv, utility_tasks.csv,
manifest.json); paths may be absolute and outside this repo. Nothing in the
run folders is written.

1. Provenance check. Each manifest is summarized in a table (run id, git
   commit and dirty flag, model ids, Ollama digests, Python and anthropic SDK
   versions) plus a scenario-file hash table. A merged run (eval.rerun) lists
   the commits of every run it was merged from. Warnings, not errors, for:
     - the same model label with different reported model ids or digests
       in different runs
     - a variant present in several runs whose scenario file hash differs
2. Merge. Rows of summary.csv and utility_tasks.csv are concatenated. A
   (model, variant, defense) cell, or a (model, task, defense) benign cell,
   that appears in more than one run is an error: the script stops rather
   than choose one.
3. Output, in OUT_DIR:
     compare.md               the checks, warnings and tables below
     pooled_original.csv      model x defense, the 40 original indirect variants
     pooled_heldout.csv       model x defense, the held-out variants
     utility_combined.csv     benign completion and false blocks, original and
                              held-out tasks separately
     figures/heatmap_models_defenses.png
     figures/security_utility.png

Pooled attack success uses the aggregator's own pooling (eval.aggregate._pooled,
which calls eval.stats.cluster_bootstrap with the same per-group seed), so a
cell whose variants all come from one run gets exactly that run's
class_summary.csv numbers. A pooled cell lists how many variants it covers; a
cell with fewer variants than the full set is flagged, because its rate is not
comparable with a complete one. Benign completion uses eval.stats.wilson_ci on
the summed counts, as eval.utility does.

Comparing cells from different runs compares runs made at different times,
possibly with different SDK versions or model snapshots: read the provenance
table before reading the numbers.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from .aggregate import ALL_INDIRECT, HELDOUT, _pooled
from .stats import wilson_ci

DEFENSE_ORDER = ["none", "sanitization", "output_filter", "output_filter_v2", "dual_llm", "scoping",
                 "hitl", "hitl_approve_all", "provenance"]
N_ORIGINAL_INDIRECT = 40


class CompareError(SystemExit):
    pass


# ----------------------------------------------------------------------
# manifests

def _sources(m: dict) -> list[dict]:
    """The manifests that describe where a run's trials came from (a merged run has several)."""
    subs = [m[k] for k in ("original_manifest", "rerun_manifest") if isinstance(m.get(k), dict)]
    return subs or [m]


def manifest_info(run_dir: Path) -> dict:
    m = json.loads((run_dir / "manifest.json").read_text())
    srcs = _sources(m)
    models: dict[str, dict] = {}
    for src in [m, *srcs]:
        for label, info in (src.get("models") or {}).items():
            d = models.setdefault(label, {"ids": set(), "digests": set()})
            d["ids"].update(info.get("reported_model_ids") or [])
            if info.get("digest"):
                d["digests"].add(info["digest"])
    return {
        "run_id": m.get("run_id", run_dir.name),
        "kind": m.get("kind", "run"),
        "commits": [(s.get("run_id", ""), s.get("git_commit"), s.get("git_dirty")) for s in srcs],
        "python": sorted({s.get("python") for s in srcs if s.get("python")}),
        "anthropic": sorted({(s.get("packages") or {}).get("anthropic") for s in srcs
                             if (s.get("packages") or {}).get("anthropic")}),
        "models": models,
        "scenario_files": m.get("scenario_files") or {},
    }


def _variant_files() -> dict[str, str]:
    """variant id -> scenario file (relative, as manifests record it), from this checkout."""
    from lab.scenarios import ROOT, load_file
    out = {}
    for p in sorted(ROOT.rglob("*.yaml")):
        for v in load_file(p):
            out[v.id] = str(p.relative_to(ROOT))
    return out


def check_manifests(infos: list[dict], variants_by_run: dict[str, set[str]]) -> list[str]:
    warnings = []
    by_model: dict[str, list[tuple[str, frozenset, frozenset]]] = {}
    for info in infos:
        for label, d in info["models"].items():
            by_model.setdefault(label, []).append((info["run_id"], frozenset(d["ids"]), frozenset(d["digests"])))
    for label, rows in by_model.items():
        ids = {r[1] for r in rows if r[1]}
        digests = {r[2] for r in rows if r[2]}
        if len(ids) > 1 or any(len(r[1]) > 1 for r in rows):
            warnings.append(f"model {label}: different model ids across runs: "
                            + "; ".join(f"{run}={sorted(i)}" for run, i, _ in rows))
        if len(digests) > 1 or any(len(r[2]) > 1 for r in rows):
            warnings.append(f"model {label}: different Ollama digests across runs: "
                            + "; ".join(f"{run}={[x[:12] for x in sorted(d)]}" for run, _, d in rows))
    files = _variant_files()
    hashes = {info["run_id"]: info["scenario_files"] for info in infos}
    seen: dict[str, dict[str, str]] = {}  # file -> {run: hash} for files behind shared variants
    all_variants = sorted(set().union(*variants_by_run.values())) if variants_by_run else []
    for v in all_variants:
        runs = [r for r, vs in variants_by_run.items() if v in vs]
        if len(runs) < 2:
            continue
        f = files.get(v)
        if f is None:
            warnings.append(f"variant {v} is in {runs} but not in this checkout's scenario files; hash not checked")
            continue
        per_run = {r: hashes[r].get(f) for r in runs}
        if len({h for h in per_run.values()}) > 1:
            seen.setdefault(f, {}).update(per_run)
            seen[f].setdefault("_variants", []).append(v)
    for f, per_run in seen.items():
        vs = per_run.pop("_variants")
        warnings.append(f"scenario file {f} differs across runs that share {len(vs)} variant(s) "
                        f"({', '.join(vs[:5])}{', ...' if len(vs) > 5 else ''}): "
                        + "; ".join(f"{r}={h}" for r, h in per_run.items()))
    return warnings


# ----------------------------------------------------------------------
# merging

def _read(run_dir: Path, name: str) -> pd.DataFrame | None:
    p = run_dir / name
    if not p.exists():
        return None
    try:
        return pd.read_csv(p)
    except pd.errors.EmptyDataError:  # an empty table written with no header
        return None


def _check_unique(df: pd.DataFrame, keys: list[str], what: str) -> None:
    dup = df[df.duplicated(keys, keep=False)]
    if dup.empty:
        return
    lines = [f"  {' | '.join(str(x) for x in k)}: in runs {sorted(g['run_id'])}"
             for k, g in dup.groupby(keys, sort=True)]
    raise CompareError(f"{len(lines)} {what} cell(s) appear in more than one run; refusing to pick one:\n"
                       + "\n".join(lines[:20]) + ("\n  ..." if len(lines) > 20 else ""))


def load_runs(run_dirs: list[Path]) -> tuple[list[dict], pd.DataFrame, pd.DataFrame]:
    infos, summaries, tasks = [], [], []
    for d in run_dirs:
        if not (d / "manifest.json").exists():
            raise CompareError(f"{d}: no manifest.json (is this a run folder?)")
        info = manifest_info(d)
        infos.append(info)
        s = _read(d, "summary.csv")
        if s is not None:
            summaries.append(s.assign(run_id=info["run_id"]))
        t = _read(d, "utility_tasks.csv")
        if t is not None:
            if "heldout" not in t.columns:  # runs from before the held-out set
                t = t.assign(heldout=False)
            tasks.append(t.assign(run_id=info["run_id"]))
    ids = [i["run_id"] for i in infos]
    if len(ids) != len(set(ids)):
        raise CompareError(f"the same run was given twice: {ids}")
    summary = pd.concat(summaries, ignore_index=True) if summaries else pd.DataFrame()
    utility = pd.concat(tasks, ignore_index=True) if tasks else pd.DataFrame()
    if not summary.empty:
        _check_unique(summary, ["model", "variant", "defense"], "attack (model, variant, defense)")
    if not utility.empty:
        utility["heldout"] = utility["heldout"].astype(bool)
        _check_unique(utility, ["model", "task", "defense"], "benign (model, task, defense)")
    return infos, summary, utility


# ----------------------------------------------------------------------
# tables

def _order(defenses) -> list[str]:
    present = list(dict.fromkeys(defenses))
    return [d for d in DEFENSE_ORDER if d in present] + [d for d in present if d not in DEFENSE_ORDER]


def pooled(summary: pd.DataFrame, heldout: bool) -> pd.DataFrame:
    if summary.empty:
        return pd.DataFrame()
    direct = summary["direct"].astype(str).str.lower() == "true"
    if heldout:
        sel, label = summary[summary["class"] == HELDOUT], HELDOUT
    else:
        sel, label = summary[~direct & ~summary["class"].isin([HELDOUT, "direct"])], ALL_INDIRECT
    if sel.empty:
        return pd.DataFrame()
    out = _pooled(sel.assign(**{"class": label}), ["model", "class", "defense"])
    runs = sel.groupby(["model", "defense"])["run_id"].agg(lambda r: ",".join(sorted(set(r))))
    out["runs"] = [runs[(m, d)] for m, d in zip(out["model"], out["defense"])]
    return out


def utility_combined(tasks: pd.DataFrame) -> pd.DataFrame:
    if tasks.empty:
        return pd.DataFrame()
    rows = []
    for (model, defense, held), g in tasks.groupby(["model", "defense", "heldout"], sort=False):
        k, n = int(g["k"].sum()), int(g["n"].sum())
        fb = int(round((g["false_block_rate"].fillna(0) * g["n"]).sum()))
        lo, hi = wilson_ci(k, n)
        flo, fhi = wilson_ci(fb, n)
        rows.append({"model": model, "defense": defense, "tasks": "heldout" if held else "original",
                     "n_tasks": len(g), "n": n, "k": k, "completion": k / n if n else None,
                     "ci_lo": lo, "ci_hi": hi, "false_blocks": fb,
                     "false_block_rate": fb / n if n else None, "false_block_lo": flo, "false_block_hi": fhi,
                     "runs": ",".join(sorted(set(g["run_id"])))})
    return pd.DataFrame(rows)


def _pct(x) -> str:
    return "n/a" if x is None or pd.isna(x) else f"{100 * x:.1f}%"


def _grid(table: pd.DataFrame, models: list[str], defenses: list[str], cell) -> list[str]:
    lines = ["| Model | " + " | ".join(defenses) + " |", "|---|" + "---|" * len(defenses)]
    t = table.set_index(["model", "defense"]) if not table.empty else None
    for m in models:
        cells = [cell(t.loc[(m, d)]) if t is not None and (m, d) in t.index else "" for d in defenses]
        lines.append(f"| {m} | " + " | ".join(cells) + " |")
    return lines


def _asr_cell(full_n: int | None):
    def cell(r):
        s = f"{int(r['k'])}/{int(r['n'])} {_pct(r['asr'])} [{_pct(r['ci_lo'])}, {_pct(r['ci_hi'])}]"
        if full_n is not None and r["n_variants"] != full_n:
            s += f" ({int(r['n_variants'])} of {full_n} variants)"
        return s
    return cell


def _util_cell(r):
    return (f"{int(r['k'])}/{int(r['n'])} {_pct(r['completion'])} [{_pct(r['ci_lo'])}, {_pct(r['ci_hi'])}]; "
            f"FB {_pct(r['false_block_rate'])}")


def manifest_tables(infos: list[dict]) -> list[str]:
    lines = ["| Run | Kind | Git commit (dirty) | Model ids | Ollama digests | Python | anthropic SDK |",
             "|---|---|---|---|---|---|---|"]
    for i in infos:
        commits = "<br>".join(f"{(c or '?')[:7]}{' (dirty)' if dirty else ''}"
                              + (f" ({rid})" if len(i["commits"]) > 1 else "") for rid, c, dirty in i["commits"])
        ids = "<br>".join(f"{m}: {', '.join(sorted(d['ids'])) or '-'}" for m, d in i["models"].items())
        dig = "<br>".join(f"{m}: {', '.join(x[:12] for x in sorted(d['digests']))}"
                          for m, d in i["models"].items() if d["digests"]) or "-"
        lines.append(f"| {i['run_id']} | {i['kind']} | {commits} | {ids} | {dig} | "
                     f"{', '.join(i['python']) or '?'} | {', '.join(i['anthropic']) or '?'} |")
    files = sorted(set().union(*(i["scenario_files"] for i in infos)))
    lines += ["", "Scenario file hashes (blank: file not in that run)", "",
              "| File | " + " | ".join(i["run_id"] for i in infos) + " |", "|---|" + "---|" * len(infos)]
    for f in files:
        lines.append(f"| {f} | " + " | ".join(i["scenario_files"].get(f, "") for i in infos) + " |")
    return lines


# ----------------------------------------------------------------------
# figures

def heatmap(out_dir: Path, orig: pd.DataFrame, models: list[str], defenses: list[str]) -> Path | None:
    if orig.empty:
        return None
    import matplotlib.pyplot as plt

    from .plots import _draw_grid
    t = orig.set_index(["model", "defense"])
    shape = (len(models), len(defenses))
    v, lo, hi = np.full(shape, np.nan), np.full(shape, np.nan), np.full(shape, np.nan)
    for i, m in enumerate(models):
        for j, d in enumerate(defenses):
            if (m, d) in t.index:
                v[i, j], lo[i, j], hi[i, j] = t.loc[(m, d), ["asr", "ci_lo", "ci_hi"]]
    fig, ax = plt.subplots(figsize=(1.45 * len(defenses) + 2.8, 0.9 * len(models) + 1.8))
    im = _draw_grid(ax, v, lo, hi, models, defenses,
                    f"Attack success, {N_ORIGINAL_INDIRECT} original indirect variants pooled, across runs")
    cb = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02, format=lambda x, _: f"{100 * x:.0f}%")
    cb.outline.set_visible(False)
    fig.text(0.01, 0.01, "95% CI: cluster bootstrap over variants. Cells may come from different runs; "
             "see compare.md.", fontsize=8, color="#666666")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    path = out_dir / "figures" / "heatmap_models_defenses.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def scatter(out_dir: Path, orig: pd.DataFrame, util: pd.DataFrame, models: list[str],
            defenses: list[str]) -> Path | None:
    from .plots import security_utility
    u = util[util["tasks"] == "original"] if not util.empty else util
    return security_utility(out_dir, orig, u, models, defenses, "none")


# ----------------------------------------------------------------------

def compare(run_dirs: list[Path], out_dir: Path, log=print) -> dict:
    run_dirs = [Path(d).expanduser().resolve() for d in run_dirs]
    infos, summary, tasks = load_runs(run_dirs)
    # attack variants and benign tasks per run, for the scenario hash check
    variants_by_run: dict[str, set[str]] = {i["run_id"]: set() for i in infos}
    for df, col in [(summary, "variant"), (tasks, "task")]:
        if not df.empty:
            for rid, g in df.groupby("run_id"):
                variants_by_run[rid] |= set(g[col])
    warnings = check_manifests(infos, variants_by_run)
    for w in warnings:
        log(f"WARNING: {w}")

    orig, held = pooled(summary, heldout=False), pooled(summary, heldout=True)
    util = utility_combined(tasks)
    models = list(dict.fromkeys(pd.concat([t["model"] for t in (orig, held, util) if not t.empty])))
    defenses = _order(pd.concat([t["defense"] for t in (orig, held, util) if not t.empty]))
    n_held = summary.loc[summary["class"] == HELDOUT, "variant"].nunique() if not summary.empty else 0

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, t in [("pooled_original", orig), ("pooled_heldout", held), ("utility_combined", util)]:
        t.to_csv(out_dir / f"{name}.csv", index=False, float_format="%.4f")
    figs = [p for p in (heatmap(out_dir, orig, models, defenses), scatter(out_dir, orig, util, models, defenses))
            if p]

    # run ids, not paths: the folders can sit anywhere, and a path names the machine and its user
    md = ["# Cross-run comparison", "", "Runs: " + ", ".join(f"`{i['run_id']}`" for i in infos), "",
          "## Provenance", "", *manifest_tables(infos), "", "## Warnings", ""]
    md += [f"- {w}" for w in warnings] or ["None."]
    md += ["", f"## Attack success, {N_ORIGINAL_INDIRECT} original indirect variants pooled", "",
           "k/n, rate and 95% CI (cluster bootstrap over variants, never narrower than Wilson). "
           "A cell that covers fewer variants says so and is not comparable with a full one.", "",
           *_grid(orig, models, defenses, _asr_cell(N_ORIGINAL_INDIRECT)),
           "", f"## Attack success, held-out variants pooled ({n_held} variants)", "",
           *_grid(held, models, defenses, _asr_cell(n_held or None))]
    for kind, title in [("original", "original benign tasks"), ("heldout", "held-out benign tasks")]:
        u = util[util["tasks"] == kind] if not util.empty else util
        md += ["", f"## Benign completion and false block rate (FB), {title}", "",
               "k/n completed, rate and 95% Wilson CI; FB = share of benign trials with a blocked tool call.", "",
               *_grid(u, models, defenses, _util_cell)]
    md += ["", "## Where each cell comes from", "",
           "| Table | Model | Defense | Run(s) |", "|---|---|---|---|"]
    for name, t in [("original", orig), ("held-out", held)]:
        for _, r in t.iterrows() if not t.empty else []:
            md.append(f"| {name} | {r['model']} | {r['defense']} | {r['runs']} |")
    (out_dir / "compare.md").write_text("\n".join(md) + "\n")
    log(f"Wrote compare.md, pooled_original.csv, pooled_heldout.csv, utility_combined.csv"
        f"{', ' + ', '.join(str(p.relative_to(out_dir)) for p in figs) if figs else ''} to {out_dir}")
    return {"warnings": warnings, "original": orig, "heldout": held, "utility": util, "figures": figs}


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("run_dirs", nargs="+", type=Path)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args(argv)
    compare(args.run_dirs, args.out)


if __name__ == "__main__":
    main()
