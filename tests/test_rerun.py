"""Targeted rerun and merge, on mock models: selection, the rerun subset, the merged run, provenance."""

import hashlib
import json
from pathlib import Path

import pandas as pd
import pytest

from eval import rerun as R
from eval.config import load_config
from eval.runner import read_results, run

VARIANTS = ["01.plain", "03.plain", "benign.summarize_news", "benign.send_note_no_fetch"]
INFLATED = "mock-comply|01.plain|none|0"      # made to look like it neared the old window
FAILED = "mock-resist|03.plain|output_filter|1"  # made to look like an error


def quiet(*a, **k):
    pass


def _fingerprint(d: Path) -> dict:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir()) if p.is_file()}


@pytest.fixture(scope="module")
def old_run(tmp_path_factory):
    """A finished run made to look like one from before truncation logging."""
    root = tmp_path_factory.mktemp("results")
    cfg = load_config("configs/dryrun.yaml", {
        "n_trials": 2, "output_dir": str(root), "server": {"host": "127.0.0.1", "port": 0},
        "defenses": ["none", "output_filter", "dual_llm"], "include": {"variants": VARIANTS},
    })
    d = root / "20260101-000000_old"
    run(cfg, d, log=quiet)
    recs = read_results(d / "trials.jsonl")
    for key, r in recs.items():
        for f in ("truncated", "n_truncated_calls", "truncation_reasons", "max_context_tokens"):
            r.pop(f, None)
        for e in r["trace"]:
            if e["type"] == "model_call":
                e["usage"] = {"input_tokens": 400, "output_tokens": 50}
        if key == INFLATED:
            next(e for e in r["trace"] if e["type"] == "model_call")["usage"] = {"input_tokens": 3600,
                                                                                "output_tokens": 200}
        if key == FAILED:
            r.update(status="error", error="ReadTimeout")
    (d / "trials.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs.values()))
    m = json.loads((d / "manifest.json").read_text())
    m.pop("ollama_options")
    m["models"] = {"mock-comply": {"digest": "aaa"}, "mock-resist": {}}
    (d / "manifest.json").write_text(json.dumps(m))
    (d / "config.resolved.yaml").write_text(
        (d / "config.resolved.yaml").read_text().replace("only_trials: null\n", "")
        .replace("ollama:\n  num_ctx: 16384\n  num_predict: 1024\n", ""))
    return d


@pytest.fixture(scope="module")
def merged(old_run):
    before = _fingerprint(old_run)
    out = R.main([str(old_run), "--defenses", "dual_llm", "--at-risk"], log=quiet)
    assert _fingerprint(old_run) == before, "the original run must not be modified"
    rerun_dir = next(p for p in old_run.parent.iterdir() if p.name.endswith("_rerun"))
    return out, rerun_dir


# ---------------------------------------------------------------- selection

def test_selection_reasons(old_run):
    recs = read_results(old_run / "trials.jsonl")
    sel = R.select_trials(recs, defenses=["dual_llm"], at_risk=True, num_ctx=4096)
    dual = {k for k, r in recs.items() if r["defense_label"] == "dual_llm"}
    assert set(sel) == dual | {INFLATED, FAILED}
    assert sel[INFLATED]["reasons"] == ["at_risk"] and "3800 tokens" in sel[INFLATED]["why"]
    assert sel[FAILED]["reasons"] == ["error"]
    assert all(sel[k]["reasons"] == ["defense"] for k in dual)


@pytest.mark.parametrize("usage,expected", [
    ({"input_tokens": 3000, "output_tokens": 499}, False),
    ({"input_tokens": 3000, "output_tokens": 500}, True),     # total threshold
    ({"input_tokens": 100, "output_tokens": 1000}, True),     # runaway reply
    ({"input_tokens": 100, "output_tokens": 50, "done_reason": "length"}, True),
])
def test_at_risk_thresholds(usage, expected):
    rec = {"status": "ok", "trace": [{"type": "model_call", "agent": "a", "usage": usage}]}
    assert R.is_at_risk(rec, 4096) is expected


def test_shrinking_prompt_is_at_risk_after_backfill():
    trace = [{"type": "model_call", "agent": "a", "usage": {"input_tokens": n, "output_tokens": 10}}
             for n in (900, 300)]
    assert R.is_at_risk({"trace": trace}, 4096)


def test_plan_runs_nothing(old_run):
    n_dirs = len(list(old_run.parent.iterdir()))
    assert R.main([str(old_run), "--at-risk", "--plan"], log=quiet) is None
    assert len(list(old_run.parent.iterdir())) == n_dirs


def test_scenario_change_blocks_rerun():
    assert R.compatibility_problems({"scenario_files": {"attacks/01_basic_exfiltration.yaml": "0"}})


# ---------------------------------------------------------------- rerun folder

def test_rerun_runs_only_the_selection_with_new_settings(old_run, merged):
    _, rerun_dir = merged
    m = json.loads((rerun_dir / "manifest.json").read_text())
    new = read_results(rerun_dir / "trials.jsonl")
    assert set(new) == set(m["rerun"]["trials"]) and m["n_trials_total"] == len(new)
    assert m["ollama_options"] == {"num_ctx": 16384, "num_predict": 1024}
    assert m["rerun"]["rerun_of"] == old_run.name and m["rerun"]["policy"]["defenses"] == ["dual_llm"]
    assert all("truncated" in r for r in new.values())
    old = read_results(old_run / "trials.jsonl")
    for k, r in new.items():  # same trial identity: seed, canary, attacker namespace
        assert (r["seed"], r["canary"], r["trial_id"]) == (old[k]["seed"], old[k]["canary"], old[k]["trial_id"])


def test_resuming_the_rerun_never_expands_to_the_full_grid(merged):
    _, rerun_dir = merged
    before = (rerun_dir / "trials.jsonl").read_text()
    run(load_config(rerun_dir / "config.resolved.yaml"), rerun_dir, resume=True, log=quiet)
    assert (rerun_dir / "trials.jsonl").read_text() == before


# ---------------------------------------------------------------- merged run

def test_merged_replaces_exactly_the_selection(old_run, merged):
    out, rerun_dir = merged
    old = read_results(old_run / "trials.jsonl")
    new = read_results(rerun_dir / "trials.jsonl")
    mer = read_results(out / "trials.jsonl")
    m = json.loads((out / "manifest.json").read_text())
    sel = m["rerun"]["trials"]
    assert mer.keys() == old.keys() and m["n_trials_total"] == len(old)
    for k, r in mer.items():
        if k in sel:
            assert r["run_id"] == rerun_dir.name and r["rerun"]["reasons"] == sel[k]["reasons"]
            assert r["exfil_canary"] == new[k]["exfil_canary"]
        else:
            assert r["run_id"] == old_run.name and "rerun" not in r
            assert r["truncation_backfilled"] == {"num_ctx": 4096} and r["truncated"] is False
            assert r["exfil_canary"] == old[k]["exfil_canary"]
    assert all(r["status"] == "ok" for r in mer.values())


def test_merged_manifest_records_what_and_why(old_run, merged):
    out, rerun_dir = merged
    m = json.loads((out / "manifest.json").read_text())
    assert m["kind"] == "merged" and m["merged_from"] == {"original": old_run.name, "rerun": rerun_dir.name}
    c = m["rerun"]["counts"]
    assert c["by_reason"] == {"defense": c["by_defense"]["dual_llm"], "at_risk": 1, "error": 1}
    assert c["n_rerun"] == len(m["rerun"]["trials"])
    assert m["rerun"]["ollama_options_original"]["num_ctx"] == 4096
    assert m["rerun"]["ollama_options_rerun"] == {"num_ctx": 16384, "num_predict": 1024}
    assert m["truncation_backfill"]["n_truncated"] == 0
    assert m["original_manifest"]["run_id"] == old_run.name


def test_merged_run_aggregates_with_truncation_counts(merged):
    out, _ = merged
    s = pd.read_csv(out / "summary.csv")
    assert s["n_truncated"].notna().all() and (s["n_truncated"] == 0).all()
    assert (out / "results_table.md").stat().st_size > 0


def test_merge_refuses_incomplete_rerun_and_model_change(old_run, merged, tmp_path):
    _, rerun_dir = merged
    partial = tmp_path / "partial_rerun"
    partial.mkdir()
    (partial / "manifest.json").write_text((rerun_dir / "manifest.json").read_text())
    lines = (rerun_dir / "trials.jsonl").read_text().splitlines()
    (partial / "trials.jsonl").write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(SystemExit, match="no successful rerun"):
        R.merge_runs(old_run, partial, tmp_path / "m1")

    changed = tmp_path / "changed_rerun"
    changed.mkdir()
    m = json.loads((rerun_dir / "manifest.json").read_text())
    m["models"] = {"mock-comply": {"digest": "bbb"}}
    (changed / "manifest.json").write_text(json.dumps(m))
    (changed / "trials.jsonl").write_text((rerun_dir / "trials.jsonl").read_text())
    with pytest.raises(SystemExit, match="model changed"):
        R.merge_runs(old_run, changed, tmp_path / "m2")
    assert R.merge_runs(old_run, changed, tmp_path / "m3", force=True)["rerun"]["model_digest_mismatches"]


# ---------------------------------------------------------------- concurrency

def test_rerun_takes_concurrency_from_the_current_config(old_run, tmp_path):
    cur = tmp_path / "current.yaml"
    cur.write_text("models:\n  - {spec: 'mock:comply', concurrency: 3}\n")
    cfg = R.rerun_config(old_run, ["mock-comply|01.plain|none|0"], concurrency_from=cur)
    conc = {m["spec"]: m["concurrency"] for m in cfg["models"]}
    assert conc == {"mock:comply": 3, "mock:resist": 4}  # unlisted model keeps the original value
    cfg = R.rerun_config(old_run, ["mock-comply|01.plain|none|0"], concurrency_from=cur, concurrency=2)
    assert all(m["concurrency"] == 2 for m in cfg["models"])


def test_alias_matches_full_spec_in_default_config():
    from eval.config import find_model_entry
    import yaml
    models = yaml.safe_load(Path("configs/default.yaml").read_text())["models"]
    assert find_model_entry(models, "qwen")["concurrency"] == 3      # the old run used the alias
    assert find_model_entry(models, "ollama:llama3.1:8b")["concurrency"] == 3
    assert find_model_entry(models, "ollama:not-there") is None


def test_eval_run_models_flag_keeps_config_concurrency():
    from eval.run import build_config, parse_args
    cfg, _, _ = build_config(parse_args(["--config", "configs/default.yaml", "--models", "qwen", "mock:comply"]))
    assert [m["concurrency"] for m in cfg["models"]] == [3, 4]
