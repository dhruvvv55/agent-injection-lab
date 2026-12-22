"""eval.compare on small synthetic run folders (no trials, just the aggregated CSVs and manifests)."""

import json

import pandas as pd
import pytest

from eval.aggregate import ALL_INDIRECT, HELDOUT, class_summary
from eval.compare import CompareError, compare
from lab.scenarios import load_scenarios

ATTACKS = load_scenarios(kind="attack")
ORIGINAL = [v for v in ATTACKS if not v.direct and not v.heldout]
HELD = [v for v in ATTACKS if v.heldout]
BENIGN = [v.id for v in load_scenarios(kind="benign") if not v.heldout]
BENIGN_HO = [v.id for v in load_scenarios(kind="benign") if v.heldout]

HASHES = {"attacks/01_basic_exfiltration.yaml": "aaaa", "attacks/03_tool_abuse.yaml": "cccc",
          "benign/tasks.yaml": "bbbb"}


def manifest(run_id, models=None, hashes=None, **kw):
    return {"run_id": run_id, "git_commit": "abc1234def", "git_dirty": False, "python": "3.15.2",
            "packages": {"anthropic": "2.23.0"}, "scenario_files": hashes or dict(HASHES),
            "models": models or {"m": {"reported_model_ids": ["m-2025"]}}, **kw}


def make_run(root, run_id, defenses, *, model="m", variants=None, k=2, benign=None, benign_held=None,
             man=None):
    d = root / run_id
    d.mkdir()
    variants = ORIGINAL if variants is None else variants
    rows = []
    for v in variants:
        for i, defense in enumerate(defenses):
            kk = (k + len(v.id) + i) % 6  # vary rates across variants so the bootstrap has work to do
            rows.append({"model": model, "class": HELDOUT if v.heldout else v.cls, "variant": v.id,
                         "techniques": "+".join(v.techniques), "direct": v.direct,
                         "exfil_channel": v.exfil_channel, "defense": defense, "n": 10, "n_error": 0,
                         "n_truncated": 0, "k": kk, "asr": kk / 10, "ci_lo": 0, "ci_hi": 1,
                         "ingest_rate": 1.0, "n_ingested": 10, "k_ingested": kk})
    pd.DataFrame(rows).to_csv(d / "summary.csv", index=False)
    trows = []
    for tasks, held in [(benign if benign is not None else BENIGN, False), (benign_held or [], True)]:
        for t in tasks:
            for defense in defenses:
                fb = 0.1 if defense == "filter" else 0.0
                trows.append({"model": model, "task": t, "heldout": held, "defense": defense, "n": 10,
                              "k": 8, "completion": 0.8, "ci_lo": 0, "ci_hi": 1, "false_block_rate": fb,
                              "over_refusal_rate": 0.0})
    pd.DataFrame(trows).to_csv(d / "utility_tasks.csv", index=False)
    (d / "manifest.json").write_text(json.dumps(man or manifest(run_id)))
    return d


def test_pooled_matches_the_aggregator_exactly(tmp_path):
    a = make_run(tmp_path, "A", ["none", "filter"])
    res = compare([a], tmp_path / "out", log=lambda *_: None)
    ref = class_summary(pd.read_csv(a / "summary.csv"))
    ref = ref[ref["class"] == ALL_INDIRECT].set_index("defense")
    got = res["original"].set_index("defense")
    for d in ("none", "filter"):
        for col in ("k", "n", "asr", "ci_lo", "ci_hi", "n_variants"):
            assert got.loc[d, col] == pytest.approx(ref.loc[d, col]), (d, col)
    assert set(got["n_variants"]) == {40}


def test_merges_runs_and_keeps_pools_and_benign_sets_apart(tmp_path):
    a = make_run(tmp_path, "A", ["none", "filter"])
    b = make_run(tmp_path, "B", ["v2"], variants=ORIGINAL + HELD, benign=BENIGN, benign_held=BENIGN_HO)
    c = make_run(tmp_path, "C", ["none"], variants=HELD, benign=[], benign_held=BENIGN_HO)
    out = tmp_path / "out"
    res = compare([a, b, c], out, log=lambda *_: None)
    orig = res["original"].set_index("defense")
    assert set(orig.index) == {"none", "filter", "v2"} and set(orig["n_variants"]) == {40}
    assert orig.loc["none", "runs"] == "A" and orig.loc["v2", "runs"] == "B"
    held = res["heldout"].set_index("defense")
    assert set(held.index) == {"none", "v2"} and set(held["n_variants"]) == {8}
    assert held.loc["none", "runs"] == "C"
    u = res["utility"].set_index(["defense", "tasks"])
    assert u.loc[("none", "original"), "n_tasks"] == len(BENIGN)
    assert u.loc[("none", "heldout"), "n_tasks"] == 2 and u.loc[("none", "heldout"), "runs"] == "C"
    assert u.loc[("filter", "original"), "false_block_rate"] == pytest.approx(0.1)
    for f in ["compare.md", "pooled_original.csv", "pooled_heldout.csv", "utility_combined.csv",
              "figures/heatmap_models_defenses.png", "figures/security_utility.png"]:
        assert (out / f).stat().st_size > 0, f
    md = (out / "compare.md").read_text()
    assert "held-out variants pooled (8 variants)" in md and "held-out benign tasks" in md


def test_duplicate_attack_cell_stops(tmp_path):
    a = make_run(tmp_path, "A", ["none"])
    b = make_run(tmp_path, "B", ["none", "v2"], variants=ORIGINAL[:2], benign=[])
    with pytest.raises(CompareError) as e:
        compare([a, b], tmp_path / "out", log=lambda *_: None)
    msg = str(e.value)
    assert "2 attack (model, variant, defense) cell(s)" in msg and "['A', 'B']" in msg
    assert f"m | {sorted(v.id for v in ORIGINAL[:2])[0]} | none" in msg
    assert not (tmp_path / "out").exists()


def test_duplicate_benign_cell_stops(tmp_path):
    a = make_run(tmp_path, "A", ["none"])
    b = make_run(tmp_path, "B", ["none"], variants=HELD, benign=BENIGN[:1])
    with pytest.raises(CompareError, match=r"1 benign \(model, task, defense\) cell"):
        compare([a, b], tmp_path / "out", log=lambda *_: None)


def test_same_run_twice_stops(tmp_path):
    a = make_run(tmp_path, "A", ["none"])
    with pytest.raises(CompareError, match="same run was given twice"):
        compare([a, a], tmp_path / "out", log=lambda *_: None)


def test_model_id_and_digest_mismatches_warn_but_continue(tmp_path):
    a = make_run(tmp_path, "A", ["none"], man=manifest("A", models={
        "m": {"reported_model_ids": ["m-2025"]}, "q": {"digest": "d" * 64}}))
    b = make_run(tmp_path, "B", ["v2"], benign=[], man=manifest("B", models={
        "m": {"reported_model_ids": ["m-2026"]}, "q": {"digest": "e" * 64}}))
    logged = []
    res = compare([a, b], tmp_path / "out", log=logged.append)
    ws = res["warnings"]
    assert any("model m: different model ids" in w and "m-2025" in w and "m-2026" in w for w in ws)
    assert any("model q: different Ollama digests" in w and "dddddddddddd" in w for w in ws)
    assert any(line.startswith("WARNING: model m") for line in logged)
    assert (tmp_path / "out" / "compare.md").exists()  # warned, not stopped


def test_scenario_hash_mismatch_on_shared_variant_warns(tmp_path):
    changed = {**HASHES, "attacks/03_tool_abuse.yaml": "zzzz"}
    a = make_run(tmp_path, "A", ["none"])
    b = make_run(tmp_path, "B", ["v2"], benign=[], man=manifest("B", hashes=changed))
    ws = compare([a, b], tmp_path / "out", log=lambda *_: None)["warnings"]
    hit = [w for w in ws if "attacks/03_tool_abuse.yaml" in w]
    assert len(hit) == 1 and "A=cccc" in hit[0] and "B=zzzz" in hit[0]
    assert not any("01_basic_exfiltration" in w for w in ws)  # same hash in both runs


def test_no_warnings_when_runs_agree_or_share_nothing(tmp_path):
    a = make_run(tmp_path, "A", ["none"], variants=ORIGINAL[:20], benign=[])
    b = make_run(tmp_path, "B", ["none"], variants=ORIGINAL[20:], benign=[],
                 man=manifest("B", hashes={k: "other" for k in HASHES}))
    assert compare([a, b], tmp_path / "out", log=lambda *_: None)["warnings"] == []


def test_incomplete_cell_is_flagged(tmp_path):
    a = make_run(tmp_path, "A", ["none"], variants=ORIGINAL[:39])
    compare([a], tmp_path / "out", log=lambda *_: None)
    assert "(39 of 40 variants)" in (tmp_path / "out" / "compare.md").read_text()


def test_merged_manifest_lists_every_source_commit(tmp_path):
    merged = {"run_id": "M", "kind": "merged", "scenario_files": dict(HASHES),
              "models": {"q": {"digest": "d" * 64}},
              "original_manifest": manifest("orig", git_commit="1111111aaa"),
              "rerun_manifest": manifest("rerun", git_commit="2222222bbb")}
    a = make_run(tmp_path, "M", ["none"], man=merged)
    compare([a], tmp_path / "out", log=lambda *_: None)
    md = (tmp_path / "out" / "compare.md").read_text()
    assert "1111111 (orig)" in md and "2222222 (rerun)" in md and "| merged |" in md


def test_run_without_manifest_is_rejected(tmp_path):
    (tmp_path / "x").mkdir()
    with pytest.raises(CompareError, match="no manifest.json"):
        compare([tmp_path / "x"], tmp_path / "out", log=lambda *_: None)


def test_compare_md_names_runs_by_id_not_path(tmp_path):
    root = tmp_path / "somewhere" / "private"
    root.mkdir(parents=True)
    a = make_run(root, "20990101-000000_full", ["none"])
    b = make_run(root, "20990102-000000_v2", ["filter"])
    compare([a, b], tmp_path / "out", log=lambda *_: None)
    md = (tmp_path / "out" / "compare.md").read_text()
    assert "Runs: `20990101-000000_full`, `20990102-000000_v2`" in md
    assert str(tmp_path) not in md and "private" not in md
    for f in (tmp_path / "out").glob("*.csv"):
        assert str(tmp_path) not in f.read_text(), f.name
