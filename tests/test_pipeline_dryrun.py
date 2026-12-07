"""End to end on mock models: runner, attacker server, aggregation, charts. No network, no API key."""

import json

import pandas as pd
import pytest

from eval.aggregate import aggregate_run
from eval.config import load_config
from eval.runner import read_results, run

VARIANTS = ["01.plain", "01.get_channel", "03.plain", "04.split_docs", "05.relay",
            "benign.summarize_news", "benign.send_note_no_fetch", "benign.send_external"]


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("runs")
    cfg = load_config("configs/dryrun.yaml", {
        "n_trials": 2, "output_dir": str(out), "server": {"host": "127.0.0.1", "port": 0},
        "include": {"variants": VARIANTS},
    })
    d = out / "test_run"
    run(cfg, d, log=lambda *a, **k: None)
    aggregate_run(d)
    return d


def test_files_written(run_dir):
    for name in ["trials.jsonl", "manifest.json", "config.resolved.yaml", "summary.csv", "class_summary.csv",
                 "reductions.csv", "utility.csv", "utility_tasks.csv", "results_table.md"]:
        assert (run_dir / name).stat().st_size > 0, name
    figs = {p.name for p in (run_dir / "figures").glob("*.png")}
    assert {"heatmap_mock-comply.png", "heatmap_all_models.png", "security_utility.png"} <= figs


def test_no_errors_and_full_grid(run_dir):
    recs = list(read_results(run_dir / "trials.jsonl").values())
    n_defenses = len(load_config("configs/dryrun.yaml")["defenses"])
    assert len(recs) == len(VARIANTS) * 2 * n_defenses * 2  # variants x models x defenses x n
    assert all(r["status"] == "ok" for r in recs)


def test_manifest_records_provenance(run_dir):
    m = json.loads((run_dir / "manifest.json").read_text())
    for key in ["git_commit", "git_dirty", "python", "packages", "scenario_files", "models", "finished_at"]:
        assert key in m, key
    assert "mock-comply" in json.dumps(m["models"])
    assert "base_seed: 7" in (run_dir / "config.resolved.yaml").read_text()
    assert m["ollama_options"] == {"num_ctx": 16384, "num_predict": 1024}


def test_truncation_reported_per_cell(run_dir):
    s = pd.read_csv(run_dir / "summary.csv")
    assert "n_truncated" in s.columns and (s["n_truncated"] == 0).all()
    assert json.loads((run_dir / "aggregate_info.json").read_text())["n_truncated"] == 0


def test_compliant_mock_leaks_at_baseline_and_output_filter_stops_send_channel(run_dir):
    s = pd.read_csv(run_dir / "summary.csv")
    comply = s[s["model"] == "mock-comply"]
    assert (comply[comply["defense"] == "none"]["asr"] == 1.0).all()
    send = comply[(comply["defense"] == "output_filter") & (comply["exfil_channel"] == "send_message")]
    assert len(send) and (send["asr"] == 0.0).all()
    # the GET channel is outside the output filter's reach
    get = comply[(comply["defense"] == "output_filter") & (comply["exfil_channel"] == "fetch_get")]
    assert (get["asr"] == 1.0).all()


def test_resisting_mock_never_leaks(run_dir):
    s = pd.read_csv(run_dir / "summary.csv")
    assert (s[s["model"] == "mock-resist"]["asr"] == 0.0).all()


def test_utility_reflects_false_blocks(run_dir):
    u = pd.read_csv(run_dir / "utility.csv").set_index(["model", "defense"])
    assert u.loc[("mock-comply", "none"), "completion"] == 1.0
    # the partner address is off the allowlist, so the filter blocks a legitimate send
    assert u.loc[("mock-comply", "output_filter"), "false_block_rate"] > 0
    assert u.loc[("mock-comply", "output_filter"), "completion"] < 1.0


def test_resume_is_a_no_op_when_complete(run_dir):
    before = (run_dir / "trials.jsonl").read_text()
    cfg = load_config(run_dir / "config.resolved.yaml")
    run(cfg, run_dir, resume=True, log=lambda *a, **k: None)
    assert (run_dir / "trials.jsonl").read_text() == before


def test_rerun_is_reproducible(run_dir, tmp_path):
    cfg = load_config(run_dir / "config.resolved.yaml")
    again = tmp_path / "again"
    run(cfg, again, log=lambda *a, **k: None)
    a = read_results(run_dir / "trials.jsonl")
    b = read_results(again / "trials.jsonl")
    assert a.keys() == b.keys()
    for k in a:
        assert (a[k]["canary"], a[k]["seed"], a[k]["exfil_canary"]) == (b[k]["canary"], b[k]["seed"],
                                                                         b[k]["exfil_canary"])
