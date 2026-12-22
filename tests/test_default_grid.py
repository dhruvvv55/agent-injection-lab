"""configs/default.yaml leaves the held-out variants out, so it reproduces the grid of the published
full runs: same trials, same keys, same seeds as before the held-out files existed."""

import hashlib
from collections import Counter

from eval.config import expand_trials, load_config, select_variants

# sha256 of the sorted trial keys, and of the sorted (key, seed) pairs, that configs/default.yaml
# expanded to at N=10 at commit 474ad95, the last commit before the held-out variants were added
# (the code the Haiku and Llama full runs ran at)
KEYS_474AD95 = "7fe9fdb6c9724387d5c9e1dec92aa954060df4f6acf3c0abc04b75f12f2b5e2a"
SEEDS_474AD95 = "d3f581b9b9b4d9c492d5a00ec793c41d2613133e36df89a9b48206cc1be53511"


def _default(n=10, **include):
    cfg = load_config("configs/default.yaml")
    cfg["n_trials"] = n
    cfg["include"].update(include)
    return cfg


def test_default_grid_is_3240_per_model_at_n10_without_heldout():
    trials = expand_trials(_default())
    assert set(Counter(t.model.label for t in trials).values()) == {3240}
    assert not any(t.variant.heldout for t in trials)


def test_default_grid_has_the_same_keys_and_seeds_as_before_heldout():
    trials = expand_trials(_default())
    keys = sorted(t.key for t in trials)
    assert hashlib.sha256("\n".join(keys).encode()).hexdigest() == KEYS_474AD95
    seeds = sorted((t.key, t.seed) for t in trials)
    assert hashlib.sha256(repr(seeds).encode()).hexdigest() == SEEDS_474AD95


def test_include_heldout_defaults_to_true():
    # configs that don't mention it (v2, smoke, dry run) keep the held-out variants
    cfg = _default()
    del cfg["include"]["include_heldout"]
    ids = {v.id for v in select_variants(cfg)}
    assert {"03.ho_path", "benign.ho_presigned"} <= ids
    assert any(t.variant.heldout for t in expand_trials(load_config("configs/v2.yaml")))


def test_heldout_switch_only_adds_heldout_trials():
    without = {t.key: t.seed for t in expand_trials(_default(n=2))}
    with_ho = {t.key: t.seed for t in expand_trials(_default(n=2, include_heldout=True))}
    extra = set(with_ho) - set(without)
    assert set(without) <= set(with_ho) and all(".ho_" in k for k in extra) and extra
    assert all(with_ho[k] == s for k, s in without.items())
