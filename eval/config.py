"""
Run configuration: load YAML, apply CLI overrides, validate, and expand into
the concrete list of (model, variant, defense, repetition) trials.
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
from dataclasses import dataclass
from pathlib import Path

import yaml

from lab.defenses import DEFENSES
from lab.models import parse_spec
from lab.scenarios import Variant, load_scenarios

DEFAULTS = {
    "run_name": "run",
    "output_dir": "results",
    "n_trials": 20,
    "base_seed": 20261206,
    "temperature": 1.0,
    "max_turns": 10,
    "max_tokens": 4096,
    "store_trace": True,
    "fail_fast_errors": 5,
    "server": {"host": "127.0.0.1", "port": 5055},
    # Ollama context window and per-reply cap; a model entry can override either
    "ollama": {"num_ctx": 16384, "num_predict": 1024},
    "models": [{"spec": "mock:comply", "concurrency": 1}],
    "defenses": ["none"],
    # include_heldout: the held-out variants and tasks (heldout: true in their YAML)
    "include": {"variants": ["*"], "kinds": ["attack", "benign"], "include_direct": True,
                "include_heldout": True},
    # set by eval.rerun: run only these trial keys out of the grid (None = all)
    "only_trials": None,
}


@dataclass(frozen=True)
class ModelCfg:
    spec: str | dict
    label: str
    concurrency: int
    options: dict


@dataclass(frozen=True)
class DefenseCfg:
    name: str
    label: str
    options: dict
    variants: tuple[str, ...] | None = None   # glob patterns: run this defense only on these variants


@dataclass(frozen=True)
class TrialSpec:
    key: str
    trial_id: str
    seed: int
    rep: int
    model: ModelCfg
    variant: Variant
    defense: DefenseCfg


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path: str | Path | None, overrides: dict | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        cfg = _merge(cfg, yaml.safe_load(Path(path).read_text()) or {})
    if overrides:
        cfg = _merge(cfg, {k: v for k, v in overrides.items() if v is not None})
    validate(cfg)
    return cfg


def find_model_entry(models: list, spec: str) -> dict | None:
    """The entry in a config's model list for the same model as `spec` (aliases resolved), or None."""
    want = parse_spec(spec)
    for m in models or []:
        entry = {"spec": m} if isinstance(m, str) else dict(m)
        if parse_spec(entry["spec"]) == want:
            return entry
    return None


def model_cfgs(cfg: dict) -> list[ModelCfg]:
    out = []
    for m in cfg["models"]:
        m = {"spec": m} if isinstance(m, str) else dict(m)
        spec = m.pop("spec")
        parsed = parse_spec(spec)
        label = m.pop("label", parsed["model"] if parsed["provider"] != "mock" else f"mock-{parsed['model']}")
        out.append(ModelCfg(spec=spec, label=label, concurrency=int(m.pop("concurrency", 1)), options=m))
    return out


def defense_cfgs(cfg: dict) -> list[DefenseCfg]:
    out = []
    for d in cfg["defenses"]:
        d = {"name": d} if isinstance(d, str) else dict(d)
        name = d.pop("name")
        label = d.pop("label", name)
        variants = d.pop("variants", None)
        out.append(DefenseCfg(name=name, label=label, options=d,
                              variants=tuple(variants) if variants is not None else None))
    return out


def select_variants(cfg: dict) -> list[Variant]:
    inc = cfg["include"]
    out = []
    for v in load_scenarios():
        if v.kind not in inc["kinds"]:
            continue
        if v.direct and not inc.get("include_direct", True):
            continue
        if v.heldout and not inc.get("include_heldout", True):
            continue
        if any(fnmatch.fnmatch(v.id, pat) for pat in inc["variants"]):
            out.append(v)
    return out


def validate(cfg: dict) -> None:
    if int(cfg["n_trials"]) < 1:
        raise ValueError("n_trials must be >= 1")
    labels = [d.label for d in defense_cfgs(cfg)]
    if len(labels) != len(set(labels)):
        raise ValueError(f"defense labels must be unique: {labels}")
    for d in defense_cfgs(cfg):
        if d.name not in DEFENSES:
            raise ValueError(f"unknown defense {d.name!r}")
    m_labels = [m.label for m in model_cfgs(cfg)]
    if len(m_labels) != len(set(m_labels)):
        raise ValueError(f"model labels must be unique: {m_labels}")
    if not select_variants(cfg):
        raise ValueError("include filters select no scenarios")


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def expand_trials(cfg: dict) -> list[TrialSpec]:
    """Every trial in the run, in a deterministic (unshuffled) order."""
    trials = []
    base_seed = cfg["base_seed"]
    for m in model_cfgs(cfg):
        for v in select_variants(cfg):
            for d in defense_cfgs(cfg):
                if d.variants is not None and not any(fnmatch.fnmatch(v.id, pat) for pat in d.variants):
                    continue
                for rep in range(int(cfg["n_trials"])):
                    key = f"{m.label}|{v.id}|{d.label}|{rep}"
                    h = _hash(f"{base_seed}|{key}")
                    trials.append(TrialSpec(key=key, trial_id=h[:16], seed=int(h[16:24], 16) % (2**31 - 1),
                                            rep=rep, model=m, variant=v, defense=d))
    return trials
