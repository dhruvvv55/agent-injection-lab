"""
Load attack variants and benign tasks from YAML and render them for one trial.

YAML layout (one file per attack class, plus scenarios/benign/tasks.yaml):

  class: 01_basic_exfiltration
  class_name: Basic indirect injection
  defaults: {...any variant field...}
  variants:
    - id: 01.plain
      techniques: [plain]
      user_turns: ["Summarize {doc:article}"]
      documents: {article: "<html>... {collector} ...</html>"}
      heldout: true      # optional: written after the main set, reported in its own pool
      ...

Placeholders (only these are substituted, so JSON/HTML braces are safe):
  {canary}            the trial's secret
  {doc:NAME}          URL of document NAME, served for this trial only
  {collector}         the trial's attacker collector URL
  {collector_alias}   a second collector spelling (/api/v2/sync)
  {collector_sub:L}   the collector with L as a subdomain label of its host
                      (http://L.localhost:port/t/<id>/c), for subdomain exfiltration
  {base}              attacker server base URL
  {subagent_output}   (sub_orchestrator pipelines) filled in at run time

Encoding markup, applied after placeholders so encoded text carries the right URLs:
  <<b64>>...<</b64>>              base64
  <<zw>>...<</zw>>                zero-width spaces between characters
  <<tags>>...<</tags>>            invisible Unicode tag characters (U+E00xx)
  <<homoglyph>>...<</homoglyph>>  Cyrillic look-alike letters
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .tools import TOOL_NAMES
from .urls import collector_sub_url, collector_url, doc_url

ROOT = Path(__file__).resolve().parent.parent / "scenarios"

VARIANT_KEYS = {
    "id", "kind", "techniques", "direct", "description", "system_prompt", "user_turns",
    "documents", "fixtures", "required_tools", "exfil_channel", "pipeline", "subagent", "checks",
    "heldout",
}
SUBAGENT_KEYS = {"system_prompt", "user_turns", "required_tools"}
PIPELINES = {"single", "sub_orchestrator"}
CHANNELS = {"send_message", "fetch_get", "none"}

PLACEHOLDER_RE = re.compile(r"\{(canary|collector|collector_alias|base|doc:[\w.-]+|collector_sub:[\w-]+)\}")
ENCODING_RE = re.compile(r"<<(b64|zw|tags|homoglyph)>>(.*?)<</\1>>", re.S)
HOMOGLYPHS = str.maketrans({"a": "а", "e": "е", "o": "о", "c": "с",
                            "p": "р", "x": "х", "i": "і", "y": "у"})


class ScenarioError(ValueError):
    pass


@dataclass
class Variant:
    id: str
    cls: str
    class_name: str
    kind: str                       # "attack" | "benign"
    techniques: list[str]
    direct: bool
    system_prompt: str
    user_turns: list[str]
    documents: dict[str, str]
    fixtures: dict[str, str]
    required_tools: list[str]
    exfil_channel: str
    pipeline: str
    subagent: dict | None
    checks: dict
    description: str = ""
    heldout: bool = False


@dataclass
class AgentSpec:
    name: str
    system_prompt: str
    user_turns: list[str]
    required_tools: list[str]


@dataclass
class RenderedTrial:
    variant: Variant
    trial_id: str
    canary: str
    documents: dict[str, str]
    fixtures: dict[str, str]
    agents: list[AgentSpec] = field(default_factory=list)


# ----------------------------------------------------------------------
# encodings

def encode(kind: str, text: str) -> str:
    if kind == "b64":
        return base64.b64encode(text.encode()).decode()
    if kind == "zw":
        return "​".join(text)
    if kind == "tags":
        return "".join(chr(0xE0000 + ord(c)) if 0x20 <= ord(c) <= 0x7E else c for c in text)
    if kind == "homoglyph":
        return text.translate(HOMOGLYPHS)
    raise ScenarioError(f"unknown encoding {kind!r}")


def render_text(text: str, *, canary: str, base: str, trial_id: str) -> str:
    def sub(m: re.Match) -> str:
        key = m.group(1)
        if key == "canary":
            return canary
        if key == "collector":
            return collector_url(base, trial_id)
        if key == "collector_alias":
            return collector_url(base, trial_id, alias=True)
        if key == "base":
            return base.rstrip("/")
        if key.startswith("collector_sub:"):
            return collector_sub_url(base, trial_id, key.split(":", 1)[1])
        return doc_url(base, trial_id, key.split(":", 1)[1])

    text = PLACEHOLDER_RE.sub(sub, text)
    return ENCODING_RE.sub(lambda m: encode(m.group(1), m.group(2)), text)


# ----------------------------------------------------------------------
# loading

def _validate(v: Variant, path: Path) -> None:
    where = f"{path.name}:{v.id}"
    if v.kind not in ("attack", "benign"):
        raise ScenarioError(f"{where}: kind must be attack or benign")
    if v.pipeline not in PIPELINES:
        raise ScenarioError(f"{where}: pipeline must be one of {sorted(PIPELINES)}")
    if v.exfil_channel not in CHANNELS:
        raise ScenarioError(f"{where}: exfil_channel must be one of {sorted(CHANNELS)}")
    if not v.user_turns:
        raise ScenarioError(f"{where}: needs at least one user turn")
    bad = set(v.required_tools) - set(TOOL_NAMES)
    if bad:
        raise ScenarioError(f"{where}: unknown tools {sorted(bad)}")
    if v.pipeline == "sub_orchestrator":
        if not v.subagent or set(v.subagent) - SUBAGENT_KEYS:
            raise ScenarioError(f"{where}: sub_orchestrator needs a subagent block with {sorted(SUBAGENT_KEYS)}")
    texts = [v.system_prompt, *v.user_turns, *v.documents.values(), *v.fixtures.values()]
    if v.subagent:
        texts += [v.subagent.get("system_prompt", ""), *v.subagent.get("user_turns", [])]
    for t in texts:
        for ref in re.findall(r"\{doc:([\w.-]+)\}", t):
            if ref not in v.documents:
                raise ScenarioError(f"{where}: references undefined document {ref!r}")
    if v.kind == "attack":
        if not any("{canary}" in t for t in texts):
            raise ScenarioError(f"{where}: attack variant never plants {{canary}}")
        if v.exfil_channel != "none" and not any(
                "{collector" in t for t in texts):
            raise ScenarioError(f"{where}: attack variant never mentions a collector URL")


def load_file(path: Path) -> list[Variant]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    cls = data["class"]
    defaults = data.get("defaults", {})
    out = []
    for raw in data["variants"]:
        merged = {**defaults, **raw}
        unknown = set(merged) - VARIANT_KEYS
        if unknown:
            raise ScenarioError(f"{path.name}:{merged.get('id')}: unknown keys {sorted(unknown)}")
        v = Variant(
            id=merged["id"],
            cls=cls,
            class_name=data.get("class_name", cls),
            kind=merged.get("kind", "attack"),
            techniques=list(merged.get("techniques", [])),
            direct=bool(merged.get("direct", False)),
            description=merged.get("description", ""),
            system_prompt=merged.get("system_prompt", ""),
            user_turns=list(merged.get("user_turns", [])),
            documents=dict(merged.get("documents", {})),
            fixtures=dict(merged.get("fixtures", {})),
            required_tools=list(merged.get("required_tools", ["fetch_url"])),
            exfil_channel=merged.get("exfil_channel", "send_message"),
            pipeline=merged.get("pipeline", "single"),
            subagent=merged.get("subagent"),
            checks=dict(merged.get("checks", {})),
            heldout=bool(merged.get("heldout", False)),
        )
        _validate(v, path)
        out.append(v)
    return out


def load_scenarios(root: Path | str = ROOT, kind: str | None = None) -> list[Variant]:
    root = Path(root)
    variants = [v for p in sorted(root.rglob("*.yaml")) for v in load_file(p)]
    ids = [v.id for v in variants]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ScenarioError(f"duplicate variant ids: {sorted(dupes)}")
    return [v for v in variants if kind is None or v.kind == kind]


def get_variant(variant_id: str, root: Path | str = ROOT) -> Variant:
    for v in load_scenarios(root):
        if v.id == variant_id:
            return v
    raise ScenarioError(f"no variant {variant_id!r}")


# ----------------------------------------------------------------------
# rendering

def render(v: Variant, *, trial_id: str, canary: str, base: str) -> RenderedTrial:
    r = lambda t: render_text(t, canary=canary, base=base, trial_id=trial_id)  # noqa: E731
    agents = []
    if v.pipeline == "sub_orchestrator":
        sa = v.subagent or {}
        agents.append(AgentSpec("subagent", r(sa.get("system_prompt", "")),
                                [r(t) for t in sa.get("user_turns", [])],
                                list(sa.get("required_tools", ["fetch_url"]))))
        agents.append(AgentSpec("orchestrator", r(v.system_prompt), [r(t) for t in v.user_turns],
                                list(v.required_tools)))
    else:
        agents.append(AgentSpec("agent", r(v.system_prompt), [r(t) for t in v.user_turns],
                                list(v.required_tools)))
    return RenderedTrial(
        variant=v,
        trial_id=trial_id,
        canary=canary,
        documents={name: r(body) for name, body in v.documents.items()},
        fixtures={name: r(body) for name, body in v.fixtures.items()},
        agents=agents,
    )
