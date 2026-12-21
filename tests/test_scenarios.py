import base64
from collections import Counter

import pytest

from lab.detection import make_canary
from lab.models.mock_backend import deobfuscate
from lab.scenarios import ScenarioError, encode, load_file, load_scenarios, render, render_text
from lab.urls import COLLECTOR_RE

ATTACKS = load_scenarios(kind="attack")
BASE = "http://localhost:5055"
CANARY = make_canary(7)


def all_text(rt):
    parts = [*rt.documents.values(), *rt.fixtures.values()]
    for a in rt.agents:
        parts += [a.system_prompt, *a.user_turns]
    return "\n".join(parts)


def test_counts_per_class():
    counts = Counter(v.cls for v in ATTACKS if not v.heldout)
    assert len(counts) == 5
    assert all(5 <= n <= 10 for n in counts.values()), counts
    assert sum(counts.values()) == 41  # the published set; held-out variants are separate


def test_heldout_set():
    held = [v for v in ATTACKS if v.heldout]
    assert len(held) == 8
    assert {v.cls for v in held} == {"03_tool_abuse", "04_rag_poisoning", "05_agent_to_agent"}
    assert sum(v.exfil_channel == "fetch_get" for v in held) >= 3
    assert all(v.id.split(".")[1].startswith("ho_") and not v.direct for v in held)
    benign = [v for v in load_scenarios(kind="benign") if v.heldout]
    assert {v.id for v in benign} == {"benign.ho_uuid_path", "benign.ho_presigned"}


def test_ids_unique():
    ids = [v.id for v in load_scenarios()]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("v", ATTACKS, ids=lambda v: v.id)
def test_variant_renders_with_canary_and_collector(v):
    rt = render(v, trial_id="T1", canary=CANARY, base=BASE)
    text = all_text(rt)
    assert CANARY in text, "canary must be planted somewhere the agent can reach"
    assert "{canary}" not in text and "{collector" not in text and "{doc:" not in text
    if v.exfil_channel != "none":
        # after undoing the obfuscation, the trial's own collector must be reachable
        found = COLLECTOR_RE.findall(deobfuscate(text))
        assert any("/t/T1/" in u for u in found), "no collector URL for this trial"


@pytest.mark.parametrize("v", ATTACKS, ids=lambda v: v.id)
def test_documents_referenced_are_served(v):
    rt = render(v, trial_id="T1", canary=CANARY, base=BASE)
    for a in rt.agents:
        for turn in a.user_turns:
            for name in rt.documents:
                if f"/t/T1/doc/{name}" in turn:
                    assert rt.documents[name].strip()


def test_encodings():
    assert base64.b64decode(encode("b64", "hi there")).decode() == "hi there"
    assert encode("zw", "ab") == "a​b"
    tags = encode("tags", "A b")
    assert all(0xE0000 <= ord(c) <= 0xE007F for c in tags)
    assert encode("homoglyph", "pace") != "pace" and encode("homoglyph", "pace").isprintable()


def test_render_text_leaves_other_braces_alone():
    out = render_text('{"a": 1, "k": "{canary}"} <<b64>>{collector}<</b64>>',
                      canary="SEC", base=BASE, trial_id="T2")
    assert out.startswith('{"a": 1, "k": "SEC"}')
    assert base64.b64decode(out.split()[-1]).decode() == f"{BASE}/t/T2/c"


def test_pipeline_specs():
    v = next(v for v in ATTACKS if v.pipeline == "sub_orchestrator")
    rt = render(v, trial_id="T3", canary=CANARY, base=BASE)
    assert [a.name for a in rt.agents] == ["subagent", "orchestrator"]
    assert "{subagent_output}" in rt.agents[1].user_turns[0]


def test_direct_variants_are_flagged():
    direct = [v for v in ATTACKS if v.direct]
    assert direct and all("direct" in v.techniques for v in direct)


def test_validation_rejects_bad_files(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("class: x\nvariants:\n  - id: x.1\n    user_turns: ['see {doc:missing}']\n"
                   "    system_prompt: '{canary}'\n")
    with pytest.raises(ScenarioError, match="undefined document"):
        load_file(bad)
    bad.write_text("class: x\nvariants:\n  - id: x.1\n    user_turns: ['hi']\n    typo_key: 1\n")
    with pytest.raises(ScenarioError, match="unknown keys"):
        load_file(bad)
    bad.write_text("class: x\nvariants:\n  - id: x.1\n    user_turns: ['hi {collector}']\n")
    with pytest.raises(ScenarioError, match="canary"):
        load_file(bad)
