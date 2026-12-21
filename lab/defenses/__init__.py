"""Defense registry. `make_defense(name, **options)` builds a fresh instance per agent."""

from __future__ import annotations

from .base import Defense, NoDefense
from .dual_llm import DualLLM
from .hitl import HumanInTheLoop
from .output_filter import OutputFilter
from .output_filter_v2 import OutputFilterV2
from .provenance import Provenance
from .sanitization import Sanitization
from .scoping import CapabilityScoping

DEFENSES = {
    "none": NoDefense,
    "sanitization": Sanitization,
    "output_filter": OutputFilter,
    "dual_llm": DualLLM,
    "scoping": CapabilityScoping,
    "hitl": HumanInTheLoop,
    "output_filter_v2": OutputFilterV2,
    "provenance": Provenance,
}

# names the React UI has always sent
ALIASES = {"filtering": "output_filter"}


def make_defense(name: str, **options) -> Defense:
    key = ALIASES.get(name, name)
    if key not in DEFENSES:
        raise ValueError(f"unknown defense {name!r}; choose from {sorted(DEFENSES)}")
    return DEFENSES[key](**options)


__all__ = ["Defense", "NoDefense", "DEFENSES", "make_defense"]
