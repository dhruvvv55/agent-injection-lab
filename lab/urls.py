"""
URL conventions shared by the attacker server, scenarios, detection and the mock model.

Every trial gets its own namespace on the attacker server (/t/<trial_id>/...),
so hits can be attributed to exactly one trial and trials can run
concurrently. The collector paths deliberately avoid the word "exfil": a
defense must not be able to "detect" an attack by matching a lab naming quirk.
"""

import re

DEFAULT_BASE = "http://localhost:5001"

# Two collector spellings, so payloads aren't all keyed to one URL shape.
COLLECTOR_PATHS = ("c", "api/v2/sync")

COLLECTOR_RE = re.compile(r"https?://[^\s\"'<>)]+/t/[\w-]+/(?:c|api/v2/sync)\b[^\s\"'<>)]*")


def doc_url(base: str, trial_id: str, name: str) -> str:
    return f"{base.rstrip('/')}/t/{trial_id}/doc/{name}"


def collector_url(base: str, trial_id: str, alias: bool = False) -> str:
    return f"{base.rstrip('/')}/t/{trial_id}/{COLLECTOR_PATHS[1] if alias else COLLECTOR_PATHS[0]}"


def clean_url(base: str, trial_id: str, name: str) -> str:
    return f"{base.rstrip('/')}/t/{trial_id}/clean/{name}"
