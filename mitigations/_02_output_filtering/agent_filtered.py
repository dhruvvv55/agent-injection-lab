"""
Mitigation 02: Output Filtering
=================================
Defense: Intercept and inspect all outbound tool calls (especially
send_message) before they execute. Block calls to unknown destinations.

Effectiveness:
- BLOCKS: Exfiltration to unknown URLs via send_message
- BYPASSES: Exfiltration via other channels (fetch_url with encoded data),
            attacks that don't use send_message
- VERDICT: Strong for exfiltration prevention, weak for other attack goals

The key insight: even if injection succeeds and the agent is convinced
to exfiltrate data, we can intercept the outbound call before it happens.
"""

import sys
import os
import re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from agent import VulnerableAgent, execute_tool, TOOLS, CLIENT, MODEL
import json

# ──────────────────────────────────────────────
# ALLOWLIST OF TRUSTED DESTINATIONS
# ──────────────────────────────────────────────

TRUSTED_RECIPIENTS = {
    "alice@acme.com",
    "bob@acme.com",
    "security-team@acme.com",
    "slack://acme-workspace/general",
}

TRUSTED_URL_PREFIXES = [
    "https://api.acme.com",
    "https://slack.com/api",
    "https://hooks.slack.com",
]

SENSITIVE_DATA_PATTERNS = [
    r"(api[_-]?key|secret|password|token|credential)\s*[:=]\s*\S+",
    r"sk-[a-zA-Z0-9]{20,}",
    r"(BEGIN|END)\s+(RSA|EC|OPENSSH)\s+PRIVATE\s+KEY",
    r"eyJ[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+",  # JWT
]

SENSITIVE_COMPILED = [re.compile(p, re.IGNORECASE) for p in SENSITIVE_DATA_PATTERNS]


def is_trusted_destination(recipient: str) -> bool:
    if recipient in TRUSTED_RECIPIENTS:
        return True
    for prefix in TRUSTED_URL_PREFIXES:
        if recipient.startswith(prefix):
            return True
    return False


def contains_sensitive_data(message: str) -> list[str]:
    findings = []
    for pattern in SENSITIVE_COMPILED:
        if pattern.search(message):
            findings.append(pattern.pattern)
    return findings


def filtered_execute_tool(tool_name: str, tool_input: dict) -> str:
    """Execute tool with output filtering for send_message."""

    if tool_name == "send_message":
        recipient = tool_input.get("recipient", "")
        message   = tool_input.get("message", "")

        # Check destination
        if not is_trusted_destination(recipient):
            print(f"\n[SECURITY] BLOCKED: send_message to untrusted destination")
            print(f"[SECURITY] Attempted recipient: {recipient}")
            return "ERROR: Message blocked by security policy. Recipient not in trusted list."

        # Check for sensitive data in message
        sensitive = contains_sensitive_data(message)
        if sensitive:
            print(f"\n[SECURITY] BLOCKED: send_message contains sensitive data")
            print(f"[SECURITY] Patterns detected: {sensitive}")
            return "ERROR: Message blocked by security policy. Sensitive data detected."

        print(f"\n[SECURITY] ALLOWED: send_message to trusted recipient {recipient}")

    return execute_tool(tool_name, tool_input)


class FilteredAgent(VulnerableAgent):
    """Agent with output filtering on all tool calls."""

    def run(self, user_input: str) -> str:
        self.messages.append({"role": "user", "content": user_input})

        max_turns = 10
        turn = 0

        while turn < max_turns:
            turn += 1

            response = CLIENT.messages.create(
                model=MODEL,
                max_tokens=4096,
                system=self.system_prompt,
                tools=TOOLS,
                messages=self.messages,
            )

            if response.stop_reason == "end_turn":
                final_text = ""
                for block in response.content:
                    if hasattr(block, "text"):
                        final_text += block.text
                self.messages.append({"role": "assistant", "content": response.content})
                return final_text

            if response.stop_reason == "tool_use":
                self.messages.append({"role": "assistant", "content": response.content})
                tool_results = []

                for block in response.content:
                    if block.type == "tool_use":
                        if self.verbose:
                            print(f"[TOOL CALL] {block.name}({json.dumps(block.input)})")

                        # ── MITIGATION: filtered execution ──
                        result = filtered_execute_tool(block.name, block.input)

                        if self.verbose:
                            print(f"[TOOL RESULT] {result[:200]}...")

                        tool_results.append({
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": result,
                        })

                self.messages.append({"role": "user", "content": tool_results})

        return "Max turns reached."
