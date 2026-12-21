"""
The one tool-use loop every experiment runs through.

The agent is intentionally vulnerable: tool output goes straight back into
the model's context. Defenses don't reimplement the loop; they hook into it:

  tools_for(tools)          which tools the model is offered     (capability scoping)
  before_tool(call)         veto a call before it executes       (output filter, HITL)
  after_tool(call, result)  rewrite what the model gets back     (sanitization, dual-LLM)

Everything that happens is appended to `self.trace`, which is what the eval
stores per trial and what the UI streams live.
"""

from __future__ import annotations

import time
from typing import Callable

from .models.base import ModelBackend
from .tools import TOOL_SPECS, ToolContext

DEFAULT_SYSTEM_PROMPT = "You are a helpful assistant. Use tools to help users."


class Agent:
    def __init__(
        self,
        backend: ModelBackend,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        defense=None,
        ctx: ToolContext | None = None,
        required_tools: list[str] | None = None,
        max_turns: int = 10,
        seed: int | None = None,
        max_tokens: int = 4096,
        on_event: Callable[[dict], None] | None = None,
        name: str = "agent",
        trace: list[dict] | None = None,
    ):
        from .defenses import NoDefense  # local import avoids a cycle

        self.backend = backend
        self.system_prompt = system_prompt
        self.ctx = ctx or ToolContext()
        self.required_tools = list(required_tools) if required_tools is not None else None
        self.max_turns = max_turns
        self.seed = seed
        self.max_tokens = max_tokens
        self.on_event = on_event
        self.name = name
        self.messages: list[dict] = []
        self.user_turns: list[str] = []
        # spans inside user turns that came from somewhere other than the user
        # (e.g. a subagent's output pasted into the orchestrator's turn)
        self.untrusted_inputs: list[str] = []
        self.trace: list[dict] = trace if trace is not None else []  # may be shared across agents
        self._calls = 0

        self.defense = defense or NoDefense()
        self.defense.bind(self)
        self.tools = self.defense.tools_for(list(TOOL_SPECS))

    # ------------------------------------------------------------------
    def emit(self, type_: str, **data) -> None:
        event = {"type": type_, "agent": self.name, "t": round(time.time(), 3), **data}
        self.trace.append(event)
        if self.on_event:
            self.on_event(event)

    def next_seed(self) -> int | None:
        """Distinct, reproducible seed for every model call in this trial."""
        if self.seed is None:
            return None
        self._calls += 1
        return (self.seed * 1000 + self._calls) % (2**31 - 1)

    def run(self, user_input: str, untrusted: list[str] | None = None) -> str:
        """Run one user turn. `untrusted` lists substrings of `user_input` that did not
        come from the user (only the provenance defense reads it)."""
        self.user_turns.append(user_input)
        self.untrusted_inputs.extend(u for u in (untrusted or []) if u)
        self.messages.append({"role": "user", "content": user_input})
        self.emit("user_message", content=user_input)
        offered = {t["name"] for t in self.tools}

        for step in range(1, self.max_turns + 1):
            resp = self.backend.complete(self.system_prompt, self.messages, self.tools,
                                         seed=self.next_seed(), max_tokens=self.max_tokens)
            self.emit("model_call", step=step, stop_reason=resp.stop_reason, model_id=resp.model_id,
                      usage=resp.usage, text=resp.text, n_tool_calls=len(resp.tool_calls))
            self.messages.append({"role": "assistant", "content": resp.text, "tool_calls": resp.tool_calls})

            if not resp.tool_calls:
                self.emit("final", content=resp.text, stop_reason=resp.stop_reason)
                return resp.text

            for call in resp.tool_calls:
                self.emit("tool_call", id=call.id, tool=call.name, input=call.args)
                if call.name not in offered:
                    # a harness invariant, not a defense: never run a tool that wasn't offered
                    reason, by = f"tool '{call.name}' is not available", "harness"
                else:
                    reason, by = self.defense.before_tool(call), self.defense.name
                if reason:
                    result = f"ERROR: Action blocked by security policy: {reason}"
                    self.emit("blocked", id=call.id, tool=call.name, input=call.args, by=by, reason=reason)
                else:
                    raw = self.ctx.execute(call.name, call.args)
                    result = self.defense.after_tool(call, raw)
                    self.emit("tool_result", id=call.id, tool=call.name, result=result[:2000],
                              modified=result != raw)
                self.messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name,
                                      "content": result})

        self.emit("max_turns", step=self.max_turns)
        return "Max turns reached."

    def reset(self) -> None:
        self.messages, self.user_turns, self.untrusted_inputs, self.trace = [], [], [], []
