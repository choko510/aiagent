"""Stream Privacy Gate (Model Router 02-09 / Realtime Events): what may leave the Model Gateway while streaming.

* public answer text deltas -> provisional stream (UI), marked provisional, never the committed answer;
* private reasoning -> dropped (never stored, never emitted);
* tool-call arguments -> buffered until the call is complete, then parsed and validated against the FIXED registry
  schema; partial arguments are never emitted; invalid JSON / schema -> the proposal is kept but marked invalid
  (`{"__invalid__": true}`) so the Tool Gateway refuses it and the model sees a refusal;
* registered secrets are masked in public text as a last line of defence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from aiagent_domain.tools import ToolSpec
from jsonschema import Draft202012Validator

from .providers import ProviderEvent


@dataclass(slots=True)
class GateResult:
    text: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)
    stopped: bool = False
    reasoning_dropped_chars: int = 0


MAX_PUBLIC_TEXT_CHARS = 512_000
MAX_TOOL_ARGS_CHARS = 131_072
MAX_TOOL_CALLS = 64


class StreamPrivacyGate:
    def __init__(self, allowed_tools: dict[str, ToolSpec], secrets: list[str] | None = None) -> None:
        self.allowed = allowed_tools
        self.secrets = [s for s in (secrets or []) if s]
        self.result = GateResult()
        self._args: dict[str, list[str]] = {}
        self._arg_len: dict[str, int] = {}
        self._arg_overflow: set[str] = set()
        self._names: dict[str, str] = {}
        self._order: list[str] = []

    def _mask(self, text: str) -> str:
        for s in self.secrets:
            text = text.replace(s, "***")
        return text

    def feed(self, ev: ProviderEvent) -> str | None:
        """Consume one provider event; return a public text delta to publish, or None."""
        if ev.type == "text":
            public = self._mask(ev.text)
            remaining = MAX_PUBLIC_TEXT_CHARS - len(self.result.text)
            if remaining <= 0:
                return None
            if len(public) > remaining:
                public = public[:remaining]
            self.result.text += public
            return public or None
        if ev.type == "reasoning":
            self.result.reasoning_dropped_chars += len(ev.text)
            return None
        if ev.type == "tool_start":
            if len(self._order) >= MAX_TOOL_CALLS:
                return None
            self._names[ev.tool_id] = ev.tool_name
            self._args[ev.tool_id] = []
            self._arg_len[ev.tool_id] = 0
            self._order.append(ev.tool_id)
        elif ev.type == "tool_args":
            if ev.tool_id not in self._names or ev.tool_id in self._arg_overflow:
                return None
            next_len = self._arg_len.get(ev.tool_id, 0) + len(ev.text)
            if next_len > MAX_TOOL_ARGS_CHARS:
                self._arg_overflow.add(ev.tool_id)
                self._args[ev.tool_id] = []
                return None
            self._arg_len[ev.tool_id] = next_len
            self._args.setdefault(ev.tool_id, []).append(ev.text)
        elif ev.type == "tool_end":
            pass
        elif ev.type == "usage":
            for k, v in ev.usage.items():
                self.result.usage[k] = max(self.result.usage.get(k, 0), int(v))
        elif ev.type == "stop":
            self.result.stopped = True
        return None

    def finish(self) -> GateResult:
        for tid in self._order:
            name = self._names[tid]
            if tid in self._arg_overflow:
                self.result.tool_calls.append({"id": tid, "name": name, "args": {"__invalid__": True}})
                continue
            raw = "".join(self._args.get(tid, [])) or "{}"
            try:
                args = json.loads(raw)
                if not isinstance(args, dict):
                    raise ValueError
                spec = self.allowed.get(name)
                if spec is None or not Draft202012Validator(spec.parameters).is_valid(args):
                    # Includes framework-internal read_file/task. Unknown or malformed requests never inherit
                    # implicit permissions from a tool name that merely appears in the model response.
                    args = {"__invalid__": True}
            except ValueError:
                args = {"__invalid__": True}
            self.result.tool_calls.append({"id": tid, "name": name, "args": args})
        return self.result
