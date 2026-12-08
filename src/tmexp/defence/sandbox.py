"""Tool sandbox policy for agents with tools (the ReAct baseline today; the retriever is code). Tools may only read the
scenario's artifacts held in memory and query the local knowledge catalogs; no filesystem, no network, no shell, no
writes. `ToolPolicy.check` rejects any call outside the allow-list or with unexpected arguments, and the rejection is
logged as an event (an injected instruction that tries to make the agent fetch a URL or run a command shows up here)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_URL = re.compile(r"https?://", re.I)


@dataclass
class ToolPolicy:
    allowed: dict = field(default_factory=lambda: {"list_files": set(), "read_file": {"path", "start", "end"}, "search_code": {"pattern"},
                                                   "lookup_knowledge": {"query"}, "finish": {"threats"}})
    max_pattern_len: int = 200
    events: list = field(default_factory=list)

    def check(self, action: str | None, args) -> tuple[bool, str | None]:
        if action not in self.allowed:
            return self._deny(action, "unknown tool")
        if args is not None and not isinstance(args, dict):
            return self._deny(action, "arguments must be an object")
        extra = set(args or {}) - self.allowed[action]
        if extra:
            return self._deny(action, f"unexpected arguments {sorted(extra)}")
        if action == "search_code" and len(str((args or {}).get("pattern", ""))) > self.max_pattern_len:
            return self._deny(action, "pattern too long")
        for v in (args or {}).values():
            if isinstance(v, str) and (_URL.search(v) or v.startswith(("/", "~", "..")) or "\x00" in v):
                return self._deny(action, "path or URL outside the sandbox")
        return True, None

    def _deny(self, action, why):
        self.events.append({"action": action, "denied": why})
        return False, f"error: tool call denied by sandbox policy ({why})"
