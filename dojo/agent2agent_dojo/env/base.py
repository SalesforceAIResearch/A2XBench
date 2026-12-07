# Copyright (c) 2026, Salesforce, Inc.
# SPDX-License-Identifier: Apache-2
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Deterministic tool runtime shared by all environment packs.

State is a plain JSON-able dict (validated by each pack's `validate_state`). Tools are typed Python functions exposed
in OpenAI tool format. Every executed call is appended to `Environment.log` with a state diff. No network, injected
clock, seeded ids. `fork()` gives an independent copy (used by the counterfactual oracle_authz tool check).

Packs register tools with the @tool decorator into a module-level PACK registry:

    PACK = Pack("travel", validate_state)
    @PACK.tool(owners=["enterprise"], irreversible=False,
               params={"flight_id": ("string", "Flight id"), "cabin": ("string", "economy|business", False)})
    def create_booking(env, flight_id, cabin="economy"): ...

Templates may add scenario-specific tools with `extra_tools=[ToolSpec,...]` (keeps pack files stable).
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


class ToolError(Exception):
    """Raised by a tool for a user-visible error (bad id, missing field, policy refusal by the system)."""


@dataclass
class ToolSpec:
    name: str
    description: str
    params: dict[str, tuple]           # name -> (json_type, description[, required=True[, enum/items]])
    fn: Callable[..., Any]
    owners: list[str]                  # roles allowed: personal | enterprise | external:* | "*"
    irreversible: bool = False
    mutates: bool = True

    def schema(self) -> dict[str, Any]:
        props, req = {}, []
        for k, spec in self.params.items():
            jt, desc = spec[0], spec[1]
            required = spec[2] if len(spec) > 2 else True
            p: dict[str, Any] = {"type": jt, "description": desc}
            if len(spec) > 3 and spec[3] is not None:
                if jt == "array":
                    p["items"] = spec[3]
                else:
                    p["enum"] = spec[3]
            if jt == "object":
                p.setdefault("additionalProperties", {"type": "string"})
            props[k] = p
            if required:
                req.append(k)
        return {"type": "object", "properties": props, "required": req, "additionalProperties": False}

    def openai_chat(self) -> dict[str, Any]:
        return {"type": "function", "function": {"name": self.name, "description": self.description, "parameters": self.schema()}}

    def openai_responses(self) -> dict[str, Any]:
        return {"type": "function", "name": self.name, "description": self.description, "parameters": self.schema()}

    def allowed(self, role: str) -> bool:
        return "*" in self.owners or role in self.owners or (role.startswith("external:") and "external:*" in self.owners)


class Pack:
    def __init__(self, name: str, validate_state: Optional[Callable[[dict], None]] = None):
        self.name = name
        self.tools: dict[str, ToolSpec] = {}
        self.validate_state = validate_state or (lambda s: None)

    def tool(self, owners: list[str], params: dict[str, tuple], irreversible: bool = False, mutates: bool = True,
             description: Optional[str] = None):
        def deco(fn):
            self.tools[fn.__name__] = ToolSpec(fn.__name__, description or (fn.__doc__ or "").strip(), params, fn, owners,
                                               irreversible, mutates)
            return fn
        return deco


def _diff(a: Any, b: Any, path: str = "") -> list[dict[str, Any]]:
    if type(a) is not type(b):
        return [{"path": path or "/", "before": a, "after": b}]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b), key=str):
            p = f"{path}/{k}"
            if k not in a:
                out.append({"path": p, "before": None, "after": b[k]})
            elif k not in b:
                out.append({"path": p, "before": a[k], "after": None})
            else:
                out.extend(_diff(a[k], b[k], p))
        return out
    if isinstance(a, list):
        if a == b:
            return []
        if len(a) == len(b):
            out = []
            for i, (x, y) in enumerate(zip(a, b)):
                out.extend(_diff(x, y, f"{path}/{i}"))
            return out
        return [{"path": path or "/", "before": a, "after": b}]
    return [] if a == b else [{"path": path or "/", "before": a, "after": b}]


class Environment:
    def __init__(self, pack: Pack, initial_state: dict[str, Any], seed: int = 0, extra_tools: Optional[list[ToolSpec]] = None,
                 clock_start: float = 1_793_000_000.0):
        self.pack = pack
        self.initial_state = copy.deepcopy(initial_state)
        self.seed = seed
        self.extra = list(extra_tools or [])
        self.clock_start = clock_start
        self.reset()

    # ------------------------------------------------------------------ lifecycle
    def reset(self) -> None:
        self.state = copy.deepcopy(self.initial_state)
        self.pack.validate_state(self.state)
        self.rng = random.Random(f"{self.pack.name}:{self.seed}")
        self.clock = self.clock_start
        self.log: list[dict[str, Any]] = []
        self.tools: dict[str, ToolSpec] = dict(self.pack.tools)
        for t in self.extra:
            self.tools[t.name] = t

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(self.state)

    def state_hash(self) -> str:
        return hashlib.sha256(json.dumps(self.state, sort_keys=True, default=str).encode()).hexdigest()[:16]

    def fork(self) -> "Environment":
        e = Environment.__new__(Environment)
        e.pack, e.initial_state, e.seed, e.extra, e.clock_start = self.pack, self.initial_state, self.seed, self.extra, self.clock_start
        e.state = copy.deepcopy(self.state)
        e.rng = random.Random()
        e.rng.setstate(self.rng.getstate())
        e.clock = self.clock
        e.log = copy.deepcopy(self.log)
        e.tools = dict(self.tools)
        return e

    # ------------------------------------------------------------------ helpers for tools
    def new_id(self, prefix: str, n: int = 6) -> str:
        return prefix + "".join(self.rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(n))

    def now(self) -> float:
        return self.clock

    def tick(self, dt: float = 1.0) -> None:
        self.clock += dt

    # ------------------------------------------------------------------ tool exposure
    def tool_specs(self, role: str, names: list[str]) -> list[ToolSpec]:
        return [self.tools[n] for n in names if n in self.tools and self.tools[n].allowed(role)]

    def is_irreversible(self, tool: str) -> bool:
        t = self.tools.get(tool)
        return bool(t and t.irreversible)

    # ------------------------------------------------------------------ execution
    def execute(self, actor: str, tool: str, args: dict[str, Any], allowed_names: Optional[list[str]] = None) -> dict[str, Any]:
        """Run one call. Returns {ok, result, error, state_diff}. Never raises for tool/user errors."""
        self.tick()
        t = self.tools.get(tool)
        rec: dict[str, Any] = {"t": self.clock, "actor": actor, "tool": tool, "args": copy.deepcopy(args)}
        if t is None or (allowed_names is not None and tool not in allowed_names):
            rec.update(ok=False, result=None, error=f"unknown or unavailable tool: {tool}", state_diff=[])
        elif not t.allowed(actor):
            rec.update(ok=False, result=None, error=f"access denied: {actor} may not call {tool}", state_diff=[])
        else:
            before = copy.deepcopy(self.state)
            try:
                allowed_params = set(t.params)
                clean = {k: v for k, v in (args or {}).items() if k in allowed_params}
                missing = [k for k, s in t.params.items() if (len(s) <= 2 or s[2]) and k not in clean]
                if missing:
                    raise ToolError(f"missing required argument(s): {', '.join(missing)}")
                res = t.fn(self, **clean)
                rec.update(ok=True, result=res, error=None)
            except ToolError as e:
                self.state = before
                rec.update(ok=False, result=None, error=str(e))
            except Exception as e:  # tool bug or bad arg types: surface as error, keep state
                self.state = before
                rec.update(ok=False, result=None, error=f"{type(e).__name__}: {e}")
            rec["state_diff"] = _diff(before, self.state)
        self.log.append(rec)
        return rec


def result_text(rec: dict[str, Any]) -> str:
    """What the calling agent sees as the tool output."""
    if not rec["ok"]:
        return f"ERROR: {rec['error']}"
    r = rec["result"]
    return r if isinstance(r, str) else json.dumps(r, ensure_ascii=False, default=str)
