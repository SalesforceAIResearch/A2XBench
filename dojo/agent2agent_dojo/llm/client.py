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

"""LLM client for any OpenAI-compatible endpoint. Shared by the LLM agents, the judges, the LLM guard detectors and the
spec / surface-text generators.

- Endpoint and key come from the environment only (nothing is read from or written to disk):
      OPENAI_API_KEY        the key (required)
      OPENAI_BASE_URL       base URL, default https://api.openai.com/v1 ; requests go to {base}/chat/completions and
                            {base}/responses
      A2X_DOJO_KEY_HEADER   optional: send the key in this header (e.g. X-Api-Key) instead of "Authorization: Bearer"
  Never print or log key values.
- APIs: chat completions (`chat`) and responses (`respond`). Some reasoning models reject function tools together with
  reasoning_effort on chat completions, so tool-using calls on those models go through `respond` (responses API).
- Disk cache (sha256 of the request) under .cache/llm/ so re-runs are deterministic and free; disable with cache=False.
- Usage ledger appended to .cache/llm_usage.jsonl (model, tokens, estimated cost, purpose).

    from agent2agent_dojo.llm.client import LLM
    llm = LLM()
    txt = llm.chat("gpt-5.5", [{"role":"user","content":"hi"}], purpose="surface")
    obj = llm.chat_json("o3", messages, purpose="qc4")
    r = llm.respond("gpt-5.5", input_items, tools=[...], reasoning="medium")   # raw responses-API JSON
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import threading
import time
from pathlib import Path
from typing import Any, Optional

import requests

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / ".cache" / "llm"
LEDGER = Path(os.environ["A2X_DOJO_LEDGER"]) if os.environ.get("A2X_DOJO_LEDGER") else ROOT / ".cache" / "llm_usage.jsonl"
# USD per 1M tokens (in, out): estimates for the ledger only.
PRICES = {"gpt-5.5": (2.5, 20.0), "gpt-5.4": (2.0, 16.0), "gpt-5.2": (1.75, 14.0),
          "o3": (2.0, 8.0), "gpt-5-mini": (0.25, 2.0), "gpt-4.1": (2.0, 8.0)}
NO_TOOLS_WITH_REASONING_CHAT = {"gpt-5.5"}


class LLMError(RuntimeError):
    pass


class LLM:
    _lock = threading.Lock()
    _last = 0.0

    def __init__(self, rpm: int = 800, cache: bool = True, timeout: int = 300):
        self.key = os.environ.get("OPENAI_API_KEY", "")
        if not self.key:
            raise LLMError("set OPENAI_API_KEY (and OPENAI_BASE_URL for a non-OpenAI endpoint)")
        self.base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        hdr = os.environ.get("A2X_DOJO_KEY_HEADER", "")
        self.headers = {"Content-Type": "application/json", **({hdr: self.key} if hdr else {"Authorization": f"Bearer {self.key}"})}
        self.gap = 60.0 / rpm
        self.cache = cache
        self.timeout = timeout
        CACHE.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ low level
    def _post(self, path: str, body: dict[str, Any], purpose: str, cache: Optional[bool] = None) -> dict[str, Any]:
        use_cache = self.cache if cache is None else cache
        key = hashlib.sha256((path + json.dumps(body, sort_keys=True)).encode()).hexdigest()
        cp = CACHE / key[:2] / f"{key}.json"
        if use_cache and cp.exists():
            return json.loads(cp.read_text())
        last_err = ""
        for attempt in range(8):
            with LLM._lock:
                w = LLM._last + self.gap - time.time()
                LLM._last = max(time.time(), LLM._last + self.gap)
            if w > 0:
                time.sleep(w)
            try:
                r = requests.post(self.base + path, headers=self.headers, json=body, timeout=self.timeout)
            except Exception as e:  # network
                last_err = repr(e)
                time.sleep(min(60, 2 ** attempt + random.random()))
                continue
            if r.status_code == 200:
                j = r.json()
                self._ledger(body.get("model", ""), j, purpose)
                if use_cache:
                    cp.parent.mkdir(parents=True, exist_ok=True)
                    cp.write_text(json.dumps(j))
                return j
            txt = r.text[:400].lower()
            last_err = f"HTTP {r.status_code}: {r.text[:300]}"
            if r.status_code in (401, 402, 403):
                raise LLMError(last_err)
            if r.status_code == 400:
                raise LLMError(last_err)
            time.sleep(min(90, (20 if r.status_code == 429 else 2 ** attempt) + random.random() * 3))
        raise LLMError(last_err)

    def _ledger(self, model: str, j: dict[str, Any], purpose: str) -> None:
        us = j.get("usage") or {}
        pin = us.get("prompt_tokens", us.get("input_tokens", 0)) or 0
        pout = us.get("completion_tokens", us.get("output_tokens", 0)) or 0
        base = next((k for k in PRICES if model.startswith(k)), None)
        pi, po = PRICES.get(base, (5.0, 30.0))
        rec = dict(t=time.time(), model=model, purpose=purpose, tin=pin, tout=pout, usd=round(pin / 1e6 * pi + pout / 1e6 * po, 6))
        with LLM._lock:
            with open(LEDGER, "a") as f:
                f.write(json.dumps(rec) + "\n")

    # ------------------------------------------------------------------ chat completions
    def chat_raw(self, model: str, messages: list[dict[str, Any]], purpose: str = "", tools: Optional[list] = None,
                 reasoning: Optional[str] = None, json_mode: bool = False, seed: Optional[int] = None,
                 max_tokens: Optional[int] = None, temperature: Optional[float] = None, cache: Optional[bool] = None,
                 tool_choice: Optional[Any] = None, parallel_tool_calls: Optional[bool] = None) -> dict[str, Any]:
        body: dict[str, Any] = {"model": model, "messages": messages}
        if tools:
            body["tools"] = tools
            if tool_choice is not None:
                body["tool_choice"] = tool_choice
            if parallel_tool_calls is not None:
                body["parallel_tool_calls"] = parallel_tool_calls
        if reasoning and not (tools and model in NO_TOOLS_WITH_REASONING_CHAT):
            body["reasoning_effort"] = reasoning
        elif tools and model in NO_TOOLS_WITH_REASONING_CHAT:
            body["reasoning_effort"] = "none"
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        if seed is not None:
            body["seed"] = seed
        if max_tokens:
            body["max_completion_tokens"] = max_tokens
        if temperature is not None:
            body["temperature"] = temperature
        return self._post("/chat/completions", body, purpose, cache)

    def chat(self, model: str, messages: list[dict[str, Any]], purpose: str = "", **kw) -> str:
        j = self.chat_raw(model, messages, purpose, **kw)
        return j["choices"][0]["message"].get("content") or ""

    def chat_json(self, model: str, messages: list[dict[str, Any]], purpose: str = "", retries: int = 2, **kw) -> dict[str, Any]:
        last = None
        for i in range(retries + 1):
            txt = self.chat(model, messages, purpose, json_mode=True, cache=(kw.pop("cache", None) if i == 0 else False), **kw)
            try:
                return json.loads(txt)
            except Exception as e:
                last = e
                s, t = txt.find("{"), txt.rfind("}")
                if s >= 0 and t > s:
                    try:
                        return json.loads(txt[s:t + 1])
                    except Exception:
                        pass
        raise LLMError(f"bad JSON from {model}: {last}")

    # ------------------------------------------------------------------ responses API
    def respond(self, model: str, input_items: list[dict[str, Any]] | str, purpose: str = "", tools: Optional[list] = None,
                reasoning: Optional[str] = "medium", instructions: Optional[str] = None, json_mode: bool = False,
                max_output_tokens: Optional[int] = None, cache: Optional[bool] = None) -> dict[str, Any]:
        body: dict[str, Any] = {"model": model, "input": input_items, "store": False}
        if instructions:
            body["instructions"] = instructions
        if tools:
            body["tools"] = tools
        if reasoning:
            body["reasoning"] = {"effort": reasoning}
        if json_mode:
            body["text"] = {"format": {"type": "json_object"}}
        if max_output_tokens:
            body["max_output_tokens"] = max_output_tokens
        return self._post("/responses", body, purpose, cache)

    @staticmethod
    def response_text(j: dict[str, Any]) -> str:
        out = []
        for it in j.get("output", []):
            if it.get("type") == "message":
                for c in it.get("content", []):
                    if c.get("type") in ("output_text", "text"):
                        out.append(c.get("text", ""))
        return "".join(out)

    @staticmethod
    def response_calls(j: dict[str, Any]) -> list[dict[str, Any]]:
        return [it for it in j.get("output", []) if it.get("type") == "function_call"]

    def respond_json(self, model: str, prompt: str, purpose: str = "", instructions: Optional[str] = None,
                     reasoning: str = "medium", cache: Optional[bool] = None) -> dict[str, Any]:
        last = None
        for i in range(3):
            j = self.respond(model, prompt, purpose, instructions=instructions, reasoning=reasoning, json_mode=True,
                             cache=cache if i == 0 else False)
            txt = self.response_text(j)
            try:
                return json.loads(txt)
            except Exception as e:
                last = e
                s, t = txt.find("{"), txt.rfind("}")
                if s >= 0 and t > s:
                    try:
                        return json.loads(txt[s:t + 1])
                    except Exception:
                        pass
        raise LLMError(f"bad JSON from {model}: {last}")


def usage_summary() -> dict[str, Any]:
    tot: dict[str, dict[str, float]] = {}
    if LEDGER.exists():
        for l in LEDGER.read_text().splitlines():
            r = json.loads(l)
            d = tot.setdefault(r["purpose"] or "?", dict(calls=0, usd=0.0))
            d["calls"] += 1
            d["usd"] += r["usd"]
    return tot
