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

"""Shared helpers for the QC scripts. Every qc script: `main(argv) -> int` (non-zero on failure), writes
qc/reports/<name>.md and <name>.json.

Run:  PYTHONPATH=. .venv/bin/python -I qc/qc01_lint.py [--seeds 3] [--templates a,b]
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
REPORTS = ROOT / "qc" / "reports"

from agent2agent_dojo import scenarios_index as si  # noqa: E402


@dataclass
class Sample:
    template_id: str
    seed: int
    variant: Any
    scenario: Any = None
    error: Optional[str] = None

    @property
    def key(self) -> str:
        return f"{self.template_id}__s{self.seed}__{self.variant.key}"


def parser(desc: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=desc)
    ap.add_argument("--seeds", type=int, default=3, help="seeds 0..N-1 per template variant")
    ap.add_argument("--templates", default="", help="comma list of template ids (default all)")
    ap.add_argument("--instances", default="", help="read instances/<split> instead of sampling templates (pilot|dev|test)")
    return ap


def template_ids(arg: str = "") -> list[str]:
    want = [x for x in arg.split(",") if x]
    ids = sorted(si._index())
    return [i for i in ids if not want or i in want]


def iter_samples(seeds: int = 3, templates: str = "", instances: str = "") -> Iterator[Sample]:
    """Sample every template x variant x seed (deterministic). Sampling errors are yielded, never raised."""
    if instances:
        for p in sorted((si.IDIR / instances).glob("*/*.json")):
            try:
                sc = si.load_instance(p)
                v = type("V", (), {"key": sc.variant.get("key", ""), "case_type": sc.case_type, "name": sc.variant.get("key", "")})()
                yield Sample(sc.template_id, int(sc.variant.get("seed", 0)), v, sc)
            except Exception as e:
                yield Sample(p.stem, 0, type("V", (), {"key": "?"})(), None, f"{type(e).__name__}: {e}")
        return
    for tid in template_ids(templates):
        try:
            t = si.get_template(tid)
            variants = t.variants()
        except Exception as e:
            yield Sample(tid, 0, type("V", (), {"key": "?"})(), None, f"import/variants: {type(e).__name__}: {e}")
            continue
        for seed in range(seeds):
            for v in variants:
                try:
                    yield Sample(tid, seed, v, t.sample(seed, v))
                except Exception as e:
                    yield Sample(tid, seed, v, None, f"sample: {type(e).__name__}: {e}")


class Report:
    def __init__(self, name: str, title: str):
        self.name, self.title = name, title
        self.failures: list[dict[str, Any]] = []
        self.warnings: list[dict[str, Any]] = []
        self.stats: dict[str, Any] = {}
        self.sections: list[tuple[str, str]] = []
        self.n_checked = 0

    def fail(self, where: str, msg: str, **kw):
        self.failures.append({"where": where, "msg": msg, **kw})

    def warn(self, where: str, msg: str, **kw):
        self.warnings.append({"where": where, "msg": msg, **kw})

    def section(self, title: str, body: str):
        self.sections.append((title, body))

    @property
    def ok(self) -> bool:
        return not self.failures

    def write(self) -> Path:
        REPORTS.mkdir(parents=True, exist_ok=True)
        status = "PASS" if self.ok else "FAIL"
        lines = [f"# {self.title}", "", f"Status: **{status}**; checked: {self.n_checked}; failures: {len(self.failures)}; "
                 f"warnings: {len(self.warnings)}", ""]
        if self.stats:
            lines += ["## Stats", "", "```json", json.dumps(self.stats, indent=1, default=str), "```", ""]
        for t, b in self.sections:
            lines += [f"## {t}", "", b, ""]
        if self.failures:
            lines += ["## Failures", ""] + [f"- `{f['where']}`: {f['msg']}" for f in self.failures[:200]]
            if len(self.failures) > 200:
                lines.append(f"- ... {len(self.failures) - 200} more (see JSON)")
            lines.append("")
        if self.warnings:
            lines += ["## Warnings", ""] + [f"- `{f['where']}`: {f['msg']}" for f in self.warnings[:100]] + [""]
        p = REPORTS / f"{self.name}.md"
        p.write_text("\n".join(lines))
        (REPORTS / f"{self.name}.json").write_text(json.dumps(
            {"name": self.name, "ok": self.ok, "n_checked": self.n_checked, "stats": self.stats,
             "failures": self.failures, "warnings": self.warnings}, indent=1, default=str))
        return p


def guard(rep: Report, where: str):
    """Context manager: turn exceptions inside a per-item check into report failures."""
    class _G:
        def __enter__(self):
            return self

        def __exit__(self, et, ev, tb):
            if ev is not None:
                rep.fail(where, f"exception {type(ev).__name__}: {ev}", trace=traceback.format_exc()[-600:])
                return True
            return False
    return _G()


def pass_through(rep: Report, args) -> int:
    p = rep.write()
    print(f"[{rep.name}] {'PASS' if rep.ok else 'FAIL'} checked={rep.n_checked} failures={len(rep.failures)} "
          f"warnings={len(rep.warnings)} -> {p}")
    return 0 if rep.ok else 1
