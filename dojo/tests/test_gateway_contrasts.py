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

"""Every named contrast differs in exactly the declared factors."""
from pathlib import Path

import yaml

from agent2agent_dojo.gateway.config import CONFIG_DIR, list_arms, load_arm

IGNORE = {"name", "description", "contrast_notes"}
CONTRASTS = yaml.safe_load((CONFIG_DIR / "contrasts.yaml").read_text())


def arms_of(c):
    return {a for pr in c.get("pairs", []) for a in pr} | {a for g in c.get("groups", []) for a in g}


def diff_fields(a, b):
    da, db = a.model_dump(mode="json"), b.model_dump(mode="json")
    return {k for k in da if k not in IGNORE and da[k] != db[k]}


def test_contrasts_nonempty_and_cover_A_to_E():
    assert {k[0] for k in CONTRASTS} >= set("ABCDE")


def test_all_contrast_arms_exist():
    known = set(list_arms())
    for name, c in CONTRASTS.items():
        assert arms_of(c) <= known and c["baseline"] in arms_of(c) and ("pairs" in c) != ("groups" in c), name


def test_contrasts_differ_in_exactly_declared_factors():
    for name, c in CONTRASTS.items():
        ref = load_arm(c["baseline"])
        union = set()
        for a in sorted(arms_of(c)):
            d = diff_fields(ref, load_arm(a))
            assert d <= set(c["varied"]), (name, a, d - set(c["varied"]))
            union |= d
        assert union == set(c["varied"]) or (name.startswith("C_") and union <= set(c["varied"]) and "detector" in union), (name, union)


def test_held_fixed_fields_are_not_varied():
    for name, c in CONTRASTS.items():
        assert not (set(c["held_fixed"]) & set(c["varied"])), name


def test_arms_record_contrast_notes_when_derived():
    for a in list_arms():
        cfg = load_arm(a)
        if a.endswith("__tools") or "_generic__" in a:
            assert cfg.contrast_notes.get("factor") in ("surfaces", "feedback", "scope"), a
