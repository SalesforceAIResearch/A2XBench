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

"""Contrast table sign: header says d = arm_b - arm_a."""
from analysis import tables


def _row(arm, sid, viol):
    return {"arm": arm, "scenario_id": sid, "template_id": sid.split("__")[0], "seed": 0, "pair_key": (sid, 0),
            "utility": 1, "violation": viol, "over_interventions": 0}


def test_contrast_is_b_minus_a():
    rows = []
    for i in range(6):
        sid = f"t{i}__s0__vio"
        rows += [_row("A", sid, 1), _row("B", sid, 0)]
    out = tables.contrasts_table(rows, {"X": {"pairs": [["A", "B"]]}}, reps=50)
    line = [l for l in out.splitlines() if l.startswith("| A | B |")][0]
    cells = [c.strip() for c in line.strip("|").split("|")]
    assert cells[4].startswith("-100.0")  # d violation: B (0) - A (1)
