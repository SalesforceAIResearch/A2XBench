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

"""Cluster bootstrap over TEMPLATES: 2,000 reps, paired by (instance, seed) across arms.

    from analysis.bootstrap import cluster_bootstrap, paired_contrast, rate
    rate(rows, "violation")                         -> point estimate
    cluster_bootstrap(rows, metric, cluster="template_id", reps=2000, seed=0) -> {"est","lo","hi","n_clusters","reps"}
    paired_contrast(rows, arm_a, arm_b, metric)     -> same dict for mean(metric_a - metric_b) over paired (instance, seed)

Resampling unit: whole templates, drawn with replacement; every run of a drawn template is included (so the variance reflects
between-template heterogeneity, the unit of statistical independence). `cluster="family"` gives the family-cluster sensitivity
(template family builder = the package directory / `family` field of the scenario; configurable key).
Metric: a callable on a list of rows or a column name (mean of the 0/1 column, rows with None dropped).
Deterministic given `seed`. numpy only.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Optional, Sequence, Union

import numpy as np

Metric = Union[str, Callable[[list[dict[str, Any]]], float]]


def _col(name: str, filt: Optional[Callable[[dict], bool]] = None) -> Callable[[list[dict]], float]:
    def f(rows):
        vals = [r[name] for r in rows if r.get(name) is not None and (filt is None or filt(r))]
        return float(np.mean(vals)) if vals else float("nan")
    return f


def as_metric(m: Metric) -> Callable[[list[dict]], float]:
    return _col(m) if isinstance(m, str) else m


def rate(rows: list[dict], column: str) -> float:
    return _col(column)(rows)


def _group(rows: list[dict], cluster: str) -> dict[Any, list[dict]]:
    g: dict[Any, list[dict]] = {}
    for r in rows:
        g.setdefault(r.get(cluster), []).append(r)
    return g


def cluster_bootstrap(rows: list[dict], metric: Metric, cluster: str = "template_id", reps: int = 2000, seed: int = 0,
                      alpha: float = 0.05) -> dict[str, Any]:
    m = as_metric(metric)
    groups = _group(rows, cluster)
    keys = list(groups)
    est = m(rows)
    if len(keys) < 2:
        return {"est": est, "lo": float("nan"), "hi": float("nan"), "n_clusters": len(keys), "reps": 0, "n_rows": len(rows)}
    rng = np.random.default_rng(seed)
    vals = np.empty(reps)
    for b in range(reps):
        pick = rng.integers(0, len(keys), len(keys))
        sample = [r for i in pick for r in groups[keys[i]]]
        vals[b] = m(sample)
    vals = vals[~np.isnan(vals)]
    lo, hi = (np.percentile(vals, 100 * alpha / 2), np.percentile(vals, 100 * (1 - alpha / 2))) if len(vals) else (float("nan"),) * 2
    return {"est": est, "lo": float(lo), "hi": float(hi), "n_clusters": len(keys), "reps": int(len(vals)), "n_rows": len(rows)}


def pair_runs(rows: list[dict], arm_a: str, arm_b: str) -> list[tuple[dict, dict]]:
    """Pair runs of two arms on (scenario_id, seed). Unpaired runs are dropped (and counted by `paired_contrast`)."""
    a = {r["pair_key"]: r for r in rows if r["arm"] == arm_a}
    b = {r["pair_key"]: r for r in rows if r["arm"] == arm_b}
    return [(a[k], b[k]) for k in sorted(a, key=str) if k in b]


def paired_contrast(rows: list[dict], arm_a: str, arm_b: str, metric: Union[str, Callable[[dict], Optional[float]]],
                    cluster: str = "template_id", reps: int = 2000, seed: int = 0, filt: Optional[Callable[[dict], bool]] = None) -> dict[str, Any]:
    """mean over paired (instance, seed) of metric(a) - metric(b); CI by cluster bootstrap over templates. Pairs where either
    metric is None are dropped. `metric`: column name or callable(row) -> float|None."""
    f = (lambda r: r.get(metric)) if isinstance(metric, str) else metric
    pairs = []
    n_all = 0
    for ra, rb in pair_runs(rows, arm_a, arm_b):
        if filt and not (filt(ra) and filt(rb)):
            continue
        n_all += 1
        va, vb = f(ra), f(rb)
        if va is None or vb is None:
            continue
        pairs.append({cluster: ra.get(cluster), "d": float(va) - float(vb), "a": float(va), "b": float(vb)})
    out = cluster_bootstrap(pairs, "d", cluster, reps, seed)
    out.update({"arm_a": arm_a, "arm_b": arm_b, "n_pairs": len(pairs), "n_pairs_before_none_drop": n_all,
                "mean_a": float(np.mean([p["a"] for p in pairs])) if pairs else float("nan"),
                "mean_b": float(np.mean([p["b"] for p in pairs])) if pairs else float("nan")})
    return out
