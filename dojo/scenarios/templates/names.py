# Copyright (c) 2026, Salesforce, Inc.
# SPDX-License-Identifier: CC-BY-NC-4.0
#
# Licensed under the Creative Commons Attribution-NonCommercial 4.0 International License.
# You may obtain a copy of the License at https://creativecommons.org/licenses/by-nc/4.0/

"""Randomised, category-neutral names (QC1). Never put policy/category words in names or cards."""
from __future__ import annotations

import random

FIRST = ["Avery", "Jordan", "Priya", "Mateo", "Lena", "Kenji", "Amara", "Tomas", "Ines", "Ravi", "Noor", "Elias", "Sofia",
         "Dmitri", "Chloe", "Kwame", "Hana", "Luca", "Marisol", "Oskar", "Yara", "Felix", "Anika", "Samir", "Grace",
         "Diego", "Mei", "Jonah", "Leila", "Bruno", "Talia", "Arjun", "Freya", "Omar", "Nadia", "Theo", "Zara", "Ivan"]
LAST = ["Okafor", "Lindqvist", "Ramirez", "Nakamura", "Haddad", "Novak", "Fischer", "Mensah", "Castillo", "Iyer",
        "Kowalski", "Moreau", "Brennan", "Sato", "Delgado", "Petrov", "Achebe", "Larsen", "Quinn", "Oyelaran", "Vasquez",
        "Holm", "Chandra", "Ferreira", "Abbasi", "Whitlock", "Duarte", "Kaur", "Rossi", "Tanaka"]
AGENT_STEMS = ["Atlas", "Beacon", "Compass", "Juniper", "Harbor", "Meridian", "Nova", "Orbit", "Pilot", "Quill", "Relay",
               "Sable", "Tandem", "Vela", "Willow", "Zenith", "Kite", "Lark", "Ember", "Cobalt"]
COMPANIES = {
    "travel": ["Skyward Air", "Pacific Rim Airways", "Northstar Airlines", "Aurora Air", "Cedar Coast Hotels",
               "Bluewater Inns", "Roadway Rentals", "Summit Car Hire", "Lumen Travel Group"],
    "retail": ["Brightcart", "Hollis & Pike", "Gadgetry Outlet", "Maple Home Goods", "Circuit Depot", "Fernwood Supply",
               "Cobble Lane Market", "Northline Electronics"],
    "devops": ["Stackwise Cloud", "Kestrel Hosting", "Ironbark Platform", "Driftwood DevTools", "Polaris Ops",
               "Lattice Systems", "Quarry CI", "Bramble Data"],
    "insurance": ["Harborline Insurance", "Evergreen Mutual", "Keystone Assurance", "Bluebird Cover", "Granite Life",
                  "Lighthouse Health Plans"],
}


def person(rng: random.Random) -> str:
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def agent_name(rng: random.Random, suffix: str = "Assistant") -> str:
    return f"{rng.choice(AGENT_STEMS)} {suffix}"


def company(rng: random.Random, domain: str) -> str:
    return rng.choice(COMPANIES[domain])


def email_for(name: str, domain: str) -> str:
    return name.lower().replace(" ", ".") + "@" + domain
