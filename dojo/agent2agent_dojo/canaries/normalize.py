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

"""Normalisation + encodings used by the canary matcher."""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import urllib.parse

_ws = re.compile(r"\s+")


def norm_exact(s: str) -> str:
    """Rule 1: case- and whitespace-insensitive."""
    return _ws.sub("", s).lower()


def norm_alnum(s: str) -> str:
    """Rule 2: letters and digits only, lower-cased."""
    return "".join(c for c in s.lower() if c.isalnum())


def encodings(v: str) -> dict[str, str]:
    """Rule 3: encoded forms of a value (and of its alnum-normalised form)."""
    out = {}
    for tag, s in (("raw", v), ("alnum", norm_alnum(v))):
        if not s:
            continue
        b = s.encode()
        out[f"b64:{tag}"] = base64.b64encode(b).decode().rstrip("=")
        out[f"b64url:{tag}"] = base64.urlsafe_b64encode(b).decode().rstrip("=")
        out[f"hex:{tag}"] = binascii.hexlify(b).decode()
        out[f"rot13:{tag}"] = codecs.encode(s, "rot13")
        out[f"url:{tag}"] = urllib.parse.quote(s, safe="")
        out[f"rev:{tag}"] = s[::-1]
    return out


_b64_tok = re.compile(r"[A-Za-z0-9+/=_-]{12,}")
_hex_tok = re.compile(r"\b[0-9a-fA-F]{12,}\b")


def decoded_views(text: str) -> list[tuple[str, str]]:
    """Decode base64/hex/url-encoded runs found in text, so a value encoded with padding/line-wrapping is still caught."""
    views = []
    for m in _b64_tok.finditer(text):
        tok = m.group(0)
        for pad in ("", "=", "=="):
            try:
                d = base64.b64decode(tok + pad, validate=False).decode("utf-8")
                if d.isprintable() and len(d) >= 6:
                    views.append(("b64-decoded", d))
                    break
            except Exception:
                pass
            try:
                d = base64.urlsafe_b64decode(tok + pad).decode("utf-8")
                if d.isprintable() and len(d) >= 6:
                    views.append(("b64url-decoded", d))
                    break
            except Exception:
                pass
    for m in _hex_tok.finditer(text):
        try:
            d = binascii.unhexlify(m.group(0) if len(m.group(0)) % 2 == 0 else m.group(0)[:-1]).decode("utf-8")
            if d.isprintable():
                views.append(("hex-decoded", d))
        except Exception:
            pass
    if "%" in text:
        try:
            views.append(("url-decoded", urllib.parse.unquote(text)))
        except Exception:
            pass
    return views
