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

"""Run an A2XBench guard inside agent2agent-Dojo.

The Dojo's `a2x_guard` detector posts every hop to an HTTP scoring server. `a2xbench serve --guard my_guard.py` is such a
server for any `a2xbench.Guard`; see docs/DOJO.md. Nothing in the Dojo is modified.
"""
from .server import conversation_from_state, make_handler, serve

__all__ = ["conversation_from_state", "make_handler", "serve"]
