# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Parse the sorted harness list passed between fuzz publisher jobs."""

from __future__ import annotations

import json
from typing import cast

from fuzz_common import harness_path


def parse_harnesses(text: str) -> list[str]:
    """Return the JSON array of harness paths or Go targets, sorted."""
    value = cast("object", json.loads(text))
    if not isinstance(value, list) or not value:
        msg = "harnesses must be a non-empty JSON array"
        raise ValueError(msg)
    paths: list[str] = []
    for item in cast("list[object]", value):
        if not isinstance(item, str) or harness_path(item) is None:
            msg = f"not a harness path or Go target: {item!r}"
            raise ValueError(msg)
        paths.append(item)
    if len(set(paths)) != len(paths):
        msg = "harnesses repeat a path"
        raise ValueError(msg)
    return sorted(paths)
