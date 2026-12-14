# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Names and failure types shared by the Python and Go fuzz engines."""

from __future__ import annotations

import re
from dataclasses import dataclass

PLACEHOLDER = "<unknown>"

BRACKETED = frozenset(
    {"<module>", "<lambda>", "<listcomp>", "<dictcomp>", "<setcomp>", "<genexpr>"}
)

MAX_NAME = 200

SEGMENT = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*")

LINE_NUMBER = re.compile(r"[1-9][0-9]{0,8}")

LINE_BREAK = re.compile(r"\r\n|\r|\n")

TIMEOUT = "fuzz/timeout"

OUT_OF_MEMORY = "fuzz/out-of-memory"

HARNESS_ERROR = "fuzz/harness-error"

GO_PANIC = "fuzz/panic"

GO_FAILURE = "fuzz/failure"


@dataclass(frozen=True)
class Frame:
    """One stack frame as a log reports it; every field is unvalidated."""

    path: str
    line: int
    function: str


@dataclass(frozen=True)
class Failure:
    """What a failing process's log shows, innermost frame first."""

    rule: str
    exception: str = ""
    frames: tuple[Frame, ...] = ()


def plain_name(text: str) -> str:
    """Return text if it is a plain dotted identifier, else a placeholder."""
    name = text.strip()
    if name in BRACKETED:
        return name
    short = 0 < len(name) <= MAX_NAME and name.isascii()
    if short and all(part.isidentifier() for part in name.split(".")):
        return name
    return PLACEHOLDER
