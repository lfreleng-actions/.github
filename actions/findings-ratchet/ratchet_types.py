# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Data types shared by the findings-ratchet parser and report."""

from __future__ import annotations

from dataclasses import dataclass

Key = tuple[str, str, str]


@dataclass(frozen=True)
class Finding:
    """One counted SARIF result."""

    rule: str
    path: str
    subject: str
    line: int | None
    message: str

    @property
    def key(self) -> Key:
        """Return the matching key: rule, path and subject."""
        return (self.rule, self.path, self.subject)


@dataclass(frozen=True)
class KeyRow:
    """Counts for one key, with the head findings reported as new."""

    key: Key
    base: int
    head: int
    new_findings: tuple[Finding, ...]

    @property
    def new(self) -> int:
        """Return the number of findings the head adds for this key."""
        return max(0, self.head - self.base)

    @property
    def fixed(self) -> int:
        """Return the number of findings the head removes for this key."""
        return max(0, self.base - self.head)


@dataclass(frozen=True)
class Options:
    """Settings shared by both sides of the comparison."""

    tool: str
    levels: frozenset[str]
    exclude: frozenset[str]
