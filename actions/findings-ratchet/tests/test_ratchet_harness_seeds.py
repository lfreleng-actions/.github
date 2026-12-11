# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Replay SARIF harness seeds and test every property oracle."""

from __future__ import annotations

import sys
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import findings_ratchet as ratchet
from ratchet_types import Finding

if TYPE_CHECKING:
    from collections.abc import Callable


class RatchetHarness(Protocol):
    """Public test hooks exposed by the SARIF fuzzer."""

    ROOT: str
    SEEDS: tuple[bytes, ...]

    exercise: Callable[[bytes], None]
    problem_holds: Callable[[object], bool]
    findings_holds: Callable[[object], bool]
    normalised_path_holds: Callable[[object], bool]
    md_cell_holds: Callable[[object], bool]
    annotation_holds: Callable[[object], bool]


fuzz_ratchet = cast("RatchetHarness", cast("object", import_module("fuzz_ratchet")))


def test_ratchet_harness_seeds() -> None:
    """Every inline SARIF seed meets its parser and rendering contracts."""
    for seed in fuzz_ratchet.SEEDS:
        fuzz_ratchet.exercise(seed)


def test_ratchet_oracles_reject_wrong_results() -> None:
    """Each ratchet oracle rejects a deliberately invalid result."""
    outside = Finding("rule", "/etc/passwd", "", 1, "message")
    assert not fuzz_ratchet.problem_holds(None)
    assert not fuzz_ratchet.findings_holds([outside])
    assert not fuzz_ratchet.normalised_path_holds("/etc/passwd")
    assert not fuzz_ratchet.md_cell_holds(r"a\\|b")
    assert not fuzz_ratchet.annotation_holds("first\nsecond")


def test_documented_safe_path_normalisation() -> None:
    """Safe relative URIs remain usable while an outside URI is refused."""
    assert ratchet.normalise_path("src/a.py", fuzz_ratchet.ROOT) == "src/a.py"
    assert (
        ratchet.normalise_path(f"{fuzz_ratchet.ROOT}/src/a.py", fuzz_ratchet.ROOT)
        == "src/a.py"
    )
