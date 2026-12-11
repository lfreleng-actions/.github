# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Replay publisher harness seeds and check their property oracles."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import fuzz_common as fc
import fuzz_handover
import fuzz_log
import fuzz_record as fr
import pytest


def test_log_harness_seeds() -> None:
    """Every inline log seed meets the classifier and location oracles."""
    for seed in fuzz_log.SEEDS:
        fuzz_log.exercise(seed)


def test_log_oracles_reject_wrong_results() -> None:
    """The classifier and location oracles reject deliberately wrong values."""
    assert not fuzz_log.classification_holds(1, None, timed_out=False)
    assert not fuzz_log.location_holds(("", 0, "not a function"))
    assert not fuzz_log.classification_holds(1, fc.Failure("wrong"), timed_out=False)
    assert not fuzz_log.location_holds(("pkg/../x.py", 1, "parse;bad"))


def test_handover_harness_seeds() -> None:
    """Every inline handover seed is accepted or refused by contract."""
    for seed in fuzz_handover.SEEDS:
        fuzz_handover.exercise(seed)


def test_handover_oracle_rejects_symlink_results(tmp_path: Path) -> None:
    """The record oracle rejects a result that points through a symlink."""
    handover = tmp_path / "handover"
    handover.mkdir()
    target = handover / "log"
    _ = target.write_text("log\n", encoding="utf-8")
    link = handover / "link"
    link.symlink_to(target)
    process = fr.RecordedProcess(
        phase="fuzz", log=link, exit_code=0, timed_out=False, input=None
    )
    harness = fr.RecordedHarness("fuzz/fuzz_parse.py", 1, (process,))
    record = fr.Record(
        root=str(tmp_path / "checkout"), restored=False, harnesses=(harness,)
    )
    assert not fuzz_handover.record_holds(record, handover)


def test_atheris_discovery_marker_is_limited_to_harnesses() -> None:
    """Only the three intended harness files contain the discovery line."""
    root = Path(__file__).resolve().parents[3]
    if not (root / ".git").exists():
        pytest.skip("Git metadata is unavailable")
    git = shutil.which("git")
    if git is None:
        pytest.skip("Git is unavailable")
    marker = "import " + "atheris"
    tracked = subprocess.run(
        [git, "ls-files", "--cached", "--", "*.py"],
        check=True,
        capture_output=True,
        text=True,
        cwd=root,
    )
    found = {
        path
        for path in tracked.stdout.splitlines()
        if marker in (root / path).read_text(encoding="utf-8")
    }
    assert found == {
        ".github/scripts/tests/fuzz_handover.py",
        ".github/scripts/tests/fuzz_log.py",
        "actions/findings-ratchet/tests/fuzz_ratchet.py",
    }
