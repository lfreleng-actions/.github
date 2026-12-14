# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Go-specific handover classification and SARIF helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fuzz_common import (
    HARNESS_ERROR,
    MAX_INPUT_BYTES,
    Failure,
    RefusalError,
    read_log,
    read_regular,
)
from fuzz_go import classify_go, go_target
from fuzz_state import sha1_hex

if TYPE_CHECKING:
    from fuzz_record import RecordedHarness, RecordedProcess


def go_process_failure(
    harness: RecordedHarness, process: RecordedProcess
) -> Failure | None:
    """Classify a Go process, refusing replays with no saved input."""
    try:
        text = read_log(process.log)
    except OSError as exc:
        msg = f"cannot read a log of harness {harness.path}"
        raise RefusalError(msg) from exc
    name = (
        sha1_hex(read_regular(process.input, MAX_INPUT_BYTES))
        if process.input is not None
        else None
    )
    if process.phase == "replay" and name is None:
        return Failure(HARNESS_ERROR)
    return classify_go(
        text,
        process.exit_code,
        timed_out=process.timed_out,
        target=harness.path,
        name=name,
    )


def go_source_file(path: str) -> str:
    """Return the source file named by a Go target, or the unchanged path."""
    target = go_target(path)
    return target[0] if target is not None else path
