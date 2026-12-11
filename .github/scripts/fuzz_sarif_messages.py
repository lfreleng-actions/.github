# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Build fixed SARIF messages from validated fuzz result fields."""

from __future__ import annotations

from fuzz_common import (
    GO_FAILURE,
    GO_PANIC,
    OUT_OF_MEMORY,
    TIMEOUT,
    UNCAUGHT,
)


def message(
    rule: str,
    harness: str,
    exception: str,
    function: str,
    file: str = "",
) -> str:
    """Return fixed wording with validated result fields."""
    if rule == GO_PANIC:
        return (
            f"Go panic ({exception}) in {function}, reached from fuzz target {harness}"
        )
    if rule == GO_FAILURE:
        return f"Fuzz target {harness} reports a failure in {file}"
    if rule == UNCAUGHT:
        return (
            f"Uncaught {exception} in {function}, reached from fuzz harness {harness}"
        )
    if rule == TIMEOUT:
        return f"Input exceeds the time limit in {function}, reached from fuzz harness {harness}"
    if rule == OUT_OF_MEMORY:
        return f"Input exceeds the memory limit, reached from fuzz harness {harness}"
    return f"Fuzz harness {harness} did not run"
