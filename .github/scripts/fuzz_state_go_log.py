# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Bounded log compaction for Go fuzz process output."""

from __future__ import annotations

import re
from collections import deque
from typing import TYPE_CHECKING

from fuzz_common import LOG_LIMIT
from fuzz_go import GO_EXECUTED, GO_FAILURE_FRAME, go_failure_location

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

_LOG_LINE_LIMIT = 16 << 10
_GO_LOG_HEAD_LIMIT = 64 << 10
_GO_LOG_TAIL_LIMIT = 64 << 10
_GO_CRASH_STACK_LIMIT = 256 << 10
_GO_CALLBACK_LIMIT = 64 << 10
_GO_DIAGNOSTIC_LIMIT = 16 << 10
_GO_MAX_INPUT_DIAGNOSTICS = 2
_GO_INPUT_DIAGNOSTIC_SHARE = _GO_DIAGNOSTIC_LIMIT // _GO_MAX_INPUT_DIAGNOSTICS
_GO_INPUT_RUN = re.compile(r"=== RUN   (Fuzz[A-Z][A-Za-z0-9_]*)/([0-9a-fA-F]{40})")
_GO_INPUT_VERDICT = re.compile(
    r"^[ \t]*--- (?:PASS|FAIL|SKIP): (Fuzz[A-Z][A-Za-z0-9_]*)/"
    r"([0-9a-fA-F]{40})(?: .*)?"
)


class _GoLogCompactor:
    """Select bounded Go test markers and traceback frames."""

    def __init__(self) -> None:
        """Initialize line selections and traceback state."""
        self.selected: dict[int, bytes] = {}
        self.used = {
            "head": 0,
            "tail": 0,
            "crash": 0,
            "callback": 0,
            "diagnostic": 0,
            "progress": 0,
            "run": 0,
            "verdict": 0,
        }
        self.limits = {
            "head": _GO_LOG_HEAD_LIMIT,
            "tail": _GO_LOG_TAIL_LIMIT,
            "crash": _GO_CRASH_STACK_LIMIT,
            "callback": _GO_CALLBACK_LIMIT,
            "diagnostic": _GO_DIAGNOSTIC_LIMIT,
            "progress": _LOG_LINE_LIMIT,
            "run": _GO_DIAGNOSTIC_LIMIT,
            "verdict": _GO_DIAGNOSTIC_LIMIT,
        }
        self.tail: deque[tuple[int, bytes]] = deque()
        self.input_runs: dict[tuple[str, str], tuple[int, bytes]] = {}
        self.input_runs_size = 0
        self.tail_size = 0
        self.head_size = 0
        self.go_log = False
        self.last_progress: tuple[int, bytes] | None = None
        self.active_input: tuple[str, str] | None = None
        self.input_diagnostics: dict[
            tuple[str, str], dict[tuple[str, int], tuple[int, bytes]]
        ] = {}
        self.input_diagnostics_size = 0
        self.panic_seen = False
        self.crash_started = False
        self.crash_active = False
        self.block_header: tuple[int, bytes] | None = None
        self.previous: deque[tuple[int, bytes]] = deque(maxlen=8)
        self.callback_remaining = 0

    def retain(self, category: str, index: int, line: bytes) -> None:
        """Add one line while respecting its category's byte limit."""
        line = line[:_LOG_LINE_LIMIT]
        if not line.endswith(b"\n"):
            line += b"\n"
        if self.used[category] + len(line) > self.limits[category]:
            return
        self.used[category] += len(line)
        self.selected.setdefault(index, line)

    def observe_basics(self, index: int, line: bytes, text: str) -> None:
        """Keep the log boundaries, run marker, and diagnostic lines."""
        line_text = text.rstrip("\r\n")
        if self.head_size < _GO_LOG_HEAD_LIMIT:
            self.retain("head", index, line)
            self.head_size += len(line)
        self.tail.append((index, line))
        self.tail_size += len(line)
        while self.tail_size > _GO_LOG_TAIL_LIMIT and self.tail:
            _, removed = self.tail.popleft()
            self.tail_size -= len(removed)
        if text.startswith("=== RUN   Fuzz"):
            self.go_log = True
            self.retain("run", index, line)
        if GO_EXECUTED.search(text) is not None:
            self.go_log = True
            self.last_progress = (index, line)
        self.observe_input_verdict(index, line, line_text)
        if text.startswith(("panic: ", "fatal error: ")):
            self.panic_seen = True
            self.retain("diagnostic", index, line)
        if text.startswith(
            (
                "fatal error: runtime: out of memory",
                "runtime: out of memory",
                "fatal error: out of memory",
            )
        ):
            self.retain("diagnostic", index, line)
        if line_text.lstrip(" \t").startswith(
            "Failing input written to testdata/fuzz/"
        ):
            self.go_log = True
            self.retain("diagnostic", index, line)

    def observe_input_verdict(self, index: int, line: bytes, text: str) -> None:
        """Retain matching named Go input markers in their original order."""
        input_run = _GO_INPUT_RUN.fullmatch(text)
        if input_run is not None:
            self.remember_input_run(index, line, input_run)
        else:
            self.remember_input_diagnostic(index, line, text)
        verdict = _GO_INPUT_VERDICT.fullmatch(text)
        if verdict is not None:
            self.finish_input_verdict(index, line, verdict)

    def remember_input_run(self, index: int, line: bytes, match: re.Match[str]) -> None:
        """Remember a named input marker while within the verdict bound."""
        key = (match[1], match[2].lower())
        self.active_input = key
        if (
            key not in self.input_runs
            and self.input_runs_size + len(line) <= self.limits["verdict"]
        ):
            self.input_runs[key] = (index, line)
            self.input_runs_size += len(line)

    def remember_input_diagnostic(self, index: int, line: bytes, text: str) -> None:
        """Keep two distinct source locations for the active named input."""
        key = self.active_input
        diagnostic_match = GO_FAILURE_FRAME.match(text)
        if key is None or key not in self.input_runs or diagnostic_match is None:
            return
        location = go_failure_location(diagnostic_match)
        if location is None:
            return
        if len(line) > _GO_INPUT_DIAGNOSTIC_SHARE:
            prefix = text[: diagnostic_match.end()].encode("utf-8")
            line = prefix + b"\n"
        locations = self.input_diagnostics.setdefault(key, {})
        if (
            location in locations
            or len(locations) >= _GO_MAX_INPUT_DIAGNOSTICS
            or self.input_diagnostics_size + len(line) > _GO_DIAGNOSTIC_LIMIT
        ):
            return
        locations[location] = (index, line)
        self.input_diagnostics_size += len(line)

    def finish_input_verdict(
        self, index: int, line: bytes, match: re.Match[str]
    ) -> None:
        """Keep diagnostics only for a named FAIL verdict."""
        key = (match[1], match[2].lower())
        run = self.input_runs.pop(key, None)
        diagnostics = self.input_diagnostics.pop(key, {})
        self.input_diagnostics_size -= sum(
            len(diagnostic_line) for _, diagnostic_line in diagnostics.values()
        )
        if run is not None:
            self.input_runs_size -= len(run[1])
            if self.used["verdict"] + len(run[1]) + len(line) <= self.limits["verdict"]:
                self.retain("verdict", *run)
                self.retain("verdict", index, line)
                if match[0].lstrip(" \t").startswith("--- FAIL: "):
                    for diagnostic in diagnostics.values():
                        self.retain("diagnostic", *diagnostic)
        if self.active_input == key:
            self.active_input = None

    def observe_stack(self, index: int, line: bytes, text: str) -> None:
        """Keep the crash stack and callback frame context."""
        if text.startswith("goroutine "):
            self.start_stack(index, line)
        else:
            self.continue_stack(index, line, text)
            self.previous.append((index, line))

    def start_stack(self, index: int, line: bytes) -> None:
        """Begin a goroutine block and capture the first post-panic stack."""
        self.go_log = True
        self.crash_active = False
        self.block_header = (index, line)
        self.previous.clear()
        if self.panic_seen and not self.crash_started:
            self.crash_started = True
            self.crash_active = True
            self.retain("crash", index, line)
        self.previous.append((index, line))
        self.callback_remaining = 0

    def continue_stack(self, index: int, line: bytes, text: str) -> None:
        """Capture a bounded crash stack and relevant callback frames."""
        if self.crash_active:
            if text.startswith("created by "):
                self.crash_active = False
            else:
                self.retain("crash", index, line)
        if self.callback_remaining:
            self.retain("callback", index, line)
            self.callback_remaining -= 1
        if (
            "testing.(*F).Fuzz.func" in text
            or "testing.fRunner" in text
            or "testing.tRunner" in text
        ):
            self.capture_callback(index, line)

    def capture_callback(self, index: int, line: bytes) -> None:
        """Retain the dispatcher or testing runner with adjacent frames."""
        if self.block_header is not None:
            self.retain("callback", *self.block_header)
        for prior_index, prior_line in self.previous:
            self.retain("callback", prior_index, prior_line)
        self.retain("callback", index, line)
        self.callback_remaining = 2

    def finish(self) -> bytes | None:
        """Join selected lines in order, or return None for non-Go logs."""
        if not self.go_log:
            return None
        if self.last_progress is not None:
            self.retain("progress", *self.last_progress)
        for index, line in self.tail:
            self.retain("tail", index, line)
        output = bytearray()
        previous_index: int | None = None
        for index, line in sorted(self.selected.items()):
            if previous_index is not None and index > previous_index + 1:
                output.extend(b"... log truncated ...\n")
            if len(output) + len(line) > LOG_LIMIT:
                break
            output.extend(line)
            previous_index = index
        return bytes(output)


def _bounded_log_lines(path: Path) -> Iterator[tuple[int, bytes]]:
    """Yield numbered log lines without retaining overlong lines."""
    with path.open("rb") as handle:
        index = 0
        while raw := handle.readline(_LOG_LINE_LIMIT + 1):
            line = raw[:_LOG_LINE_LIMIT]
            if len(raw) > _LOG_LINE_LIMIT and not raw.endswith(b"\n"):
                while raw and not raw.endswith(b"\n"):
                    raw = handle.readline(_LOG_LINE_LIMIT + 1)
            if not line.endswith(b"\n"):
                if len(line) == _LOG_LINE_LIMIT:
                    line = line[:-1]
                line += b"\n"
            yield index, line
            index += 1


def compact_go_log(path: Path) -> bytes | None:
    """Keep bounded Go traceback evidence alongside the beginning and end."""
    compactor = _GoLogCompactor()
    for index, line in _bounded_log_lines(path):
        text = line.decode("utf-8", errors="replace")
        compactor.observe_basics(index, line, text)
        compactor.observe_stack(index, line, text)
    return compactor.finish()
