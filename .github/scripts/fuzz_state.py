# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Budget, saved-state and handover helpers for the fuzz side of fuzz_publish.py."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING, cast

from fuzz_common import (
    EVIDENCE,
    EXECUTED,
    LOG_LIMIT,
    MAX_EVIDENCE_BYTES,
    MAX_FAILURES,
    MAX_INPUT_BYTES,
    MAX_STATE_BYTES,
    MAX_STATE_FILES,
    PENDING,
    STATE_MARKER,
    TOTAL_SECONDS,
    read_regular,
)
from fuzz_go import GO_EXECUTED
from fuzz_record import parse_identities

if TYPE_CHECKING:
    from collections.abc import Iterator

_LOG_LINE_LIMIT = 16 << 10
_GO_LOG_HEAD_LIMIT = 64 << 10
_GO_LOG_TAIL_LIMIT = 64 << 10
_GO_CRASH_STACK_LIMIT = 256 << 10
_GO_CALLBACK_LIMIT = 64 << 10
_GO_DIAGNOSTIC_LIMIT = 16 << 10
_GO_INPUT_RUN = re.compile(r"=== RUN   (Fuzz[A-Z][A-Za-z0-9_]*)/([0-9a-fA-F]{40})")
_GO_INPUT_VERDICT = re.compile(
    r"^[ \t]*--- (?:PASS|FAIL|SKIP): (Fuzz[A-Z][A-Za-z0-9_]*)/"
    r"([0-9a-fA-F]{40})(?: .*)?"
)


def fuzz_budget(count: int, seconds: int, total: int = TOTAL_SECONDS) -> int:
    """Return each harness's fuzzing seconds, sharing total when exceeded."""
    if count <= 0 or count * seconds <= total:
        return seconds
    return max(1, total // count)


def harness_key(path: str) -> str:
    """Return the state directory name for a harness path."""
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]


def sha1_hex(data: bytes) -> str:
    """Return the SHA-1 hex digest of data, as libFuzzer names inputs."""
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest of data, as the evidence binding names inputs."""
    return hashlib.sha256(data).hexdigest()


def tree_size(root: Path) -> tuple[int, int]:
    """Return the number and total size of regular files under root."""
    files = 0
    size = 0
    for directory, _, names in os.walk(root):
        for name in names:
            info = (Path(directory) / name).lstat()
            if stat.S_ISREG(info.st_mode):
                files += 1
                size += info.st_size
    return files, size


def remove(path: Path) -> None:
    """Remove a file, link or directory tree."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def prune(root: Path) -> None:
    """Remove everything under root that is not a directory or regular file."""
    for directory, dirnames, names in os.walk(root):
        for name in [*dirnames, *names]:
            path = Path(directory) / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode) or not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                path.unlink()


def prepare_state(
    state: Path, keys: set[str], restored_key: str, *, published: bool = False
) -> bool:
    """Bound the restored state in place; return whether it was restored.

    State over the file or byte bound, or without the marker a saved
    state carries, is discarded and counts as nothing restored. The
    state of a harness no longer found is dropped, and saved inputs
    over the caps with it; the publish job's evidence check keeps the
    alerts those inputs held from closing without a replay.

    Inputs whose replay passed are dropped when the run that saved the
    state published it, which closed their alerts; otherwise they go
    back to be replayed, and name their alerts fixed, again.
    """
    if state.is_symlink() or (state.exists() and not state.is_dir()):
        state.unlink()
    state.mkdir(parents=True, exist_ok=True)
    prune(state)
    files, size = tree_size(state)
    marker = state / STATE_MARKER
    restored = bool(restored_key) and marker.is_file()
    if files > MAX_STATE_FILES or size > MAX_STATE_BYTES or not restored:
        for child in state.iterdir():
            remove(child)
        return False
    for child in state.iterdir():
        if child.name != STATE_MARKER and child.name not in keys:
            remove(child)
        elif child.is_dir():
            for part in child.iterdir():
                if part.name not in {"corpus", "failures", PENDING, EVIDENCE}:
                    remove(part)
            failures = child / "failures"
            settle(child / PENDING, failures, published=published)
            if failures.is_dir():
                _ = cap_failures(failures)
    return True


def settle(pending: Path, failures: Path, *, published: bool) -> None:
    """Drop the passing inputs a publication closed, or replay them again."""
    if not pending.is_dir():
        return
    if not published:
        failures.mkdir(exist_ok=True)
        for path in pending.iterdir():
            if path.is_file() and not (failures / path.name).exists():
                _ = path.replace(failures / path.name)
    shutil.rmtree(pending)


def saved_inputs(directory: Path) -> int:
    """Return how many saved inputs a harness holds, passing ones included."""
    return sum(
        1
        for name in ("failures", PENDING)
        if (directory / name).is_dir()
        for _ in (directory / name).iterdir()
    )


def cap_failures(failures: Path, *, go: bool = False) -> int:
    """Keep bounded saved inputs, and only valid Go corpus files when requested.

    Return how many inputs were removed.
    """
    kept: list[Path] = []
    removed = 0
    for path in sorted(failures.iterdir()):
        if (
            not path.is_file()
            or path.is_symlink()
            or path.stat().st_size > MAX_INPUT_BYTES
        ) or (go and not _go_corpus(path)):
            remove(path)
            removed += 1
        else:
            kept.append(path)
    for path in kept[MAX_FAILURES:]:
        path.unlink()
        removed += 1
    return removed


def _go_corpus(path: Path) -> bool:
    """Return whether a saved input has Go's corpus header."""
    try:
        with path.open("rb") as handle:
            return handle.readline().rstrip(b"\r\n") == b"go test fuzz v1"
    except OSError:
        return False


def load_evidence(directory: Path) -> dict[str, list[list[str]]]:
    """Return each way each saved input of a harness has failed.

    An entry maps an input's file name to its identities, oldest first:
    the rule, exception type, file, function and line of a failure it
    was published under. Anything malformed reads as no evidence, which
    only keeps an alert open.
    """
    try:
        raw = read_regular(directory / EVIDENCE, MAX_EVIDENCE_BYTES)
        value = cast("object", json.loads(raw))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(value, dict):
        return {}
    evidence: dict[str, list[list[str]]] = {}
    for name, item in cast("dict[str, object]", value).items():
        identities = parse_identities(item)
        if identities is not None:
            evidence[name] = identities
    return evidence


def save_evidence(directory: Path, evidence: dict[str, list[list[str]]]) -> None:
    """Write the evidence of the saved inputs a harness still holds."""
    kept = {
        name: evidence[name]
        for name in sorted(evidence)
        if any((directory / part / name).is_file() for part in ("failures", PENDING))
    }
    _ = (directory / EVIDENCE).write_text(json.dumps(kept), encoding="utf-8")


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
        self.panic_seen = False
        self.crash_started = False
        self.crash_active = False
        self.block_header: tuple[int, bytes] | None = None
        self.previous: deque[tuple[int, bytes]] = deque(maxlen=2)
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
            key = (input_run[1], input_run[2].lower())
            if (
                key not in self.input_runs
                and self.input_runs_size + len(line) <= self.limits["verdict"]
            ):
                self.input_runs[key] = (index, line)
                self.input_runs_size += len(line)
        verdict = _GO_INPUT_VERDICT.fullmatch(text)
        if verdict is not None:
            run = self.input_runs.pop((verdict[1], verdict[2].lower()), None)
            if run is not None:
                self.input_runs_size -= len(run[1])
                if (
                    self.used["verdict"] + len(run[1]) + len(line)
                    <= (self.limits["verdict"])
                ):
                    self.retain("verdict", *run)
                    self.retain("verdict", index, line)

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
                line += b"\n"
            yield index, line
            index += 1


def _compact_go_log(path: Path) -> bytes | None:
    """Keep bounded Go traceback evidence alongside the beginning and end."""
    compactor = _GoLogCompactor()
    for index, line in _bounded_log_lines(path):
        compactor.observe_basics(index, line, line.decode("utf-8", errors="replace"))
        compactor.observe_stack(index, line, line.decode("utf-8", errors="replace"))
    return compactor.finish()


def truncate_log(path: Path, engine: str) -> None:
    """Keep bounded Go traceback evidence or the Python log's tail."""
    if path.stat().st_size > LOG_LIMIT:
        data = _compact_go_log(path) if engine == "go" else None
        if data is None:
            data = read_regular(path, LOG_LIMIT, tail=True)
        _ = path.write_bytes(data)


def executed_units(text: str, engine: str) -> int:
    """Return the last input count reported by the selected fuzz engine."""
    found = EXECUTED.findall(text)
    if engine == "go":
        go_found = GO_EXECUTED.findall(text)
        return int(cast("str", go_found[-1])) if go_found else 0
    return int(cast("str", found[-1])) if found else 0
