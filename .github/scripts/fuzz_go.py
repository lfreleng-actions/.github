# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Go target validation and test-log classification."""

from __future__ import annotations

import posixpath
import re

from fuzz_types import (
    GO_FAILURE,
    GO_PANIC,
    HARNESS_ERROR,
    LINE_BREAK,
    OUT_OF_MEMORY,
    PLACEHOLDER,
    SEGMENT,
    TIMEOUT,
    Failure,
    Frame,
    plain_name,
)

GO_EXECUTED = re.compile(
    r"^fuzz: elapsed: [^,\r\n]*, execs: ([0-9]{1,18})(?:\s|$)",
    re.MULTILINE,
)

GO_FUNCTION = re.compile(r"Fuzz[A-Z][A-Za-z0-9_]*")
GO_FULLPATH_MINIMUM = (1, 21)


def go_supports_fullpath(version: str) -> bool:
    """Return whether a Go version supports full test paths."""
    match = re.search(r"go([0-9]+)\.([0-9]+)", version)
    return match is not None and (int(match[1]), int(match[2])) >= GO_FULLPATH_MINIMUM


GO_FRAME_SUFFIX = (
    r"(?: \+0x[0-9a-fA-F]+)?"
    r"(?: fp=0x[0-9a-fA-F]+ sp=0x[0-9a-fA-F]+ pc=0x[0-9a-fA-F]+)?"
)
GO_GOROUTINE = re.compile(
    r"goroutine [0-9]+"
    r"(?: (?:gp=0x[0-9a-fA-F]+|m=(?:[0-9]+|nil)|mp=0x[0-9a-fA-F]+))*"
    r" \[[^]]+\]:"
)
GO_FRAME = re.compile(
    rf"^([^\s\t][^\t]*)\t([^\x00]+\.go):([0-9]{{1,9}}){GO_FRAME_SUFFIX}$"
)
GO_FUNCTION_LINE = re.compile(r"^([^\s\t].*)$")
GO_LOCATION_LINE = re.compile(rf"^\t([^\x00]+\.go):([0-9]{{1,9}}){GO_FRAME_SUFFIX}$")

GO_FAILURE_FRAME = re.compile(r"^\s+([A-Za-z0-9_./-]+\.go):([0-9]{1,9}): ")


def go_failure_location(match: re.Match[str]) -> tuple[str, int] | None:
    """Normalize an unambiguous source path from a Go test diagnostic."""
    path = match[1]
    if "/" not in path:
        return None
    return posixpath.normpath(path), int(match[2])


def go_target(text: str) -> tuple[str, str] | None:
    """Return a valid Go fuzz target's file and function."""
    file, separator, function = text.rpartition(":")
    if (
        not separator
        or not file.endswith("_test.go")
        or not GO_FUNCTION.fullmatch(function)
    ):
        return None
    parts = file.split("/")
    if any(
        part in {".", "..", "testdata", "vendor"}
        or part.startswith((".", "_"))
        or not SEGMENT.fullmatch(part)
        for part in parts
    ):
        return None
    return file, function


def go_function(text: str) -> str:
    """Return a safe short Go function name from a runtime frame."""
    name = re.sub(r"\([^()]*\)$", "", text.strip())
    normalized: list[str] = []
    depth = 0
    for character in name:
        if character == "[":
            depth += 1
        elif character == "]" and depth:
            depth -= 1
        elif depth == 0:
            normalized.append(character)
    name = "".join(normalized)
    name = name.rsplit("/", 1)[-1]
    name = re.sub(r"\(\*([A-Za-z_][A-Za-z0-9_]*)\)\.", r"\1.", name)
    safe_name = plain_name(name)
    if safe_name != PLACEHOLDER:
        return safe_name
    package, separator, symbol = name.partition(".")
    if separator and not package.isidentifier():
        return plain_name(symbol)
    return PLACEHOLDER


def go_frame_blocks(lines: list[str], start: int) -> list[list[Frame]]:
    """Return each parsed goroutine stack after a Go diagnostic."""
    index = start + 1
    blocks: list[list[Frame]] = []
    while index < len(lines):
        if not GO_GOROUTINE.fullmatch(lines[index]):
            index += 1
            continue
        block: list[Frame] = []
        index += 1
        while index < len(lines) and not lines[index].startswith("goroutine "):
            line = lines[index]
            if line.startswith("created by "):
                break
            match = GO_FRAME.fullmatch(line)
            if match:
                frame_function = match[1].strip()
                block.append(Frame(match[2], int(match[3]), frame_function))
            else:
                function_match = GO_FUNCTION_LINE.fullmatch(line)
                location = (
                    GO_LOCATION_LINE.fullmatch(lines[index + 1])
                    if function_match and index + 1 < len(lines)
                    else None
                )
                if function_match is not None and location is not None:
                    frame_function = function_match[1]
                    block.append(Frame(location[1], int(location[2]), frame_function))
                    index += 1
            index += 1
        if block:
            blocks.append(block)
    return blocks


def relevant_go_frames(blocks: list[list[Frame]], function: str | None) -> list[Frame]:
    """Return the first goroutine stack relevant to a target."""
    if function is None:
        return blocks[0] if blocks else []
    dispatcher = "testing.(*F).Fuzz.func"
    dispatchers = [
        block
        for block in blocks
        if any(dispatcher in frame.function for frame in block)
    ]
    for block in dispatchers:
        if any("testing.tRunner" in frame.function for frame in block):
            return block
    if dispatchers:
        return dispatchers[0]
    callback = f".{function}.func"
    target = f".{function}("
    for block in blocks:
        if any(callback in frame.function for frame in block):
            return block
    for block in blocks:
        if any(target in frame.function for frame in block):
            return block
    return []


def go_exception(line: str) -> str:
    """Map a Go panic line to a fixed, non-message-derived exception name."""
    text = line.lower()
    categories = (
        ("slice bounds out of range", "SliceBoundsOutOfRange"),
        ("index out of range", "IndexOutOfRange"),
        ("nil pointer dereference", "NilPointerDereference"),
        ("invalid memory address", "NilPointerDereference"),
        ("divide by zero", "DivideByZero"),
        ("stack exceeds", "StackOverflow"),
        ("stack overflow", "StackOverflow"),
        ("concurrent map", "ConcurrentMapAccess"),
    )
    for marker, exception in categories:
        if marker in text:
            return exception
    if line.startswith("fatal error:"):
        return "FatalError"
    return "RuntimeError" if "runtime error:" in text else "panic"


def _success(text: str, function: str, name: str | None) -> bool:
    """Return whether Go showed fuzz progress or the named input's verdict."""
    if name is None:
        return GO_EXECUTED.search(text) is not None
    lines = LINE_BREAK.split(text)
    run_line = f"=== RUN   {function}/{name}"
    runs = [index for index, line in enumerate(lines) if line == run_line]
    verdicts = [
        (index, match)
        for index, line in enumerate(lines)
        if (
            match := re.fullmatch(
                rf"\s*--- (?:PASS|SKIP): {re.escape(function)}/"
                r"([0-9a-fA-F]{40})(?: .*)?",
                line,
            )
        )
    ]
    return (
        len(runs) == 1
        and len(verdicts) == 1
        and runs[0] < verdicts[0][0]
        and verdicts[0][1][1].lower() == name.lower()
    )


def _failing_input(lines: list[str], function: str) -> bool:
    """Return whether Go wrote a fuzz input that needs individual confirmation."""
    return any(
        re.match(
            rf"^[ \t]*Failing input written to "
            rf"testdata/fuzz/{re.escape(function)}/[0-9a-fA-F]+$",
            line,
        )
        for line in lines
    )


def _input_started(lines: list[str], function: str, name: str | None) -> bool:
    """Return whether the requested single-input test began."""
    return name is not None and f"=== RUN   {function}/{name}" in lines


def _input_pending(
    lines: list[str], function: str, name: str | None, diagnostic: int
) -> bool:
    """Return whether a diagnostic happened before the input's verdict."""
    if name is None:
        return False
    run_line = f"=== RUN   {function}/{name}"
    starts = [
        index for index, line in enumerate(lines[:diagnostic]) if line == run_line
    ]
    if len(starts) != 1:
        return False
    verdict = re.compile(
        rf"\s*--- (?:PASS|FAIL|SKIP): {re.escape(function)}/"
        rf"{re.escape(name)}(?: .*)?"
    )
    return not any(
        verdict.fullmatch(line) for line in lines[starts[0] + 1 : diagnostic]
    )


def _out_of_memory(lines: list[str]) -> int | None:
    """Return the line of Go's first runtime memory exhaustion, if any."""
    prefixes = (
        "fatal error: runtime: out of memory",
        "runtime: out of memory",
        "fatal error: out of memory",
    )
    return next(
        (index for index, line in enumerate(lines) if line.startswith(prefixes)),
        None,
    )


def _timeout(lines: list[str], function: str, name: str | None) -> Failure | None:
    """Classify the terminal timeout only while replaying or setting up this target."""
    index = next(
        (
            index
            for index in range(len(lines) - 1, -1, -1)
            if lines[index].startswith("panic: test timed out after")
        ),
        None,
    )
    if index is None:
        return None

    blocks = go_frame_blocks(lines, index)
    replay_active = _input_pending(lines, function, name, index)
    target_run = f"=== RUN   {function}/"
    setup_active = not any(
        line.startswith(target_run) for line in lines[:index]
    ) and any(
        re.search(rf"\.{re.escape(function)}\(", frame.function) is not None
        for block in blocks
        for frame in block
    )
    if not replay_active and not setup_active:
        return Failure(HARNESS_ERROR)
    return Failure(
        TIMEOUT,
        frames=tuple(relevant_go_frames(blocks, function)),
    )


def _panic(lines: list[str], function: str, name: str | None) -> Failure | None:
    """Classify a Go panic only when a named input reached callback dispatch."""
    for index, line in enumerate(lines):
        if line.startswith(("panic: ", "fatal error: ")):
            blocks = go_frame_blocks(lines, index)
            if not _input_started(lines, function, name) or not any(
                "testing.(*F).Fuzz.func" in frame.function
                for block in blocks
                for frame in block
            ):
                return Failure(HARNESS_ERROR)
            return Failure(
                GO_PANIC,
                go_exception(line),
                tuple(blocks[0]) if blocks else (),
            )
    return None


def _test_failure(
    lines: list[str], target_file: str, function: str, name: str | None
) -> Failure | None:
    """Return a Go test failure only with its matching RUN line."""
    name_pattern = re.escape(name) if name is not None else r"[0-9a-fA-F]{40}"
    failures = [
        (index, match)
        for index, line in enumerate(lines)
        if (
            match := re.fullmatch(
                rf"\s*--- FAIL: {re.escape(function)}/({name_pattern})(?: .*)?",
                line,
            )
        )
    ]
    if len(failures) != 1:
        return None
    end, failure = failures[0]
    subtest = failure[1]
    try:
        start = lines.index(f"=== RUN   {function}/{subtest}")
    except ValueError:
        return Failure(HARNESS_ERROR)
    if start >= end:
        return Failure(HARNESS_ERROR)
    locations: dict[tuple[str, int], Frame] = {}
    for line in lines[start + 1 : end]:
        match = GO_FAILURE_FRAME.match(line)
        if match:
            location = go_failure_location(match)
            if location is None:
                continue
            frame_path, frame_line = location
            locations.setdefault(location, Frame(frame_path, frame_line, function))
    frame = (
        next(iter(locations.values()))
        if len(locations) == 1
        else Frame(target_file, 1, function)
    )
    return Failure(GO_FAILURE, frames=(frame,))


def _failure(
    lines: list[str],
    target_file: str,
    function: str,
    name: str | None,
) -> Failure | None:
    """Classify a failed Go invocation after its basic run was validated."""
    if name is None and any(
        line.startswith("failure while testing seed corpus entry:") for line in lines
    ):
        return Failure(HARNESS_ERROR)
    if name is None and _failing_input(lines, function):
        return None
    timeout = _timeout(lines, function, name)
    if timeout is not None:
        return timeout
    out_of_memory = _out_of_memory(lines)
    if out_of_memory is not None:
        return Failure(
            OUT_OF_MEMORY
            if _input_pending(lines, function, name, out_of_memory)
            else HARNESS_ERROR
        )
    return (
        _panic(lines, function, name)
        or _test_failure(lines, target_file, function, name)
        or Failure(HARNESS_ERROR)
    )


def classify_go(
    text: str,
    exit_code: int | None,
    *,
    timed_out: bool,
    target: str,
    name: str | None,
) -> Failure | None:
    """Classify a Go fuzz or single-input run without trusting its log text."""
    if timed_out or exit_code is None:
        return Failure(HARNESS_ERROR)
    file_function = go_target(target)
    if file_function is None:
        return Failure(HARNESS_ERROR)
    target_file, function = file_function
    lines = LINE_BREAK.split(text)
    if exit_code == 0:
        return None if _success(text, function, name) else Failure(HARNESS_ERROR)
    return _failure(lines, target_file, function, name)
