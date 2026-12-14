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

GO_FRAME = re.compile(
    r"^([^\s\t][^\t]*)\t([^\x00]+\.go):([0-9]{1,9})(?: \+0x[0-9a-fA-F]+)?$"
)
GO_FUNCTION_LINE = re.compile(r"^([^\s\t].*)$")
GO_LOCATION_LINE = re.compile(r"^\t([^\x00]+\.go):([0-9]{1,9})(?: \+0x[0-9a-fA-F]+)?$")

GO_FAILURE_FRAME = re.compile(r"^\s+([A-Za-z0-9_.-]+\.go):([0-9]{1,9}): ")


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
    return plain_name(name)


def go_frames(lines: list[str], start: int, function: str | None) -> list[Frame]:
    """Return frames from the first goroutine relevant to a target."""
    index = start + 1
    while index < len(lines):
        if not re.fullmatch(r"goroutine [0-9]+ \[[^]]+\]:", lines[index]):
            index += 1
            continue
        block: list[Frame] = []
        block_has_target = function is None
        index += 1
        while index < len(lines) and not lines[index].startswith("goroutine "):
            line = lines[index]
            if line.startswith("created by "):
                break
            match = GO_FRAME.fullmatch(line)
            if match:
                frame_function = match[1].strip()
                if function is not None and f".{function}.func" in frame_function:
                    block_has_target = True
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
                    if function is not None and f".{function}.func" in frame_function:
                        block_has_target = True
                    block.append(Frame(location[1], int(location[2]), frame_function))
                    index += 1
            index += 1
        if block_has_target and block:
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
    verdicts = [
        match
        for line in LINE_BREAK.split(text)
        if (
            match := re.fullmatch(
                rf"\s*--- (?:PASS|SKIP): {re.escape(function)}/"
                r"([0-9a-fA-F]{40})(?: .*)?",
                line,
            )
        )
    ]
    return len(verdicts) == 1 and verdicts[0][1].lower() == name.lower()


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


def _out_of_memory(lines: list[str]) -> bool:
    """Return whether Go reported a runtime memory exhaustion."""
    prefixes = ("fatal error: runtime: out of memory", "runtime: out of memory")
    return any(line.startswith(prefixes) for line in lines)


def _timeout(lines: list[str], function: str) -> Failure | None:
    """Classify Go's test timeout using the target goroutine's frames."""
    for index, line in enumerate(lines):
        if line.startswith("panic: test timed out after"):
            return Failure(TIMEOUT, frames=tuple(go_frames(lines, index, function)))
    return None


def _panic(lines: list[str], function: str, name: str | None) -> Failure | None:
    """Classify a Go panic only when a named input reached callback dispatch."""
    for index, line in enumerate(lines):
        if line.startswith(("panic: ", "fatal error: ")):
            frames = go_frames(lines, index, None)
            if not _input_started(lines, function, name) or not any(
                "testing.(*F).Fuzz.func1" in frame.function for frame in frames
            ):
                return Failure(HARNESS_ERROR)
            return Failure(
                GO_PANIC,
                go_exception(line),
                tuple(frames),
            )
    return None


def _test_failure(
    lines: list[str], target_file: str, function: str, name: str | None
) -> Failure | None:
    """Return a Go test failure only with its matching RUN line."""
    name_pattern = re.escape(name) if name is not None else r"[0-9a-fA-F]{40}"
    failures = [
        match
        for line in lines
        if (
            match := re.fullmatch(
                rf"\s*--- FAIL: {re.escape(function)}/({name_pattern})(?: .*)?",
                line,
            )
        )
    ]
    if len(failures) != 1:
        return None
    subtest = failures[0][1]
    try:
        start = lines.index(f"=== RUN   {function}/{subtest}")
    except ValueError:
        return Failure(HARNESS_ERROR)
    directory = posixpath.dirname(target_file)
    for line in lines[start + 1 :]:
        match = GO_FAILURE_FRAME.match(line)
        if match:
            relative = posixpath.join(directory, posixpath.basename(match[1]))
            return Failure(
                GO_FAILURE,
                frames=(Frame(relative, int(match[2]), function),),
            )
    return None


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
    out_of_memory = (
        Failure(OUT_OF_MEMORY)
        if _input_started(lines, function, name)
        else Failure(HARNESS_ERROR)
    )
    return (
        _timeout(lines, function)
        or (out_of_memory if _out_of_memory(lines) else None)
        or _panic(lines, function, name)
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
