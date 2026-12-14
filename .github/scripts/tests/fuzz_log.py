# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz fuzz_common.classify and fuzz_common.locate contract properties."""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import fuzz_common as fc
import fuzz_go as fg

ROOT = "/home/runner/work/r/r"
HARNESS = ".github/scripts/tests/fuzz_log.py"
ALLOWED_RULES = frozenset(
    {
        "fuzz/uncaught-exception",
        "fuzz/timeout",
        "fuzz/out-of-memory",
        "fuzz/harness-error",
        "fuzz/panic",
        "fuzz/failure",
    }
)
BRACKETED_NAMES = frozenset(
    {
        "<unknown>",
        "<module>",
        "<lambda>",
        "<listcomp>",
        "<dictcomp>",
        "<setcomp>",
        "<genexpr>",
    }
)
PLAIN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")

SEEDS = (
    (
        b"\x01\x00=== Uncaught Python exception: ===\nValueError: x\n"
        b"Traceback (most recent call last):\n"
        b'  File "/home/runner/work/r/r/pkg/parser.py", line 7, in parse\n'
    ),
    b"\x01\x01=== Timeout: 11s elapsed, timeout=10s ===\n",
    b"\x00\x00",
    b"\x01\x00ERROR: libFuzzer: out-of-memory\n",
    b"\x00\x00fuzz: elapsed: 1s, execs: 1 (1/sec)\n",
    b"\x00\x00--- PASS: FuzzOracle/0123456789abcdef0123456789abcdef01234567 (0s)\n",
    b"\x01\x00panic: runtime error: index out of range\n",
    b"\x01\x00failure while testing seed corpus entry: seed\n",
    (
        b"\x01\x00=== RUN   FuzzOracle/0123456789abcdef0123456789abcdef01234567\n"
        b"    fuzz_test.go:7: failed\n"
        b"--- FAIL: FuzzOracle/0123456789abcdef0123456789abcdef01234567 (0s)\n"
    ),
    (
        b"\x01\x00=== RUN   FuzzOther/0123456789abcdef0123456789abcdef01234567\n"
        b"    fuzz_test.go:7: failed\n"
        b"--- FAIL: FuzzOther/0123456789abcdef0123456789abcdef01234567 (0s)\n"
    ),
)
GO_TARGET = "pkg/fuzz_test.go:FuzzOracle"
GO_INSTRUMENTED_FUNCTIONS = (
    "classify_go",
    "go_exception",
    "go_frame_blocks",
    "go_function",
    "go_target",
)


def clean_relative_holds(path: str) -> bool:
    """Check relative-path safety without the production path helper."""
    return (
        bool(path)
        and "\x00" not in path
        and "\\" not in path
        and not path.startswith("/")
        and all(part not in {"", ".", ".."} for part in path.split("/"))
    )


def plain_name_holds(name: str) -> bool:
    """Check an output name against the documented ASCII-name grammar."""
    return name in BRACKETED_NAMES or (
        len(name) <= 200 and PLAIN_NAME.fullmatch(name) is not None
    )


def classification_holds(
    exit_code: int | None, result: object, *, timed_out: bool
) -> bool:
    """Check the documented classifier result shape independently."""
    if timed_out or exit_code is None:
        return type(result) is fc.Failure and result.rule == "fuzz/harness-error"
    if exit_code == 0:
        return result is None
    if type(result) is not fc.Failure or result.rule not in ALLOWED_RULES:
        return False
    if result.rule == "fuzz/uncaught-exception":
        if not isinstance(result.exception, str):
            return False
        if not plain_name_holds(result.exception):
            return False
    return isinstance(result.frames, tuple) and all(
        type(frame) is fc.Frame
        and isinstance(frame.path, str)
        and type(frame.line) is int
        and isinstance(frame.function, str)
        for frame in result.frames
    )


def location_holds(value: object) -> bool:
    """Check that a location is safe to report."""
    if not isinstance(value, tuple) or len(value) != 3:
        return False
    path, line, function = value
    return (
        isinstance(path, str)
        and clean_relative_holds(path)
        and type(line) is int
        and line >= 1
        and isinstance(function, str)
        and plain_name_holds(function)
    )


def accepts(path: str, line: int) -> bool:
    """Accept repository paths with a source line."""
    return clean_relative_holds(path) and line >= 1


def instrument_functions(
    module: ModuleType,
    names: tuple[str, ...],
    instrument: Callable[[Callable[..., object]], Callable[..., object]],
) -> None:
    """Instrument production functions so libFuzzer receives their coverage."""
    for name in names:
        function = cast("Callable[..., object]", getattr(module, name))
        setattr(module, name, instrument(function))


def exercise(data: bytes) -> None:
    """Run both parser contracts for one arbitrary input."""
    exit_code = data[0] if data else None
    timed_out = bool(data[1] & 1) if len(data) > 1 else False
    text = data[2:].decode("utf-8", errors="surrogateescape")
    failure = fc.classify(text, exit_code, timed_out=timed_out)
    if not classification_holds(exit_code, failure, timed_out=timed_out):
        msg = "classify returned a value outside its documented contract"
        raise AssertionError(msg)
    if failure is not None:
        location = fc.locate(failure, ROOT, HARNESS, accepts)
        if not location_holds(location):
            msg = "locate returned an unsafe source location"
            raise AssertionError(msg)
    go_failure = fg.classify_go(
        text,
        exit_code,
        timed_out=timed_out,
        target=GO_TARGET,
        name=None,
    )
    if go_failure is not None:
        if type(go_failure) is not fc.Failure or go_failure.rule not in ALLOWED_RULES:
            msg = "classify_go returned a value outside its documented contract"
            raise AssertionError(msg)
        if go_failure.rule == fc.GO_PANIC and not plain_name_holds(
            go_failure.exception
        ):
            msg = "classify_go returned an unsafe exception name"
            raise AssertionError(msg)
        if not isinstance(go_failure.frames, tuple) or not all(
            type(frame) is fc.Frame
            and isinstance(frame.path, str)
            and type(frame.line) is int
            and isinstance(frame.function, str)
            for frame in go_failure.frames
        ):
            msg = "classify_go returned malformed stack frames"
            raise AssertionError(msg)
        go_location = fc.locate(go_failure, ROOT, "pkg/fuzz_test.go", accepts)
        if not location_holds(go_location):
            msg = "locate returned an unsafe Go source location"
            raise AssertionError(msg)


def main() -> None:
    """Start Atheris with the inline seed corpus."""
    import atheris  # noqa: PLC0415  # pyright: ignore[reportMissingModuleSource]

    instrument = cast(
        "Callable[[Callable[..., object]], Callable[..., object]]",
        getattr(atheris, "instrument_func"),  # noqa: B009
    )
    instrument_functions(
        fc,
        ("classify", "frames_after", "plain_name", "locate", "clean_relative"),
        instrument,
    )
    instrument_functions(
        fg,
        GO_INSTRUMENTED_FUNCTIONS,
        instrument,
    )
    with tempfile.TemporaryDirectory(prefix="fuzz-log-") as directory:
        corpus = Path(directory)
        for index, seed in enumerate(SEEDS):
            _ = (corpus / f"seed-{index}").write_bytes(seed)
        args = list(sys.argv)
        if not any(Path(arg).is_file() for arg in args[1:]):
            args.append(directory)
        _ = atheris.Setup(args, exercise)
        _ = atheris.Fuzz()


if __name__ == "__main__":
    main()
