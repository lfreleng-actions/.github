# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz fuzz_record.load_record's handover validation contract."""

from __future__ import annotations

import json
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import fuzz_common as fc
import fuzz_record as fr

COMMIT = "c" * 40
HARNESS = "fuzz/fuzz_parse.py"
ROOT = "/home/runner/work/r/r"
FUZZ_PROCESS: dict[str, object] = {
    "phase": "fuzz",
    "log": "logs/fuzz.log",
    "exit_code": 0,
    "timed_out": False,
    "input": None,
}
FIXED_PROCESS: dict[str, object] = {
    "phase": "replay",
    "log": "logs/replay.log",
    "exit_code": 0,
    "timed_out": False,
    "input": "inputs/saved",
    "fixed": [["fuzz/uncaught-exception", "ValueError", "pkg/a.py", "parse", "7"]],
}
HELD_PROCESS: dict[str, object] = {
    "phase": "replay",
    "log": "logs/replay.log",
    "exit_code": 1,
    "timed_out": False,
    "input": "inputs/saved",
    "held": [["fuzz/timeout", "", "pkg/a.py", "parse", "9"]],
}


def record_bytes(processes: list[dict[str, object]]) -> bytes:
    """Build a handover record independent of the loader."""
    value = {
        "schema": 1,
        "commit": COMMIT,
        "root": ROOT,
        "restored": True,
        "harnesses": [
            {
                "path": HARNESS,
                "executed": 1,
                "processes": processes,
            }
        ],
    }
    return json.dumps(value, separators=(",", ":")).encode()


SYMLINK_PROCESS = {**FUZZ_PROCESS, "log": "logs/link.log"}
TRAVERSAL_PROCESS = {**FUZZ_PROCESS, "log": "../outside.log"}
SEEDS = (
    record_bytes([FUZZ_PROCESS]),
    record_bytes([FUZZ_PROCESS, FIXED_PROCESS]),
    record_bytes([FUZZ_PROCESS, HELD_PROCESS]),
    record_bytes([SYMLINK_PROCESS]),
    record_bytes([TRAVERSAL_PROCESS]),
    b"{not json",
)

LINE_NUMBER = re.compile(r"[1-9][0-9]{0,8}")


def regular_inside(path: Path, handover: Path) -> bool:
    """Check a returned file without following a symlink."""
    if not isinstance(path, Path):
        return False
    try:
        relative = path.relative_to(handover)
        if not relative.parts:
            return False
        current = handover
        for index, part in enumerate(relative.parts):
            current /= part
            mode = current.lstat().st_mode
            if stat.S_ISLNK(mode):
                return False
            last = index == len(relative.parts) - 1
            if not (stat.S_ISREG(mode) if last else stat.S_ISDIR(mode)):
                return False
        path.resolve(strict=True).relative_to(handover.resolve(strict=True))
    except (OSError, ValueError):
        return False
    return True


def record_holds(value: object, handover: Path) -> bool:
    """Check the promised record and filesystem properties."""
    if type(value) is not fr.Record:
        return False
    record = value
    if (
        not isinstance(record.root, str)
        or not record.root.startswith("/")
        or "\x00" in record.root
        or not isinstance(record.restored, bool)
        or not isinstance(record.harnesses, tuple)
    ):
        return False
    return all(harness_holds(item, handover) for item in record.harnesses)


def identities_hold(value: object) -> bool:
    """Check optional evidence identities without production validators."""
    if value is None:
        return True
    if not isinstance(value, tuple):
        return False
    return all(
        isinstance(identity, tuple)
        and len(identity) == 5
        and all(isinstance(field, str) for field in identity)
        and LINE_NUMBER.fullmatch(identity[-1]) is not None
        for identity in value
    )


def process_holds(value: object, handover: Path) -> bool:
    """Check paths and evidence fields of one returned process."""
    if type(value) is not fr.RecordedProcess:
        return False
    return (
        regular_inside(value.log, handover)
        and (value.input is None or regular_inside(value.input, handover))
        and identities_hold(value.fixed)
        and identities_hold(value.held)
    )


def harness_holds(value: object, handover: Path) -> bool:
    """Check one returned harness record."""
    if type(value) is not fr.RecordedHarness:
        return False
    return (
        isinstance(value.path, str)
        and type(value.executed) is int
        and value.executed >= 0
        and isinstance(value.processes, tuple)
        and all(process_holds(item, handover) for item in value.processes)
    )


def instrument_functions(
    module: ModuleType,
    names: tuple[str, ...],
    instrument: Callable[[Callable[..., object]], Callable[..., object]],
) -> None:
    """Instrument the record parser and its file-validation helpers."""
    for name in names:
        function = cast("Callable[..., object]", getattr(module, name))
        setattr(module, name, instrument(function))


def exercise(data: bytes) -> None:
    """Validate a record placed among regular files and a symlink."""
    with tempfile.TemporaryDirectory(prefix="fuzz-handover-") as directory:
        handover = Path(directory)
        logs = handover / "logs"
        logs.mkdir()
        _ = (logs / "fuzz.log").write_text("fuzz log\n", encoding="utf-8")
        _ = (logs / "replay.log").write_text("replay log\n", encoding="utf-8")
        _ = (logs / "extra.log").write_text("extra log\n", encoding="utf-8")
        (logs / "link.log").symlink_to(logs / "fuzz.log")
        inputs = handover / "inputs"
        inputs.mkdir()
        _ = (inputs / "saved").write_bytes(b"saved input")
        _ = (handover / "record.json").write_bytes(data)
        try:
            result = fr.load_record(handover, COMMIT, [HARNESS])
        except fc.RefusalError:
            return
        if not record_holds(result, handover):
            msg = "load_record returned a record outside its contract"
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
        (
            "clean_relative",
            "inside",
            "read_regular",
            "parse_identities",
        ),
        instrument,
    )
    instrument_functions(
        fr,
        (
            "as_dict",
            "as_list",
            "as_count",
            "handover_file",
            "load_identities",
            "load_process",
            "load_record",
        ),
        instrument,
    )
    with tempfile.TemporaryDirectory(prefix="fuzz-record-seeds-") as directory:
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
