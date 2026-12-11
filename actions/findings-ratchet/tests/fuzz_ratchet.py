# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz SARIF validation, extraction and Markdown/action rendering."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import findings_ratchet as ratchet
import sarif_log
from ratchet_types import Finding, Options

ROOT = "/home/runner/work/r/r"
OPTIONS = Options("generic", frozenset(sarif_log.LEVELS), frozenset())


def make_sarif(uri: str, message: str) -> bytes:
    """Build a minimal SARIF record for an independent seed."""
    location: dict[str, object] = {
        "physicalLocation": {"artifactLocation": {"uri": uri}}
    }
    result: dict[str, object] = {
        "ruleId": "fuzz/rule",
        "message": {"text": message},
        "locations": [location],
    }
    run: dict[str, object] = {
        "tool": {"driver": {"name": "fuzz", "rules": []}},
        "results": [result],
    }
    value: dict[str, object] = {"runs": [run]}
    return json.dumps(value).encode()


SEEDS = (
    make_sarif("src/a.py", r"a\|b"),
    make_sarif(f"{ROOT}/src/a.py", "inside root"),
    make_sarif("/etc/passwd", "outside root"),
    b"{not json",
    b"null",
)


def safe_path(value: str) -> bool:
    """Check that a counted path cannot escape its checkout."""
    return value == "" or (
        not value.startswith("/")
        and "\\" not in value
        and all(part != ".." for part in value.split("/"))
    )


def problem_holds(value: object) -> bool:
    """Check the SARIF validator's documented string result."""
    return type(value) is str


def findings_holds(value: object) -> bool:
    """Check every extracted finding path is checkout-relative."""
    return type(value) is list and all(
        type(item) is Finding and safe_path(item.path)
        for item in cast("list[object]", value)
    )


def normalised_path_holds(value: object) -> bool:
    """Check a returned normalised path is relative and contained."""
    return isinstance(value, str) and safe_path(value)


def md_cell_holds(value: object) -> bool:
    """Check Markdown output cannot break a table cell or line."""
    if not isinstance(value, str) or "\n" in value or "\r" in value:
        return False
    for index, char in enumerate(value):
        if char != "|":
            continue
        backslashes = 0
        cursor = index - 1
        while cursor >= 0 and value[cursor] == "\\":
            backslashes += 1
            cursor -= 1
        if backslashes % 2 == 0:
            return False
    return True


def annotation_holds(value: object) -> bool:
    """Check an annotation is a single workflow-command line."""
    return isinstance(value, str) and "\n" not in value and "\r" not in value


def instrument_functions(
    module: ModuleType,
    names: tuple[str, ...],
    instrument: Callable[[Callable[..., object]], Callable[..., object]],
) -> None:
    """Instrument production code so libFuzzer receives its coverage."""
    for name in names:
        function = cast("Callable[..., object]", getattr(module, name))
        setattr(module, name, instrument(function))


def check_sarif(value: object) -> None:
    """Check SARIF validation and extraction properties."""
    problem = sarif_log.sarif_problem(value)
    if not problem_holds(problem):
        msg = "sarif_problem did not return a string"
        raise AssertionError(msg)
    if not problem and isinstance(value, dict):
        record = cast("dict[str, object]", value)
        check_extraction(record)
        check_locations(record)


def check_extraction(record: dict[str, object]) -> None:
    """Check the result type and paths of counted findings."""
    try:
        findings = ratchet.extract(record, ROOT, OPTIONS)
    except sarif_log.SarifError:
        return
    if not findings_holds(findings):
        msg = "extract returned a finding outside the checkout"
        raise AssertionError(msg)


def check_locations(record: dict[str, object]) -> None:
    """Check every returned path from a SARIF artifact URI."""
    for run in cast("list[object]", record.get("runs", [])):
        if not isinstance(run, dict):
            continue
        run_record = cast("dict[str, object]", run)
        for result in cast("list[object]", run_record.get("results", [])):
            if not isinstance(result, dict):
                continue
            result_record = cast("dict[str, object]", result)
            uri, _line = sarif_log.result_location(result_record)
            check_normalised_path(uri)


def check_normalised_path(uri: str) -> None:
    """Check a URI's normalised result if the path is accepted."""
    try:
        path = ratchet.normalise_path(uri, ROOT)
    except sarif_log.SarifError:
        return
    if not normalised_path_holds(path):
        msg = "normalise_path returned an unsafe path"
        raise AssertionError(msg)


def check_rendering(raw: str) -> None:
    """Check Markdown and workflow output for one arbitrary string."""
    if not md_cell_holds(ratchet.md_cell(raw)):
        msg = "md_cell returned unsafe table content"
        raise AssertionError(msg)
    finding = Finding("fuzz/rule", raw, raw, 1, raw)
    if not annotation_holds(ratchet.annotation(finding, absolute=False)):
        msg = "annotation returned multiple lines"
        raise AssertionError(msg)


def exercise(data: bytes) -> None:
    """Run each parser and rendering contract for one arbitrary input."""
    raw = data.decode("utf-8", errors="surrogateescape")
    try:
        value: object = cast("object", json.loads(data))
    except (ValueError, RecursionError):
        value = None
    check_sarif(value)
    check_rendering(raw)
    check_normalised_path(raw)


def main() -> None:
    """Start Atheris with the inline seed corpus."""
    import atheris  # noqa: PLC0415  # pyright: ignore[reportMissingModuleSource]

    instrument = cast(
        "Callable[[Callable[..., object]], Callable[..., object]]",
        getattr(atheris, "instrument_func"),  # noqa: B009
    )
    instrument_functions(
        sarif_log,
        (
            "as_dict",
            "as_list",
            "as_str",
            "objects_problem",
            "level_problem",
            "location_problem",
            "rule_problem",
            "result_problem",
            "run_problem",
            "sarif_problem",
            "result_rule",
            "result_location",
        ),
        instrument,
    )
    instrument_functions(
        ratchet,
        (
            "wf_escape",
            "text_property",
            "md_cell",
            "normalise_path",
            "subject_for",
            "extract",
            "result_rule",
            "result_location",
            "annotation",
        ),
        instrument,
    )
    with tempfile.TemporaryDirectory(prefix="fuzz-ratchet-") as directory:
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
