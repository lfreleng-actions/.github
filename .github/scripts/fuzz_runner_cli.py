# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Parse fuzz runner arguments, execute harnesses and write the handover."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from fuzz_common import (
    COMMIT,
    EXIT_REFUSED,
    MAX_FAILURES,
    MAX_IDENTITIES,
    MAX_INPUT_BYTES,
    PLACEHOLDER,
    SCHEMA,
    STATE_MARKER,
    TOTAL_SECONDS,
    engine_of,
    go_target,
    inside,
)
from fuzz_evidence import hand_over_binding
from fuzz_harness import parse_harnesses
from fuzz_runner_types import GoToolchain, HarnessRun, RunnerTools
from fuzz_state import fuzz_budget, harness_key, prepare_state

if TYPE_CHECKING:
    import argparse

    from fuzz_runner import Fuzzer


@dataclass(frozen=True)
class RunnerConfig:
    """Validated inputs and paths for one fuzz-side run."""

    root: Path
    source: Path
    state: Path
    output: Path
    commit: str
    seconds: int
    harnesses: list[str]
    engines: set[str]
    python: Path | None
    go: GoToolchain | None
    restored: bool


@dataclass(frozen=True)
class RunDetails:
    """Results and runtime versions collected for the handover."""

    runs: list[HarnessRun]
    python: str
    atheris: str
    go: str


def _optional_path(args: argparse.Namespace, name: str) -> Path | None:
    """Resolve explicit command-line paths from the invocation directory."""
    value = cast("str | None", getattr(args, name))
    if not value:
        return None
    path = Path(value)
    return path.absolute() if path.is_absolute() or "/" in value else path


def _harness_in_checkout(root: Path, path: str) -> bool:
    """Return whether the harness file lies within its checkout."""
    target = go_target(path)
    return inside(root, target[0] if target else path) is not None


def _runner_config(args: argparse.Namespace) -> RunnerConfig | None:
    """Parse and validate the inputs needed to fuzz one checkout."""
    root = Path(cast("str", args.root)).resolve()
    source = Path(cast("str", args.source_root)).resolve()
    python = _optional_path(args, "python")
    go_executable = _optional_path(args, "go")
    modcache = _optional_path(args, "go_modcache")
    go_cache = _optional_path(args, "go_cache")
    if modcache is not None:
        modcache = modcache.resolve()
    if go_cache is not None:
        go_cache = go_cache.resolve()
    state = Path(cast("str", args.state))
    output = Path(cast("str", args.output))
    commit = cast("str", args.commit)
    seconds = cast("int", args.fuzz_seconds)
    go = (
        GoToolchain(go_executable, modcache, go_cache)
        if go_executable is not None and modcache is not None and go_cache is not None
        else None
    )
    try:
        harnesses = parse_harnesses(cast("str", args.harnesses))
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return None
    engines = {engine_of(path) for path in harnesses}
    if ("python" in engines and python is None) or ("go" in engines and go is None):
        print(
            "::error::each listed fuzz engine requires its executable and inputs",
            file=sys.stderr,
        )
        return None
    if (
        not COMMIT.fullmatch(commit)
        or not 1 <= seconds <= TOTAL_SECONDS
        or any(not _harness_in_checkout(root, path) for path in harnesses)
    ):
        print("::error::bad commit, fuzz seconds or harness paths", file=sys.stderr)
        return None
    if output.exists() and any(output.iterdir()):
        print(f"::error::handover directory {output} is not empty", file=sys.stderr)
        return None
    output.mkdir(parents=True, exist_ok=True)
    hand_over_binding(cast("str", args.binding), output)
    keys = {harness_key(path) for path in harnesses}
    restored = prepare_state(
        state,
        keys,
        cast("str", args.restored_key),
        published=cast("str", args.published) == "true",
    )
    return RunnerConfig(
        root,
        source,
        state,
        output,
        commit,
        seconds,
        harnesses,
        engines,
        python,
        go,
        restored,
    )


def _run_harnesses(
    config: RunnerConfig, fuzzer_type: type[Fuzzer]
) -> RunDetails | None:
    """Run each harness and collect the versions recorded in the handover."""
    share = fuzz_budget(len(config.harnesses), config.seconds)
    runs: list[HarnessRun] = []
    try:
        with tempfile.TemporaryDirectory(prefix="fuzz-scratch-") as scratch:
            fuzzer = fuzzer_type(
                config.root,
                RunnerTools(config.python, config.go),
                config.output,
                Path(scratch),
                config.source,
            )
            for path in config.harnesses:
                print(f"Fuzzing {path} for {share}s")
                runs.append(
                    fuzzer.harness(path, share, config.state / harness_key(path))
                )
            version = fuzzer.probe("import sys; print(sys.version.split()[0])")
            atheris = (
                fuzzer.probe(
                    "import importlib.metadata as m; print(m.version('atheris'))"
                )
                if "python" in config.engines
                else PLACEHOLDER
            )
            go_version = fuzzer.go_version() if "go" in config.engines else PLACEHOLDER
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"::error::fuzz runner could not complete: {exc}", file=sys.stderr)
        return None
    return RunDetails(runs, version, atheris, go_version)


def _has_unretained_failures(runs: list[HarnessRun]) -> bool:
    """Refuse the handover if a new failure cannot be replayed next run."""
    unretained = [run.path for run in runs if run.unretained]
    if not unretained:
        return False
    print(
        "::error::a failure's input could not be saved (at the cap of"
        f" {MAX_FAILURES} saved inputs, over {MAX_INPUT_BYTES} bytes,"
        " named as a saved input already is, or failing in more than"
        f" {MAX_IDENTITIES} ways) for"
        f" {', '.join(unretained)}; handing nothing over, since no later run"
        " could replay it",
        file=sys.stderr,
    )
    return True


def _write_handover(config: RunnerConfig, details: RunDetails) -> None:
    """Write the record and state marker consumed by the publish job."""
    record = {
        "schema": SCHEMA,
        "commit": config.commit,
        "root": str(config.root),
        "restored": config.restored,
        "python": details.python,
        "atheris": details.atheris,
        "go": details.go,
        "harnesses": [run.as_json() for run in details.runs],
    }
    _ = (config.output / "record.json").write_text(
        json.dumps(record, indent=2), encoding="utf-8"
    )
    _ = (config.state / STATE_MARKER).write_text(
        json.dumps({"schema": SCHEMA}), encoding="utf-8"
    )
    print(
        f"Handed over {len(details.runs)} harness run(s); "
        f"state restored: {config.restored}"
    )


def fuzz_main(args: argparse.Namespace, fuzzer_type: type[Fuzzer]) -> int:
    """Run the fuzz side and write the handover."""
    config = _runner_config(args)
    if config is None:
        return EXIT_REFUSED
    details = _run_harnesses(config, fuzzer_type)
    if details is None or _has_unretained_failures(details.runs):
        return EXIT_REFUSED
    _write_handover(config, details)
    return 0
