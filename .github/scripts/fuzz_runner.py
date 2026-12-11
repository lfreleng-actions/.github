# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""The fuzz side of fuzz_publish.py: run harnesses and write a handover."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_common import (
    FAILURE_PREFIXES,
    FUZZ_SLACK,
    HARNESS_ERROR,
    INPUT_TIMEOUT,
    MAX_CORPUS_BYTES,
    MAX_CORPUS_FILES,
    MAX_FAILURES,
    MAX_IDENTITIES,
    MAX_INPUT_BYTES,
    MERGE_WALL,
    PENDING,
    PLACEHOLDER,
    PROBE_WALL,
    REPLAY_WALL,
    REPRODUCIBLE,
    RSS_LIMIT_MB,
    Failure,
    classify,
    classify_go,
    engine_of,
    go_target,
    locate,
    read_log,
    read_regular,
)
from fuzz_runner_cli import fuzz_main as run_cli
from fuzz_runner_go import GoReplayRefusalError, GoRunner
from fuzz_runner_types import (
    FailureContext,
    GoToolchain,
    HarnessRun,
    LaunchEnvironment,
    Located,
    Process,
    RunnerTools,
    Signature,
)
from fuzz_sarif import Checkout
from fuzz_state import (
    cap_failures,
    executed_units,
    harness_key,
    load_evidence,
    save_evidence,
    saved_inputs,
    sha1_hex,
    tree_size,
    truncate_log,
)

if TYPE_CHECKING:
    import argparse

__all__ = [
    "FailureContext",
    "Fuzzer",
    "GoReplayRefusalError",
    "GoToolchain",
    "HarnessRun",
    "LaunchEnvironment",
    "Located",
    "Process",
    "RunnerTools",
    "Signature",
    "fuzz_main",
]


class Fuzzer:
    """Replay, fuzz and bound the state of one repository's harnesses."""

    def __init__(
        self,
        root: Path,
        tools: RunnerTools,
        output: Path,
        scratch: Path,
        source: Path,
    ) -> None:
        """Remember where the repository, interpreter and handover live.

        source is a pristine checkout of the commit, which installing
        and fuzzing never write to. Failure locations are validated
        against it as the publish job validates them, so the evidence
        saved for an input names the alert that was published.
        """
        self.root: Path = root
        self.tools: RunnerTools = tools
        self.output: Path = output
        self.scratch: Path = scratch
        self.source: Path = source
        self.checkout: Checkout = Checkout(source)
        self.go_runner: GoRunner = GoRunner(self)

    def environment(self) -> dict[str, str]:
        """Return the minimal environment a harness runs under."""
        return {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(self.scratch),
            "TMPDIR": str(self.scratch),
            "LANG": "C.UTF-8",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def go_environment(self) -> dict[str, str]:
        """Return Go's isolated environment with caches outside the checkout."""
        return self.go_runner.environment()

    def launch(
        self,
        run: HarnessRun,
        phase: str,
        argv: list[str],
        wall: int,
        context: LaunchEnvironment,
    ) -> tuple[Process, str]:
        """Launch a command under a wall-clock limit; return it and its log."""
        key = harness_key(run.path)
        name = f"logs/{key}/{len(run.processes):03d}-{phase}.log"
        log = self.output / name
        log.parent.mkdir(parents=True, exist_ok=True)
        timed_out = False
        with log.open("wb") as handle:
            proc = subprocess.Popen(
                argv,
                cwd=context.cwd,
                env=context.env,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                code: int | None = proc.wait(timeout=wall)
            except subprocess.TimeoutExpired:
                code = None
                timed_out = True
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            if timed_out:
                _ = proc.wait()
        truncate_log(log, engine_of(run.path))
        process = Process(phase, name, code, timed_out)
        run.processes.append(process)
        return process, read_log(log)

    def run(
        self, run: HarnessRun, phase: str, args: list[str], wall: int
    ) -> tuple[Process, str]:
        """Run the harness once under a wall-clock limit; return it and its log."""
        if self.tools.python is None:
            msg = "Python interpreter is required"
            raise ValueError(msg)
        return self.launch(
            run,
            phase,
            [str(self.tools.python), run.path, *args],
            wall,
            LaunchEnvironment(self.root, self.environment()),
        )

    def replay_input(
        self, run: HarnessRun, path: Path, *, phase: str = "replay"
    ) -> tuple[Process, str, bytes]:
        """Replay one saved input through the selected engine."""
        data = read_regular(path, MAX_INPUT_BYTES)
        if engine_of(run.path) == "python":
            limits = [f"-timeout={INPUT_TIMEOUT}", f"-rss_limit_mb={RSS_LIMIT_MB}"]
            process, text = self.run(run, phase, [*limits, str(path)], REPLAY_WALL)
            return process, text, data
        try:
            process, text = self.go_runner.replay(run, data, phase)
        except GoReplayRefusalError as exc:
            return self.go_runner.refused_replay(run, str(exc), data)
        return process, text, data

    def signature(
        self,
        run: HarnessRun,
        text: str,
        process: Process,
        *,
        name: str | None = None,
    ) -> Located | None:
        """Return how a process failed, or None when it passed."""
        if engine_of(run.path) == "go":
            failure = (
                Failure(HARNESS_ERROR)
                if process.phase == "replay" and name is None
                else classify_go(
                    text,
                    process.exit_code,
                    timed_out=process.timed_out,
                    target=run.path,
                    name=name,
                )
            )
        else:
            failure = classify(text, process.exit_code, timed_out=process.timed_out)
        if failure is None:
            return None
        target = go_target(run.path)
        harness = target[0] if target is not None else run.path
        file, line, function = locate(
            failure, str(self.root), harness, self.checkout.accepts
        )
        return Located((failure.rule, failure.exception, file, function), line)

    def hand_over(self, run: HarnessRun, process: Process, data: bytes) -> None:
        """Copy a failing input into the handover and name it on the process.

        The file takes its process's log name, not a hash of the input,
        so two inputs that collide cannot overwrite each other's bytes.
        """
        name = f"inputs/{harness_key(run.path)}/{Path(process.log).stem}"
        target = self.output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        _ = target.write_bytes(data)
        process.input = name

    def replay(
        self, run: HarnessRun, failures: Path, evidence: dict[str, list[list[str]]]
    ) -> set[Signature]:
        """Run each saved failing input once; set aside those that now pass.

        A passing input names, from the evidence, every way it has
        failed, so the publish job can let those alerts close, and moves
        with that evidence to the harness's PENDING directory until a
        publication acknowledges it (prepare_state). A failing
        input that now fails another way holds the ways it no longer
        fails, so their alerts stay open until it passes.
        """
        known: set[Signature] = set()
        pending = failures.parent / PENDING
        for path in sorted(failures.iterdir()):
            process, text, data = self.replay_input(run, path)
            run.executed += 1
            found = self.signature(run, text, process, name=sha1_hex(data))
            prior = evidence.pop(path.name, [])
            if found is None:
                run.fixed += 1
                process.fixed = prior or None
                if prior or engine_of(run.path) == "go":
                    self.hand_over(run, process, data)
                if prior:
                    # The builder hashes the input itself, and the
                    # publish job checks that hash against its binding.
                    pending.mkdir(exist_ok=True)
                    _ = path.replace(pending / path.name)
                    evidence[path.name] = prior
                else:
                    path.unlink()
                continue
            known.add(found.signature)
            self.hand_over(run, process, data)
            if found.signature[0] not in REPRODUCIBLE:
                evidence[path.name] = prior
                continue
            held = [item for item in prior if tuple(item[:-1]) != found.signature]
            process.held = held or None
            evidence[path.name] = [*held, found.identity()]
            if len(held) >= MAX_IDENTITIES:
                run.unretained = True
        return known

    def keep_failure(
        self,
        run: HarnessRun,
        data: bytes,
        found: Located | None,
        context: FailureContext,
    ) -> bool:
        """Save one confirmed failing input when it adds a reproducible identity."""
        if (
            found is None
            or found.signature in context.known
            or found.signature[0] == HARNESS_ERROR
        ):
            return True
        name = sha1_hex(data)
        free = name not in context.evidence and not any(
            (context.state / part / name).exists() for part in ("failures", PENDING)
        )
        if saved_inputs(context.state) >= MAX_FAILURES or not free:
            return False
        failures = context.state / "failures"
        _ = (failures / name).write_bytes(data)
        context.evidence[name] = [found.identity()]
        context.known.add(found.signature)
        if run.processes and run.processes[-1].input is None:
            self.hand_over(run, run.processes[-1], data)
        return True

    def fuzz(
        self,
        run: HarnessRun,
        state: Path,
        known: set[Signature],
        evidence: dict[str, list[list[str]]],
    ) -> None:
        """Fuzz from the saved corpus and save each new kind of failure.

        A new kind of failure whose input cannot be saved, because the
        harness is at its cap, the input is over the size cap or its
        name is already a saved input's, marks
        the run as unretained: publishing it would open an alert that a
        later run could close without a replay.
        """
        context = FailureContext(state, known, evidence)
        prefix = Path(tempfile.mkdtemp(prefix="artifacts-", dir=self.scratch))
        args = [
            f"-max_total_time={run.seconds}",
            f"-timeout={INPUT_TIMEOUT}",
            f"-rss_limit_mb={RSS_LIMIT_MB}",
            "-print_final_stats=1",
            f"-artifact_prefix={prefix}/",
            str(state / "corpus"),
        ]
        process, text = self.run(run, "fuzz", args, run.seconds + FUZZ_SLACK)
        run.executed += executed_units(text, "python")
        found = self.signature(run, text, process)
        retained = (
            found is None
            or found.signature in known
            or found.signature[0] == HARNESS_ERROR
        )
        for path in sorted(prefix.iterdir()):
            if not path.name.startswith(FAILURE_PREFIXES):
                continue
            try:
                data = read_regular(path, MAX_INPUT_BYTES)
            except OSError:
                continue
            if process.input is None:
                self.hand_over(run, process, data)
            retained = self.keep_failure(run, data, found, context)
        run.unretained = run.unretained or not retained

    def bound_corpus(self, run: HarnessRun, corpus: Path) -> None:
        """Minimise a corpus past its bound with libFuzzer's merge, or reset it."""
        files, size = tree_size(corpus)
        if files <= MAX_CORPUS_FILES and size <= MAX_CORPUS_BYTES:
            return
        if engine_of(run.path) == "go":
            shutil.rmtree(corpus)
            corpus.mkdir()
            return
        merged = Path(tempfile.mkdtemp(prefix="merge-", dir=self.scratch))
        limits = [f"-timeout={INPUT_TIMEOUT}", f"-rss_limit_mb={RSS_LIMIT_MB}"]
        args = ["-merge=1", *limits, str(merged), str(corpus)]
        process, _ = self.run(run, "merge", args, MERGE_WALL)
        shutil.rmtree(corpus)
        files, size = tree_size(merged)
        fits = files <= MAX_CORPUS_FILES and size <= MAX_CORPUS_BYTES
        if process.exit_code == 0 and fits:
            _ = shutil.move(merged, corpus)
        else:
            corpus.mkdir()

    def harness(self, path: str, seconds: int, state: Path) -> HarnessRun:
        """Replay, fuzz and bound one harness's state."""
        run = HarnessRun(path, seconds)
        failures = state / "failures"
        corpus = state / "corpus"
        failures.mkdir(parents=True, exist_ok=True)
        corpus.mkdir(parents=True, exist_ok=True)
        is_go = engine_of(path) == "go"
        _ = cap_failures(failures, go=is_go)
        evidence = load_evidence(state)
        known = self.replay(run, failures, evidence)
        if is_go:
            self.go_runner.fuzz(run, state, known, evidence)
        else:
            self.fuzz(run, state, known, evidence)
        save_evidence(state, evidence)
        self.bound_corpus(run, corpus)
        return run

    def probe(self, code: str) -> str:
        """Return what a one-line program prints under the interpreter."""
        if self.tools.python is None:
            return PLACEHOLDER
        try:
            proc = subprocess.run(
                [str(self.tools.python), "-c", code],
                capture_output=True,
                text=True,
                timeout=PROBE_WALL,
                check=False,
                env=self.environment(),
            )
        except (OSError, subprocess.SubprocessError):
            return PLACEHOLDER
        value = proc.stdout.strip()
        return value if proc.returncode == 0 and value else PLACEHOLDER

    def go_version(self) -> str:
        """Return the Go version the runner will use, or a placeholder."""
        return self.go_runner.version()


def fuzz_main(args: argparse.Namespace) -> int:
    """Run the fuzz side and write the handover."""
    return run_cli(args, Fuzzer)
