# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Go-specific execution and corpus handling for the fuzz runner."""

from __future__ import annotations

import os
import posixpath
import re
import stat
import subprocess
from functools import cached_property
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from fuzz_runner import Fuzzer

from fuzz_common import (
    FUZZ_SLACK,
    HARNESS_ERROR,
    INPUT_TIMEOUT,
    MAX_INPUT_BYTES,
    PLACEHOLDER,
    PROBE_WALL,
    REPLAY_WALL,
    clean_relative,
    inside,
    read_log,
    read_regular,
)
from fuzz_go import go_supports_fullpath, go_target
from fuzz_runner_go_corpus import export_corpus
from fuzz_runner_go_paths import (
    candidate_directory,
    candidate_is_regular,
    ensure_directory,
    existing_directory,
    remove_input,
)
from fuzz_runner_types import (
    FailureContext,
    HarnessRun,
    LaunchEnvironment,
    Process,
    Signature,
)
from fuzz_state import executed_units, harness_key, sha1_hex, sha256_hex


class GoReplayRefusalError(Exception):
    """A saved input cannot be placed safely in Go's corpus directory."""


FUZZ_FAILURE = re.compile(
    r"^[ \t]*Failing input written to "
    r"testdata/fuzz/([A-Za-z0-9_]+)/([0-9a-fA-F]+)$",
    re.MULTILINE,
)


class GoRunner:
    """Execute Go targets using shared runner operations."""

    def __init__(self, fuzzer: Fuzzer) -> None:
        """Keep the shared runner for process execution and evidence."""
        self.fuzzer = fuzzer

    def environment(self) -> dict[str, str]:
        """Return Go's isolated environment with caches outside the checkout."""
        go = self.fuzzer.tools.go
        if go is None:
            msg = "Go executable and caches are required"
            raise ValueError(msg)
        root = self.fuzzer.root.resolve()
        for cache in (go.modcache, go.cache):
            if cache.resolve().is_relative_to(root):
                msg = f"Go cache {cache} is inside the target checkout"
                raise ValueError(msg)
        env = self.fuzzer.environment()
        for key in tuple(env):
            if key.startswith("PYTHON"):
                del env[key]
        env.update(
            {
                "GOTOOLCHAIN": "local",
                "GOWORK": "off",
                "GOFLAGS": "-mod=readonly",
                "GOENV": "off",
                "CGO_ENABLED": "0",
                "GOPROXY": "off",
                "GOSUMDB": "sum.golang.org",
                "GONOSUMDB": "",
                "GONOSUMCHECK": "",
                "GOPRIVATE": "",
                "GONOPROXY": "",
                "GOINSECURE": "",
                "GOMODCACHE": str(go.modcache),
                "GOCACHE": str(go.cache),
                "GOPATH": str(self.fuzzer.scratch / "gopath"),
            }
        )
        return env

    def run(
        self,
        run: HarnessRun,
        phase: str,
        args: list[str],
        wall: int,
        *,
        cwd: Path | None = None,
    ) -> tuple[Process, str]:
        """Run go with the contract's isolated environment."""
        go = self.fuzzer.tools.go
        if go is None:
            msg = "Go executable is required"
            raise ValueError(msg)
        env = self.environment()
        if any(arg.startswith("-run=") and arg != "-run=^$" for arg in args):
            env["GOTRACEBACK"] = "all"
        return self.fuzzer.launch(
            run,
            phase,
            [str(go.executable), *args],
            wall,
            LaunchEnvironment(cwd or self.fuzzer.root, env),
        )

    def replay(self, run: HarnessRun, data: bytes, phase: str) -> tuple[Process, str]:
        """Run one Go corpus input after placing it in a safe target directory."""
        target = self._target(run)
        if target is None:
            msg = f"invalid Go target {run.path}"
            raise ValueError(msg)
        file, function = target
        directory = posixpath.dirname(file)
        corpus = posixpath.join(directory, "testdata", "fuzz", function)
        corpus_dir = ensure_directory(self.fuzzer.root, corpus)
        if corpus_dir is None:
            msg = "Go corpus path is not a real directory"
            raise GoReplayRefusalError(msg)
        name = sha1_hex(data)
        created = self._write_input(corpus_dir / name, data)
        regex = f"^{function}$/^{name}$"
        args = [
            "test",
            f"-run={regex}",
            "-count=1",
            "-v",
            "-vet=off",
            f"-timeout={INPUT_TIMEOUT}s",
            "-exec=prlimit --as=2147483648 --",
            ".",
        ]
        if go_supports_fullpath(self.version):
            args.insert(4, "-fullpath")
        try:
            return self.run(
                run,
                phase,
                args,
                REPLAY_WALL,
                cwd=self.fuzzer.root / directory,
            )
        finally:
            if created:
                self._remove_input(corpus, name)

    @staticmethod
    def _target(run: HarnessRun) -> tuple[str, str] | None:
        """Validate a Go target before touching its package."""
        return go_target(run.path)

    @staticmethod
    def _write_input(path: Path, data: bytes) -> bool:
        """Write a new corpus file or verify the existing SHA-1 name."""
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            try:
                fd = os.open(
                    path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
            except OSError as exc:
                msg = "Go corpus input cannot be written"
                raise GoReplayRefusalError(msg) from exc
            try:
                with os.fdopen(fd, "wb") as handle:
                    _ = handle.write(data)
            except OSError as exc:
                path.unlink(missing_ok=True)
                msg = "Go corpus input cannot be written"
                raise GoReplayRefusalError(msg) from exc
            return True
        except OSError as exc:
            msg = "Go corpus input cannot be read"
            raise GoReplayRefusalError(msg) from exc
        if not stat.S_ISREG(mode) or path.is_symlink():
            msg = "Go corpus name is not a regular file"
            raise GoReplayRefusalError(msg)
        try:
            existing = read_regular(path, MAX_INPUT_BYTES)
        except OSError as exc:
            msg = "Go corpus name cannot be read"
            raise GoReplayRefusalError(msg) from exc
        if existing != data:
            msg = "Go corpus name holds different bytes"
            raise GoReplayRefusalError(msg)
        return False

    def _remove_input(self, directory: str, name: str) -> None:
        """Remove an input only while each checkout path component is safe."""
        remove_input(self.fuzzer.root, directory, name)

    def refused_replay(
        self, run: HarnessRun, reason: str, data: bytes
    ) -> tuple[Process, str, bytes]:
        """Record a replay refused by safe Go corpus handling."""
        name = f"logs/{harness_key(run.path)}/{len(run.processes):03d}-replay.log"
        log = self.fuzzer.output / name
        log.parent.mkdir(parents=True, exist_ok=True)
        _ = log.write_text(f"Go replay refused: {reason}\n", encoding="utf-8")
        process = Process("replay", name, 1, timed_out=False)
        run.processes.append(process)
        return process, read_log(log), data

    def fuzz(
        self,
        run: HarnessRun,
        state: Path,
        known: set[Signature],
        evidence: dict[str, list[list[str]]],
    ) -> None:
        """Fuzz one Go target, confirming every new input before retaining it."""
        target = self._target(run)
        if target is None:
            msg = f"invalid Go target {run.path}"
            raise ValueError(msg)
        file, function = target
        directory = posixpath.dirname(file)
        relative_corpus = posixpath.join(directory, "testdata", "fuzz", function)
        try:
            existing_directory(self.fuzzer.root, relative_corpus)
        except OSError:
            run.unretained = True
            return
        import_path = self._import_path(run, directory)
        if import_path is None:
            return
        go = self.fuzzer.tools.go
        if go is None:
            msg = "Go executable and caches are required"
            raise ValueError(msg)
        cache_corpus = go.cache / "fuzz" / import_path / function
        corpus = state / "corpus"
        self.fuzzer.bound_corpus(run, corpus)
        self._copy_corpus(corpus, cache_corpus)
        context = FailureContext(state, known, evidence)
        expected = self._run_fuzz(run, directory, function)
        self._confirm_failures(run, relative_corpus, context, expected)
        export_corpus(cache_corpus, corpus)

    def _import_path(self, run: HarnessRun, directory: str) -> str | None:
        """Resolve a Go package path without retaining a successful probe."""
        probe, text = self.run(
            run,
            "fuzz",
            ["list", "-f", "{{.ImportPath}}", "."],
            PROBE_WALL,
            cwd=self.fuzzer.root / directory,
        )
        if probe.exit_code != 0 or probe.timed_out:
            return None
        if run.processes and run.processes[-1] is probe:
            run.processes.pop()
        import_path = text.strip()
        if not import_path or "\n" in import_path:
            msg = f"go list returned no import path for {run.path}"
            raise ValueError(msg)
        if clean_relative(import_path) is None:
            msg = f"go list returned an invalid import path for {run.path}"
            raise ValueError(msg)
        return import_path

    @staticmethod
    def _copy_corpus(source: Path, destination: Path) -> None:
        """Copy only bounded Go corpus entries between state and Go's cache."""
        destination.mkdir(parents=True, exist_ok=True)
        for item in sorted(source.iterdir()):
            try:
                data = read_regular(item, MAX_INPUT_BYTES)
            except OSError:
                continue
            if data.splitlines()[0:1] != [b"go test fuzz v1"]:
                continue
            target = destination / item.name
            if not target.exists():
                _ = target.write_bytes(data)

    def _run_fuzz(self, run: HarnessRun, directory: str, function: str) -> set[str]:
        """Run go test and return hashes named by its crash markers."""
        fuzz_args = [
            "test",
            "-run=^$",
            f"-fuzz=^{function}$",
            f"-fuzztime={run.seconds}s",
            "-fuzzminimizetime=30s",
            "-parallel=1",
            "-vet=off",
            "-exec=prlimit --as=2147483648 --",
            ".",
        ]
        _process, output = self.run(
            run,
            "fuzz",
            fuzz_args,
            run.seconds + FUZZ_SLACK,
            cwd=self.fuzzer.root / directory,
        )
        run.executed += executed_units(output, "go")
        return {
            match[2].lower()
            for match in FUZZ_FAILURE.finditer(output)
            if match[1] == function
        }

    def _confirm_failures(
        self,
        run: HarnessRun,
        relative_corpus: str,
        context: FailureContext,
        expected: set[str],
    ) -> None:
        """Replay and retain only new regular files emitted by Go's fuzz engine."""
        try:
            target_corpus = existing_directory(self.fuzzer.root, relative_corpus)
        except OSError:
            run.unretained = True
            return
        if target_corpus is None:
            run.unretained = run.unretained or bool(expected)
            return
        present: set[str] = set()
        for candidate in sorted(target_corpus.iterdir()):
            marked = candidate.name in expected
            try:
                mode = candidate.lstat().st_mode
            except OSError:
                run.unretained = True
                continue
            if stat.S_ISDIR(mode):
                if marked:
                    run.unretained = True
                continue
            if marked:
                present.add(candidate.name)
            relative = posixpath.join(relative_corpus, candidate.name)
            if not marked and inside(self.fuzzer.source, relative) is not None:
                continue
            if not self._confirm_candidate(run, candidate, context):
                run.unretained = True
        run.unretained = run.unretained or bool(expected - present)

    def _confirm_candidate(
        self, run: HarnessRun, candidate: Path, context: FailureContext
    ) -> bool:
        """Confirm one new Go corpus file before retaining it as a failure."""
        safe_directory = candidate_directory(self.fuzzer.root, candidate)
        if safe_directory is None:
            return False
        relative_directory, directory = safe_directory
        try:
            data = read_regular(candidate, MAX_INPUT_BYTES)
        except OSError:
            return self._discard_bad_candidate(
                candidate, relative_directory, directory, run
            )
        if sha256_hex(data)[:16] != candidate.name.lower() or not candidate_is_regular(
            self.fuzzer.root, candidate, relative_directory, directory
        ):
            return False
        candidate.unlink()
        replay_path = self.fuzzer.scratch / f"go-failing-{sha1_hex(data)}"
        _ = replay_path.write_bytes(data)
        try:
            process, text, replay_data = self.fuzzer.replay_input(
                run, replay_path, phase="fuzz"
            )
        finally:
            replay_path.unlink(missing_ok=True)
        self.fuzzer.hand_over(run, process, replay_data)
        found = self.fuzzer.signature(run, text, process, name=sha1_hex(replay_data))
        if found is None:
            print(f"::warning::Go fuzz input for {run.path} did not reproduce")
            return True
        if found.signature[0] == HARNESS_ERROR:
            return False
        return self.fuzzer.keep_failure(run, data, found, context)

    def _discard_bad_candidate(
        self,
        candidate: Path,
        relative_directory: str,
        directory: Path,
        run: HarnessRun,
    ) -> bool:
        """Remove an unreadable regular candidate without traversing links."""
        if not candidate_is_regular(
            self.fuzzer.root, candidate, relative_directory, directory
        ):
            return False
        candidate.unlink()
        run.unretained = True
        return True

    @cached_property
    def version(self) -> str:
        """Return the Go version the runner will use, or a placeholder."""
        go = self.fuzzer.tools.go
        if go is None:
            return PLACEHOLDER
        try:
            proc = subprocess.run(  # noqa: S603
                [str(go.executable), "env", "GOVERSION"],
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
