# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Records shared by the fuzz runner and its Go engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

Signature = tuple[str, str, str, str]


@dataclass
class Process:
    """One harness process the fuzz side ran."""

    phase: str
    log: str
    exit_code: int | None
    timed_out: bool
    input: str | None = None
    fixed: list[list[str]] | None = None
    held: list[list[str]] | None = None

    def as_json(self) -> dict[str, object]:
        """Return the process as the run record holds it."""
        return {
            "phase": self.phase,
            "log": self.log,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "input": self.input,
            "fixed": self.fixed,
            "held": self.held,
        }


@dataclass
class HarnessRun:
    """What the fuzz side did for one harness."""

    path: str
    seconds: int
    processes: list[Process] = field(default_factory=list)
    executed: int = 0
    fixed: int = 0
    unretained: bool = False

    def as_json(self) -> dict[str, object]:
        """Return the harness as the run record holds it."""
        return {
            "path": self.path,
            "seconds": self.seconds,
            "executed": self.executed,
            "fixed": self.fixed,
            "processes": [process.as_json() for process in self.processes],
        }


@dataclass(frozen=True)
class Located:
    """How a process failed, and the line its result points at."""

    signature: Signature
    line: int

    def identity(self) -> list[str]:
        """Return the failure as an evidence identity."""
        return [*self.signature, str(self.line)]


@dataclass(frozen=True)
class GoToolchain:
    """Go executable and the two caches scoped to the fuzz job."""

    executable: Path
    modcache: Path
    cache: Path


@dataclass(frozen=True)
class RunnerTools:
    """Executables available to this runner."""

    python: Path | None
    go: GoToolchain | None


@dataclass(frozen=True)
class LaunchEnvironment:
    """Working directory and environment for one child process."""

    cwd: Path
    env: dict[str, str]


@dataclass
class FailureContext:
    """Shared bounded state used when retaining reproducible inputs."""

    state: Path
    known: set[Signature]
    evidence: dict[str, list[list[str]]]
