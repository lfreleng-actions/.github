# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Optional end-to-end checks of Go replay and fuzzing with a real toolchain."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import fuzz_common as fc
import fuzz_runner as fr
import fuzz_state as fs

TARGET = "pkg/fuzz_test.go:FuzzExample"
SOURCE = """\
package fuzzgo

import "testing"

func FuzzExample(f *testing.F) {
    f.Add([]byte("safe"))
    f.Fuzz(func(t *testing.T, data []byte) {
        if string(data) == "failing" {
            reportFailure(t)
        }
    })
}
"""
FIXED = SOURCE.replace(
    '        if string(data) == "failing" {\n            reportFailure(t)\n        }\n',
    "",
)
HELPER = """\
package fuzzgo

import "testing"

func reportFailure(t *testing.T) {
    t.Error("failure")
}
"""


def test_real_go_crash_corpus_uses_sha256_prefix(tmp_path: Path) -> None:
    """The native Go crash filename is its input's SHA-256 prefix."""
    if not os.environ.get("FUZZ_E2E_GO"):
        msg = "FUZZ_E2E_GO is not set"
        raise unittest.SkipTest(msg)
    go = shutil.which("go")
    if go is None:
        msg = "Go is not installed"
        raise unittest.SkipTest(msg)

    root = tmp_path / "target"
    package = root / "pkg"
    package.mkdir(parents=True)
    (root / "go.mod").write_text(
        "module example.com/crash\n\ngo 1.26.0\n", encoding="utf-8"
    )
    (package / "fuzz_test.go").write_text(
        """\
package crash

import "testing"

func FuzzCrash(f *testing.F) {
    f.Add([]byte("safe"))
    f.Fuzz(func(t *testing.T, data []byte) {
        if len(data) == 0 {
            panic("empty input")
        }
    })
}
""",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env.update(
        {
            "GOTOOLCHAIN": "local",
            "GOWORK": "off",
            "GOFLAGS": "-mod=readonly",
            "GOENV": "off",
            "CGO_ENABLED": "0",
            "GOPROXY": "off",
            "GOSUMDB": "sum.golang.org",
            "GOMODCACHE": str(tmp_path / "gomodcache"),
            "GOCACHE": str(tmp_path / "gocache"),
            "GOPATH": str(tmp_path / "gopath"),
            "GOMAXPROCS": "2",
        }
    )
    process = subprocess.run(
        [
            go,
            "test",
            "-run=^$",
            "-fuzz=^FuzzCrash$",
            "-fuzztime=3s",
            "-fuzzminimizetime=1s",
            "-parallel=1",
            "-vet=off",
            "-exec=prlimit --as=2147483648 --",
            "./pkg",
        ],
        cwd=root,
        env=env,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert process.returncode != 0, process.stdout
    match = re.search(
        r"Failing input written to testdata/fuzz/FuzzCrash/([0-9a-f]{16})",
        process.stdout,
    )
    assert match is not None, process.stdout
    data = (package / "testdata" / "fuzz" / "FuzzCrash" / match[1]).read_bytes()
    assert hashlib.sha256(data).hexdigest()[:16] == match[1]

    runner = fr.Fuzzer(
        root,
        fr.RunnerTools(
            None,
            fr.GoToolchain(
                Path(go),
                tmp_path / "replay-gomodcache",
                tmp_path / "replay-gocache",
            ),
        ),
        tmp_path / "handover",
        tmp_path / "scratch",
        root,
    )
    runner.output.mkdir()
    runner.scratch.mkdir()
    replay_input = tmp_path / "input_file"
    replay_input.write_bytes(data)
    run = fr.HarnessRun("pkg/fuzz_test.go:FuzzCrash", 1)
    replay, output, replayed = runner.replay_input(run, replay_input)
    failure = runner.signature(run, output, replay, name=fs.sha1_hex(replayed))
    assert failure is not None, output
    assert failure.signature[0] == fc.GO_PANIC, output


def test_real_go_replay_and_fuzz(tmp_path: Path) -> None:
    """A real test binary confirms failures, passes saved inputs and fuzzes."""
    if not os.environ.get("FUZZ_E2E_GO"):
        msg = "FUZZ_E2E_GO is not set"
        raise unittest.SkipTest(msg)
    go = shutil.which("go")
    if go is None:
        msg = "Go is not installed"
        raise unittest.SkipTest(msg)

    root = tmp_path / "target"
    source = tmp_path / "source"
    for checkout in (root, source):
        package = checkout / "pkg"
        package.mkdir(parents=True)
        (checkout / "go.mod").write_text(
            "module example.com/fuzzgo\n\ngo 1.26.0\n", encoding="utf-8"
        )
        (package / "fuzz_test.go").write_text(SOURCE, encoding="utf-8")
        (package / "helper_test.go").write_text(HELPER, encoding="utf-8")
    runner = fr.Fuzzer(
        root,
        fr.RunnerTools(
            None,
            fr.GoToolchain(
                Path(go),
                tmp_path / "gomodcache",
                tmp_path / "gocache",
            ),
        ),
        tmp_path / "handover",
        tmp_path / "scratch",
        source,
    )
    runner.output.mkdir()
    runner.scratch.mkdir()
    data = b'go test fuzz v1\n[]byte("failing")\n'
    name = fs.sha1_hex(data)
    state = tmp_path / "state"
    failures = state / "failures"
    failures.mkdir(parents=True)
    (failures / name).write_bytes(data)
    evidence = {name: [[fc.GO_FAILURE, "", "pkg/helper_test.go", "FuzzExample", "6"]]}

    with mock.patch.dict(os.environ, {"GOMAXPROCS": "2"}):
        run = fr.HarnessRun(TARGET, 1)
        known = runner.replay(run, failures, evidence)
        assert any(signature[0] == fc.GO_FAILURE for signature in known)
        assert (
            fc.GO_FAILURE,
            "",
            "pkg/helper_test.go",
            "FuzzExample",
        ) in known
        assert run.processes[0].phase == "replay"
        assert run.processes[0].exit_code != 0

        (root / "pkg" / "fuzz_test.go").write_text(FIXED, encoding="utf-8")
        passed = fr.HarnessRun(TARGET, 1)
        assert runner.replay(passed, failures, evidence) == set()
        assert passed.processes[0].fixed == evidence[name]
        assert (state / fc.PENDING / name).read_bytes() == data

        fuzzed = runner.harness(TARGET, 1, tmp_path / "fuzz-state")
        assert any(process.phase == "fuzz" for process in fuzzed.processes)
        assert fuzzed.executed > 0
