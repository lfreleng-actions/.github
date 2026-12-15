# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Unit tests for the fuzz side of .github/scripts/fuzz_publish.py and its modules.

A stand-in harness plays Atheris: it prints the banners, frames and
final stats Atheris 3.1.0 prints, and writes failing inputs under the
artifact prefix, so these tests run on any interpreter. The suite
imports nothing from pytest, so the pre-commit type checkers resolve
it without a test environment.
"""

from __future__ import annotations

import json
import os
import sys
import textwrap
from argparse import Namespace
from pathlib import Path
from typing import cast
from unittest import mock

import fuzz_common as fc
import fuzz_publish as fp
import fuzz_runner as fr
import fuzz_runner_cli as frc
import fuzz_runner_go_corpus as frgc
import fuzz_state as fs
from fuzz_state_go_log import compact_go_log

HARNESS = "fuzz/fuzz_fake.py"
GO_FILE = "pkg/fuzz_test.go"
GO_TARGET = f"{GO_FILE}:FuzzFake"
CORE = "def check(data):\n    raise ValueError(data)\n\ndef spin():\n    pass\n"
FAKE = textwrap.dedent(
    """\
    import hashlib
    import sys
    import time
    from pathlib import Path

    ROOT = Path.cwd()


    def crash():
        print(" === Uncaught Python exception: ===")
        print("ValueError: the input quoted here")
        print("Traceback (most recent call last):")
        print(f'  File "{ROOT}/fuzz/fuzz_fake.py", line 3, in TestOneInput')
        print(f'  File "{ROOT}/pkg/core.py", line 2, in check')
        print("==1== ERROR: libFuzzer: fuzz target exited")
        return 77


    def slow():
        print(" === Timeout: 11s elapsed, timeout=10s ===")
        print("Current thread 0x1 (most recent call first):")
        print(f'  File "{ROOT}/pkg/core.py", line 4 in spin')
        print("==1== ERROR: libFuzzer: timeout after 11 seconds")
        return 70


    def verdict(data):
        if data.startswith(b"crash"):
            return crash()
        if data.startswith(b"slow"):
            return slow()
        if data.startswith(b"hang"):
            time.sleep(60)
        return 0


    args = sys.argv[1:]
    options = dict(a[1:].split("=", 1) for a in args if a.startswith("-"))
    paths = [a for a in args if not a.startswith("-")]
    files = [p for p in paths if Path(p).is_file()]
    if files:
        sys.exit(verdict(Path(files[0]).read_bytes()))
    if "merge" in options:
        out, *sources = paths
        kept = sorted(p for d in sources for p in Path(d).iterdir())[:2]
        for path in kept:
            (Path(out) / path.name).write_bytes(path.read_bytes())
        sys.exit(0)
    plan = Path("fuzz-plan")
    data = plan.read_bytes() if plan.exists() else b""
    print("stat::number_of_executed_units: 42")
    if data:
        kind = "timeout-" if data.startswith(b"slow") else "crash-"
        name = options["artifact_prefix"] + kind + hashlib.sha1(data).hexdigest()
        Path(name).write_bytes(data)
        sys.exit(verdict(data))
    """
)


def repository(root: Path, plan: bytes = b"") -> Path:
    """Write a fixture repository holding the stand-in harness."""
    (root / "fuzz").mkdir(parents=True)
    (root / "pkg").mkdir()
    _ = (root / HARNESS).write_text(FAKE, encoding="utf-8")
    _ = (root / "pkg" / "core.py").write_text(CORE, encoding="utf-8")
    if plan:
        _ = (root / "fuzz-plan").write_bytes(plan)
    return root


def fuzzer(tmp_path: Path, plan: bytes = b"", source: Path | None = None) -> fr.Fuzzer:
    """Return a Fuzzer over a fresh fixture repository, pristine unless source."""
    root = repository(tmp_path / "repo", plan)
    for name in ("out", "scratch"):
        (tmp_path / name).mkdir()
    return fr.Fuzzer(
        root,
        fr.RunnerTools(Path(sys.executable), None),
        tmp_path / "out",
        tmp_path / "scratch",
        source or root,
    )


def go_fuzzer(tmp_path: Path, plan: bytes = b"") -> fr.Fuzzer:
    """Return a Go Fuzzer driven by a plan-based temporary executable."""
    root = repository(tmp_path / "go-repo")
    (root / "pkg" / "fuzz_test.go").write_text(
        "package pkg\n\n\n\n\n", encoding="utf-8"
    )
    source = tmp_path / "go-source"
    (source / "pkg").mkdir(parents=True)
    (source / GO_FILE).write_text("package pkg\n\n\n\n\n", encoding="utf-8")
    if plan:
        _ = (root / "pkg" / "go-plan").write_bytes(plan)
    go = tmp_path / "go"
    _ = go.write_text(
        textwrap.dedent(
            """\
            #!/usr/bin/env python3
            import hashlib
            import json
            import os
            import re
            import sys
            from pathlib import Path

            root = Path.cwd()
            args = sys.argv[1:]
            if args[:1] in (["list"], ["test"]):
                with (root / "go-invocations").open("a", encoding="utf-8") as handle:
                    handle.write(f"CWD {root} ARGS {json.dumps(args)}\\n")
            if args[:1] == ["test"]:
                print(
                    "CACHES "
                    + os.environ.get("GOMODCACHE", "")
                    + " "
                    + os.environ.get("GOCACHE", "")
                )
            if args[:2] == ["env", "GOVERSION"]:
                version = Path(__file__).resolve().parent / "go-version"
                print(version.read_text() if version.exists() else "go1.20.14")
            elif args[:1] == ["list"]:
                print("example.com/repo/pkg")
            elif args[:1] == ["test"] and any(a.startswith("-fuzz=") for a in args):
                print("ARGS " + json.dumps(args))
                print("fuzz: elapsed: 1s, execs: 42 (42/sec), new interesting: 0 (total: 1)")
                plan = root / "go-plan"
                if plan.exists():
                    data = plan.read_bytes()
                    directory = root / "testdata/fuzz/FuzzFake"
                    directory.mkdir(parents=True, exist_ok=True)
                    name = hashlib.sha256(data).hexdigest()[:16]
                    (directory / name).write_bytes(data)
                    print(f"Failing input written to testdata/fuzz/FuzzFake/{name}")
                    sys.exit(1)
            elif args[:1] == ["test"]:
                print("ARGS " + json.dumps(args))
                print("GOTRACEBACK " + os.environ.get("GOTRACEBACK", ""))
                pattern = next(a[5:] for a in args if a.startswith("-run="))
                name = pattern.split("/")[-1].removeprefix("^").removesuffix("$")
                data = (root / "testdata/fuzz/FuzzFake" / name).read_bytes()
                print(f"=== RUN   FuzzFake/{name}")
                if b"fail" in data:
                    print(f"    {root}/fuzz_test.go:5: t.Error")
                    print(f"--- FAIL: FuzzFake/{name} (0.00s)")
                    sys.exit(1)
                if b"panic" in data:
                    print("panic: runtime error: index out of range [1] with length 1")
                    print("goroutine 8 [running]:")
                    print(
                        f"example.com/repo/pkg.FuzzFake.func1(0x0)\\t"
                        f"{root}/fuzz_test.go:2 +0x1"
                    )
                    print(
                        f"testing.(*F).Fuzz.func1(0x0)\\t"
                        f"{root}/testing/fuzz.go:123 +0x1"
                    )
                    sys.exit(1)
                if b"timeout" in data:
                    print("panic: test timed out after 10s")
                    print("goroutine 8 [running]:")
                    print(
                        f"example.com/repo/pkg.FuzzFake.func1(0x0)\\t"
                        f"{root}/fuzz_test.go:2 +0x1"
                    )
                    sys.exit(1)
                if b"skip" in data:
                    print(f"--- SKIP: FuzzFake/{name} (0.00s)")
                    sys.exit(0)
                print(f"--- PASS: FuzzFake/{name} (0.00s)")
            else:
                sys.exit(2)
            """
        ),
        encoding="utf-8",
    )
    go.chmod(0o755)
    output = tmp_path / "go-out"
    scratch = tmp_path / "go-scratch"
    output.mkdir()
    scratch.mkdir()
    return fr.Fuzzer(
        root,
        fr.RunnerTools(
            None,
            fr.GoToolchain(
                go,
                tmp_path / "gomodcache",
                tmp_path / "gocache",
            ),
        ),
        output,
        scratch,
        source,
    )


def saved(state: Path, *inputs: bytes) -> Path:
    """Write saved failing inputs into a harness state directory."""
    failures = state / "failures"
    failures.mkdir(parents=True)
    for data in inputs:
        _ = (failures / fs.sha1_hex(data)).write_bytes(data)
    return failures


def test_budget_is_divided_only_past_the_total() -> None:
    """Harnesses keep fuzz_seconds until the total would pass 45 minutes."""
    assert fs.fuzz_budget(9, 300) == 300
    assert fs.fuzz_budget(10, 300) == 270
    assert fs.fuzz_budget(3, 1200) == 900
    assert fs.fuzz_budget(10_000, 300) == 1


def test_replayed_input_that_passes_is_dropped(tmp_path: Path) -> None:
    """A saved input that now passes is deleted and counted as fixed."""
    runner = fuzzer(tmp_path)
    failures = saved(tmp_path / "state", b"fine now")
    run = fr.HarnessRun(HARNESS, 1)
    assert runner.replay(run, failures, {}) == set()
    assert list(failures.iterdir()) == []
    assert run.fixed == 1
    assert run.processes[0].input is None
    assert run.processes[0].fixed is None


def test_replayed_input_that_passes_names_how_it_failed(tmp_path: Path) -> None:
    """A passing replay names every way it failed and keeps its evidence."""
    runner = fuzzer(tmp_path)
    state = tmp_path / "state"
    failures = saved(state, b"fine now")
    prior = [
        [fc.UNCAUGHT, "ValueError", "pkg/core.py", "check", "2"],
        [fc.TIMEOUT, "", "pkg/core.py", "spin", "4"],
    ]
    name = fs.sha1_hex(b"fine now")
    evidence = {name: prior}
    run = fr.HarnessRun(HARNESS, 1)
    _ = runner.replay(run, failures, evidence)
    assert run.processes[0].fixed == prior
    assert run.processes[0].as_json()["fixed"] == prior
    handed = run.processes[0].input
    assert handed is not None
    assert (tmp_path / "out" / handed).read_bytes() == b"fine now"
    assert list(failures.iterdir()) == []
    assert (state / fc.PENDING / name).read_bytes() == b"fine now"
    fs.save_evidence(state, evidence)
    assert fs.load_evidence(state) == {name: prior}


def test_passing_input_waits_for_a_publication(tmp_path: Path) -> None:
    """A passing input replays again until a published state drops it."""
    state = tmp_path / "state"
    harness = state / "abc"
    _ = saved(harness, b"crash")
    (harness / fc.PENDING).mkdir()
    _ = (harness / fc.PENDING / "passed").write_bytes(b"fine now")
    _ = (state / fc.STATE_MARKER).write_text("{}", encoding="utf-8")
    assert fs.prepare_state(state, {"abc"}, "fuzz-state/o/r/1-1")
    assert sorted(path.name for path in (harness / "failures").iterdir()) == sorted(
        [fs.sha1_hex(b"crash"), "passed"]
    )
    assert not (harness / fc.PENDING).exists()
    (harness / fc.PENDING).mkdir()
    _ = (harness / "failures" / "passed").replace(harness / fc.PENDING / "passed")
    assert fs.prepare_state(state, {"abc"}, "fuzz-state/o/r/2-1", published=True)
    assert [path.name for path in (harness / "failures").iterdir()] == [
        fs.sha1_hex(b"crash")
    ]
    assert not (harness / fc.PENDING).exists()


def test_passing_inputs_count_against_the_cap(tmp_path: Path) -> None:
    """An input awaiting publication keeps its room from a new failure."""
    runner = fuzzer(tmp_path, b"slow down")
    state = tmp_path / "state"
    _ = saved(state, *(f"crash {n:02d}".encode() for n in range(fc.MAX_FAILURES - 1)))
    (state / fc.PENDING).mkdir()
    _ = (state / fc.PENDING / "passed").write_bytes(b"fine now")
    run = runner.harness(HARNESS, 1, state)
    assert run.unretained


def test_replayed_input_that_fails_is_kept(tmp_path: Path) -> None:
    """A saved input that still fails is kept and handed over."""
    runner = fuzzer(tmp_path)
    failures = saved(tmp_path / "state", b"crash me")
    run = fr.HarnessRun(HARNESS, 1)
    evidence: dict[str, list[list[str]]] = {}
    known = runner.replay(run, failures, evidence)
    assert known == {(fc.UNCAUGHT, "ValueError", "pkg/core.py", "check")}
    assert evidence == {
        fs.sha1_hex(b"crash me"): [
            [fc.UNCAUGHT, "ValueError", "pkg/core.py", "check", "2"]
        ]
    }
    assert len(list(failures.iterdir())) == 1
    assert run.fixed == 0
    assert run.processes[0].held is None
    handed = run.processes[0].input
    assert handed is not None
    assert (runner.output / handed).read_bytes() == b"crash me"


def test_colliding_inputs_keep_their_own_handover_bytes(tmp_path: Path) -> None:
    """Two replays whose inputs share a SHA-1 hand over distinct files."""
    runner = fuzzer(tmp_path)
    failures = tmp_path / "state" / "failures"
    failures.mkdir(parents=True)
    _ = (failures / "a").write_bytes(b"crash me")
    _ = (failures / "b").write_bytes(b"fine now")
    prior = [[fc.UNCAUGHT, "KeyError", "pkg/core.py", "check", "2"]]
    run = fr.HarnessRun(HARNESS, 1)
    with mock.patch.object(fr, "sha1_hex", return_value="0" * 40):
        _ = runner.replay(run, failures, {"b": prior})
    handed = [process.input for process in run.processes]
    assert None not in handed
    assert len(set(handed)) == 2
    assert [(runner.output / cast("str", name)).read_bytes() for name in handed] == [
        b"crash me",
        b"fine now",
    ]


def test_replay_that_fails_another_way_holds_the_old_way(tmp_path: Path) -> None:
    """A changed failure keeps the identity it was published under."""
    runner = fuzzer(tmp_path)
    failures = saved(tmp_path / "state", b"crash me")
    old = [fc.UNCAUGHT, "KeyError", "pkg/core.py", "check", "2"]
    moved = [fc.UNCAUGHT, "ValueError", "pkg/core.py", "check", "1"]
    name = fs.sha1_hex(b"crash me")
    evidence = {name: [old, moved]}
    run = fr.HarnessRun(HARNESS, 1)
    _ = runner.replay(run, failures, evidence)
    assert run.processes[0].held == [old]
    assert run.processes[0].as_json()["held"] == [old]
    assert evidence == {name: [old, [*moved[:4], "2"]]}
    assert not run.unretained


def test_input_failing_in_too_many_ways_is_unretained(tmp_path: Path) -> None:
    """Past MAX_IDENTITIES ways, the evidence cannot keep every alert open."""
    runner = fuzzer(tmp_path)
    failures = saved(tmp_path / "state", b"crash me")
    prior = [
        [fc.UNCAUGHT, f"Error{n}", "pkg/core.py", "check", "2"]
        for n in range(fc.MAX_IDENTITIES)
    ]
    run = fr.HarnessRun(HARNESS, 1)
    _ = runner.replay(run, failures, {fs.sha1_hex(b"crash me"): prior})
    assert run.unretained


def test_replay_over_the_wall_clock_is_a_harness_error(tmp_path: Path) -> None:
    """A process that overruns its wall-clock limit did not run."""
    runner = fuzzer(tmp_path)
    failures = saved(tmp_path / "state", b"hang")
    run = fr.HarnessRun(HARNESS, 1)
    with mock.patch.object(fr, "REPLAY_WALL", 1):
        known = runner.replay(run, failures, {})
    assert run.processes[0].timed_out
    assert known == {(fc.HARNESS_ERROR, "", HARNESS, fc.PLACEHOLDER)}


def test_new_failure_is_saved(tmp_path: Path) -> None:
    """A failing input the fuzzer finds is saved and handed over."""
    runner = fuzzer(tmp_path, b"crash new")
    state = tmp_path / "state"
    run = runner.harness(HARNESS, 1, state)
    assert [path.read_bytes() for path in (state / "failures").iterdir()] == [
        b"crash new"
    ]
    assert run.executed == 42
    assert run.processes[-1].phase == "fuzz"
    assert run.processes[-1].input is not None
    assert fs.load_evidence(state) == {
        fs.sha1_hex(b"crash new"): [
            [fc.UNCAUGHT, "ValueError", "pkg/core.py", "check", "2"]
        ]
    }


def test_evidence_locates_a_failure_as_the_publish_job_does(tmp_path: Path) -> None:
    """A frame in a file the pristine checkout lacks falls back to the harness."""
    source = tmp_path / "source"
    (source / "fuzz").mkdir(parents=True)
    _ = (source / HARNESS).write_text(FAKE, encoding="utf-8")
    runner = fuzzer(tmp_path, b"crash new", source)
    state = tmp_path / "state"
    _ = runner.harness(HARNESS, 1, state)
    assert fs.load_evidence(state) == {
        fs.sha1_hex(b"crash new"): [
            [fc.UNCAUGHT, "ValueError", HARNESS, "TestOneInput", "3"]
        ]
    }


def test_failure_that_already_fails_the_same_way_is_not_saved(
    tmp_path: Path,
) -> None:
    """A new input reaching a defect a saved input reaches is not saved."""
    runner = fuzzer(tmp_path, b"crash again")
    state = tmp_path / "state"
    _ = saved(state, b"crash first")
    _ = runner.harness(HARNESS, 1, state)
    assert [path.read_bytes() for path in (state / "failures").iterdir()] == [
        b"crash first"
    ]


def test_failure_that_fails_another_way_is_saved(tmp_path: Path) -> None:
    """A new input reaching a different defect is saved beside the old."""
    runner = fuzzer(tmp_path, b"slow down")
    state = tmp_path / "state"
    _ = saved(state, b"crash first")
    _ = runner.harness(HARNESS, 1, state)
    kept = sorted(path.read_bytes() for path in (state / "failures").iterdir())
    assert kept == [b"crash first", b"slow down"]


def test_saved_failures_are_capped(tmp_path: Path) -> None:
    """At most 20 saved inputs survive, none over 1 MiB."""
    failures = saved(tmp_path, *(f"crash {n:02d}".encode() for n in range(25)))
    _ = (failures / "big").write_bytes(b"x" * (fc.MAX_INPUT_BYTES + 1))
    assert fs.cap_failures(failures) == 6
    kept = list(failures.iterdir())
    assert len(kept) == fc.MAX_FAILURES
    assert all(path.stat().st_size <= fc.MAX_INPUT_BYTES for path in kept)


def test_no_room_for_a_new_failure_marks_it_unretained(tmp_path: Path) -> None:
    """A harness at the cap cannot save a new kind of failure."""
    runner = fuzzer(tmp_path, b"slow down")
    state = tmp_path / "state"
    inputs = [f"crash {n:02d}".encode() for n in range(fc.MAX_FAILURES)]
    failures = saved(state, *inputs)
    run = runner.harness(HARNESS, 1, state)
    assert b"slow down" not in [path.read_bytes() for path in failures.iterdir()]
    assert run.unretained


def test_oversized_new_failure_is_unretained(tmp_path: Path) -> None:
    """A new failing input over the size cap cannot be saved."""
    runner = fuzzer(tmp_path, b"crash" + b"x" * fc.MAX_INPUT_BYTES)
    state = tmp_path / "state"
    run = runner.harness(HARNESS, 1, state)
    assert list((state / "failures").iterdir()) == []
    assert run.unretained


def test_colliding_new_failure_keeps_the_saved_input(tmp_path: Path) -> None:
    """A new input whose SHA-1 names a saved input replaces nothing of it."""
    runner = fuzzer(tmp_path, b"slow down")
    state = tmp_path / "state"
    failures = saved(state, b"crash me")
    name = fs.sha1_hex(b"crash me")
    with mock.patch.object(fr, "sha1_hex", return_value=name):
        run = runner.harness(HARNESS, 1, state)
    assert [path.read_bytes() for path in failures.iterdir()] == [b"crash me"]
    assert fs.load_evidence(state) == {
        name: [[fc.UNCAUGHT, "ValueError", "pkg/core.py", "check", "2"]]
    }
    assert run.unretained


def test_known_failure_at_the_cap_is_retained(tmp_path: Path) -> None:
    """At the cap, a failure a saved input already reaches needs no room."""
    runner = fuzzer(tmp_path, b"crash again")
    state = tmp_path / "state"
    _ = saved(state, *(f"crash {n:02d}".encode() for n in range(fc.MAX_FAILURES)))
    run = runner.harness(HARNESS, 1, state)
    assert not run.unretained


def test_fuzz_side_refuses_an_unretained_failure(tmp_path: Path) -> None:
    """The fuzz side hands nothing over when a new input cannot be saved."""
    root = repository(tmp_path / "repo", b"crash" + b"x" * fc.MAX_INPUT_BYTES)
    output = tmp_path / "out"
    code = fp.main(
        [
            "fuzz",
            f"--root={root}",
            f"--source-root={root}",
            f"--python={sys.executable}",
            f"--harnesses={json.dumps([HARNESS])}",
            f"--state={tmp_path / 'state'}",
            f"--output={output}",
            f"--commit={'a' * 40}",
            "--fuzz-seconds=7",
        ]
    )
    assert code == fc.EXIT_REFUSED
    assert not (output / "record.json").exists()
    assert not (tmp_path / "state" / fc.STATE_MARKER).exists()


def test_corpus_past_its_bound_is_merged(tmp_path: Path) -> None:
    """A corpus over the bound is minimised with libFuzzer's merge."""
    runner = fuzzer(tmp_path)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for n in range(5):
        _ = (corpus / str(n)).write_bytes(b"seed")
    run = fr.HarnessRun(HARNESS, 1)
    with mock.patch.object(fr, "MAX_CORPUS_FILES", 3):
        runner.bound_corpus(run, corpus)
    assert sorted(path.name for path in corpus.iterdir()) == ["0", "1"]
    assert run.processes[0].phase == "merge"


def test_state_without_its_marker_is_not_restored(tmp_path: Path) -> None:
    """State a run did not save is discarded and counts as not restored."""
    state = tmp_path / "state"
    _ = saved(state / "abc", b"crash")
    assert not fs.prepare_state(state, {"abc"}, "fuzz-state/o/r/1-1")
    assert list(state.iterdir()) == []


def test_state_is_bounded_and_pruned(tmp_path: Path) -> None:
    """Restored state keeps only known harnesses; oversized state is reset."""
    state = tmp_path / "state"
    _ = saved(state / "abc", b"crash")
    _ = saved(state / "gone", b"crash")
    (state / "abc" / "link").symlink_to("/etc/passwd")
    _ = (state / fc.STATE_MARKER).write_text("{}", encoding="utf-8")
    assert fs.prepare_state(state, {"abc"}, "fuzz-state/o/r/1-1")
    assert sorted(path.name for path in state.iterdir()) == ["abc", fc.STATE_MARKER]
    assert sorted(path.name for path in (state / "abc").iterdir()) == ["failures"]
    with mock.patch.object(fs, "MAX_STATE_FILES", 1):
        assert not fs.prepare_state(state, {"abc"}, "fuzz-state/o/r/1-1")
    assert list(state.iterdir()) == []


def test_fuzz_side_writes_the_run_record(tmp_path: Path) -> None:
    """The fuzz side records commit, harnesses, seconds and versions.

    It hands the restored evidence binding over as it found it.
    """
    root = repository(tmp_path / "repo", b"crash new")
    output = tmp_path / "out"
    binding = tmp_path / "binding.json"
    _ = binding.write_bytes(b'{"unchecked": true}')
    code = fp.main(
        [
            "fuzz",
            f"--root={root}",
            f"--source-root={root}",
            f"--python={sys.executable}",
            f"--harnesses={json.dumps([HARNESS])}",
            f"--state={tmp_path / 'state'}",
            f"--output={output}",
            f"--commit={'a' * 40}",
            "--fuzz-seconds=7",
            f"--binding={binding}",
        ]
    )
    assert code == 0
    assert (output / "binding.json").read_bytes() == b'{"unchecked": true}'
    record = cast(
        "dict[str, object]",
        json.loads((output / "record.json").read_text(encoding="utf-8")),
    )
    assert record["commit"] == "a" * 40
    assert record["restored"] is False
    assert record["python"] == sys.version.split()[0]
    harnesses = cast("list[dict[str, object]]", record["harnesses"])
    assert [(item["path"], item["seconds"]) for item in harnesses] == [(HARNESS, 7)]
    assert (tmp_path / "state" / fc.STATE_MARKER).is_file()


def test_fuzz_side_refuses_a_harness_that_is_not_a_file(tmp_path: Path) -> None:
    """A harness path that names no regular file stops the run."""
    root = repository(tmp_path / "repo")
    code = fp.main(
        [
            "fuzz",
            f"--root={root}",
            f"--source-root={root}",
            f"--python={sys.executable}",
            '--harnesses=["fuzz/missing.py"]',
            f"--state={tmp_path / 'state'}",
            f"--output={tmp_path / 'out'}",
            f"--commit={'a' * 40}",
        ]
    )
    assert code == fc.EXIT_REFUSED


def test_go_environment_is_isolated_and_uses_external_caches(tmp_path: Path) -> None:
    """Go inherits no Python variables and uses isolated external caches."""
    runner = go_fuzzer(tmp_path)
    env = runner.go_environment()
    assert env["GOPROXY"] == "off"
    assert env["GOTOOLCHAIN"] == "local"
    assert env["GOWORK"] == "off"
    assert env["GOFLAGS"] == "-mod=readonly"
    assert env["GOENV"] == "off"
    assert env["CGO_ENABLED"] == "0"
    assert env["GOSUMDB"] == "sum.golang.org"
    assert env["GONOSUMDB"] == ""
    assert env["GONOSUMCHECK"] == ""
    assert env["GOPRIVATE"] == ""
    assert env["GONOPROXY"] == ""
    assert env["GOINSECURE"] == ""
    assert env["GOMODCACHE"] == str(tmp_path / "gomodcache")
    assert env["GOCACHE"] == str(tmp_path / "gocache")
    assert not any(key.startswith("PYTHON") for key in env)
    assert not Path(env["GOCACHE"]).is_relative_to(runner.root)
    assert not Path(env["GOMODCACHE"]).is_relative_to(runner.root)


def test_go_fuzz_confirms_and_saves_new_failure(tmp_path: Path) -> None:
    """A discovered Go corpus input is kept only after its single-input failure."""
    data = b'go test fuzz v1\n[]byte("fail")\n'
    runner = go_fuzzer(tmp_path, data)
    state = tmp_path / "state"
    run = runner.harness(GO_TARGET, 1, state)
    name = fs.sha1_hex(data)
    assert (state / "failures" / name).read_bytes() == data
    assert run.executed == 42
    assert [process.phase for process in run.processes] == ["fuzz", "fuzz"]
    assert run.processes[-1].input is not None
    assert fs.load_evidence(state)[name] == [
        [fc.GO_FAILURE, "", GO_FILE, "FuzzFake", "5"]
    ]
    command = json.loads(
        (runner.output / run.processes[0].log)
        .read_text()
        .split("ARGS ", 1)[1]
        .splitlines()[0]
    )
    assert command == [
        "test",
        "-run=^$",
        "-fuzz=^FuzzFake$",
        "-fuzztime=1s",
        "-fuzzminimizetime=30s",
        "-parallel=1",
        "-vet=off",
        "-exec=prlimit --as=2147483648 --",
        ".",
    ]
    assert (
        f"CWD {runner.root / 'pkg'}"
        in (runner.root / "pkg" / "go-invocations").read_text()
    )
    assert fs.sha256_hex(data)[:16] != name[:16]


def test_go_commands_run_in_exact_package_directory(tmp_path: Path) -> None:
    """Go package patterns cannot expand a path containing literal dots."""
    runner = go_fuzzer(tmp_path)
    package = runner.root / "api...v2"
    package.mkdir()
    (package / "fuzz_test.go").write_text("package pkg\n", encoding="utf-8")
    (package / "apiWildcardv2").mkdir()
    source_package = runner.source / "api...v2"
    source_package.mkdir()
    (source_package / "fuzz_test.go").write_text("package pkg\n", encoding="utf-8")
    runner.harness("api...v2/fuzz_test.go:FuzzFake", 1, tmp_path / "state")

    invocations = (package / "go-invocations").read_text().splitlines()
    assert len(invocations) == 2
    for invocation in invocations:
        cwd, args = invocation.split(" ARGS ", 1)
        command = json.loads(args)
        assert command[-1] == "."
        assert cwd == f"CWD {package}"


def test_go_fuzz_skips_unmarked_corpus_directories(tmp_path: Path) -> None:
    """Go's ignored corpus subdirectories are not treated as crash files."""
    runner = go_fuzzer(tmp_path)
    corpus = runner.root / "pkg" / "testdata" / "fuzz" / "FuzzFake"
    (corpus / "checked-in").mkdir(parents=True)
    (corpus / "checked-in" / "note").write_text("not a corpus file", encoding="utf-8")
    run = runner.harness(GO_TARGET, 1, tmp_path / "state")
    assert not run.unretained


def test_go_fuzz_refuses_a_crash_marker_that_names_a_directory(
    tmp_path: Path,
) -> None:
    """A marked corpus directory cannot stand in for a crash input."""
    runner = go_fuzzer(tmp_path)
    corpus = runner.root / "pkg" / "testdata" / "fuzz" / "FuzzFake"
    (corpus / "marked").mkdir(parents=True)
    with mock.patch.object(runner.go_runner, "_run_fuzz", return_value={"marked"}):
        run = runner.harness(GO_TARGET, 1, tmp_path / "state")
    assert run.unretained


def test_go_passing_confirmation_saves_nothing(tmp_path: Path) -> None:
    """A Go finding that passes confirmation is warned about, not retained."""
    data = b'go test fuzz v1\n[]byte("pass")\n'
    runner = go_fuzzer(tmp_path, data)
    state = tmp_path / "state"
    run = runner.harness(GO_TARGET, 1, state)
    assert list((state / "failures").iterdir()) == []
    assert not run.unretained
    confirmation = run.processes[-1]
    assert confirmation.phase == "fuzz"
    assert confirmation.input is not None
    assert (runner.output / confirmation.input).read_bytes() == data


def test_go_missing_marked_failure_input_refuses_handover(tmp_path: Path) -> None:
    """A fuzz crash marker without its named corpus input is not a pass."""
    runner = go_fuzzer(tmp_path)
    state = tmp_path / "state"
    expected = "a" * 40
    with mock.patch.object(runner.go_runner, "_run_fuzz", return_value={expected}):
        run = runner.harness(GO_TARGET, 1, state)
    assert run.unretained


def test_go_fuzz_ignores_crash_markers_for_other_targets(tmp_path: Path) -> None:
    """Only active-target crash markers can trigger a corpus replay."""
    runner = go_fuzzer(tmp_path)
    run = fr.HarnessRun(GO_TARGET, 1)
    state = tmp_path / "state"
    (state / "corpus").mkdir(parents=True)
    output = (
        "Failing input written to testdata/fuzz/FuzzFake/"
        + "a" * 16
        + "\nFailing input written to testdata/fuzz/FuzzOther/"
        + "b" * 16
        + "\n"
    )
    probe = fr.Process("fuzz", "logs/probe.log", 0, timed_out=False)
    process = fr.Process("fuzz", "logs/fuzz.log", 1, timed_out=False)
    with (
        mock.patch.object(
            runner.go_runner,
            "run",
            side_effect=[
                (probe, "example.com/repo/pkg\n"),
                (process, output),
            ],
        ),
        mock.patch.object(runner.go_runner, "_confirm_failures") as confirm,
    ):
        runner.go_runner.fuzz(run, state, set(), {})
    assert confirm.call_args.args[-1] == {"a" * 16}


def test_go_large_log_preserves_crash_classification_evidence(tmp_path: Path) -> None:
    """A bounded Go log retains its input marker and both relevant stacks."""
    name = "a" * 40
    log = tmp_path / "large-go.log"
    source = str(tmp_path / "target/pkg/fuzz_test.go")
    log.write_text(
        f"=== RUN   FuzzFake/{name}\n"
        "panic: runtime error: index out of range\n"
        "goroutine 8 [running]:\n"
        "example.com/pkg.crash(0x0)\n"
        f"\t{source}:9 +0x1\n"
        + ("noise from a long traceback\n" * (fc.LOG_LIMIT // 20))
        + "goroutine 9 [chan receive]:\n"
        "example.com/pkg.FuzzFake.func1(0x0)\n"
        f"\t{source}:7 +0x1\n"
        "testing.(*F).Fuzz.func1(0x0)\n"
        f"\t{tmp_path}/go/src/testing/fuzz.go:123 +0x1\n",
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    assert log.stat().st_size <= fc.LOG_LIMIT
    failure = fc.classify_go(
        fc.read_log(log),
        1,
        timed_out=False,
        target=GO_TARGET,
        name=name,
    )
    assert failure == fc.Failure(
        fc.GO_PANIC,
        "IndexOutOfRange",
        (
            fc.Frame(
                source,
                9,
                "example.com/pkg.crash(0x0)",
            ),
        ),
    )


def test_go_large_log_preserves_named_input_verdict(tmp_path: Path) -> None:
    """A replay's named verdict survives when it falls outside the tail."""
    name = "a" * 40
    log = tmp_path / "large-go-replay.log"
    run = f"=== RUN   FuzzFake/{name}\n"
    verdict = f"\t--- PASS: FuzzFake/{name} (0.00s)\n"
    log.write_text(run + ("noise\n" * (fc.LOG_LIMIT // 8)) + verdict)

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)

    assert compacted.index(run.rstrip()) < compacted.index(verdict.rstrip())
    assert (
        fc.classify_go(
            compacted,
            0,
            timed_out=False,
            target=GO_TARGET,
            name=name,
        )
        is None
    )


def test_go_large_log_preserves_failed_input_source_diagnostic(
    tmp_path: Path,
) -> None:
    """A compacted failure keeps the source location tied to its verdict."""
    name = "a" * 40
    log = tmp_path / "large-go-failure.log"
    run = f"=== RUN   FuzzFake/{name}\n"
    diagnostic = "    pkg/helper_test.go:27: assertion failed\n"
    verdict = f"\t--- FAIL: FuzzFake/{name} (0.00s)\n"
    log.write_text(
        run
        + ("unrelated output that should be compacted\n" * (fc.LOG_LIMIT // 16))
        + diagnostic
        + verdict
        + ("more unrelated output\n" * (fc.LOG_LIMIT // 16)),
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)
    failure = fc.classify_go(
        compacted,
        1,
        timed_out=False,
        target=GO_TARGET,
        name=name,
    )

    assert diagnostic in compacted
    assert failure == fc.Failure(
        fc.GO_FAILURE,
        frames=(fc.Frame("pkg/helper_test.go", 27, "FuzzFake"),),
    )


def test_go_compaction_preserves_multiple_failed_input_locations(
    tmp_path: Path,
) -> None:
    """Compacted FAIL logs retain enough locations to avoid false attribution."""
    name = "a" * 40
    log = tmp_path / "ambiguous-go-failure.log"
    run = f"=== RUN   FuzzFake/{name}\n"
    first = "    pkg/helper_test.go:27: context log\n"
    second = "    pkg/helper_test.go:31: assertion failed\n"
    verdict = f"--- FAIL: FuzzFake/{name} (0.00s)\n"
    log.write_text(
        run
        + first
        + ("unrelated output that should be compacted\n" * (fc.LOG_LIMIT // 16))
        + second
        + verdict,
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)
    failure = fc.classify_go(
        compacted,
        1,
        timed_out=False,
        target=GO_TARGET,
        name=name,
    )

    assert first in compacted
    assert second in compacted
    assert failure == fc.Failure(
        fc.GO_FAILURE,
        frames=(fc.Frame(GO_FILE, 1, "FuzzFake"),),
    )


def test_go_compaction_preserves_locations_from_oversized_diagnostics(
    tmp_path: Path,
) -> None:
    """Long assertion text cannot crowd another source location out."""
    name = "a" * 40
    log = tmp_path / "oversized-go-diagnostics.log"
    run = f"=== RUN   FuzzFake/{name}\n"
    first = "    first/helper.go:27: " + ("x" * (10 << 10)) + "\n"
    second = "    second/helper.go:31: " + ("y" * (10 << 10)) + "\n"
    verdict = f"--- FAIL: FuzzFake/{name} (0.00s)\n"
    noise = "unrelated output\n" * 8000
    log.write_text(run + noise + first + noise + second + verdict + noise)

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)
    failure = fc.classify_go(
        compacted,
        1,
        timed_out=False,
        target=GO_TARGET,
        name=name,
    )

    assert "first/helper.go:27: " in compacted
    assert "second/helper.go:31: " in compacted
    assert failure == fc.Failure(
        fc.GO_FAILURE,
        frames=(fc.Frame(GO_FILE, 1, "FuzzFake"),),
    )


def test_go_compaction_matches_classifier_location_filter(tmp_path: Path) -> None:
    """Ignored and duplicate locations cannot hide a meaningful diagnostic."""
    name = "a" * 40
    noise = "unrelated output\n" * 8000
    cases = (
        "    one.go:1: ignored\n    two.go:2: ignored\n    pkg/actual.go:3: failure\n",
        (
            "    pkg/./actual.go:03: context\n    pkg/actual.go:3: duplicate\n"
            "    pkg/other.go:4: failure\n"
        ),
    )
    for index, diagnostics in enumerate(cases):
        log = tmp_path / f"locations-{index}.log"
        original = (
            f"=== RUN   FuzzFake/{name}\n"
            + noise
            + diagnostics
            + noise
            + f"--- FAIL: FuzzFake/{name} (0.00s)\n"
            + noise
        )
        log.write_text(original, encoding="utf-8")
        expected = fc.classify_go(
            original, 1, timed_out=False, target=GO_TARGET, name=name
        )
        fs.truncate_log(log, "go")
        assert (
            fc.classify_go(
                fc.read_log(log), 1, timed_out=False, target=GO_TARGET, name=name
            )
            == expected
        )


def test_go_large_log_preserves_the_final_execution_count(tmp_path: Path) -> None:
    """Progress alone identifies a Go campaign and survives compaction."""
    progress = "fuzz: elapsed: 300s, execs: 123 (123/sec)\n"
    log = tmp_path / "large-go-progress.log"
    log.write_text(
        "noise\n" * (fc.LOG_LIMIT // 8)
        + progress
        + ("more noise\n" * (fc.LOG_LIMIT // 8)),
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)

    assert log.stat().st_size <= fc.LOG_LIMIT
    assert progress in compacted
    assert fs.executed_units(compacted, "go") == 123


def test_go_large_log_preserves_crash_marker(tmp_path: Path) -> None:
    """A compacted failed campaign retains its marker for replay classification."""
    marker = "Failing input written to testdata/fuzz/FuzzFake/abcdef0123456789\n"
    log = tmp_path / "large-go-crash-marker.log"
    log.write_text(marker + ("noise\n" * (fc.LOG_LIMIT // 8)), encoding="utf-8")

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)

    assert marker in compacted
    assert (
        fc.classify_go(
            compacted,
            1,
            timed_out=False,
            target=GO_TARGET,
            name=None,
        )
        is None
    )


def test_go_large_log_preserves_indented_crash_marker_in_middle(
    tmp_path: Path,
) -> None:
    """A whitespace-prefixed crash marker survives between log boundaries."""
    marker = " \tFailing input written to testdata/fuzz/FuzzFake/abcdef0123456789\n"
    noise = "unrelated output that should be compacted\n"
    log = tmp_path / "large-go-indented-crash-marker.log"
    repetitions = fc.LOG_LIMIT // len(noise)
    log.write_text(
        noise * repetitions + marker + noise * repetitions,
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)

    assert log.stat().st_size <= fc.LOG_LIMIT
    assert marker in compacted


def test_go_large_log_preserves_f_runner_setup_frames(tmp_path: Path) -> None:
    """A compacted replay keeps fRunner and its adjacent target frames."""
    log = tmp_path / "large-go-setup-timeout.log"
    target_file = str(tmp_path / "target/pkg/fuzz_test.go")
    noise = "unrelated(0x0)\n\t/tmp/unrelated.go:1 +0x1\n"
    repetitions = fc.LOG_LIMIT // len(noise)
    log.write_text(
        "panic: test timed out after 10s\n"
        "goroutine 8 [running]:\n" + noise * repetitions + "goroutine 9 [running]:\n"
        "example.com/pkg.FuzzFake(0x0)\n"
        f"\t{target_file}:9 +0x1\n"
        "testing.fRunner(0x0)\n"
        f"\t{tmp_path}/go/src/testing/fuzz.go:123 +0x1\n"
        "testing.tRunner(0x0)\n"
        f"\t{tmp_path}/go/src/testing/testing.go:100 +0x1\n" + noise * repetitions,
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)
    failure = fc.classify_go(
        compacted,
        1,
        timed_out=False,
        target=GO_TARGET,
        name="a" * 40,
    )

    assert "testing.fRunner" in compacted
    assert failure is not None
    assert failure.rule == fc.TIMEOUT
    assert fc.Frame(target_file, 9, "example.com/pkg.FuzzFake(0x0)") in failure.frames


def test_go_large_log_keeps_callback_across_reflection_frames(
    tmp_path: Path,
) -> None:
    """A reflection stack cannot evict the fuzz callback from timeout evidence."""
    name = "a" * 40
    log = tmp_path / "large-go-reflection-timeout.log"
    target_file = str(tmp_path / "target/pkg/fuzz_test.go")
    noise = "unrelated output that should be compacted\n"
    repetitions = fc.LOG_LIMIT // len(noise)
    log.write_text(
        f"=== RUN   FuzzFake/{name}\n"
        "panic: test timed out after 10s\n"
        "goroutine 8 [running]:\n"
        + noise * repetitions
        + "example.com/pkg.FuzzFake.func1(0x0)\n"
        + f"\t{target_file}:9 +0x1\n"
        + "reflect.Value.call(0x0)\n"
        + "\t/usr/local/go/src/reflect/value.go:1 +0x1\n"
        + "reflect.Value.Call(0x0)\n"
        + "\t/usr/local/go/src/reflect/value.go:2 +0x1\n"
        + "testing.(*F).Fuzz.func1(0x0)\n"
        + "\t/usr/local/go/src/testing/fuzz.go:3 +0x1\n"
        + "testing.tRunner(0x0)\n"
        + "\t/usr/local/go/src/testing/testing.go:4 +0x1\n",
        encoding="utf-8",
    )

    fs.truncate_log(log, "go")
    compacted = fc.read_log(log)
    failure = fc.classify_go(
        compacted,
        1,
        timed_out=False,
        target=GO_TARGET,
        name=name,
    )

    assert "example.com/pkg.FuzzFake.func1(0x0)" in compacted
    assert failure == fc.Failure(
        fc.TIMEOUT,
        frames=(
            fc.Frame(target_file, 9, "example.com/pkg.FuzzFake.func1(0x0)"),
            fc.Frame(
                "/usr/local/go/src/reflect/value.go", 1, "reflect.Value.call(0x0)"
            ),
            fc.Frame(
                "/usr/local/go/src/reflect/value.go", 2, "reflect.Value.Call(0x0)"
            ),
            fc.Frame(
                "/usr/local/go/src/testing/fuzz.go",
                3,
                "testing.(*F).Fuzz.func1(0x0)",
            ),
            fc.Frame(
                "/usr/local/go/src/testing/testing.go",
                4,
                "testing.tRunner(0x0)",
            ),
        ),
    )


def test_executed_units_uses_the_selected_engine() -> None:
    """Python stats remain authoritative when logs also contain Go output."""
    log = "stat::number_of_executed_units: 12\nfuzz: elapsed: 1s, execs: 34 (34/sec)\n"

    assert fs.executed_units(log, "python") == 12
    assert fs.executed_units(log, "go") == 34


def test_python_large_log_uses_tail_without_go_compaction(tmp_path: Path) -> None:
    """Oversized Python logs keep the fast direct tail-read path."""
    log = tmp_path / "large-python.log"
    log.write_bytes(b"x" * (fc.LOG_LIMIT + 1) + b"tail")

    with mock.patch.object(fs, "compact_go_log", side_effect=AssertionError):
        fs.truncate_log(log, "python")

    assert log.read_bytes() == b"x" * (fc.LOG_LIMIT - 4) + b"tail"


def test_go_replay_refuses_a_symlinked_testdata_component(tmp_path: Path) -> None:
    """Saved Go input replay never writes through a symlinked corpus directory."""
    runner = go_fuzzer(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (runner.root / "pkg" / "testdata").symlink_to(outside, target_is_directory=True)
    path = tmp_path / "saved"
    data = b'go test fuzz v1\n[]byte("fail")\n'
    path.write_bytes(data)
    run = fr.HarnessRun(GO_TARGET, 1)
    process, text, replayed = runner.replay_input(run, path)
    assert process.exit_code == 1
    assert "refused" in text
    assert replayed == data
    assert list(outside.iterdir()) == []


def test_go_fuzz_does_not_scan_or_delete_through_symlinked_corpus_paths(
    tmp_path: Path,
) -> None:
    """Go fuzzing refuses symlinked corpus paths before starting a campaign."""
    for index, parent in enumerate(("testdata", "fuzz")):
        data = b'go test fuzz v1\n[]byte("fail")\n'
        runner = go_fuzzer(tmp_path / str(index), data)
        outside = tmp_path / f"outside-{index}"
        outside.mkdir()
        testdata = runner.root / "pkg" / "testdata"
        if parent == "testdata":
            testdata.symlink_to(outside, target_is_directory=True)
        else:
            testdata.mkdir()
            (testdata / "fuzz").symlink_to(outside, target_is_directory=True)
        run = runner.harness(GO_TARGET, 1, tmp_path / f"state-{index}")
        assert list(outside.iterdir()) == []
        invocations_path = runner.root / "pkg" / "go-invocations"
        invocations = invocations_path.read_text() if invocations_path.exists() else ""
        assert not any(
            "-fuzz=" in json.loads(line.split(" ARGS ", 1)[1])
            for line in invocations.splitlines()
        )
        assert run.unretained


def test_go_unconfirmed_harness_error_refuses_handover(tmp_path: Path) -> None:
    """A failed confirmation that cannot be classified refuses publication."""
    data = b'go test fuzz v1\n[]byte("timeout")\n'
    runner = go_fuzzer(tmp_path, data)
    state = tmp_path / "state"

    def timed_out_replay(
        replay_run: fr.HarnessRun, _path: Path, *, phase: str = "replay"
    ) -> tuple[fr.Process, str, bytes]:
        process = fr.Process(phase, "logs/replay.log", None, timed_out=True)
        replay_run.processes.append(process)
        return process, "", data

    with mock.patch.object(runner, "replay_input", timed_out_replay):
        run = runner.harness(GO_TARGET, 1, state)
    assert run.unretained


def test_go_state_discards_headerless_saved_inputs(tmp_path: Path) -> None:
    """Only Go fuzz corpus data survives the Go failure cap."""
    failures = tmp_path / "failures"
    failures.mkdir()
    good = failures / "good"
    bad = failures / "bad"
    good.write_bytes(b'go test fuzz v1\n[]byte("x")\n')
    bad.write_bytes(b"not a Go corpus\n")
    assert fs.cap_failures(failures, go=True) == 1
    assert [path.name for path in failures.iterdir()] == ["good"]


def test_go_replay_keeps_a_failing_input_and_moves_a_pass_to_pending(
    tmp_path: Path,
) -> None:
    """Go replays use strict verdicts and the shared pending evidence path."""
    data = b'go test fuzz v1\n[]byte("fail")\n'
    runner = go_fuzzer(tmp_path)
    failures = saved(tmp_path / "state", data)
    identity = [fc.GO_FAILURE, "", GO_FILE, "FuzzFake", "5"]
    evidence = {fs.sha1_hex(data): [identity]}
    run = fr.HarnessRun(GO_TARGET, 1)
    known = runner.replay(run, failures, evidence)
    assert known == {(fc.GO_FAILURE, "", GO_FILE, "FuzzFake")}
    assert run.processes[0].phase == "replay"
    assert run.processes[0].held is None

    passed = b'go test fuzz v1\n[]byte("pass")\n'
    failures = saved(tmp_path / "passing-state", passed)
    name = fs.sha1_hex(passed)
    evidence = {name: [identity]}
    run = fr.HarnessRun(GO_TARGET, 1)
    assert runner.replay(run, failures, evidence) == set()
    process = run.processes[0]
    assert process.fixed == [identity]
    assert (failures.parent / fc.PENDING / name).read_bytes() == passed
    assert process.input is not None


def test_go_passing_replay_without_evidence_still_hands_over_input(
    tmp_path: Path,
) -> None:
    """A passing saved Go input is attached even when evidence is absent."""
    runner = go_fuzzer(tmp_path)
    data = b'go test fuzz v1\n[]byte("pass")\n'
    failures = saved(tmp_path / "state", data)
    run = fr.HarnessRun(GO_TARGET, 1)
    assert runner.replay(run, failures, {}) == set()
    process = run.processes[0]
    assert process.fixed is None
    assert process.input is not None
    assert (runner.output / process.input).read_bytes() == data


def test_go_single_input_verdicts_cover_pass_skip_failure_panic_and_timeout(
    tmp_path: Path,
) -> None:
    """Each Go replay verdict is classified from the single-input test log."""
    runner = go_fuzzer(tmp_path)
    expectations = (
        (b'go test fuzz v1\n[]byte("pass")\n', None),
        (b'go test fuzz v1\n[]byte("skip")\n', None),
        (b'go test fuzz v1\n[]byte("fail")\n', fc.GO_FAILURE),
        (b'go test fuzz v1\n[]byte("panic")\n', fc.GO_PANIC),
        (b'go test fuzz v1\n[]byte("timeout")\n', fc.TIMEOUT),
    )
    for data, expected in expectations:
        path = tmp_path / "input"
        path.write_bytes(data)
        run = fr.HarnessRun(GO_TARGET, 1)
        process, text, replayed = runner.replay_input(run, path)
        found = runner.signature(run, text, process, name=fs.sha1_hex(replayed))
        assert (found.signature[0] if found else None) == expected
        command = json.loads(text.split("ARGS ", 1)[1].splitlines()[0])
        assert "GOTRACEBACK all" in text
        assert command == [
            "test",
            f"-run=^FuzzFake$/^{fs.sha1_hex(data)}$",
            "-count=1",
            "-v",
            "-vet=off",
            "-timeout=10s",
            "-exec=prlimit --as=2147483648 --",
            ".",
        ]
        assert (
            f"CWD {runner.root / 'pkg'}"
            in (runner.root / "pkg" / "go-invocations").read_text()
        )


def test_go_replay_requests_full_paths_on_go_121_and_later(
    tmp_path: Path,
) -> None:
    """Go versions with -fullpath retain source paths in test diagnostics."""
    runner = go_fuzzer(tmp_path)
    go = runner.tools.go
    assert go is not None
    (go.executable.parent / "go-version").write_text("go1.26.0", encoding="utf-8")
    data = b'go test fuzz v1\n[]byte("fail")\n'
    path = tmp_path / "input"
    path.write_bytes(data)
    run = fr.HarnessRun(GO_TARGET, 1)
    _, text, _ = runner.replay_input(run, path)
    command = json.loads(text.split("ARGS ", 1)[1].splitlines()[0])
    assert "-fullpath" in command


def test_go_log_compaction_keeps_clipped_panic_lines_within_budget(
    tmp_path: Path,
) -> None:
    """A clipped panic line retains its classification within the byte cap."""
    line_limit = 16 << 10
    log = tmp_path / "long-panic.log"
    panic = b"panic: " + b"x" * line_limit
    log.write_bytes(
        b"fuzz: elapsed: 1s, execs: 1 (1/sec)\n"
        + b"noise\n" * 14000
        + panic
        + b"\n"
        + b"noise\n" * 14000
    )
    compacted = compact_go_log(log)
    assert compacted is not None
    panic_line = next(
        line
        for line in compacted.splitlines(keepends=True)
        if line.startswith(b"panic: ")
    )
    assert len(panic_line) == line_limit


def test_mixed_engines_share_one_fuzz_budget(tmp_path: Path) -> None:
    """Python and Go harnesses use the same per-run duration allocation."""
    go_runner = go_fuzzer(tmp_path)
    runner = fr.Fuzzer(
        go_runner.root,
        fr.RunnerTools(Path(sys.executable), go_runner.tools.go),
        go_runner.output,
        go_runner.scratch,
        go_runner.source,
    )
    state = tmp_path / "mixed-state"
    share = fs.fuzz_budget(2, 1500)
    python_run = runner.harness(HARNESS, share, state / "python")
    go_run = runner.harness(GO_TARGET, share, state / "go")
    assert python_run.seconds == go_run.seconds == share
    assert python_run.seconds + go_run.seconds == 2700
    assert any(process.phase == "fuzz" for process in python_run.processes)
    assert any(process.phase == "fuzz" for process in go_run.processes)


def test_go_corpus_cache_ignores_headerless_state_files(tmp_path: Path) -> None:
    """Only valid bounded Go corpus entries are copied into Go's fuzz cache."""
    runner = go_fuzzer(tmp_path)
    state = tmp_path / "state"
    corpus = state / "corpus"
    corpus.mkdir(parents=True)
    valid = b'go test fuzz v1\n[]byte("seed")\n'
    (corpus / "valid").write_bytes(valid)
    (corpus / "headerless").write_bytes(b"not Go fuzz data")
    (corpus / "oversized").write_bytes(b"go test fuzz v1\n" + b"x" * fc.MAX_INPUT_BYTES)
    run = runner.harness(GO_TARGET, 1, state)
    cache = tmp_path / "gocache/fuzz/example.com/repo/pkg/FuzzFake"
    assert (cache / "valid").read_bytes() == valid
    assert not (cache / "headerless").exists()
    assert not (cache / "oversized").exists()
    assert run.executed == 42


def test_go_corpus_resets_when_it_exceeds_the_bound(tmp_path: Path) -> None:
    """Go drops an oversized cache corpus rather than trying libFuzzer merge."""
    runner = go_fuzzer(tmp_path)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "one").write_bytes(b"seed")
    run = fr.HarnessRun(GO_TARGET, 1)
    with mock.patch.object(fr, "MAX_CORPUS_FILES", 0):
        runner.bound_corpus(run, corpus)
    assert list(corpus.iterdir()) == []
    assert run.processes == []


def test_go_restored_corpus_is_bounded_before_cache_seeding(tmp_path: Path) -> None:
    """Oversized restored state never reaches Go's native fuzz cache."""
    runner = go_fuzzer(tmp_path)
    state = tmp_path / "state"
    corpus = state / "corpus"
    corpus.mkdir(parents=True)
    (corpus / "seed").write_bytes(b'go test fuzz v1\n[]byte("seed")\n')

    with mock.patch.object(fr, "MAX_CORPUS_FILES", 0):
        runner.harness(GO_TARGET, 1, state)

    cache = tmp_path / "gocache/fuzz/example.com/repo/pkg/FuzzFake"
    assert not (cache / "seed").exists()
    assert list(corpus.iterdir()) == []


def test_go_native_corpus_is_bounded_before_export(tmp_path: Path) -> None:
    """An oversized native cache is discarded without duplicating it in state."""
    runner = go_fuzzer(tmp_path)
    state = tmp_path / "state"
    failures = state / "failures"
    failures.mkdir(parents=True)
    failure = failures / "confirmed"
    failure.write_bytes(b"confirmed failure")
    corpus = state / "corpus"
    corpus.mkdir()
    (corpus / "old").write_bytes(b'go test fuzz v1\n[]byte("old")\n')
    cache = tmp_path / "gocache/fuzz/example.com/repo/pkg/FuzzFake"
    cache.mkdir(parents=True)
    valid = b'go test fuzz v1\n[]byte("new")\n'
    (cache / "one").write_bytes(valid)
    (cache / "two").write_bytes(valid)

    with mock.patch.object(frgc, "MAX_CORPUS_FILES", 1):
        runner.go_runner.fuzz(fr.HarnessRun(GO_TARGET, 1), state, set(), {})

    assert list(corpus.iterdir()) == []
    assert failure.read_bytes() == b"confirmed failure"


def test_go_native_corpus_byte_bound_applies_before_export(tmp_path: Path) -> None:
    """An overlarge Go cache is not copied into persistent state."""
    runner = go_fuzzer(tmp_path)
    corpus = tmp_path / "state" / "corpus"
    corpus.mkdir(parents=True)
    (corpus / "old").write_bytes(b'go test fuzz v1\n[]byte("old")\n')
    cache = tmp_path / "gocache/fuzz/example.com/repo/pkg/FuzzFake"
    cache.mkdir(parents=True)
    (cache / "new").write_bytes(b'go test fuzz v1\n[]byte("new")\n')

    with mock.patch.object(frgc, "MAX_CORPUS_BYTES", 1):
        runner.go_runner.fuzz(
            fr.HarnessRun(GO_TARGET, 1),
            corpus.parent,
            set(),
            {},
        )

    assert list(corpus.iterdir()) == []


def test_go_cli_records_go_version_and_requires_engine_arguments(
    tmp_path: Path,
) -> None:
    """The handover records active engines and refuses absent executables."""
    runner = go_fuzzer(tmp_path)
    root = runner.root
    output = tmp_path / "cli-output"
    state = tmp_path / "cli-state"
    go = runner.tools.go
    assert go is not None
    code = fp.main(
        [
            "fuzz",
            f"--root={root}",
            f"--source-root={runner.source}",
            f"--go={go.executable}",
            f"--go-modcache={go.modcache}",
            f"--go-cache={go.cache}",
            f"--harnesses={json.dumps([GO_TARGET])}",
            f"--state={state}",
            f"--output={output}",
            f"--commit={'a' * 40}",
        ]
    )
    assert code == 0
    record = cast("dict[str, object]", json.loads((output / "record.json").read_text()))
    assert record["go"] == "go1.20.14"
    assert record["python"] == fc.PLACEHOLDER
    assert record["atheris"] == fc.PLACEHOLDER

    missing_go = fp.main(
        [
            "fuzz",
            f"--root={root}",
            f"--source-root={runner.source}",
            f"--harnesses={json.dumps([GO_TARGET])}",
            f"--state={tmp_path / 'missing-go-state'}",
            f"--output={tmp_path / 'missing-go-output'}",
            f"--commit={'b' * 40}",
        ]
    )
    assert missing_go == fc.EXIT_REFUSED


def test_go_cli_resolves_relative_executable_and_cache_paths_from_invocation_directory(
    tmp_path: Path,
) -> None:
    """Explicit relative paths resolve before Go runs from the target root."""
    runner = go_fuzzer(tmp_path)
    go = runner.tools.go
    assert go is not None
    relative_go = tmp_path / "relative-go"
    relative_go.write_bytes(go.executable.read_bytes())
    relative_go.chmod(0o755)
    output = tmp_path / "relative-cache-output"
    previous = Path.cwd()
    try:
        os.chdir(tmp_path)
        code = fp.main(
            [
                "fuzz",
                f"--root={runner.root}",
                f"--source-root={runner.source}",
                "--go=./relative-go",
                "--go-modcache=./relative-gomodcache",
                "--go-cache=./relative-gocache",
                f"--harnesses={json.dumps([GO_TARGET])}",
                f"--state={tmp_path / 'relative-cache-state'}",
                f"--output={output}",
                f"--commit={'c' * 40}",
            ]
        )
    finally:
        os.chdir(previous)

    assert code == 0
    logs = "\n".join(
        path.read_text(encoding="utf-8") for path in (output / "logs").rglob("*.log")
    )
    assert f"CACHES {tmp_path / 'relative-gomodcache'} " in logs
    assert f" {tmp_path / 'relative-gocache'}" in logs


def test_cli_preserves_executable_symlinks(tmp_path: Path) -> None:
    """Absolute and relative interpreter paths retain virtualenv symlinks."""
    python = tmp_path / "python"
    python.symlink_to(sys.executable)
    assert frc._optional_path(Namespace(python=str(python)), "python") == python  # noqa: SLF001
    previous = Path.cwd()
    try:
        os.chdir(tmp_path)
        assert frc._optional_path(Namespace(python="./python"), "python") == python  # noqa: SLF001
        assert frc._optional_path(Namespace(python="python"), "python") == Path(  # noqa: SLF001
            "python"
        )
    finally:
        os.chdir(previous)
