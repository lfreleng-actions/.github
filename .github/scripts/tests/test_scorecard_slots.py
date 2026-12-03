# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Contract tests for .github/scripts/scorecard_slots.py.

Each test lays out a data directory the way scorecard-slots.yaml does,
runs the script over it as a subprocess and reads back the step outputs
and job summary it appends. The suite imports nothing from pytest, so
the pre-commit type checkers resolve it without a test environment.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import cast

SCRIPT = Path(__file__).resolve().parent.parent / "scorecard_slots.py"
EXIT_USAGE = 2
OLD = "2025-01-01T00:00:00Z"
NEW = "2026-06-01T00:00:00Z"


@dataclass
class Repo:
    """One repository to write into the data directory."""

    name: str
    cron: str | None = None
    file: str = "openssf-scorecard.yaml"
    since: str = OLD
    is_template: bool = False
    created_at: str = OLD
    text: str | None = None


@dataclass
class Run:
    """What one run of the script left behind."""

    code: int
    outputs: dict[str, str]
    summary: str
    stderr: str


def workflow(cron: str) -> str:
    """Return a Scorecard caller scheduled at cron, as the template has it."""
    return (
        "---\n"
        'name: "OpenSSF Scorecard"\n'
        "# yamllint disable-line rule:truthy\n"
        "on:\n"
        "  workflow_dispatch:\n"
        "  schedule:\n"
        f'    - cron: "{cron}"\n'
        "  push:\n"
        '    branches: ["main"]\n'
    )


def write(data: Path, repos: list[Repo]) -> None:
    """Lay out repos.json and each repository's files under data."""
    data.mkdir()
    listing = [
        {"name": r.name, "is_template": r.is_template, "created_at": r.created_at}
        for r in repos
    ]
    _ = (data / "repos.json").write_text(json.dumps(listing), encoding="utf-8")
    for r in repos:
        if r.text is None and r.cron is None:
            continue
        folder = data / "repositories" / r.name
        folder.mkdir(parents=True, exist_ok=True)
        text = r.text if r.text is not None else workflow(cast("str", r.cron))
        _ = (folder / r.file).write_text(text, encoding="utf-8")
        blame = [
            {"startingLine": 1, "endingLine": 6, "commit": {"committedDate": OLD}},
            {"startingLine": 7, "endingLine": 7, "commit": {"committedDate": r.since}},
            {"startingLine": 8, "endingLine": 9, "commit": {"committedDate": OLD}},
        ]
        _ = (folder / f"{r.file}.blame.json").write_text(
            json.dumps(blame), encoding="utf-8"
        )


def run(tmp: Path, repos: list[Repo] | None = None) -> Run:
    """Run the script over repos, or over tmp/data as it stands."""
    data = tmp / "data"
    if repos is not None:
        write(data, repos)
    output, summary = tmp / "output", tmp / "summary.md"
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            f"--data={data}",
            f"--summary={summary}",
            f"--output={output}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    outputs: dict[str, str] = {}
    if output.exists():
        for line in output.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            outputs[key] = value
    text = summary.read_text(encoding="utf-8") if summary.exists() else ""
    return Run(proc.returncode, outputs, text, proc.stderr)


def row(result: Run, repo: str) -> str:
    """Return the summary table row for repo, or ''."""
    prefix = f"| {repo} |"
    return next((x for x in result.summary.splitlines() if x.startswith(prefix)), "")


def test_distinct_grid_slots_report_nothing(tmp_path: Path) -> None:
    """An organisation on its own slots, as after #277, has no findings."""
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", "13 0 * * 0"), Repo("c", "55 23 * * 0")],
    )
    assert result.code == 0, result.stderr
    assert result.outputs == {"findings": "0", "slack_list": ""}
    assert "✅" in result.summary


def test_shared_slot_moves_the_newer_holder(tmp_path: Path) -> None:
    """The repository whose cron line is newer moves to the first free slot."""
    result = run(
        tmp_path,
        [
            Repo("newer", "4 0 * * 0", since=NEW),
            Repo("older", "4 0 * * 0", since=OLD, created_at=NEW),
            Repo("next", "13 0 * * 0"),
        ],
    )
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "2"
    assert "keeps slot" in row(result, "older")
    assert "`22 0 * * 0`" in row(result, "newer")
    assert result.outputs["slack_list"] == "newer: 4 0 * * 0 -> 22 0 * * 0"


def test_sunday_spelt_seven_shares_the_slot(tmp_path: Path) -> None:
    """Weekday 7 is Sunday, so it shares the slot that weekday 0 holds."""
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", "4 0 * * 7", since=NEW)])
    assert result.outputs["findings"] == "2"
    assert "`13 0 * * 0`" in row(result, "b")


def test_template_keeps_its_slot(tmp_path: Path) -> None:
    """A template keeps its slot even when its cron line changed last."""
    result = run(
        tmp_path,
        [
            Repo("actions-template", "4 0 * * 0", since=NEW, is_template=True),
            Repo("from-template", "4 0 * * 0", since=OLD),
        ],
    )
    assert "keeps slot" in row(result, "actions-template")
    assert "`13 0 * * 0`" in row(result, "from-template")


def test_schedule_off_sunday_is_reported(tmp_path: Path) -> None:
    """A schedule that is not weekly on Sunday gets a finding and a slot."""
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("monday", "4 0 * * 1")])
    assert result.outputs["findings"] == "1"
    line = row(result, "monday")
    assert "not weekly on Sunday" in line
    assert "`13 0 * * 0`" in line


def test_shared_schedule_off_sunday_has_no_keeper(tmp_path: Path) -> None:
    """Repositories sharing a schedule off Sunday all move; none keeps it."""
    result = run(tmp_path, [Repo("a", "4 0 * * 1"), Repo("b", "4 0 * * 1", since=NEW)])
    assert result.outputs["findings"] == "2"
    assert "keeps" not in result.summary
    assert "Shares `4 0 * * 1` with b" in row(result, "a")
    assert "`4 0 * * 0` |" in row(result, "a")
    assert "Shares `4 0 * * 1` with a" in row(result, "b")
    assert "`13 0 * * 0` |" in row(result, "b")


def test_equivalent_spellings_share_the_slot(tmp_path: Path) -> None:
    """A month of 1-12, */1 or jan-dec runs every Sunday, as * does."""
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("range", "4 0 * 1-12 0", since=NEW),
            Repo("step", "04 0 */1 */1 SUN", since=NEW),
            Repo("names", "4 0 * jan-dec 0,7", since=NEW),
            Repo("own", "13 0 * 1-6,7-12 sun"),
        ],
    )
    assert result.outputs["findings"] == "4", result.summary
    assert "not weekly on Sunday" not in result.summary
    assert "keeps slot" in row(result, "a")
    assert "`22 0 * * 0`" in row(result, "names")
    assert row(result, "own") == ""


def test_restricted_day_of_month_is_not_weekly(tmp_path: Path) -> None:
    """Cron ORs a restricted day of month with the weekday, so 1-31 is daily."""
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("daily", "4 0 1-31 * 0"),
            Repo("odd", "4 0 * 2-12 0"),
        ],
    )
    assert "not weekly on Sunday" in row(result, "daily")
    assert "not weekly on Sunday" in row(result, "odd")
    assert "Shares" not in result.summary


def test_repository_without_scorecard_has_no_finding(tmp_path: Path) -> None:
    """A repository with no Scorecard workflow is listed, not flagged."""
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("bare")])
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "0"
    assert "- `bare`" in result.summary


def test_full_grid_falls_back_to_any_free_minute(tmp_path: Path) -> None:
    """With every grid slot taken, the mover gets a minute off :00 and :30."""
    repos = [
        Repo(f"r{k:03}", f"{(4 + 9 * k) % 60} {(4 + 9 * k) // 60} * * 0")
        for k in range(160)
    ]
    repos.append(Repo("late", "4 0 * * 0", since=NEW))
    result = run(tmp_path, repos)
    assert result.outputs["findings"] == "2"
    assert "`1 0 * * 0`" in row(result, "late")


def test_security_workflows_self_file_is_read(tmp_path: Path) -> None:
    """The schedule in openssf-scorecard-self.yaml claims a slot."""
    data = tmp_path / "data"
    write(
        data,
        [
            Repo(
                "security-workflows",
                "4 0 * * 0",
                file="openssf-scorecard-self.yaml",
            ),
            Repo("copy", "4 0 * * 0", since=NEW),
        ],
    )
    lane = "---\non:\n  workflow_call:\n    inputs: {}\n"
    lane_path = data / "repositories" / "security-workflows" / "openssf-scorecard.yaml"
    _ = lane_path.write_text(lane, encoding="utf-8")
    result = run(tmp_path)
    assert "openssf-scorecard-self.yaml:7" in row(result, "security-workflows")
    assert "keeps slot" in row(result, "security-workflows")
    assert "`13 0 * * 0`" in row(result, "copy")


def test_repository_named_like_the_listing(tmp_path: Path) -> None:
    """A repository named repos.json is read beside the listing."""
    result = run(
        tmp_path,
        [Repo("repos.json", "4 0 * * 0"), Repo("copy", "4 0 * * 0", since=NEW)],
    )
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "2"
    assert "keeps slot" in row(result, "repos.json")
    assert "`13 0 * * 0`" in row(result, "copy")


def test_inline_comments_are_not_read(tmp_path: Path) -> None:
    """A cron value inside a trailing comment claims no slot."""
    block = (
        "on:\n"
        "  schedule:\n"
        '    - cron: "13 0 * * 0"  # was cron: "4 0 * * 1"\n'
        "    # - cron: '4 0 * * 0'\n"
    )
    flow = 'on:\n  schedule: [{cron: "22 0 * * 0"}]  # cron: "4 0 * * 0"\n'
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=block), Repo("c", text=flow)],
    )
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "0"
    assert "3 schedule Scorecard" in result.summary


def test_multiline_flow_schedule_is_read(tmp_path: Path) -> None:
    """A flow sequence spread over several lines still claims its slot."""
    text = 'on:\n  schedule: [\n    {cron: "4 0 * * 0"},\n  ]\n'
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text)])
    assert result.outputs["findings"] == "2"
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "`13 0 * * 0`" in line


def test_sequence_at_schedule_indent_is_read(tmp_path: Path) -> None:
    """A '- cron:' item level with 'schedule:' belongs to it."""
    text = 'on:\n  schedule:\n  - cron: "4 0 * * 0"\n  push:\n    cron: "4 0 * * 1"\n'
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text)])
    assert result.outputs["findings"] == "2"
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "not weekly on Sunday" not in result.summary


def test_inline_flow_mapping_trigger_is_read(tmp_path: Path) -> None:
    """'on: {schedule: [...]}' on one line still claims its slot."""
    text = 'on: {workflow_dispatch: {}, schedule: [{cron: "4 0 * * 0"}]}\n'
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text)])
    assert result.outputs["findings"] == "2"
    line = row(result, "b")
    assert "openssf-scorecard.yaml:1" in line
    assert "`13 0 * * 0`" in line


def test_flow_mapping_root_is_read(tmp_path: Path) -> None:
    """A document root '{"on": {...}}' still claims its slot."""
    one = '{"on": {"schedule": [{"cron": "4 0 * * 0"}]}, "jobs": {}}\n'
    many = (
        '---\n{\n  "jobs": {"a": {"on": {"schedule": [{"cron": "4 0 * * 1"}]}}},\n'
        '  "on": {\n    "schedule":\n      [{"cron": "4 0 * * 0"}]\n  }\n}\n'
    )
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=one), Repo("c", text=many)],
    )
    assert result.outputs["findings"] == "3"
    assert "openssf-scorecard.yaml:1" in row(result, "b")
    assert "openssf-scorecard.yaml:6" in row(result, "c")
    assert "not weekly on Sunday" not in result.summary


def test_indented_root_and_byte_order_mark_are_read(tmp_path: Path) -> None:
    """An indented root mapping, or a leading BOM, still claims its slot."""
    indented = (
        "---\n  # text\n  name: x\n  on:\n    schedule:\n"
        '      - cron: "4 0 * * 0"\n  jobs:\n    schedule:\n'
        '      - cron: "4 0 * * 1"\n'
    )
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=indented),
            Repo("c", text="\ufeff" + workflow("4 0 * * 0")),
        ],
    )
    assert result.outputs["findings"] == "3"
    assert "openssf-scorecard.yaml:6" in row(result, "b")
    assert "openssf-scorecard.yaml:7" in row(result, "c")
    assert "not weekly on Sunday" not in result.summary


def test_root_mapping_beside_document_marker_is_read(tmp_path: Path) -> None:
    """A root mapping that starts on the '---' line still claims its slot."""
    text = (
        "--- name: Scorecard\n    on:\n      schedule:\n"
        "        - cron: '4 0 * * 0'\n    jobs:\n      schedule:\n"
        "        - cron: '4 0 * * 1'\n"
    )
    scalar = (
        "--- description: |\n      text\n    on:\n      schedule:\n"
        "        - cron: '4 0 * * 0'\n"
    )
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=text), Repo("c", text=scalar)],
    )
    assert result.outputs["findings"] == "3"
    assert "openssf-scorecard.yaml:4" in row(result, "b")
    assert "openssf-scorecard.yaml:5" in row(result, "c")
    assert "not weekly on Sunday" not in result.summary


def test_unquoted_weekday_list_is_read_whole(tmp_path: Path) -> None:
    """A block plain scalar keeps its commas, so '0,1' is not Sunday only."""
    text = "on:\n  schedule:\n    - cron: 4 0 * * 0,1\n"
    result = run(tmp_path, [Repo("b", text=text)])
    assert result.outputs["findings"] == "1"
    line = row(result, "b")
    assert "`4 0 * * 0,1`" in line
    assert "not weekly on Sunday" in line


def test_quoted_keys_are_read(tmp_path: Path) -> None:
    """Quoted 'schedule' and 'cron' keys still claim their slots."""
    double = 'on:\n  "schedule":\n    - "cron": "4 0 * * 0"\n'
    single = "on: {'schedule': [{'cron': '4 0 * * 0'}]}\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=double), Repo("c", text=single)],
    )
    assert result.outputs["findings"] == "3"
    assert "openssf-scorecard.yaml:3" in row(result, "b")
    assert "`13 0 * * 0`" in row(result, "b")
    assert "`22 0 * * 0`" in row(result, "c")


def test_escaped_quoted_keys_are_read(tmp_path: Path) -> None:
    """A key spelt with escapes, such as 'on', still claims its slot."""
    block = '"o\\u006e":\n  "sch\\x65dule":\n    - "\\x63ron": "4 0 * * 0"\n'
    flow = '{"o\\u006e": {"schedule": [{"cron": "4 0 * * 0"}]}}\n'
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=block), Repo("c", text=flow)],
    )
    assert result.outputs["findings"] == "3"
    assert "openssf-scorecard.yaml:3" in row(result, "b")
    assert "`13 0 * * 0`" in row(result, "b")
    assert "`22 0 * * 0`" in row(result, "c")


def test_block_scalar_cron_is_decoded(tmp_path: Path) -> None:
    """A folded or literal cron value is read from the lines below its key."""
    folded = "on:\n  schedule:\n    - cron: >-\n        4 0 * * 0\n  push:\n"
    literal = "on:\n  schedule:\n    - cron: |\n        13 0 * * 0\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=folded), Repo("c", text=literal)],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "`22 0 * * 0`" in line


def test_hash_in_block_scalar_cron_is_text(tmp_path: Path) -> None:
    """A '#' in a block scalar's text is data, not a comment."""
    literal = "on:\n  schedule:\n    - cron: |-\n        4 0 * * 0 # text\n"
    folded = "on:\n  schedule:\n    - cron: >-  # comment\n        4 0 * * 0 # text\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=literal), Repo("c", text=folded)],
    )
    assert result.outputs["findings"] == "2"
    assert "4 0 * * 0 # text" in row(result, "b")
    assert "not weekly on Sunday" in row(result, "c")


def test_multiline_quoted_cron_is_folded(tmp_path: Path) -> None:
    """A quoted cron value spread over lines is read whole, at its key's line."""
    double = 'on:\n  schedule:\n    - cron: "4 0\n        * * 0"\n  push:\n'
    single = "on:\n  schedule: [{cron: '13 0\n    * * 0'}]\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=double), Repo("c", text=single)],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "3 schedule Scorecard" in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "`22 0 * * 0`" in line


def test_folding_keeps_later_keys_on_their_line(tmp_path: Path) -> None:
    """A key after a folded quoted value keeps its line, so its blame date."""
    text = (
        "---\n"
        "name: x\n"
        "x: 1\n"
        "y: 1\n"
        "on:\n"
        "  schedule: [{cron: '4 0\n"
        "    * * 0'}, {cron: '13 0 * * 0'}]\n"
    )
    mid = "2026-01-01T00:00:00Z"
    result = run(
        tmp_path,
        [Repo("b", text=text, since=NEW), Repo("c", "13 0 * * 0", since=mid)],
    )
    assert result.outputs["findings"] == "2"
    assert "keeps slot" in row(result, "c")
    line = row(result, "b")
    assert "openssf-scorecard.yaml:7" in line
    assert "`22 0 * * 0`" in line


def test_anchored_block_node_ends_with_its_owner(tmp_path: Path) -> None:
    """An alias reads only the block its anchor marks, not sibling items."""
    item = (
        "---\n"
        "name: x\n"
        "on:\n"
        "  schedule:\n"
        "    - &weekly\n"
        "      cron: '58 0 * * 0'\n"
        "    - cron: '13 0 * * 0'\n"
        "    - *weekly\n"
    )
    step = (
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - env: &e\n"
        "          FOO: bar\n"
        "      - with:\n"
        "          cron: '4 0 * * 0'\n"
        "on:\n"
        "  schedule:\n"
        "    - cron: '40 0 * * 0'\n"
        "    - *e\n"
    )
    bare = "x: &s\n- cron: '49 0 * * 0'\non:\n  schedule: *s\n"
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=item, since=NEW),
            Repo("c", "13 0 * * 0"),
            Repo("d", text=step),
            Repo("e", text=bare),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "5 schedule Scorecard" in result.summary
    assert "keeps slot" in row(result, "c")
    assert "`22 0 * * 0`" in row(result, "b")
    assert "`31 0 * * 0`" not in result.summary
    assert row(result, "d") == ""
    assert row(result, "e") == ""


def test_reused_anchored_item_moves_once(tmp_path: Path) -> None:
    """An anchored item and its alias are one cron, and get one new slot."""
    text = "on:\n  schedule:\n    - &weekly\n      cron: '4 0 * * 0'\n    - *weekly\n"
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text, since=NEW)])
    assert result.outputs["findings"] == "2"
    assert result.summary.count("| b |") == 1
    assert "openssf-scorecard.yaml:4" in row(result, "b")
    assert "`13 0 * * 0`" in row(result, "b")
    assert "`22 0 * * 0`" not in result.summary


def test_repository_moves_one_slot_once(tmp_path: Path) -> None:
    """Two lines of one repository on one shared slot get the same new slot."""
    text = "on:\n  schedule:\n    - cron: '4 0 * * 0'\n    - cron: '4 0 * * 0'\n"
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text, since=NEW)])
    assert result.summary.count("| b |") == 2
    assert "`13 0 * * 0`" in result.summary
    assert "`22 0 * * 0`" not in result.summary


def test_anchor_text_in_plain_scalar_is_ignored(tmp_path: Path) -> None:
    """An '&name' inside a plain value, or a line continuing it, is text."""
    text = (
        "env:\n"
        "  CRON: &weekly '4 0 * * 0'\n"
        "  NOTE: use &weekly 13 0 * * 0\n"
        "  MORE: see\n"
        "    &weekly 22 0 * * 0\n"
        "  FLOW: {a: x &weekly 31 0 * * 0}\n"
        "on:\n"
        "  schedule:\n"
        "    - cron: *weekly\n"
    )
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text)])
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:9" in row(result, "b")


def test_anchor_text_continuing_a_scalar_is_ignored(tmp_path: Path) -> None:
    """An '&name' on a later line of a plain value, under its key, is text."""
    text = (
        "env:\n"
        "  CRON: &weekly '4 0 * * 0'\n"
        "  NOTE:\n"
        "    use\n"
        "    &weekly 13 0 * * 0\n"
        "  MORE: see\n"
        "    the scheduling documentation\n"
        "    &weekly 22 0 * * 0\n"
        "  REAL:\n"
        "    &other 31 0 * * 0\n"
        "on:\n"
        "  schedule:\n"
        "    - cron: *weekly\n"
        "    - cron: *other\n"
    )
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text)])
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:13" in row(result, "b")
    assert "31 0 * * 0" not in result.summary


def test_hash_in_multiline_quoted_cron_is_text(tmp_path: Path) -> None:
    """A '#' inside a quoted value spread over lines is data, not a comment."""
    middle = 'on:\n  schedule:\n    - cron: "4 0\n        # text\n        * * 0"\n'
    opening = "on:\n  schedule: [{cron: '4 0 # text\n    * * 0'}]  # comment\n"
    # In a flow collection a line may sit at the opening line's indentation.
    flow = 'on:\n  schedule: [\n    {cron: "4 0\n    # text\n    * * 0"}\n  ]\n'
    root = '{"on": {"schedule": [{"cron": "4 0\n# text\n* * 0"}]}}\n'
    # After a quoted key in flow, a value may follow ':' with no space.
    compact = '{"on":{"schedule":[{"cron":"4 0\n# text\n* * 0"}]}}\n'
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=middle),
            Repo("c", text=opening),
            Repo("d", text=flow),
            Repo("e", text=root),
            Repo("f", text=compact),
        ],
    )
    assert result.outputs["findings"] == "5"
    for repo in "bcdef":
        assert "4 0 # text * * 0" in row(result, repo)
    assert "comment" not in result.summary


def test_double_quoted_escapes_are_decoded(tmp_path: Path) -> None:
    """A double-quoted cron value is read with its escapes decoded."""
    escaped = 'on:\n  schedule:\n    - cron: "4 0\\u0020*\\x20* 0"\n  push:\n'
    joined = 'on:\n  schedule:\n    - cron: "13 0 \\\n        * * 0"\n'
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=escaped), Repo("c", text=joined)],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "3 schedule Scorecard" in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "`22 0 * * 0`" in line


def test_multiline_plain_cron_is_folded(tmp_path: Path) -> None:
    """A plain cron value spread over lines is read whole, at its key's line."""
    block = "on:\n  schedule:\n    - cron: 4 0\n        * * 0\n  push:\n"
    flow = "on:\n  schedule: [{cron: 13 0\n    * * 0}]\n"
    item = "on:\n  schedule:\n    - {cron: 22 0\n       * * 0}\n"
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=block),
            Repo("c", text=flow),
            Repo("d", text=item),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "4 schedule Scorecard" in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "`31 0 * * 0`" in line


def test_anchored_schedule_is_read(tmp_path: Path) -> None:
    """An anchor or tag on 'on', 'schedule' or 'cron' hides no schedule."""
    block = 'on: &trigger\n  schedule: &weekly\n    - cron: "4 0 * * 0"\n'
    flow = 'on: &t {schedule: &s [{cron: &c "13 0 * * 0"}]}\n'
    tagged = "on:\n  schedule: !!seq\n    - cron: !!str 22 0 * * 0\n"
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=block),
            Repo("c", text=flow),
            Repo("d", text=tagged),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "4 schedule Scorecard" in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:3" in line
    assert "`31 0 * * 0`" in line


def test_aliased_cron_is_resolved(tmp_path: Path) -> None:
    """An alias reads its anchor's value; the cron keeps its key's line."""
    flow = "env: {CRON: &weekly '4 0 * * 0'}\non: {schedule: [{cron: *weekly}]}\n"
    block = "env:\n  CRON: &c >-\n    13 0 * * 0\non:\n  schedule:\n    - cron: *c\n"
    whole = "x: &s [{cron: '22 0 * * 0'}]\non:\n  schedule: *s\n"
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=flow),
            Repo("c", text=block),
            Repo("d", text=whole),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "4 schedule Scorecard" in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:2" in line
    assert "`31 0 * * 0`" in line


def test_aliased_schedule_item_is_resolved(tmp_path: Path) -> None:
    """A schedule item '*name' reads the mapping its anchor marks."""
    flow = 'env: &weekly {cron: "4 0 * * 0"}\non: {schedule: [*weekly]}\n'
    block = "x: &w\n  cron: '13 0 * * 0'\non:\n  schedule:\n    - *w\n"
    listed = (
        "x: &w {cron: '22 0 * * 0'}\non:\n  schedule:\n    [{cron: 31 0 * * 0}, *w]\n"
    )
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=flow),
            Repo("c", text=block),
            Repo("d", text=listed),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "4 schedule Scorecard" in result.summary
    line = row(result, "b")
    assert "openssf-scorecard.yaml:1" in line
    assert "`40 0 * * 0`" in line


def test_quoted_alias_is_literal(tmp_path: Path) -> None:
    """A quoted '*name' is a string, not an alias; a block scalar is text."""
    flow = "env: {CRON: &weekly '4 0 * * 0'}\non: {schedule: [{cron: \"*weekly\"}]}\n"
    block = "x: &w 13 0 * * 0\non:\n  schedule:\n    - cron: |\n        *w\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=flow), Repo("c", text=block)],
    )
    assert "not weekly on Sunday" in row(result, "b")
    assert "`*weekly`" in row(result, "b")
    assert "not weekly on Sunday" in row(result, "c")
    assert "`*w`" in row(result, "c")


def test_anchor_in_block_scalar_is_text(tmp_path: Path) -> None:
    """An '&name' in a block scalar's text does not shadow a real anchor."""
    text = (
        "env:\n"
        "  CRON: &weekly '4 0 * * 0'\n"
        "  DOCUMENTATION: |\n"
        "    Example: &weekly 13 0 * * 0\n"
        "  STEPS:\n"
        "    - |\n"
        "      x: &weekly 22 0 * * 0\n"
        "on:\n"
        "  schedule:\n"
        "    - cron: *weekly\n"
    )
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("b", text=text)])
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:10" in row(result, "b")


def test_multiline_anchor_is_read_whole(tmp_path: Path) -> None:
    """An anchored scalar over several lines reads whole, quoted or plain."""
    quoted = 'env:\n  CRON: &w "4 0\n    * * 0"\non:\n  schedule:\n    - cron: *w\n'
    flow = "env: {CRON: &w 4 0\n    * * 0}\non: {schedule: [{cron: *w}]}\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=quoted), Repo("c", text=flow)],
    )
    assert result.outputs["findings"] == "3"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:6" in row(result, "b")
    assert "openssf-scorecard.yaml:3" in row(result, "c")


def test_anchor_in_flow_opened_above_ends_at_comma(tmp_path: Path) -> None:
    """An anchored plain value in a flow collection opened above ends at ','."""
    mapping = (
        "env: {\n  CRON: &w 4 0 * * 0,\n  X: 1}\non:\n  schedule:\n    - cron: *w\n"
    )
    sequence = "x: [\n  &w 13 0 * * 0,\n  y]\non: {schedule: [{cron: *w}]}\n"
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=mapping), Repo("c", text=sequence)],
    )
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:6" in row(result, "b")
    assert row(result, "c") == ""


def test_flow_anchor_value_below_is_read(tmp_path: Path) -> None:
    """A quoted flow anchor value starting below its anchor reads unquoted.

    It keeps its own line for the blame, which dates line 7 at the
    repository's 'since'.
    """
    tail = "on:\n  schedule:\n    - cron: *w\n"
    single = 'env: {\n  CRON: &w\n    "13 0 * * 0",\n  X: 1}\n' + tail
    folded = "env: {\n  CRON: &w\n    '22 0\n    * * 0'}\n" + tail
    tagged = 'env: {\n  CRON: &w\n    !!str\n    "40 0 * * 0",\n  X: 1}\n' + tail
    dated = (
        "a: 1\nb: 2\nc: 3\nd: 4\nenv: {\n  CRON: &w\n    '4 0 * * 0'}\n"
        "on: {schedule: [{cron: *w}]}\n"
    )
    result = run(
        tmp_path,
        [
            Repo("holder", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
            Repo("single", text=single),
            Repo("folded", text=folded),
            Repo("tagged", text=tagged),
            Repo("newcomer", text=dated, since=NEW),
        ],
    )
    assert result.outputs["findings"] == "2", result.summary
    assert "not weekly on Sunday" not in result.summary
    assert row(result, "single") == ""
    assert row(result, "folded") == ""
    assert row(result, "tagged") == ""
    assert "keeps slot" in row(result, "holder")
    assert "`31 0 * * 0`" in row(result, "newcomer")


def test_value_ends_with_its_owner_and_drops_properties(tmp_path: Path) -> None:
    """A compact item's value ends at its key; properties below a key drop."""
    compact = (
        "jobs:\n  x:\n    steps:\n      - name: &weekly 4 0 * * 0\n"
        "        run: echo ok\non:\n  schedule:\n    - cron: *weekly\n"
    )
    below = "on:\n  schedule:\n    - cron:\n        &w '4 0 * * 0'\n"
    anchored = "env:\n  CRON: &w\n    '4 0 * * 0'\non:\n  schedule:\n    - cron: *w\n"
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=compact),
            Repo("c", text=below),
            Repo("d", text=anchored),
        ],
    )
    assert result.outputs["findings"] == "4"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:8" in row(result, "b")
    assert "openssf-scorecard.yaml:3" in row(result, "c")
    assert "openssf-scorecard.yaml:6" in row(result, "d")


def test_aliased_trigger_is_read(tmp_path: Path) -> None:
    """'on: *name' reads the mapping its anchor marks, block or flow."""
    block = (
        "jobs:\n  x:\n    with: &t\n      schedule:\n"
        "        - cron: '4 0 * * 0'\non: *t\n"
    )
    flow = '{"x": &t {"schedule": [{"cron": "13 0 * * 0"}]}, "on": *t}\n'
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=block, created_at=NEW),
            Repo("c", "13 0 * * 0", since=NEW),
            Repo("d", text=flow),
        ],
    )
    assert result.outputs["findings"] == "4"
    assert "not weekly on Sunday" not in result.summary
    assert "openssf-scorecard.yaml:5" in row(result, "b")
    assert "`31 0 * * 0`" in row(result, "b")
    assert "`22 0 * * 0`" in row(result, "c")
    assert "keeps slot" in row(result, "d")


def test_block_scalar_header_below_key_is_read(tmp_path: Path) -> None:
    """A block scalar whose header sits below its key reads as its text."""
    folded = "on:\n  schedule:\n    - cron:\n        >-\n        4 0 * * 0\n"
    literal = "on:\n  schedule:\n    - cron:\n        &w |-\n          4 0 * * 0 # x\n"
    aliased = (
        "env:\n  CRON: &w\n    >-\n      4 0 * * 0\non:\n  schedule:\n    - cron: *w\n"
    )
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=folded),
            Repo("c", text=literal),
            Repo("d", text=aliased),
        ],
    )
    assert result.outputs["findings"] == "4"
    assert "not weekly on Sunday" not in row(result, "b") + row(result, "d")
    assert "openssf-scorecard.yaml:3" in row(result, "b")
    assert "openssf-scorecard.yaml:7" in row(result, "d")
    assert "not weekly on Sunday" in row(result, "c")
    assert "4 0 * * 0 # x" in row(result, "c")


def test_cron_outside_schedule_value_is_ignored(tmp_path: Path) -> None:
    """A sibling dispatch input named 'cron' is not part of the schedule."""
    text = (
        'on: {schedule: [{cron: "13 0 * * 0"}],'
        " workflow_dispatch: {inputs: {cron: {type: string}}}}\n"
    )
    spread = (
        'on: {schedule: [{cron: "22 0 * * 0"}\n'
        "  ], workflow_dispatch: {inputs: {cron: {type: string}}}}\n"
    )
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=text), Repo("c", text=spread)],
    )
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "0"
    assert "3 schedule Scorecard" in result.summary


def test_schedule_key_outside_trigger_is_ignored(tmp_path: Path) -> None:
    """Only 'on.schedule' counts: not a dispatch input nor a run script."""
    block = (
        "on:\n"
        "  schedule:\n"
        '    - cron: "13 0 * * 0"\n'
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      schedule:\n"
        "        description: |\n"
        '          - cron: "4 0 * * 0"\n'
        "jobs:\n"
        "  example:\n"
        "    steps:\n"
        "      - run: |\n"
        "          schedule:\n"
        '            - cron: "4 0 * * 0"\n'
    )
    flow = (
        'on: {schedule: [{cron: "22 0 * * 0"}],'
        " workflow_dispatch: {inputs: {schedule: {type: string}}}}\n"
    )
    below = 'on:\n  {push: {}, schedule: [{cron: "31 0 * * 0"}]}\n'
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=block),
            Repo("c", text=flow),
            Repo("d", text=below),
        ],
    )
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "0"
    assert "4 schedule Scorecard" in result.summary


def test_held_since_compares_offsets(tmp_path: Path) -> None:
    """Commit dates with different offsets are ordered by time, not text."""
    result = run(
        tmp_path,
        [
            Repo("utc", "4 0 * * 0", since="2026-01-01T09:00:00Z"),
            Repo("east", "4 0 * * 0", since="2026-01-01T10:00:00+02:00"),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "keeps slot" in row(result, "east")
    assert "`13 0 * * 0`" in row(result, "utc")


def test_unreadable_listing_fails(tmp_path: Path) -> None:
    """A data directory without repos.json is a usage error, not a pass."""
    (tmp_path / "data").mkdir()
    result = run(tmp_path)
    assert result.code == EXIT_USAGE
    assert "repos.json" in result.stderr
    assert result.outputs == {}


def test_cron_key_in_quoted_value_is_text(tmp_path: Path) -> None:
    """A 'cron:' inside a quoted value is text, not a second schedule."""
    block = 'on:\n  schedule:\n    - cron: "{cron: 4 0 * * 0}"\n'
    flow = 'on: {schedule: [{cron: "{cron: 4 0 * * 0}"}]}\n'
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", text=block), Repo("c", text=flow)],
    )
    assert result.outputs["findings"] == "2"
    assert "3 schedule Scorecard" in result.summary
    assert row(result, "a") == ""
    for repo in ("b", "c"):
        assert "not weekly on Sunday" in row(result, repo)
        assert "{cron: 4 0 * * 0}" in row(result, repo)


def test_quoted_value_below_key_keeps_escaped_breaks(tmp_path: Path) -> None:
    """A quoted value below its key folds as YAML does, past that key."""
    direct = 'on:\n  schedule:\n    - cron:\n        "4 0\\\n        * * 0"\n'
    alias = 'x: &w\n  "4 0\\\n  * * 0"\non:\n  schedule:\n    - cron: *w\n'
    comment = 'on:\n  schedule:\n    - cron:\n        "4 0\n       # x\n       * * 0"\n'
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=direct),
            Repo("c", text=alias),
            Repo("d", text=comment),
        ],
    )
    assert result.outputs["findings"] == "3"
    assert row(result, "a") == ""
    assert "4 0* * 0" in row(result, "b")
    assert "openssf-scorecard.yaml:3" in row(result, "b")
    assert "4 0* * 0" in row(result, "c")
    assert "openssf-scorecard.yaml:6" in row(result, "c")
    assert "4 0 # x * * 0" in row(result, "d")


def test_quoted_value_below_properties_line_keeps_escaped_breaks(
    tmp_path: Path,
) -> None:
    """A tag on a line between a key and its quoted value keeps the key's bound."""
    texts = [
        'on:\n  schedule:\n    - cron:\n        !!str\n        "4 0\\\n        0 * * 0"\n',
        'on:\n  schedule:\n    - cron:\n        &w !!str\n        "4 0\\\n        0 * * 0"\n',
    ]
    for number, text in enumerate(texts):
        (tmp := tmp_path / str(number)).mkdir()
        result = run(tmp, [Repo("a", text=text)])
        assert result.outputs["findings"] == "0", (text, result.summary)


def test_block_scalar_header_below_properties_line_is_text(tmp_path: Path) -> None:
    """A tag or anchor line between a key and its block scalar header keeps the key."""
    tagged = "on:\n  schedule:\n    - cron:\n        !!str\n        |-\n          4 0 * * 0 # x\n"
    anchored = (
        "on:\n  schedule:\n    - cron:\n        &w !!str\n        >-\n"
        "          4 0 * * 0 # x\n"
    )
    aliased = (
        "env:\n  CRON:\n    &w\n    |-\n      4 0 * * 0 # x\n"
        "on:\n  schedule:\n    - cron: *w\n"
    )
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", text=tagged),
            Repo("c", text=anchored),
            Repo("d", text=aliased),
        ],
    )
    assert result.outputs["findings"] == "3"
    assert row(result, "a") == ""
    for repo in ("b", "c", "d"):
        assert "not weekly on Sunday" in row(result, repo)
        assert "4 0 * * 0 # x" in row(result, repo)


def test_properties_before_flow_mapping_are_skipped(tmp_path: Path) -> None:
    """An anchor or tag before a flow root or 'on' value still claims its slot."""
    texts = [
        "--- &root\n{on: {schedule: [{cron: '4 0 * * 0'}]}}\n",
        "!!map\n{on: {schedule: [{cron: '4 0 * * 0'}]}}\n",
        'on:\n  &trigger {schedule: [{cron: "4 0 * * 0"}]}\n',
        'on:\n  !!map {schedule: [{cron: "4 0 * * 0"}]}\n',
    ]
    repos = [Repo(f"b{i}", text=t) for i, t in enumerate(texts)]
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), *repos])
    assert result.outputs["findings"] == "5"
    assert "not weekly on Sunday" not in result.summary
    for r in repos:
        assert "openssf-scorecard.yaml:2" in row(result, r.name)


def test_non_ascii_digits_are_a_finding(tmp_path: Path) -> None:
    """A digit int() rejects, such as '²', is an invalid cron, not a crash."""
    result = run(
        tmp_path,
        [Repo("a", "4 0 * * 0"), Repo("b", "² 0 * * 0"), Repo("c", "4/² 0 * * 0")],
    )
    assert result.code == 0, result.stderr
    assert result.outputs["findings"] == "2"
    assert "not weekly on Sunday" in row(result, "b")
    assert "not weekly on Sunday" in row(result, "c")


def test_properties_line_before_on_mapping_is_skipped(tmp_path: Path) -> None:
    """Anchor or tag lines of their own above an 'on' value still claim its slot."""
    texts = [
        "on:\n  &trigger\n  {schedule: [{cron: '4 0 * * 0'}]}\n",
        "on:\n  &trigger\n  !!map\n  {schedule: [{cron: '4 0 * * 0'}]}\n",
        "x:\n  &t\n  {schedule: [{cron: '4 0 * * 0'}]}\non: *t\n",
        "x:\n  &t\n  schedule:\n    - cron: '4 0 * * 0'\non: *t\n",
    ]
    repos = [Repo(f"b{i}", text=t) for i, t in enumerate(texts)]
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), *repos])
    assert result.outputs["findings"] == "5"
    assert "not weekly on Sunday" not in result.summary
    assert "keeps slot" in row(result, "a")


def test_value_edit_below_key_dates_the_value(tmp_path: Path) -> None:
    """An edit to a cron value's own lines, not its key's, dates the value.

    The blame dates line 7 at the repository's 'since' and every other
    line long before, so the key line alone would keep the newcomer.
    """
    pad = "---\nname: x\n"
    folded = f"{pad}on:\n  schedule:\n    - cron: >-\n        4\n        0 * * 0\n"
    alias = (
        "x:\n  a: 1\n  b: 2\n  c: 3\n  d: 4\n  CRON: &w\n    '4 0 * * 0'\n"
        "on:\n  schedule: [{cron: *w}]\n"
    )
    for name, text in (("folded", folded), ("alias", alias)):
        (tmp_path / name).mkdir()
        result = run(
            tmp_path / name,
            [
                Repo("holder", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
                Repo("newcomer", text=text, since=NEW),
            ],
        )
        assert result.outputs["findings"] == "2", name
        assert "keeps slot" in row(result, "holder"), name
        assert "`13 0 * * 0`" in row(result, "newcomer"), name


def test_aliased_item_with_anchor_alone_is_read(tmp_path: Path) -> None:
    """An item alias reads the node below an anchor on a line of its own."""
    texts = [
        "env:\n  &weekly\n  {cron: '4 0 * * 0'}\non:\n  schedule: [*weekly]\n",
        "env:\n  &weekly\n  cron: '4 0 * * 0'\non:\n  schedule:\n    - *weekly\n",
    ]
    repos = [Repo(f"b{i}", text=t, created_at=NEW) for i, t in enumerate(texts)]
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), *repos])
    assert result.outputs["findings"] == "3"
    assert "keeps slot" in row(result, "a")
    assert "`13 0 * * 0` |" in row(result, "b0")
    assert "`22 0 * * 0` |" in row(result, "b1")


def test_another_scalars_fold_does_not_date_the_cron(tmp_path: Path) -> None:
    """A quoted value folded after a cron on its line leaves the cron's date.

    The blame dates line 7 at the repository's 'since' and every other
    line long before, so only the other value's line is new.
    """
    pad = "---\nname: x\n"
    inline = f"{pad}x: 1\non:\n  schedule:\n    - {{cron: '4 0 * * 0', note: 'see\n        below'}}\n"
    alias = (
        f"{pad}x:\n  a: 1\n  e: {{CRON: &w '4 0 * * 0', NOTE: 'see\n    below'}}\n"
        "on:\n  schedule: [{cron: *w}]\n"
    )
    for name, text in (("inline", inline), ("alias", alias)):
        (tmp_path / name).mkdir()
        result = run(
            tmp_path / name,
            [
                Repo("keeper", text=text, since=NEW),
                Repo("rival", "4 0 * * 0", since="2026-01-01T00:00:00Z"),
            ],
        )
        assert result.outputs["findings"] == "2", name
        assert "keeps slot" in row(result, "keeper"), name
        assert "`13 0 * * 0`" in row(result, "rival"), name


def test_alias_ignores_a_later_anchor_on_its_line(tmp_path: Path) -> None:
    """An alias reads the last anchor before it, not one later on its line."""
    texts = [
        "x: &w '4 0 * * 0'\non:\n  schedule: [{cron: *w, n: &w '13 0 * * 0'}]\n",
        "x: &w '4 0 * * 0'\non:\n  schedule:\n    - {cron: *w, n: &w '13 0 * * 0'}\n",
        "x: &i {cron: '4 0 * * 0'}\non:\n  schedule: [*i, &i {cron: '13 0 * * 0'}]\n",
        "x: &s [{cron: '4 0 * * 0'}]\non: {schedule: *s, y: &s [{cron: '13 0 * * 0'}]}\n",
    ]
    for number, text in enumerate(texts):
        (tmp_path / str(number)).mkdir()
        result = run(
            tmp_path / str(number),
            [Repo("holder", "4 0 * * 0"), Repo("alias", text=text, created_at=NEW)],
        )
        assert result.outputs["findings"] == "2", text
        assert "keeps slot" in row(result, "holder"), text
        assert "Shares `4 0 * * 0`" in row(result, "alias"), text


def test_daily_schedule_holds_its_sunday_minute(tmp_path: Path) -> None:
    """A minute a daily schedule runs in on Sunday is not offered as free."""
    result = run(
        tmp_path,
        [
            Repo("holder", "4 0 * * 0"),
            Repo("mover", "4 0 * * 0", since=NEW),
            Repo("daily", "13 0 * * *"),
            Repo("weekdays", "40 0 * * 1-5"),
        ],
    )
    assert result.outputs["findings"] == "4"
    assert "`22 0 * * 0` |" in row(result, "daily")
    assert "`31 0 * * 0` |" in row(result, "mover")
    assert "`40 0 * * 0` |" in row(result, "weekdays")


def test_day_no_month_has_holds_no_sunday_minute(tmp_path: Path) -> None:
    """The 31st of February never falls on a Sunday, so its minute stays free."""
    result = run(
        tmp_path,
        [
            Repo("holder", "13 0 * * 0"),
            Repo("mover", "13 0 * * 0", since=NEW),
            Repo("monday", "4 0 31 2 1"),
            Repo("never", "22 0 30 2 *"),
            Repo("leap", "31 0 29 2 1"),
        ],
    )
    assert "`4 0 * * 0` |" in row(result, "mover")
    assert "`4 0 * * 0` |" not in row(result, "monday")
    assert "`22 0 * * 0` |" in row(result, "never")
    assert "`40 0 * * 0` |" in row(result, "leap")


def test_structural_alias_line_dates_the_value(tmp_path: Path) -> None:
    """A new alias selecting an old anchor dates the crons it reads.

    The blame dates line 7 at the repository's 'since' and every other
    line long before, so the anchor's lines alone would keep the newcomer.
    """
    pad = "---\nname: x\n"
    texts = {
        "schedule": f"{pad}x: &s\n  - cron: '4 0 * * 0'\non:\n  push:\n  schedule: *s\n",
        "on": f"{pad}x: &t\n  schedule:\n    - cron: '4 0 * * 0'\ny: 1\non: *t\n",
        "item": f"{pad}x: &i\n  cron: '4 0 * * 0'\non:\n  schedule:\n    - *i\n",
        "flow": f"{pad}x: &i {{cron: '4 0 * * 0'}}\ny: 1\non:\n  push:\n  schedule: [*i]\n",
        "flow-open": f"{pad}x: &i {{cron: '4 0 * * 0'}}\ny: 1\non:\n  schedule: [\n    *i]\n",
        "flow-comma": (
            f"{pad}x: &i {{cron: '4 0 * * 0'}}\ny: 1\non:\n"
            "  schedule: [{cron: '40 0 * * 0'},\n    *i]\n"
        ),
    }
    for name, text in texts.items():
        (tmp_path / name).mkdir()
        result = run(
            tmp_path / name,
            [
                Repo("holder", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
                Repo("newcomer", text=text, since=NEW),
            ],
        )
        assert result.outputs["findings"] == "2", name
        assert "keeps slot" in row(result, "holder"), name
        assert "`13 0 * * 0`" in row(result, "newcomer"), name


def test_selected_anchor_line_dates_the_value(tmp_path: Path) -> None:
    """Renaming an anchor that an old alias then selects dates its read.

    The renamed anchor sits on line 7, the only line the blame dates at
    NEW; the cron below it and the alias on line 9 are old.
    """
    pad = "---\nname: x\nb: &{0}\n  {1}\nc: 1\nd: 2\ne: &{0}\n  {2}\n"
    texts = {
        "on": pad.format(
            "t", "schedule: [{cron: '40 0 * * 0'}]", "schedule: [{cron: '4 0 * * 0'}]"
        )
        + "on: *t\n",
        "schedule": pad.format("s", "[{cron: '40 0 * * 0'}]", "[{cron: '4 0 * * 0'}]")
        + "on: {schedule: *s}\n",
        "item": pad.format("i", "cron: '40 0 * * 0'", "cron: '4 0 * * 0'")
        + "on: {schedule: [*i]}\n",
    }
    for name, text in texts.items():
        (tmp_path / name).mkdir()
        result = run(
            tmp_path / name,
            [
                Repo("holder", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
                Repo("newcomer", text=text, since=NEW),
            ],
        )
        assert result.outputs["findings"] == "2", name
        assert "keeps slot" in row(result, "holder"), name
        assert "`13 0 * * 0`" in row(result, "newcomer"), name


def test_redundant_item_alias_keeps_the_holding_date(tmp_path: Path) -> None:
    """A new '- *i' repeating a scheduled anchored item leaves its date."""
    text = (
        "---\nname: x\non:\n  schedule:\n    - &i {cron: '4 0 * * 0'}\n"
        "    # x\n    - *i\n"
    )
    result = run(
        tmp_path,
        [
            Repo("keeper", text=text, since=NEW),
            Repo("rival", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "keeps slot" in row(result, "keeper")
    assert "`13 0 * * 0`" in row(result, "rival")


def test_sequence_after_properties_line_is_read(tmp_path: Path) -> None:
    """Item aliases are read past an anchor or tag on a line of its own."""
    texts = [
        "x: &i {cron: '4 0 * * 0'}\non:\n  schedule:\n    &s\n    - *i\n",
        "x: &i {cron: '4 0 * * 0'}\non:\n  schedule:\n    !!seq\n    &s [*i]\n",
        "x: &i {cron: '4 0 * * 0'}\ny:\n  &s\n  - *i\non:\n  schedule: *s\n",
    ]
    repos = [Repo(f"b{i}", text=t, created_at=NEW) for i, t in enumerate(texts)]
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), *repos])
    assert result.outputs["findings"] == "4"
    assert "keeps slot" in row(result, "a")
    assert "not weekly on Sunday" not in result.summary


def test_alias_below_its_key_is_read(tmp_path: Path) -> None:
    """An alias on the line below 'on:', 'schedule:' or '-' is read and dates it.

    Each alias sits on line 7, the only line the blame dates at NEW.
    """
    pad = "---\nname: x\n"
    texts = {
        "on": f"{pad}x: &t\n  schedule:\n    - cron: '4 0 * * 0'\non:\n  *t\n",
        "schedule": f"{pad}x: &s\n  - cron: '4 0 * * 0'\non:\n  schedule:\n    *s\n",
        "item": f"{pad}x: &i {{cron: '4 0 * * 0'}}\non:\n  schedule:\n    -\n      *i\n",
        "flow": f"{pad}x: &s [{{cron: '4 0 * * 0'}}]\ny: 1\nz: 2\non: {{schedule:\n  *s}}\n",
    }
    for name, text in texts.items():
        (tmp_path / name).mkdir()
        result = run(
            tmp_path / name,
            [
                Repo("holder", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
                Repo("newcomer", text=text, since=NEW),
            ],
        )
        assert result.outputs["findings"] == "2", name
        assert "keeps slot" in row(result, "holder"), name
        assert "`13 0 * * 0`" in row(result, "newcomer"), name


def test_prepended_redundant_alias_keeps_the_holding_date(tmp_path: Path) -> None:
    """A new '- *i' above an old one reading the same item leaves its date."""
    text = (
        "---\nname: x\nenv:\n  i: &i {cron: '4 0 * * 0'}\n"
        "on:\n  schedule:\n    - *i\n    - *i\n"
    )
    result = run(
        tmp_path,
        [
            Repo("keeper", text=text, since=NEW),
            Repo("rival", "4 0 * * 0", since="2025-06-01T00:00:00Z"),
        ],
    )
    assert result.outputs["findings"] == "2"
    assert "keeps slot" in row(result, "keeper")
    assert "`13 0 * * 0`" in row(result, "rival")


def test_tagged_trigger_keys_hold_their_slot(tmp_path: Path) -> None:
    """A tag or anchor on an 'on' or 'schedule' key leaves it that key.

    With 00:04 shared, 00:13 held by the tagged workflow is not free.
    """
    texts = [
        "!!str on:\n  schedule:\n    - cron: '13 0 * * 0'\n",
        "on:\n  !!str schedule:\n    - cron: '13 0 * * 0'\n",
        "{!!str on: {!!str schedule: [{cron: '13 0 * * 0'}]}}\n",
    ]
    for i, text in enumerate(texts):
        (tmp_path / str(i)).mkdir()
        result = run(
            tmp_path / str(i),
            [
                Repo("older", "4 0 * * 0"),
                Repo("newer", "4 0 * * 0", since=NEW),
                Repo("tagged", text=text),
            ],
        )
        assert result.outputs["findings"] == "2", text
        assert row(result, "tagged") == "", text
        assert "`22 0 * * 0`" in row(result, "newer"), text


def test_tagged_cron_key_reads_its_value_below(tmp_path: Path) -> None:
    """A tag or anchor on a 'cron' key leaves its value below it readable.

    With 00:04 shared, 00:13 held by the tagged workflow is not free.
    """
    texts = [
        "on:\n  schedule:\n    - !!str cron: >-\n        13 0 * * 0\n",
        "on:\n  schedule:\n    - &k cron: |\n        13 0 * * 0\n",
        "on:\n  schedule:\n    - !!str cron:\n        '13 0 * * 0'\n",
        "on:\n  schedule:\n    - !!str 'cron': >-\n        13 0 * * 0\n",
        "on:\n  schedule:\n    - !!str cron: 13 0\n        * * 0\n",
    ]
    for i, text in enumerate(texts):
        (tmp_path / str(i)).mkdir()
        result = run(
            tmp_path / str(i),
            [
                Repo("older", "4 0 * * 0"),
                Repo("newer", "4 0 * * 0", since=NEW),
                Repo("tagged", text=text),
            ],
        )
        assert result.outputs["findings"] == "2", text
        assert row(result, "tagged") == "", text
        assert "`22 0 * * 0`" in row(result, "newer"), text


def test_flow_value_below_properties_line_is_read(tmp_path: Path) -> None:
    """A flow value below a line of node properties alone is still read."""
    texts = [
        "on: {schedule:\n  &weekly\n  [{cron: '13 0 * * 0'}]}\n",
        "on: {schedule:\n  &weekly\n  !!seq\n  [{cron: '13 0 * * 0'}]}\n",
        "on: {schedule: &weekly\n  [{cron: '13 0 * * 0'}]}\n",
    ]
    for i, text in enumerate(texts):
        (tmp_path / str(i)).mkdir()
        result = run(
            tmp_path / str(i),
            [
                Repo("older", "4 0 * * 0"),
                Repo("newer", "4 0 * * 0", since=NEW),
                Repo("flow", text=text),
            ],
        )
        assert result.outputs["findings"] == "2", text
        assert row(result, "flow") == "", text
        assert "`22 0 * * 0`" in row(result, "newer"), text


def test_explicit_keys_are_read(tmp_path: Path) -> None:
    """An explicit key, '? on' with its ':' below, is the same key."""
    texts = [
        "? on\n: schedule:\n    - cron: '4 0 * * 0'\n",
        "? on\n:\n  schedule:\n    - cron: '4 0 * * 0'\n",
        "on:\n  ? schedule\n  : - cron: '4 0 * * 0'\n",
        "? !!str on\n: {schedule: [{cron: '4 0 * * 0'}]}\n",
        "on:\n  schedule:\n    - ? cron\n      : '4 0 * * 0'\n",
        "on:\n  schedule:\n    - ? !!str cron\n      : >-\n        4 0 * * 0\n",
        "on: {? schedule: [{? cron: '4 0 * * 0'}]}\n",
        "{? on: {\n  ?\n    schedule: [{cron: '4 0 * * 0'}]}}\n",
        "on: {? schedule\n  : [{cron: '4 0 * * 0'}]}\n",
        "{? on\n  : {schedule: [{cron: '4 0 * * 0'}]}}\n",
        "{? !!str on\n\n  : {? 'schedule'\n    :\n    &w [{cron: '4 0 * * 0'}]}}\n",
    ]
    repos = [Repo(f"b{i}", text=t, created_at=NEW) for i, t in enumerate(texts)]
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), *repos])
    assert result.outputs["findings"] == "12"
    assert "keeps slot" in row(result, "a")
    assert "not weekly on Sunday" not in result.summary


def test_split_escaped_explicit_flow_keys_are_read(tmp_path: Path) -> None:
    """An escaped explicit flow key with its ':' below is the same key."""
    texts = [
        "on: {? \"sch\\u0065dule\"\n  : [{cron: '4 0 * * 0'}]}\n",
        "{? \"o\\u006e\"\n  : {schedule: [{cron: '4 0 * * 0'}]}}\n",
        "on: {? !!str \"sch\\x65dule\"\n  : [{cron: '4 0 * * 0'}]}\n",
        "on: {?\n  \"sch\\u0065dule\"\n  : [{cron: '4 0 * * 0'}]}\n",
    ]
    repos = [Repo(f"b{i}", text=t, created_at=NEW) for i, t in enumerate(texts)]
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), *repos])
    assert result.outputs["findings"] == "5", result.summary
    assert "keeps slot" in row(result, "a")


def test_schedule_timezone_holds_its_utc_minutes(tmp_path: Path) -> None:
    """A cron set in a timezone holds the UTC minutes it runs in, and moves."""
    tokyo = "on:\n  schedule:\n    - cron: '13 9 * * 0'\n      timezone: Asia/Tokyo\n"
    # Saturday 20:22 in New York is Sunday 00:22 UTC in summer, 01:22 in winter.
    york = "on: {schedule: [{timezone: \"America/New_York\", cron: '22 20 * * 6'}]}\n"
    result = run(
        tmp_path,
        [
            Repo("a", "4 0 * * 0"),
            Repo("b", "4 0 * * 0", since=NEW),
            Repo("tokyo", text=tokyo),
            Repo("york", text=york),
        ],
    )
    assert result.outputs["findings"] == "4", result.summary
    assert "not on the UTC grid" in row(result, "tokyo")
    assert "not on the UTC grid" in row(result, "york")
    for name in ("b", "tokyo", "york"):
        assert "`13 0 * * 0`" not in row(result, name), result.summary
        assert "`22 0 * * 0`" not in row(result, name), result.summary
    assert "`31 0 * * 0`" in result.summary


def test_same_line_items_keep_their_own_timezones(tmp_path: Path) -> None:
    """Equal crons in two items on one line are two schedules, not one."""
    text = (
        "on: {schedule: [{cron: '4 0 * * 0', timezone: Asia/Tokyo},"
        " {cron: '4 0 * * 0'}]}\n"
    )
    result = run(
        tmp_path,
        [
            Repo("a", "13 0 * * 0"),
            Repo("b", "13 0 * * 0", since=NEW),
            Repo("mixed", text=text),
        ],
    )
    assert "not on the UTC grid" in row(result, "mixed"), result.summary
    # The item without a timezone holds Sunday 00:04 UTC.
    assert "`4 0 * * 0`" not in row(result, "b"), result.summary


def test_utc_timezone_stays_on_the_grid(tmp_path: Path) -> None:
    """A schedule whose timezone is UTC reads as one with none."""
    text = "on:\n  schedule:\n    - cron: '13 0 * * 0'\n      timezone: 'Etc/UTC'\n"
    result = run(tmp_path, [Repo("a", "4 0 * * 0"), Repo("utc", text=text)])
    assert result.outputs["findings"] == "0", result.summary


def test_unknown_timezone_is_held_at_every_offset(tmp_path: Path) -> None:
    """A timezone this audit cannot read holds its minute at every offset."""
    text = "on:\n  schedule:\n    - cron: '4 0 * * 0'\n      timezone: Mars/Olympus\n"
    result = run(
        tmp_path,
        [
            Repo("a", "13 0 * * 0"),
            Repo("b", "13 0 * * 0", since=NEW),
            Repo("mars", text=text),
        ],
    )
    assert "unknown timezone" in row(result, "mars"), result.summary
    # 00:04 shifted by every quarter-hour offset covers each grid slot
    # at a quarter-hour from it, such as 00:49 and 01:34.
    for slot in ("4 0", "49 0", "34 1"):
        assert f"`{slot} * * 0`" not in row(result, "b"), result.summary
