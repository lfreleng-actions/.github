# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Report organisation repositories that share an OpenSSF Scorecard slot.

Each repository runs Scorecard weekly on Sunday at its own minute. The
slots sit on a grid, minute-of-day 4 + 9k UTC for k from 0 to 159, so
none falls on :00 or :30. A repository created from a template inherits
the template's cron line and shares its slot until someone moves it;
this script finds those.

The scorecard-slots.yaml workflow fetches the data and passes it in a
directory laid out as:

- repos.json: a JSON array of the repositories to audit, each an object
  with 'name', 'is_template' and 'created_at' as the REST API lists
  them;
- repositories/<name>/<file>: the default-branch text of each
  Scorecard workflow the repository carries, for <file> in
  WORKFLOW_FILES. The subdirectory keeps a repository named repos.json
  clear of the listing;
- repositories/<name>/<file>.blame.json: the GraphQL blame ranges of
  that file, an array of {startingLine, endingLine, commit:
  {committedDate}}.

A repository may schedule Scorecard from either file:
security-workflows keeps its schedule in openssf-scorecard-self.yaml,
because its openssf-scorecard.yaml is the reusable lane.

Findings:

- a weekly Sunday cron value two or more repositories share. The
  repository that has held it longest keeps it: a template first, so
  the repository created from one moves, then the oldest last commit
  date of the cron value's lines (its key's, those it goes on over,
  and an alias's anchored value, the anchor's line and the alias
  itself, the oldest alias where several read it), then the oldest
  repository. Every other one gets a free slot;
- a Scorecard schedule that is not weekly on Sunday, which also gets a
  free slot; where repositories share one, each is told whom it shares
  with, and none keeps it;
- a Scorecard schedule set in a timezone other than UTC, whose cron is
  off the UTC grid, which also gets a free slot. A timezone this
  interpreter does not know is named as unknown.

A free slot is the first unused grid slot, or once the grid is full the
first unused minute of Sunday that is not :00 or :30. A minute is used
when any schedule may run in it on a UTC Sunday, a daily one included,
and one set in a timezone at every offset scorecard_cron.py finds the
zone takes.

Usage: scorecard_slots.py --data=DIR [--summary=FILE] [--output=FILE]

The summary (Markdown) and output (GitHub step outputs 'findings' and
'slack_list') files are appended to, as GitHub Actions expects.

Exit codes: 0 audited, with or without findings; 2 bad arguments or
unreadable input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

# The workflow runs this file under python -I, which leaves the script's
# directory off sys.path; the schedule reader beside it lives there.
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from scorecard_cron import (  # noqa: E402
    MINUTES_PER_DAY,
    UTC_OFFSETS,
    schedule_offsets,
    sunday_minute,
    sunday_minutes,
    zone_offsets,
)
from scorecard_schedule import schedule_crons  # noqa: E402
from scorecard_source import held_date, instant  # noqa: E402
from scorecard_yaml import TIMEZONE  # noqa: E402

WORKFLOW_FILES = ("openssf-scorecard.yaml", "openssf-scorecard-self.yaml")
REPOSITORIES = "repositories"
GRID_START = 4
GRID_STEP = 9
GRID_SIZE = 160
EXIT_USAGE = 2
SLACK_MAX_ENTRIES = 50
SLACK_MAX_CHARS = 2500
UNSAFE = re.compile(r"[^0-9A-Za-z._*/,\- ]")


class InputError(Exception):
    """The data directory does not hold what the workflow writes."""


@dataclass
class Entry:
    """One Scorecard cron line in one repository."""

    repo: str
    file: str
    line: int
    cron: str
    is_template: bool
    created_at: str
    held_since: str
    sunday_minute: int | None = None
    offsets: frozenset[int] = UTC_OFFSETS
    zones: tuple[str, ...] = ()
    findings: list[str] = field(default_factory=list[str])
    slot: str | None = None
    moves: bool = False

    @property
    def key(self) -> str:
        """Return the value that identifies this entry's slot."""
        if self.sunday_minute is not None:
            return cron_for(self.sunday_minute)
        zones = f" in {', '.join(self.zones)}" if self.zones else ""
        return " ".join(self.cron.split()) + zones

    def rank(self) -> tuple[int, str, str, str]:
        """Order entries so the one that has held a slot longest sorts first."""
        return (
            0 if self.is_template else 1,
            instant(self.held_since),
            instant(self.created_at),
            self.repo,
        )


def cron_for(minute_of_day: int) -> str:
    """Return the weekly Sunday cron value for a minute of the day."""
    return f"{minute_of_day % 60} {minute_of_day // 60} * * 0"


def load_repos(data: Path) -> list[dict[str, object]]:
    """Read repos.json from the data directory."""
    try:
        raw = cast(
            "object", json.loads((data / "repos.json").read_text(encoding="utf-8"))
        )
    except (OSError, ValueError) as exc:
        msg = f"cannot read {data / 'repos.json'}: {exc}"
        raise InputError(msg) from exc
    if not isinstance(raw, list):
        msg = "repos.json is not a JSON array"
        raise InputError(msg)
    repos: list[dict[str, object]] = []
    for item in cast("list[object]", raw):
        if not isinstance(item, dict) or not isinstance(
            cast("dict[str, object]", item).get("name"), str
        ):
            msg = "repos.json holds an entry without a 'name'"
            raise InputError(msg)
        repos.append(cast("dict[str, object]", item))
    return repos


def load_entries(data: Path, repo: dict[str, object]) -> list[Entry]:
    """Return every Scorecard cron entry one repository carries."""
    name = cast("str", repo["name"])
    created = repo.get("created_at")
    entries: list[Entry] = []
    for file in WORKFLOW_FILES:
        path = data / REPOSITORIES / name / file
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
            blame_path = path.with_name(f"{file}.blame.json")
            blame = (
                cast("object", json.loads(blame_path.read_text(encoding="utf-8")))
                if blame_path.is_file()
                else None
            )
        except (OSError, ValueError) as exc:
            msg = f"cannot read {path}: {exc}"
            raise InputError(msg) from exc
        crons = schedule_crons(text)
        zones = [zone for _, zone, _ in schedule_crons(text, TIMEZONE)]
        offsets, named = schedule_offsets(zones, len(crons))
        for line, cron, ways in crons:
            entry = Entry(
                repo=name,
                file=file,
                line=line,
                cron=cron,
                is_template=repo.get("is_template") is True,
                created_at=created if isinstance(created, str) else "",
                held_since=held_date(blame, ways),
                sunday_minute=None if named else sunday_minute(cron),
                offsets=offsets,
                zones=named,
            )
            entries.append(entry)
    return entries


def free_slots(used: set[int]) -> list[int]:
    """Return unused minutes of the day, grid slots first."""
    grid = [GRID_START + GRID_STEP * k for k in range(GRID_SIZE)]
    on_grid = set(grid)
    rest = [m for m in range(MINUTES_PER_DAY) if m % 30 != 0 and m not in on_grid]
    return [m for m in grid + rest if m not in used]


def audit(entries: list[Entry]) -> list[Entry]:
    """Mark findings and suggested slots on entries; return those with findings."""
    groups: dict[str, list[Entry]] = {}
    for entry in entries:
        groups.setdefault(entry.key, []).append(entry)
    for key, members in groups.items():
        if len({m.repo for m in members}) < 2:  # noqa: PLR2004
            continue
        if members[0].sunday_minute is None:
            # Every member moves off a schedule that is not weekly on Sunday,
            # so none keeps it.
            for member in members:
                rest = sorted({m.repo for m in members} - {member.repo})
                member.findings.append(f"Shares `{key}` with {', '.join(rest)}")
            continue
        members.sort(key=Entry.rank)
        holder = members[0]
        others = ", ".join(sorted({m.repo for m in members} - {holder.repo}))
        why = "template" if holder.is_template else "held longest"
        holder.findings.append(f"Shares `{key}` with {others}; keeps it ({why})")
        for member in members[1:]:
            if member.repo == holder.repo:
                continue
            member.findings.append(f"Shares `{key}` with {holder.repo}, which keeps it")
            member.moves = True
    for entry in entries:
        off_grid(entry)
    flagged = sorted(
        (e for e in entries if e.findings), key=lambda e: (e.key, e.rank())
    )
    assign_slots(flagged, entries)
    return flagged


def off_grid(entry: Entry) -> None:
    """Mark an entry off the UTC Sunday grid, or in an unknown timezone, to move."""
    unknown = [z for z in entry.zones if zone_offsets(z) is None]
    if unknown:
        names = ", ".join(f"`{z}`" for z in unknown)
        entry.findings.append(f"{names}: unknown timezone, held at every offset")
    elif entry.zones:
        entry.findings.append(f"`{entry.key}` is not on the UTC grid")
    if entry.sunday_minute is None:
        if not entry.zones:
            entry.findings.append(f"`{entry.key}` is not weekly on Sunday")
        entry.moves = True


def assign_slots(flagged: list[Entry], entries: list[Entry]) -> None:
    """Suggest one free slot for each repository and slot it moves off."""
    # Every minute a schedule already runs in on Sunday is taken, whether it
    # runs weekly or daily, so no suggestion waits on another one moving.
    used = {m for e in entries for m in sunday_minutes(e.cron, e.offsets)}
    slots = iter(free_slots(used))
    moves = dict.fromkeys((e.repo, e.key) for e in flagged if e.moves)
    to = {k: cron_for(s) if (s := next(slots, -1)) >= 0 else None for k in moves}
    for entry in (e for e in flagged if e.moves):
        entry.slot = to[entry.repo, entry.key]


def cell(text: str) -> str:
    """Escape text for a Markdown table cell."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def summary(flagged: list[Entry], scanned: int, unscheduled: list[str]) -> str:
    """Render the job summary in Markdown."""
    out = ["## OpenSSF Scorecard Slot Audit", ""]
    scheduled = scanned - len(unscheduled)
    out.extend([f"Audited {scanned} repositories; {scheduled} schedule Scorecard.", ""])
    if flagged:
        out.extend(
            [
                f"### ⚠️ {len(flagged)} Scorecard schedules need attention",
                "",
                "| Repository | File | Schedule | Finding | Held since | Suggested slot |",
                "| ---------- | ---- | -------- | ------- | ---------- | -------------- |",
            ]
        )
        for e in flagged:
            if e.moves:
                slot = f"`{e.slot}`" if e.slot else "none free"
            else:
                slot = "keeps slot"
            row = [
                e.repo,
                f"{e.file}:{e.line}",
                f"`{e.cron}`",
                "; ".join(e.findings),
                e.held_since or "unknown",
                slot,
            ]
            out.append("| " + " | ".join(cell(c) for c in row) + " |")
        out.extend(["", "Move each flagged repository to its suggested slot."])
    else:
        out.extend(["### ✅ Every Scorecard schedule has its own Sunday slot", ""])
    if unscheduled:
        head = f"{len(unscheduled)} repositories without a Scorecard schedule"
        out.extend(["", f"<details><summary>{head}</summary>", ""])
        out.extend(f"- `{name}`" for name in unscheduled)
        out.extend(["", "</details>"])
    return "\n".join(out) + "\n"


def slack_list(flagged: list[Entry]) -> str:
    """Return the moves as one line, joined by literal backslash-n, for Slack.

    The workflow interpolates this into a double-quoted YAML scalar, so
    each entry keeps only characters a repository name or cron value
    needs, and the list stays within Slack's 3000-character section
    limit.
    """
    lines: list[str] = []
    chars = 0
    movers = [e for e in flagged if e.moves]
    for e in movers:
        target = e.slot or "no free slot"
        repo, key, slot = (UNSAFE.sub("", part) for part in (e.repo, e.key, target))
        text = f"{repo}: {key} -> {slot}"
        cost = len(text) + (1 if lines else 0)
        if len(lines) >= SLACK_MAX_ENTRIES or chars + cost > SLACK_MAX_CHARS:
            break
        lines.append(text)
        chars += cost
    if len(movers) > len(lines):
        lines.append(f"... and {len(movers) - len(lines)} more")
    return "\\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Audit the data directory and write the summary and step outputs."""
    parser = argparse.ArgumentParser(description="Report shared Scorecard slots.")
    _ = parser.add_argument("--data", required=True, help="directory to audit")
    _ = parser.add_argument("--summary", help="Markdown file to append the report to")
    _ = parser.add_argument("--output", help="GitHub output file to append to")
    args = parser.parse_args(argv)
    data = Path(cast("str", args.data))
    try:
        repos = load_repos(data)
        entries = [e for repo in repos for e in load_entries(data, repo)]
    except InputError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return EXIT_USAGE
    scheduled = {e.repo for e in entries}
    unscheduled = sorted(
        cast("str", r["name"]) for r in repos if r["name"] not in scheduled
    )
    flagged = audit(entries)
    report = summary(flagged, len(repos), unscheduled)
    print(report)
    for e in flagged:
        print(f"::warning::{e.repo} ({e.file}:{e.line}): {'; '.join(e.findings)}")
    summary_path = cast("str | None", args.summary)
    output_path = cast("str | None", args.output)
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as handle:
            _ = handle.write(report)
    if output_path:
        with Path(output_path).open("a", encoding="utf-8") as handle:
            _ = handle.write(
                f"findings={len(flagged)}\nslack_list={slack_list(flagged)}\n"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
