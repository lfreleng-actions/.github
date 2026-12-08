# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Audit llms.txt against the files it indexes.

llms.txt is written by hand and links into this repository: to the
catalogue categories of profile/README.md and to sections of README.md
and AGENTS.md. A renamed heading, a new category or an archived
repository leaves it stale, and nothing else notices. This script
reports three kinds of finding:

- a link into this repository that names no file, or no heading of a
  Markdown file;
- a catalogue category of profile/README.md that llms.txt does not
  link;
- an archived repository that llms.txt names. The names come from
  ARCHIVED_REPOS, one per line, as repo-audit.yaml lists them. Without
  that variable the script skips this check and says so, as on a pull
  request, where llms-audit.yaml runs it with no repository list.

It cannot judge prose: whether the phrase describing a category still
fits that category's entries is for a maintainer to check.

Heading anchors follow GitHub's rules for ATX headings ("## Title")
written as plain text, emoji and inline code, outside fenced code
blocks and HTML comments. Setext headings, headings inside block
quotes or list items, raw HTML and other inline markup are not
modelled: a link to such a heading is reported as missing.

Usage: llms_audit.py [--root=DIR]

Findings go to stdout. Under GitHub Actions the script also writes the
outputs notify, count and slack_list to GITHUB_OUTPUT and a section to
GITHUB_STEP_SUMMARY.

Exit codes: 0 audited, with or without findings; 1 llms.txt or
profile/README.md cannot be read.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import unicodedata
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, cast
from urllib.parse import quote, unquote

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence

BLOB = "https://github.com/lfreleng-actions/.github/blob/main/"
ORGANISATION = "https://github.com/lfreleng-actions/"
INDEX = "llms.txt"
CATALOGUE = "profile/README.md"
CATEGORY_LEVEL = 2
# The Slack caps repo-audit.yaml applies to its own lists: Slack rejects
# a section text over 3000 characters.
MAX_SLACK_ENTRIES = 50
MAX_SLACK_CHARS = 2500
REMINDER = (
    "⚠️ `profile/README.md` and `llms.txt` have overlapping content: check"
    " **both** files and update them together. `llms.txt` describes each"
    " catalogue category in its own words, and no tool checks that wording."
)
UNCHECKED = "Archived repositories were not checked: ARCHIVED_REPOS is not set"

# A line ends where an editor ends it: str.splitlines also splits at
# form feeds and other separators, which would shift the line numbers.
LINE_BREAK = re.compile(r"\r\n|\r|\n")
FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
COMMENT = re.compile(r" {0,3}<!--")
HEADING = re.compile(r" {0,3}(#{1,6})(?:[ \t]+(.*))?")
CLOSING = re.compile(r"(?:^|[ \t]+)#+$")
LINK = re.compile(r"\]\(\s*<?([^\s<>)]+)")
DEFINITION = re.compile(r"\[([^\]]+)\]:\s+(\S+)")
ROW = re.compile(r"\|\s*\[([^\]]+)\]\s*\|")
TOKEN = re.compile(r"[A-Za-z0-9._-]+")

# GitHub keeps hyphens, spaces and what Unicode calls word characters:
# alphabetic characters, marks, decimal digits, connector punctuation
# and the two join controls, U+200C and U+200D. Python has no
# Alphabetic property, so it is spelt out: letters, letter numbers, and
# the enclosed letters that are symbols by category.
HYPHEN_SPACE_JOINERS = "- \u200c\u200d"
LETTER_NUMBER = "Nl"
CONNECTOR_PUNCTUATION = "Pc"
ENCLOSED_LETTERS = (
    range(0x24B6, 0x24EA),
    range(0x1F130, 0x1F14A),
    range(0x1F150, 0x1F16A),
    range(0x1F170, 0x1F18A),
)


def fence_after(line: str, fence: str) -> str:
    """Return the code fence open after a line, given the one open before."""
    mark = FENCE.fullmatch(line)
    if mark is None:
        return fence
    run, rest = mark[1], mark[2]
    if not fence:
        return run if run[0] == "~" or "`" not in rest else ""
    closes = run[0] == fence[0] and len(run) >= len(fence) and not rest.strip()
    return "" if closes else fence


def headings(text: str) -> Iterator[tuple[int, int, str]]:
    """Yield the line, level and title of each ATX heading GitHub renders."""
    fence = ""
    comment = False
    for number, line in enumerate(LINE_BREAK.split(text), 1):
        if comment:
            comment = "-->" not in line
            continue
        was_fenced, fence = fence, fence_after(line, fence)
        if was_fenced or fence:
            continue
        if COMMENT.match(line):
            comment = "-->" not in line
            continue
        heading = HEADING.fullmatch(line)
        if heading is None:
            continue
        title = CLOSING.sub("", (heading[2] or "").strip(" \t"))
        if title:
            yield number, len(heading[1]), title


def is_word(char: str) -> bool:
    """Say whether GitHub keeps a character in a heading anchor."""
    category = unicodedata.category(char)
    return (
        category[0] in "LM"
        or category in {LETTER_NUMBER, CONNECTOR_PUNCTUATION}
        or char.isdecimal()
        or char in HYPHEN_SPACE_JOINERS
        or any(ord(char) in block for block in ENCLOSED_LETTERS)
    )


def slug(title: str) -> str:
    """Return the anchor GitHub derives from a heading title."""
    # One character at a time, as GitHub lowers them: lowering the
    # whole title would apply the Greek final-sigma rule.
    lowered = "".join(char.lower() for char in title)
    return "".join(char for char in lowered if is_word(char)).replace(" ", "-")


def anchors(text: str) -> list[tuple[int, int, str]]:
    """Return the line, level and anchor of each heading, as GitHub numbers them."""
    found: list[tuple[int, int, str]] = []
    taken: dict[str, int] = {}
    for number, level, title in headings(text):
        base = anchor = slug(title)
        while anchor in taken:
            taken[base] += 1
            anchor = f"{base}-{taken[base]}"
        taken[anchor] = 0
        found.append((number, level, anchor))
    return found


def read(path: Path) -> str:
    """Read a text file, dropping a byte order mark and replacing invalid UTF-8."""
    return path.read_text(encoding="utf-8-sig", errors="replace")


def show(value: str) -> str:
    """Percent-encode a path or anchor, as a link writes it, into ASCII."""
    return quote(value)


def repository_file(root: Path, path: str) -> Path | None:
    """Return the file a path names inside the checkout, or None."""
    parts = PurePosixPath(path).parts
    if path.startswith("/") or ".." in parts:
        return None
    file = root.joinpath(*parts)
    # A symbolic link may point out of the checkout: judge where it lands.
    # A path no filesystem can hold, such as one with a NUL, raises
    # ValueError and names no file.
    try:
        target = file.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if not target.is_relative_to(root.resolve()):
        return None
    return file if target.is_file() else None


def link_findings(root: Path, index: Sequence[str]) -> tuple[list[str], set[str]]:
    """Check each link into this repository; also return the categories linked."""
    findings: list[str] = []
    linked: set[str] = set()
    known: dict[Path, set[str]] = {}
    for number, line in enumerate(index, 1):
        for url in cast("list[str]", LINK.findall(line)):
            if not url.startswith(BLOB):
                continue
            target, _, fragment = url[len(BLOB) :].partition("#")
            path, has_query, _ = target.partition("?")
            path = unquote(path)
            file = repository_file(root, path)
            if file is None:
                findings.append(f"{INDEX}:{number}: no such file: {show(path)}")
                continue
            if not fragment or has_query or not path.endswith(".md"):
                continue
            if file not in known:
                known[file] = {anchor for _, _, anchor in anchors(read(file))}
            wanted = unquote(fragment)
            if wanted not in known[file]:
                heading = f"{show(path)}#{show(wanted)}"
                findings.append(f"{INDEX}:{number}: no such heading: {heading}")
            elif file == root / CATALOGUE:
                linked.add(wanted)
    return findings, linked


def category_findings(catalogue: str, linked: set[str]) -> list[str]:
    """Report each catalogue category that llms.txt does not link."""
    lines = LINE_BREAK.split(catalogue)
    repositories = {
        definition[1]
        for line in lines
        if (definition := DEFINITION.match(line))
        and definition[2].startswith(ORGANISATION)
    }
    sections = [found for found in anchors(catalogue) if found[1] <= CATEGORY_LEVEL]
    findings: list[str] = []
    for position, (start, level, anchor) in enumerate(sections):
        if level != CATEGORY_LEVEL or anchor in linked:
            continue
        following = sections[position + 1 :]
        end = following[0][0] - 1 if following else len(lines)
        rows = (ROW.match(line) for line in lines[start:end])
        if any(row and row[1] in repositories for row in rows):
            findings.append(
                f"{CATALOGUE}:{start}: category not linked from {INDEX}:"
                f" #{show(anchor)}"
            )
    return findings


def archived_findings(index: Sequence[str], archived: Iterable[str]) -> list[str]:
    """Report each archived repository that llms.txt names, once."""
    names = {name.strip() for name in archived} - {""}
    findings: list[str] = []
    for number, line in enumerate(index, 1):
        for token in cast("list[str]", TOKEN.findall(line)):
            name = token.rstrip(".")
            if name in names:
                names.discard(name)
                findings.append(
                    f"{INDEX}:{number}: names archived repository: {show(name)}"
                )
    return findings


def audit(root: Path, archived: Iterable[str]) -> list[str]:
    """Return every finding for the checkout at root."""
    index = LINE_BREAK.split(read(root / INDEX))
    catalogue = read(root / CATALOGUE)
    findings, linked = link_findings(root, index)
    findings += category_findings(catalogue, linked)
    findings += archived_findings(index, archived)
    return findings


def slack_list(findings: Sequence[str]) -> str:
    """Join findings into one line for a double-quoted YAML scalar.

    The Slack payload is YAML, so entries are joined with a literal
    backslash-n that YAML turns back into a newline, and a backslash or
    a double quote is escaped. The caps are measured on the text Slack
    renders: each entry plus its separating newline.
    """
    shown: list[str] = []
    used = 0
    for finding in findings:
        cost = len(finding) + (1 if shown else 0)
        if len(shown) == MAX_SLACK_ENTRIES or used + cost > MAX_SLACK_CHARS:
            break
        shown.append(finding.replace("\\", "\\\\").replace('"', '\\"'))
        used += cost
    if len(shown) < len(findings):
        shown.append(f"... and {len(findings) - len(shown)} more")
    return "\\n".join(shown)


def counted(findings: Sequence[str], noun: str) -> str:
    """Return the number of findings with its noun, singular or plural."""
    plural = "" if len(findings) == 1 else "s"
    return f"{len(findings)} {INDEX} {noun}{plural}"


def summary(findings: Sequence[str], *, archived_checked: bool = True) -> str:
    """Render the job summary section, opening with a blank line."""
    unchecked = [] if archived_checked else ["", f"{UNCHECKED}."]
    if not findings and archived_checked:
        lines = [
            f"### ✅ {INDEX} Consistent",
            "",
            f"Every link from `{INDEX}` into this repository resolves, it",
            "links every catalogue category of the profile README, and it",
            "names no archived repository.",
        ]
    elif not findings:
        lines = [
            f"### ✅ {INDEX} Consistent",
            "",
            f"Every link from `{INDEX}` into this repository resolves, and",
            "it links every catalogue category of the profile README.",
            *unchecked,
        ]
    else:
        lines = [
            f"### ⚠️ {counted(findings, 'Finding')}",
            "",
            f"The audit of `{INDEX}` reported:",
            "",
            *(f"- `{finding}`" for finding in findings),
            "",
            "**Action required:** Correct each line named above: repair or",
            "remove the link, add a link for the category, or remove the",
            "archived repository's name.",
            *unchecked,
            "",
            REMINDER,
        ]
    return "\n".join(["", *lines, ""])


def append(variable: str, text: str) -> None:
    """Append text to the file a GitHub Actions variable names, if it is set."""
    target = os.environ.get(variable)
    if target:
        with Path(target).open("a", encoding="utf-8") as handle:
            _ = handle.write(text)


def main(argv: list[str] | None = None) -> int:
    """Audit llms.txt and report the findings; see the module docstring."""
    parser = argparse.ArgumentParser(
        description="Audit llms.txt against the files it indexes."
    )
    _ = parser.add_argument("--root", default=".", help="checkout to audit")
    args = parser.parse_args(argv)
    root = Path(cast("str", args.root))
    listed = os.environ.get("ARCHIVED_REPOS")
    archived = [] if listed is None else listed.splitlines()
    try:
        findings = audit(root, archived)
    except OSError as error:
        print(f"::error::{INDEX} audit: cannot read {error.filename}: {error.strerror}")
        return 1

    if findings:
        print(f"::warning::Found {counted(findings, 'finding')}")
        for finding in findings:
            print(f"  - {finding}")
    else:
        print(f"{INDEX} is consistent with the files it indexes")
    if listed is None:
        print(UNCHECKED)
    append(
        "GITHUB_OUTPUT",
        f"notify={'true' if findings else 'false'}\n"
        f"count={len(findings)}\n"
        f"slack_list={slack_list(findings)}\n",
    )
    append(
        "GITHUB_STEP_SUMMARY",
        summary(findings, archived_checked=listed is not None),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
