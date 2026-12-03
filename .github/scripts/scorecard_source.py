# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Find where a Scorecard cron value comes from.

scorecard_schedule.py finds an alias with alias_at() and reads a cron
value through one with resolve(), which also says which lines the
anchored value took, and spanned() gives the lines a value was read
from. scorecard_slots.py dates each read of a value by the blame of
every line it was read from, and the value by its oldest read, with
held_date(), so an edit below a cron key, or to the anchor an alias
reads, dates the value as an edit to the key line does. explicit_keys()
writes an explicit key, '? on' over ': value', or '- ? cron' in a
sequence, as the plain key it is; split_key() finds an explicit flow
key whose ':' sits on a line below it.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import cast

from scorecard_yaml import (
    LEAD,
    PROPS,
    QUOTED,
    continuation,
    continuation_end,
    flow_depth,
    indent_of,
    opening,
    plain_keys,
    unquote,
    value_below,
)

# A block scalar header, '|' or '>' with optional chomping and indentation.
BLOCK = re.compile(r"[|>][-+0-9]*")
FLOW_END = re.compile(r"[,}\]]")
# Any anchors or tags, and the space, after the key or '- ' a value follows.
OWNER_TAIL = re.compile(r"(?:(?:^|\s)[&!][^\s,\[\]{}]*)*\s*$")
# A plain value that is an alias '*name'.
ALIAS = re.compile(r"\*(?P<name>[^\s,\[\]{}]+)\s*(?=[,}\]]|$)")
# An explicit key alone on its line, '? on' or '- ? cron', and the ':'
# line below it, at the '?' column, that opens its value.
EXPLICIT = re.compile(
    rf"(?P<indent>{LEAD.pattern})\?\s+(?P<key>{PROPS}(?:{QUOTED.pattern}|[A-Za-z_][\w-]*))\s*"
)
EXPLICIT_VALUE = re.compile(r"\s*:(?=\s|$)")


def explicit_keys(lines: list[str], content: set[int]) -> None:
    """Write each explicit key, '? on' over ': value', as 'on:' over '  value'.

    A '- ? cron' item becomes '- cron:', its ':' line at the '?' column.
    Each line keeps its number and the value its column, so the blame
    and the indentation read as they do in the explicit form. Block
    scalar text, the indices in content, is left alone.
    """
    for number, line in enumerate(lines):
        if number in content or (key := EXPLICIT.fullmatch(line)) is None:
            continue
        below = (n for n in range(number + 1, len(lines)) if n not in content)
        value = next((n for n in below if lines[n].strip()), None)
        if value is None or indent_of(lines[value]) != len(key["indent"]):
            continue
        if (colon := EXPLICIT_VALUE.match(lines[value])) is None:
            continue
        lines[number] = plain_keys(f"{key['indent']}{key['key']}:")
        lines[value] = " " * colon.end() + lines[value][colon.end() :]


def split_key(
    lines: list[str], index: int, start: int, key: re.Pattern[str]
) -> tuple[int, int] | None:
    """Return (line index, value column) of the flow key at lines[index][start:].

    An implicit key and its ':' share a line. An explicit flow key, one
    after a '?' such as '{? schedule' over ': [...]', may have its ':' and
    its value's properties on lines below it; it is matched over the
    lines joined, and its end mapped back to the line it falls on.
    """
    before = (t.rstrip() for t in [lines[index][:start], *reversed(lines[:index])])
    explicit = next((text for text in before if text), "").endswith("?")
    rest = [lines[index][start:], *(lines[index + 1 :] if explicit else [])]
    if (match := key.match("\n".join(rest))) is None:
        return None
    end = match.end()
    for offset, text in enumerate(rest):
        if end <= len(text):
            return index + offset, end + (start if offset == 0 else 0)
        end -= len(text) + 1
    return None


def alias_at(
    lines: list[str], index: int, column: int, *, flow: bool
) -> tuple[int, int, str] | None:
    """Return (line index, column, name) of the alias that is the value at lines[index][column:].

    The value may start on the next line holding text, which in block
    style sits deeper than the line of its key or '-'. None when the
    value is not a plain alias '*name'.
    """
    rest = lines[index][column:]
    if not rest.strip():
        below = (n for n in range(index + 1, len(lines)) if lines[n].strip())
        if (nxt := next(below, None)) is None:
            return None
        if not flow and indent_of(lines[nxt]) <= indent_of(lines[index]):
            return None
        index, column, rest = nxt, 0, lines[nxt]
    if (alias := ALIAS.match(rest.strip())) is None:
        return None
    return index, column + len(rest) - len(rest.lstrip()), alias["name"]


def in_flow(lines: list[str], index: int, column: int, *, flow: bool) -> bool:
    """Return whether the value at lines[index][column:] is read as flow."""
    line = lines[index]
    return flow or bool(line[column:].strip()) or flow_depth(line[:column]) > 0


def spanned(folds: dict[int, int], first: int, last: int, *, own: bool) -> set[int]:
    """Return the line indices first to last, and those the value's own fold took.

    A fold on the last line is another scalar's unless own is true.
    """
    end = max((folds.get(n, n) for n in range(first, last + own)), default=last)
    return set(range(first, max(end, last) + 1))


def held_date(blame: object, ways: tuple[tuple[int, ...], ...]) -> str:
    """Return the oldest date among a value's ways of being read, or ''.

    Each way is the source lines of one read of the value: where it
    stands, or through one alias. The slot is held since the oldest way
    that still reads it, so a new alias repeating an item leaves its
    date alone; each way dates by its newest line, anchor included.
    """
    known = [date for way in ways if (date := value_date(blame, way))]
    return min(known, key=instant) if known else ""


def resolve(
    lines: list[str],
    marked: tuple[list[tuple[int, int, str]], set[tuple[int, int]]],
    at: tuple[int, int],
    cron: str,
) -> tuple[str, tuple[int, int, bool] | None]:
    """Return a cron value as read, or the scalar its alias '*name' stands for.

    marked is what node_anchors() returns: the anchors, and those inside
    a flow collection, whose plain value ends at ',', '}' or ']' even
    when the collection opened on a line above. at is the line index
    and column of the cron's key. Only a plain value
    can be an alias; a quoted one is unquoted. An alias names the last
    anchor of that name before it in the source, as YAML defines it, so
    one later on its own line does not count; the value is read as a
    cron value is, and an alias with no anchor is left as written. The
    second item is the first and last line index of an anchored value
    read, and whether a fold on its last line is its own, or None.
    """
    anchors, flowing = marked
    alias = ALIAS.fullmatch(cron)
    marks = [
        (index, column)
        for index, column, name in anchors
        if alias is not None and (index, column) < at and name == alias["name"]
    ]
    if not marks:
        return unquote(cron), None
    value, last, own = anchored(lines, *marks[-1], flow=marks[-1] in flowing)
    return value, (marks[-1][0], last, own)


def anchored(
    lines: list[str], index: int, column: int, *, flow: bool
) -> tuple[str, int, bool]:
    """Return the scalar value at lines[index][column:], after its anchor.

    In a flow collection the value may start on a line below, past any
    lines holding only node properties such as a tag '!!str'.

    flow is whether the anchor sits inside a flow collection. The second
    item is the index of the last line the value was read from; the
    third whether a fold on that line is the value's own: a folded
    quoted value ends its line, and a plain flow value is never folded.
    """
    rest = lines[index][column:]
    if flow and not rest.strip():
        # A flow value may start on a line below its anchor, past lines of
        # properties alone; a quoted one there is already folded onto it.
        texts = (
            n
            for n in range(index + 1, len(lines))
            if lines[n][opening(lines[n]) :].strip()
        )
        if (nxt := next(texts, None)) is not None:
            index, rest = nxt, lines[nxt][opening(lines[nxt]) :]
    if (quoted := QUOTED.match(rest)) is not None:
        return unquote(quoted.group()), index, not rest[quoted.end() :].strip()
    if flow:
        # A plain flow value runs on over lines to its ',', '}' or ']'.
        last = index
        while not FLOW_END.search(rest) and last + 1 < len(lines):
            last += 1
            rest += " " + lines[last]
        stop = FLOW_END.search(rest)
        return " ".join((rest[: stop.start()] if stop else rest).split()), last, False
    owner = owner_column(lines, index, column)
    last = continuation_end(lines, index, owner)
    if not rest.strip():
        return unquote(value_below(lines, index, owner)), last, True
    below = continuation(lines, index, owner)
    if BLOCK.fullmatch(rest.strip()):
        return below, last, True
    return unquote(f"{rest.strip()} {below}".strip()), last, True


def owner_column(lines: list[str], index: int, column: int) -> int:
    """Return the column of the key or '- ' the value at lines[index][column:] belongs to.

    A plain value goes on over the lines indented past it: past its key
    in a mapping, so 'run:' after '- name: &a 4 0 * * 0' is a sibling, and
    past the '- ' of a scalar item. A value below its key belongs to the
    line above it.
    """
    head = OWNER_TAIL.sub("", lines[index][:column], count=1)
    if not head.strip():
        indent = indent_of(lines[index])
        above = (n for n in range(index - 1, -1, -1) if lines[n].strip())
        parent = next((n for n in above if indent_of(lines[n]) < indent), None)
        if parent is None:
            return -1
        head = OWNER_TAIL.sub("", lines[parent].rstrip(), count=1)
    if head.endswith("-"):
        return len(head) - 1
    return len(head) - len(LEAD.sub("", head, count=1))


def instant(stamp: str) -> str:
    """Return an ISO 8601 timestamp as UTC text that sorts by time.

    GraphQL's GitTimestamp keeps the committer's offset, so the text of
    two stamps does not order them. An unknown or unparsable stamp sorts
    last.
    """
    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError:
        return "~"
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


def value_date(blame: object, lines: tuple[int, ...]) -> str:
    """Return the latest commit date among a value's source lines, or ''.

    A cron value spread over lines, or read through an alias, changes
    when any of its lines does, so the newest date is when it took its
    value. A line with no date leaves the value's date unknown.
    """
    dates = [line_date(blame, line) for line in lines]
    if not dates or "" in dates:
        return ""
    return max(dates, key=instant)


def line_date(blame: object, line: int) -> str:
    """Return the commit date of the blame range covering line, or ''."""
    if not isinstance(blame, list):
        return ""
    for item in cast("list[object]", blame):
        if not isinstance(item, dict):
            continue
        span = cast("dict[str, object]", item)
        start, end = span.get("startingLine"), span.get("endingLine")
        commit = span.get("commit")
        if not (
            isinstance(start, int) and isinstance(end, int) and isinstance(commit, dict)
        ):
            continue
        if start <= line <= end:
            date = cast("dict[str, object]", commit).get("committedDate")
            return date if isinstance(date, str) else ""
    return ""
