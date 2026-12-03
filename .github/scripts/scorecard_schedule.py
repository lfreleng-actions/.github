# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Read the cron values under 'schedule:' in a GitHub Actions workflow.

It reads each schedule item's 'timezone' value the same way.

scorecard_slots.py imports this module. It is a line-based reader, not a
YAML parser: it needs only the standard library, so the audit runs on a
bare interpreter, and it keeps the source line of each cron key, which
the audit looks up in the file's blame. It reads only the 'schedule' key
of the top-level 'on:' mapping, indented or not, or starting beside the
document's '---', so a dispatch input or a 'run:' script that mentions
'schedule:' is not read. Keys may be plain or quoted, tagged ('!!str
on:') or explicit ('? on' over ': ...', or '{? on' over ': ...'), in block or
flow style, with an anchor or tag on their value, and cron values plain
or quoted, over one line or several, or block scalars; scorecard_yaml.py
beside it decodes their quoting and escapes, a quoted key's included; a
block scalar's header may sit below its key.
A plain alias, 'on: *name', 'schedule: *name', 'cron: *name' or a
schedule item '*name', on its key's or '-' line or the next, reads the
node its anchor marks, whole over however many lines it takes; a quoted
'*name' is a string, and an '&name' is an anchor only where a node
starts, never inside a plain, quoted or block scalar;
scorecard_source.py reads an aliased cron value, and scorecard_values.py
the values of one key in a flow or block node.
An entry read twice through an alias counts once. Each entry carries the
lines its value was read from, once per read, which the audit dates it
by, the oldest read winning.
"""

from __future__ import annotations

import re
from itertools import accumulate

from scorecard_source import (
    OWNER_TAIL,
    alias_at,
    explicit_keys,
    in_flow,
    resolve,
    spanned,
    split_key,
)
from scorecard_values import block_crons, flow_crons
from scorecard_yaml import (
    CRON,
    LEAD,
    PROPS,
    QUOTED,
    SKIP,
    blank_quoted,
    flow_depth,
    indent_of,
    node_anchors,
    opening,
    prepare,
)

# The top-level 'on:' key, plain, quoted or tagged ('!!str on:'), and a
# 'schedule:' key inside it; only the trigger mapping's own is read.
ON = re.compile(rf"""{PROPS}(?P<q>["']?)on(?P=q)\s*:\s*{PROPS}(?P<rest>.*)$""")
ON_KEY = re.compile(rf"""{PROPS}(?P<q>["']?)on(?P=q)\s*:\s*{PROPS}""")
# A root flow mapping's line up to its '{'; in a flow root '{"on": ...}', a
# line starting 'on:' may be another value.
ROOT_FLOW = re.compile(rf"\s*(?:---(?:\s+|$))?{PROPS}(?=\{{)")
SCHEDULE = re.compile(rf"""{PROPS}(?P<q>["']?)schedule(?P=q)\s*:\s*{PROPS}""")
# A sequence item that is an alias '*name', in block and in flow style.
ITEM_ALIAS = re.compile(rf"-\s+{PROPS}\*(?P<name>[^\s,\[\]{{}}]+)\s*$")
FLOW_ALIAS = re.compile(rf"[\[,]\s*{PROPS}\*(?P<name>[^\s,\[\]{{}}]+)\s*(?=[,\]])")


def flow_value(lines: list[str], index: int, start: int) -> list[tuple[int, str]]:
    """Return (line number, text) for each line of the value at lines[index][start:].

    The value ends where its brackets close, or at a ',', '}' or ']' that
    ends it inside the enclosing flow mapping, so a sibling key such as
    'workflow_dispatch: {inputs: {cron: ...}}' is not part of it.
    """
    pieces: list[tuple[int, str]] = []
    depth = 0
    for number in range(index, len(lines)):
        line = lines[number]
        begin = pos = start if number == index else 0
        while pos < len(line):
            quoted = QUOTED.match(line, pos)
            if quoted is not None:
                pos = quoted.end()
                continue
            char = line[pos]
            depth += (char in "[{") - (char in "]}")
            if depth < 0 or (depth == 0 and char in ",]}"):
                end = pos + 1 if char != "," and depth == 0 else pos
                pieces.append((number + 1, line[begin:end]))
                return pieces
            pos += 1
        pieces.append((number + 1, line[begin:]))
        # Node properties alone on a line, '&name', come before the value.
        if depth == 0 and (rest := line[begin:])[opening(rest) :].strip():
            break
    return pieces


def flow_key(
    lines: list[str], index: int, start: int, key: re.Pattern[str] = SCHEDULE
) -> tuple[int, int, bool] | None:
    """Return (line index, value column, True) of key in the flow mapping at start.

    Only a key of that mapping itself counts: a 'schedule' key nested in
    a sibling's value, such as a dispatch input, does not.
    """
    depth, expect = 0, False
    for number in range(index, len(lines)):
        line = lines[number]
        pos = start if number == index else 0
        while pos < len(line):
            char = line[pos]
            if char.isspace():
                pos += 1
                continue
            if depth == 0 and char != "{":
                return None
            if expect and depth == 1 and (found := split_key(lines, number, pos, key)):
                return *found, True
            # An explicit key, '{? schedule: ...}', still has its key to come.
            expect = expect and char == "?" and not line[pos + 1 : pos + 2].strip()
            quoted = QUOTED.match(line, pos)
            if quoted is not None:
                pos = quoted.end()
                continue
            depth += (char in "[{") - (char in "]}")
            if depth <= 0:
                return None
            expect = expect or char in "{,"
            pos += 1
    return None


def block_key(
    lines: list[str], index: int, root: int | None = None
) -> tuple[int, int, bool] | None:
    """Return (line index, value column, in flow) of 'schedule' below index.

    Only a line at the mapping's own indentation is one of its keys; a
    deeper line, a block scalar's text included, belongs to a child. The
    mapping's lines sit past root, by default the indentation of index.
    """
    child = None
    root = indent_of(lines[index]) if root is None else root
    for number in range(index + 1, len(lines)):
        line = lines[number]
        if not line.strip():
            continue
        indent = indent_of(line)
        if indent <= root:
            return None
        if child is None:
            # Anchors or tags may come before a flow mapping, '&t {schedule: ...}',
            # on its line or on lines of their own above it.
            start = opening(line)
            if start == len(line.rstrip()):
                continue
            child = indent
            if line[start : start + 1] == "{":
                return flow_key(lines, number, start)
        match = SCHEDULE.match(line, indent) if indent == child else None
        if match is not None:
            return number, match.end(), False
    return None


def trigger_key(
    lines: list[str], anchors: list[tuple[int, int, str]]
) -> tuple[int, int, bool, frozenset[int]] | None:
    """Return (line index, value column, in flow, alias lines) of 'schedule' under 'on'.

    The alias lines are those of an 'on: *name' that selected the mapping.
    """
    first = next((n for n, line in enumerate(lines) if not SKIP.match(line)), 0)
    if lines and (root := ROOT_FLOW.match(lines[first])) is not None:
        on = flow_key(lines, first, root.end(), ON_KEY)
        return on_mapping(lines, *on[:2], anchors, flow=True) if on else None
    depth = indent_of(lines[first]) if lines else 0
    for number, line in enumerate(lines):
        if indent_of(line) == depth and (match := ON.match(line, depth)) is not None:
            return on_mapping(lines, number, match.start("rest"), anchors, flow=False)
    return None


def on_mapping(
    lines: list[str],
    index: int,
    column: int,
    anchors: list[tuple[int, int, str]],
    *,
    flow: bool,
) -> tuple[int, int, bool, frozenset[int]] | None:
    """Return 'schedule' in the 'on' value at lines[index][column:], and any alias line.

    An alias 'on: *name' reads the mapping its anchor marks, block or flow;
    the alias may sit on the line below 'on:'.
    """
    uses = frozenset[int]()
    if (alias := alias_at(lines, index, column, flow=flow)) is not None:
        at, name = alias[:2], alias[2]
        marks = [(n, c) for n, c, a in anchors if (n, c) < at and a == name]
        if not marks:
            return None
        # The selected anchor's line dates the read: renaming an anchor
        # can point an unchanged alias at another node.
        uses = frozenset({at[0], marks[-1][0]})
        (index, column), flow = marks[-1], False
    if flow or lines[index][column:].strip():
        key = flow_key(lines, index, column)
    else:
        # An anchor on a line of its own marks the node at its own indentation.
        alone = not OWNER_TAIL.sub("", lines[index][:column], count=1).strip()
        key = block_key(lines, index, indent_of(lines[index]) - 1 if alone else None)
    return (*key, uses) if key else None


def schedule_crons(
    text: str, key: re.Pattern[str] = CRON
) -> list[tuple[int, str, tuple[tuple[int, ...], ...]]]:
    """Return (line number, cron value, ways) for each cron under 'on.schedule'.

    With key TIMEZONE it reads each schedule item's 'timezone' instead.

    The line number is the cron key's. Each way is the source lines of
    one read of the value: the key's, those the value goes on over, and
    through an alias its anchor's value, the anchor's line and the alias
    itself, an 'on', 'schedule' or item alias included, so an edit to
    any of them dates that read. A key read more than once, where it
    stands or through several aliases, is one entry with a way for each
    read.
    """
    lines, content, folds = prepare(text.removeprefix("\ufeff").splitlines())
    explicit_keys(lines, content)
    anchors, flowing = node_anchors(lines, content)
    if (trigger := trigger_key(lines, anchors)) is None:
        return []
    index, column, flow, uses = trigger
    if (alias := alias_at(lines, index, column, flow=flow)) is not None:
        at, name = alias[:2], alias[2]
        # 'schedule: *name' reads the node the anchor marks, at its lines.
        marks = [(n, c) for n, c, a in anchors if (n, c) < at and a == name]
        uses |= {at[0], *(n for n, _ in marks[-1:])}
        index, column = marks[-1] if marks else (index, len(lines[index]))
        flow = False
    found = [
        (entry, uses)
        for entry in node_crons(lines, index, column, content, flow=flow, key=key)
    ]
    for at, name in item_aliases(lines, index, column, content, flow=flow):
        # An item '*name' reads the node the last anchor before it marks.
        marks = [(n, c) for n, c, a in anchors if (n, c) < at and a == name]
        read = (
            node_crons(lines, *marks[-1], content, flow=False, key=key) if marks else []
        )
        selected = uses | {at[0], *(n for n, _ in marks[-1:])}
        found.extend((entry, selected) for entry in read)
    # An anchored item reused by '- *name' reads the same key more than
    # once; it is one cron, with each read kept so the oldest dates it.
    # The key's column keeps equal values of two items on one line apart.
    entries: dict[tuple[int, int, str], set[tuple[int, ...]]] = {}
    for (number, col, cron, last, own), selected in found:
        value, anchor = resolve(lines, (anchors, flowing), (number - 1, col), cron)
        source = spanned(folds, number - 1, last - 1, own=own) | selected
        if anchor is not None:
            source |= spanned(folds, *anchor[:2], own=anchor[2])
        way = tuple(sorted(n + 1 for n in source))
        entries.setdefault((number, col, value), set()).add(way)
    return [(n, value, tuple(sorted(ways))) for (n, _, value), ways in entries.items()]


def node_crons(  # noqa: PLR0913
    lines: list[str],
    index: int,
    column: int,
    content: set[int],
    *,
    flow: bool,
    key: re.Pattern[str] = CRON,
) -> list[tuple[int, int, str, int, bool]]:
    """Return (line number, key column, cron, last line, owns fold) for each cron in the value at lines[index][column:]."""
    if in_flow(lines, index, column, flow=flow):
        # A flow value may run over several lines; read it alone.
        return flow_crons(flow_value(lines, index, column), column, key)
    # A block node ends with the key or '- ' it is the value of: an anchored
    # item's mapping takes no sibling items, but a key's sequence may sit at
    # the key's own indentation.
    head = OWNER_TAIL.sub("", lines[index][:column], count=1)
    if head.endswith(":"):
        owner = len(head) - len(LEAD.sub("", head, count=1))
        return block_crons(lines, index, content, owner, items=True, key=key)
    if head.endswith("-"):
        return block_crons(lines, index, content, len(head) - 1, items=False, key=key)
    # An anchor on a line of its own marks the node below it, which may
    # start at the anchor's own indentation, block or flow.
    depth = indent_of(lines[index]) - 1
    return block_crons(lines, index, content, depth, items=False, key=key)


def item_aliases(
    lines: list[str], index: int, column: int, content: set[int], *, flow: bool
) -> list[tuple[tuple[int, int], str]]:
    """Return ((line index, column), name) for each item of the sequence at index that is an alias."""
    if not in_flow(lines, index, column, flow=flow):
        # Anchors or tags on lines of their own, or before a flow sequence,
        # are the sequence's properties, not the sequence.
        below = (n for n in range(index + 1, len(lines)) if n not in content)
        child = next((n for n in below if lines[n][opening(lines[n]) :].strip()), None)
        if child is None or indent_of(lines[child]) < indent_of(lines[index]):
            return []
        index, column = child, opening(lines[child])
        if lines[index][column] != "[":
            return block_aliases(lines, index, content)
    pieces = flow_value(lines, index, column)
    starts = list(accumulate((len(text) + 1 for _, text in pieces), initial=0))
    plain = blank_quoted(" ".join(text for _, text in pieces))
    found: list[tuple[tuple[int, int], str]] = []
    for match in FLOW_ALIAS.finditer(plain):
        if flow_depth(plain[: match.start() + 1]) == 1:
            # The match opens at its '[' or ','; the alias's own '*' may
            # sit on a later line, and that line dates it.
            star = match.start("name") - 1
            piece = next(i for i in range(len(pieces)) if star < starts[i + 1])
            at = star - starts[piece] + (column if piece == 0 else 0)
            found.append(((pieces[piece][0] - 1, at), match["name"]))
    return found


def block_aliases(
    lines: list[str], first: int, content: set[int]
) -> list[tuple[tuple[int, int], str]]:
    """Return ((line index, column), name) for each '- *name' item of the block sequence at first."""
    depth, found = indent_of(lines[first]), list[tuple[tuple[int, int], str]]()
    for number in range(first, len(lines)):
        line = lines[number]
        if number in content or not line.strip() or indent_of(line) > depth:
            continue
        if indent_of(line) < depth or not line.lstrip().startswith("-"):
            break
        if (match := ITEM_ALIAS.match(line, depth)) is not None:
            found.append(((number, depth), match["name"]))
        elif line.strip() == "-" and (
            alias := alias_at(lines, number, len(line), flow=False)
        ):
            # A bare '-' whose alias sits on the line below it.
            found.append((alias[:2], alias[2]))
    return found
