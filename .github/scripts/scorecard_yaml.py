# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Prepare a workflow's lines for scorecard_schedule.py to read.

scorecard_schedule.py imports this module, the part of its line-based
reader that deals with YAML text rather than structure: comments, quoted
scalars and their escapes, quoted values spread over lines, quoted keys,
and block scalar text, which is data and keeps its '#' and '&'.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Node properties, an anchor '&name' or a tag '!tag', before a value.
PROPS = r"(?:[&!][^\s,\[\]{}]*(?:\s+|$))*"
# A 'cron:' or 'timezone:' key, plain, quoted or tagged ('!!str cron:'),
# with any properties on its value; the match starts at the key's own
# properties, so a value below it is bounded by the key node's column.
CRON = re.compile(rf"""(?<![\w-]){PROPS}(?P<q>["']?)cron(?P=q)\s*:\s*{PROPS}""")
TIMEZONE = re.compile(rf"""(?<![\w-]){PROPS}(?P<q>["']?)timezone(?P=q)\s*:\s*{PROPS}""")
# The '? ' and any properties an explicit key follows, on its line or above.
EXPLICIT_HEAD = re.compile(rf"(?:^|(?<=[\s\[{{,]))\?\s+{PROPS}$")
# Where a block value opens, after 'key: ' or '- ', and a line whose value
# is a block scalar header; 'LEAD' is the '- ' markers before a line's key.
VALUE = re.compile(rf"(?:(?:^|(?<=\s))-|:)\s+{PROPS}")
BLOCK_HEAD = re.compile(rf"(?:(?:^|(?<=\s))(?P<dash>-)|:)\s+{PROPS}[|>][-+0-9]*\s*$")
# A block scalar header alone on the line below its key or '- ', and a
# line left waiting for that value.
HEAD_BELOW = re.compile(rf"\s*{PROPS}[|>][-+0-9]*\s*$")
WAITING = re.compile(rf"(?:(?:^|(?<=\s))-|:)\s*{PROPS}$")
# A block scalar header that opens a value, and the properties before one.
HEADER = re.compile(r"[|>][-+0-9]*(?:\s+|$)")
NODE_PROPS = re.compile(rf"^{PROPS}")
LEAD = re.compile(r"\s*(?:-\s+)*")
# A line that opens a flow collection, after any '---' and properties.
FLOW_OPEN = re.compile(rf"\s*(?:---(?:\s+|$))?{PROPS}[\[{{]")
# A line before the root node, a '---' or properties-only line included,
# and a '---' with the root node beside it, '--- name: x'.
SKIP = re.compile(rf"\s*(?:---(?:\s+|$))?{PROPS}$|%")
MARKER = re.compile(r"\s*---\s+\S")
# A quoted scalar opening after a separator, a quote left open at a value's
# start, whose lines keep each '#' until CLOSE ends it, or a comment. In a
# flow collection a value may follow a quoted key's ':' with no space.
COMMENT = re.compile(
    r"""(?:^|[\s\[{,:-])(?P<quoted>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'(?!'))"""
    rf"""|(?:^\s*|[\[{{,]\s*|:\s+|(?:^|(?<=\s))-\s+|(?P<adjacent>(?<=["'])\s*:)){PROPS}"""
    r"""(?P<open>"(?!(?:[^"\\]|\\.)*")|'(?!(?:[^']|'')*'(?!')))|(?:^|(?<=\s))#"""
)
CLOSE = {'"': re.compile(r'(?:[^"\\]|\\.)*"'), "'": re.compile(r"(?:[^']|'')*'(?!')")}
QUOTED = re.compile(r""""(?:[^"\\]|\\.)*"|'(?:[^']|'')*'(?!')""", re.DOTALL)
# An anchor '&name' or a tag '!tag' on a node, and the flow indicators.
ANCHOR = re.compile(rf"(?:^|(?<=[\s\[{{,:-]))&(?P<name>[^\s,\[\]{{}}]+)\s*{PROPS}")
TAG = re.compile(r"![^\s,\[\]{}]*")
FLOW = ",[]{}"
NEST = {"[": 1, "{": 1, "]": -1, "}": -1}
# What follows a key, and a key that reads the same written plain.
KEY_END = re.compile(r"\s*:")
WORD = re.compile(r"[A-Za-z_][\w-]*")
# A double-quoted escape, and what each single-character one stands for.
ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", re.DOTALL)
ESCAPE_CODES = '0abt\tnvfre "/\\N_LP'
ESCAPE_CHARS = '\0\a\b\t\t\n\v\f\r\x1b "/\\\x85\xa0\u2028\u2029'
ESCAPES = dict(zip(ESCAPE_CODES, ESCAPE_CHARS, strict=True))


def indent_of(line: str) -> int:
    """Return the number of leading spaces on a line."""
    return len(line) - len(line.lstrip(" "))


def continuation(lines: list[str], index: int, column: int) -> str:
    """Return the value on the lines after index indented past column.

    This reads a block scalar ('cron: >-'), a value on the lines below
    its key, or the rest of a plain value; a cron value reads the same
    folded or literal. A quoted value keeps its quotes.
    """
    parts: list[str] = []
    for line in lines[index + 1 :]:
        if line.strip() and indent_of(line) <= column:
            break
        parts.append(line.strip())
    return " ".join(p for p in parts if p)


def continuation_end(lines: list[str], index: int, column: int) -> int:
    """Return the index of the last line continuation() reads, or index."""
    end = index
    for number in range(index + 1, len(lines)):
        if not lines[number].strip():
            continue
        if indent_of(lines[number]) <= column:
            break
        end = number
    return end


def value_below(lines: list[str], index: int, column: int) -> str:
    """Return a value that starts on the lines below lines[index], past column.

    Its anchor or tag is dropped. A block scalar, its header on a line of
    its own, comes back single-quoted, so its text reads as itself.
    """
    below = NODE_PROPS.sub("", continuation(lines, index, column), count=1)
    if (head := HEADER.match(below)) is not None:
        return literal(below[head.end() :])
    return below


def opening(line: str) -> int:
    """Return the column a node opening line starts at, past its properties."""
    rest = line.lstrip(" ")
    return len(line) - len(NODE_PROPS.sub("", rest, count=1))


def literal(text: str) -> str:
    """Return text single-quoted, so it reads back as itself, never an alias."""
    return "'" + text.replace("'", "''") + "'"


def strip_comments(raw: list[str]) -> tuple[list[str], dict[int, int]]:
    """Return lines without their YAML comments; a quoted '#' stays.

    The second item maps each line that leaves a quoted value open to the
    indentation its continuation lines must pass: in block context the
    line's own, or its key's when the value opens below that key, and in
    a flow collection that of the block node holding it, since a flow
    line may sit at the opening line's indentation.
    """
    lines, bounds = list[str](), dict[int, int]()
    quote, bound, level, base = "", 0, 0, -1
    for number, line in enumerate(raw):
        quote = "" if line.strip() and indent_of(line) <= bound else quote
        level = 0 if line.strip() and indent_of(line) <= base else level
        close = CLOSE[quote].match(line) if quote else None
        if quote and close is None:
            lines.append(line)
            continue
        start = close.end() if close else 0
        quote, end = "", len(line)
        for match in COMMENT.finditer(line, start):
            flow = level + flow_depth(line[start : match.start()]) > 0
            if match["adjacent"] is not None and not flow:
                continue
            if match["quoted"] is None:
                quote = match["open"] or ""
                end = match.start("open") if quote else match.start()
                break
        if not level and flow_depth(line[start:end]) > 0:
            base = flow_base(lines, line)
        level = max(0, level + flow_depth(line[start:end]))
        if quote:
            bound = base if level else open_bound(lines, line, end)
            bounds[number] = bound
            end = len(line)
        lines.append(line[:end])
    return lines, bounds


def open_bound(above: list[str], line: str, pos: int) -> int:
    """Return the indentation a block quoted value opening at line[pos] must pass.

    A value opening its line below its key goes on past that key, or its
    '- ', even with lines of node properties alone, such as a tag
    '!!str', between them; any other goes on past its own line.
    """
    texts = (a for a in reversed(above) if a[opening(a) :].strip())
    last = next(texts, "")
    wait = WAITING.search(blank_quoted(last))
    if wait is None or opening(line) != pos:
        return indent_of(line)
    return owner_of(last, wait)


def flow_base(above: list[str], line: str) -> int:
    """Return the indentation of the block node a flow collection on line opens in.

    A collection after 'key: ' or '- ' belongs to that line; one opening
    the line belongs to the line above it with less indentation, or to
    the document root, -1, when there is none.
    """
    if not FLOW_OPEN.match(line):
        return indent_of(line)
    indent = indent_of(line)
    owners = (indent_of(a) for a in reversed(above) if a.strip())
    return next((i for i in owners if i < indent), -1)


def fold_at(lines: list[str], number: int, pos: int, bound: int) -> tuple[str, int]:
    """Fold a quoted value opening at lines[number][pos] onto that line.

    The value goes on over the lines indented past bound.
    The lines the value took become blank, so the key keeps its line
    number for the blame. What follows the closing quote stays on its
    own line and column, so a later key there keeps its line too. Return
    the line as it now stands and the index of the value's last line.
    """
    line = lines[number]
    if line[pos : pos + 1] not in {'"', "'"} or QUOTED.match(line, pos):
        return line, number
    text = line[pos:]
    for last in range(number + 1, len(lines)):
        below = lines[last]
        if below.strip() and indent_of(below) <= bound:
            break
        text += "\n" + below
        if (quoted := QUOTED.match(text)) is not None:
            value = ""
            for part in filter(None, (p.strip() for p in quoted.group().split("\n"))):
                # In double quotes a '\' that ends a line joins it to the next.
                escaped = (len(value) - len(value.rstrip("\\"))) % 2 and text[0] == '"'
                value = value[:-1] + part if escaped else f"{value} {part}".lstrip()
            rest = text[quoted.end() :]
            column = len(below) - len(rest)
            lines[number] = line[:pos] + value
            lines[number + 1 : last] = [""] * (last - number - 1)
            lines[last] = " " * column + rest if rest.strip() else ""
            return lines[number], last
    return lines[number], number


@dataclass
class Scan:
    """Where node_anchors stands in a document, carried from line to line.

    'expect' holds while a node may start; 'owner' is the column of the
    key or '- ' a block value belongs to, 'start' where the current
    scalar began, and 'carry' the owner of a plain scalar left open at a
    line's end, which lines indented past it continue. 'pending' holds
    when a line ends still waiting for a block value, which a deeper
    line then gives to the same owner.
    """

    depth: int = 0
    expect: bool = True
    carry: int = -1
    owner: int = 0
    start: int = 0
    pending: bool = False


def node_anchors(
    lines: list[str], content: set[int]
) -> tuple[list[tuple[int, int, str]], set[tuple[int, int]]]:
    """Return (line index, value column, name) for each anchor on a node, in order.

    An anchor is a node property, so only an '&name' where a node may
    start counts: at a line's start, after 'key: ', '- ' or '? ', or
    after '[', '{' or ',' in a flow collection. One inside a plain
    scalar, on its own line or a line continuing it, is text; so is one
    in quoted text or in block scalar text, the indices in content. The
    second item holds the (line index, value column) of each anchor
    inside a flow collection, opened on its own line or one above.
    """
    found: list[tuple[int, int, str]] = []
    flowing: set[tuple[int, int]] = set()
    state = Scan()
    for number, raw in enumerate(lines):
        if number in content or not raw.strip():
            continue
        pos = indent_of(raw)
        if state.depth == 0:
            state.expect = not 0 <= state.carry < pos
            # A scalar starting below its key belongs to that key, so its
            # continuation lines stay text; a child key or '- ' resets this.
            below = state.pending and state.owner < pos
            state.owner = pos if state.expect and not below else state.owner
        if state.expect:
            state.carry = -1
        for column, name, depth in scan(blank_quoted(raw), pos, state):
            found.append((number, column, name))
            if depth:
                flowing.add((number, column))
        if state.expect or state.depth:
            state.carry = -1
        state.pending = state.expect and not state.depth
    return found, flowing


def scan(line: str, pos: int, state: Scan) -> list[tuple[int, str, int]]:
    """Return (value column, name, flow depth) for each node anchor on a quote-blanked line."""
    found: list[tuple[int, str, int]] = []
    while pos < len(line):
        char = line[pos]
        if char.isspace():
            pos += 1
        elif not state.expect:
            in_value(state, char, line[pos + 1 : pos + 2])
            pos += 1
        elif (anchor := ANCHOR.match(line, pos)) is not None:
            found.append((anchor.end(), anchor["name"], state.depth))
            pos = anchor.end("name")
        elif char in "|>" and not state.depth:
            break
        else:
            pos = node_start(line, pos, state)
    return found


def in_value(state: Scan, char: str, after: str) -> None:
    """Follow a character inside a scalar: a ':' or flow indicator may end it."""
    flow = state.depth > 0
    if char == ":" and (not after.strip() or (flow and after in FLOW + "\0")):
        state.owner, state.expect = state.start, True
    elif flow and char in FLOW:
        state.depth += NEST.get(char, 0)
        state.expect = char in "[{,"


def node_start(line: str, pos: int, state: Scan) -> int:
    """Read an indicator, tag or scalar where a node may start; return the next column."""
    char, after = line[pos], line[pos + 1 : pos + 2]
    flow = state.depth > 0
    if char in "-?:" and not after.strip():
        state.owner = pos if char != ":" else state.owner
        return pos + 1
    if (tag := TAG.match(line, pos)) is not None:
        return tag.end()
    if char in "[{" or (flow and char in ",]}"):
        state.depth += NEST.get(char, 0)
        state.expect = char in "[{,"
        return pos + 1
    state.start, state.expect = pos, False
    state.carry = state.owner if not flow and char not in "\0*" else -1
    return pos + 1


def blank_quoted(line: str) -> str:
    """Return line with each quoted scalar on it blanked out."""
    return QUOTED.sub(lambda m: "\0" * len(m.group()), line)


def prepare(raw: list[str]) -> tuple[list[str], set[int], dict[int, int]]:
    """Return lines without comments, quoted values folded, and block scalar text.

    The second item holds the indices of block scalar text lines, and the
    third maps a line a quoted value was folded onto to the value's last
    line, which the blame of a value edited there needs. A
    quoted value is folded where a value opens: after 'key: ', '- ',
    'cron:' or an anchor. A block scalar's text is data, not YAML, so it
    keeps any '#' it holds and is neither folded nor searched for anchors;
    its header may sit below its key, past lines of node properties alone.
    The '---' the root node starts beside is blanked, so a root mapping
    begun on it, '--- name: x', has its keys' column as its indentation.
    """
    (lines, bounds), content, parent, above = strip_comments(raw), set[int](), -1, ""
    first = next((n for n, line in enumerate(lines) if not SKIP.match(line)), None)
    if first is not None and MARKER.match(lines[first]):
        lines[first] = lines[first].replace("---", "   ", 1)
    folds: dict[int, int] = {}
    for number, line in enumerate(raw):
        if parent >= 0 and (not line.strip() or indent_of(line) > parent):
            content.add(number)
            lines[number] = line
            continue
        parent, pos, current = -1, -1, lines[number]
        wait = WAITING.search(blank_quoted(above))
        # A value may also open its line: below its key, or in a flow collection.
        start = opening(current)
        while True:
            plain = blank_quoted(current)
            keys = (VALUE, CRON, TIMEZONE, ANCHOR)
            ends = [m.end() for r in keys for m in r.finditer(plain)]
            if not (later := [end for end in [start, *ends] if end > pos]):
                break
            pos = min(later)
            bound = bounds.get(number, indent_of(current))
            current, last = fold_at(lines, number, pos, bound)
            if last > number:
                folds[number] = max(last, folds.get(number, number))
        if (head := BLOCK_HEAD.search(blank_quoted(current))) is not None:
            # The text must sit deeper than the key, or the '- ' it follows.
            lead = len(current) - len(LEAD.sub("", current, count=1))
            parent = head.start() if head["dash"] else lead
        elif HEAD_BELOW.match(current) and wait is not None:
            # A header below its key: the text sits deeper than that key.
            parent = owner_of(above, wait)
        lines[number] = plain_keys(current, above)
        # A line of node properties alone leaves the key above it waiting.
        if lines[number][opening(lines[number]) :].strip():
            above = lines[number]
    return lines, content, folds


def owner_of(above: str, wait: re.Match[str]) -> int:
    """Return the column a value below above must pass: its key's, or its '- '."""
    if wait.group().startswith("-"):
        return wait.start()
    return len(above) - len(LEAD.sub("", above, count=1))


def plain_keys(line: str, above: str = "") -> str:
    r"""Return line with each quoted key that spells a plain word written plain.

    YAML reads an escaped key such as '"o\u006e":' as 'on:', so each key
    is matched as it decodes. A key after an explicit '? ', on its line
    or ending above, the line of text before it, is one even with its ':'
    on a line below, such as '{? "sch\u0065dule"'.
    """
    explicit = EXPLICIT_HEAD.search(blank_quoted(above).rstrip() + " ") is not None
    parts, pos = list[str](), 0
    for match in QUOTED.finditer(line):
        text, start = match.group(), match.start()
        inner = text[1:-1]
        word = inner.replace("''", "'") if text[0] == "'" else ESCAPE.sub(decode, inner)
        before = line[start - 1 : start]
        head = EXPLICIT_HEAD.search(blank_quoted(line[:start]))
        key = (explicit and start == opening(line)) or head is not None
        if before in {"", " ", "\t", "[", "{", ",", "-", "?"} and (
            (key or KEY_END.match(line, match.end())) and WORD.fullmatch(word)
        ):
            parts.append(line[pos:start] + word)
            pos = match.end()
    return "".join(parts) + line[pos:]


def flow_depth(line: str) -> int:
    """Return the change in flow-collection nesting across a line."""
    plain = QUOTED.sub("", line)
    return sum(plain.count(c) for c in "[{") - sum(plain.count(c) for c in "]}")


def decode(match: re.Match[str]) -> str:
    """Return the character a double-quoted escape stands for."""
    code = match.group(1)
    if len(code) > 1:
        return chr(int(code[1:], 16))
    return ESCAPES.get(code, match.group())


def unquote(text: str) -> str:
    """Return a scalar's value: unquoted, with its escapes decoded."""
    if not QUOTED.fullmatch(text):
        return text.strip()
    if text[0] == "'":
        return text[1:-1].replace("''", "'").strip()
    return ESCAPE.sub(decode, text[1:-1]).strip()
