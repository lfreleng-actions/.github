# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Read the values of one key, 'cron' or 'timezone', in a schedule node.

scorecard_schedule.py finds the node 'on.schedule' holds and reads it
with these, in flow style with flow_crons() and in block style with
block_crons(). Each value comes with the line and column of its key,
the last line it was read from, and whether a fold on that line is its
own, which the audit dates it by.
"""

from __future__ import annotations

from itertools import accumulate
from typing import TYPE_CHECKING

from scorecard_source import BLOCK, FLOW_END
from scorecard_yaml import (
    CRON,
    QUOTED,
    blank_quoted,
    continuation,
    continuation_end,
    flow_depth,
    indent_of,
    literal,
    value_below,
)

if TYPE_CHECKING:
    import re


def crons_on(
    line: str, key: re.Pattern[str] = CRON
) -> list[tuple[int, str, bool, int]]:
    """Return (key column, value, plain block, end column) for each cron key on a line.

    key is the pattern of the key read: CRON, or TIMEZONE for its sibling.

    The line is comment-free, and starts outside any flow collection. A
    plain value ends at ',', '}' or ']' only in a flow collection, so a
    block '0,1' stays whole; plain block is true for a plain value
    outside one, which may go on below its key.
    """
    values: list[tuple[int, str, bool, int]] = []
    # Keys are found outside quoted text: '"{cron: 4 0 * * 0}"' is one value.
    for match in key.finditer(blank_quoted(line)):
        rest = line[match.end() :]
        quoted = QUOTED.match(rest)
        if quoted is not None:
            # Kept quoted, so a quoted '*name' is not read as an alias.
            end = match.end() + quoted.end()
            values.append((match.start(), quoted.group(), False, end))
            continue
        flow = flow_depth(line[: match.start()]) > 0
        stop = FLOW_END.search(rest) if flow else None
        end = match.end() + (stop.start() if stop else len(rest))
        values.append((match.start(), line[match.end() : end].strip(), not flow, end))
    return values


def flow_crons(
    pieces: list[tuple[int, str]], column: int = 0, key: re.Pattern[str] = CRON
) -> list[tuple[int, int, str, int, bool]]:
    """Return (line number, key column, cron, last line, owns fold) for a flow value given as (line number, text).

    The first piece starts at column of its line, the others at 0. The
    lines are joined first, as YAML folds a line break in a flow
    collection, so a plain value spread over lines is read whole. A
    folded quoted value ends its line, so a fold on the last line is the
    cron's own only when the cron is quoted and nothing follows it there.
    """
    starts = list(accumulate((len(text) + 1 for _, text in pieces), initial=0))
    joined = " ".join(text for _, text in pieces)
    found: list[tuple[int, int, str, int, bool]] = []
    for col, cron, _, end in crons_on(joined, key):
        first, last = (
            next(i for i in range(len(pieces)) if at < starts[i + 1])
            for at in (col, max(col, end - 1))
        )
        own = (
            QUOTED.fullmatch(cron) is not None
            and not joined[end : starts[last + 1]].strip()
        )
        column_at = col - starts[first] + (column if first == 0 else 0)
        found.append((pieces[first][0], column_at, cron, pieces[last][0], own))
    return found


def block_crons(  # noqa: PLR0913
    lines: list[str],
    index: int,
    content: set[int],
    depth: int,
    *,
    items: bool,
    key: re.Pattern[str] = CRON,
) -> list[tuple[int, int, str, int, bool]]:
    """Return (line number, key column, cron, last line, owns fold) for each cron in the block below lines[index].

    The block holds the lines indented past depth and, when items is
    true, the '- ' items at depth. Block scalar text, the indices in
    content, is read with its key only.
    """
    found: list[tuple[int, int, str, int, bool]] = []
    number = index + 1
    while number < len(lines):
        if number in content:
            number += 1
            continue
        child = lines[number]
        stripped, indent = child.strip(), indent_of(child)
        # YAML lets a block sequence sit at its key's own indentation,
        # so a '- ' item there still belongs to 'schedule:'.
        item = stripped == "-" or stripped.startswith("- ")
        if stripped and (indent < depth or (indent == depth and not (items and item))):
            break
        if flow_depth(child) > 0:
            # A flow collection left open runs on; read its lines joined.
            pieces, level = [(number + 1, child)], flow_depth(child)
            while level > 0 and number + 1 < len(lines):
                number += 1
                pieces.append((number + 1, lines[number]))
                level += flow_depth(lines[number])
            found.extend(flow_crons(pieces, key=key))
        else:
            for col, cron, plain, _ in crons_on(child, key):
                # A block scalar header or a plain value goes on below.
                below = continuation(lines, number, col) if plain else ""
                last = continuation_end(lines, number, col) + 1 if plain else number + 1
                if plain and not cron:
                    value = value_below(lines, number, col)
                elif plain and BLOCK.fullmatch(cron):
                    value = literal(below)
                else:
                    value = f"{cron} {below}".strip()
                found.append((number + 1, col, value, last, True))
        number += 1
    return found
