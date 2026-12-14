# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Bounded export of Go's native fuzz corpus."""

from __future__ import annotations

import shutil
from typing import TYPE_CHECKING

from fuzz_common import (
    MAX_CORPUS_BYTES,
    MAX_CORPUS_FILES,
    MAX_INPUT_BYTES,
    read_regular,
)
from fuzz_state import tree_size

if TYPE_CHECKING:
    from pathlib import Path


def export_corpus(source: Path, destination: Path) -> None:
    """Export the Go corpus only when the complete copy fits its bounds."""
    entries: list[tuple[str, bytes]] = []
    size = 0
    for item in sorted(source.iterdir()):
        try:
            data = read_regular(item, MAX_INPUT_BYTES)
        except OSError:
            continue
        if data.splitlines()[0:1] != [b"go test fuzz v1"]:
            continue
        if len(entries) >= MAX_CORPUS_FILES or size + len(data) > MAX_CORPUS_BYTES:
            shutil.rmtree(destination)
            destination.mkdir()
            return
        entries.append((item.name, data))
        size += len(data)

    existing_files, existing_size = tree_size(destination)
    additional = [data for name, data in entries if not (destination / name).exists()]
    if (
        existing_files + len(additional) > MAX_CORPUS_FILES
        or existing_size + sum(map(len, additional)) > MAX_CORPUS_BYTES
    ):
        shutil.rmtree(destination)
        destination.mkdir()
        return

    for name, data in entries:
        target = destination / name
        if not target.exists():
            _ = target.write_bytes(data)
