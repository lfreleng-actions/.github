# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Path checks for Go fuzz corpus reads, writes and cleanup."""

from __future__ import annotations

import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path


def ensure_directory(root: Path, relative: str) -> Path | None:
    """Create a checkout-relative directory without traversing symlinks."""
    current = root
    for part in relative.split("/") if relative else ():
        current /= part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            try:
                current.mkdir()
            except OSError:
                return None
            continue
        except OSError:
            return None
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            return None
    return current


def existing_directory(root: Path, relative: str) -> Path | None:
    """Return a real directory, or raise when an existing component is unsafe."""
    current = root
    for part in relative.split("/") if relative else ():
        current /= part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            msg = "Go corpus path is not a real directory"
            raise OSError(msg)
    return current


def remove_input(root: Path, directory: str, name: str) -> None:
    """Remove an input only while each checkout path component is safe."""
    folder = root
    for part in directory.split("/") if directory else ():
        folder /= part
        try:
            mode = folder.lstat().st_mode
        except OSError:
            return
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            return
    path = folder / name
    try:
        mode = path.lstat().st_mode
    except OSError:
        return
    if stat.S_ISREG(mode) and not stat.S_ISLNK(mode):
        path.unlink()


def candidate_directory(root: Path, candidate: Path) -> tuple[str, Path] | None:
    """Validate a candidate's directory before accessing the file."""
    try:
        relative = candidate.parent.relative_to(root).as_posix()
        directory = existing_directory(root, relative)
    except (OSError, ValueError):
        return None
    if directory is None or directory != candidate.parent:
        return None
    return relative, directory


def candidate_is_regular(
    root: Path, candidate: Path, relative: str, directory: Path
) -> bool:
    """Recheck the parent and file before deleting a confirmed candidate."""
    try:
        safe_directory = existing_directory(root, relative)
        mode = candidate.lstat().st_mode
    except OSError:
        return False
    return safe_directory == directory and stat.S_ISREG(mode) and not stat.S_ISLNK(mode)
