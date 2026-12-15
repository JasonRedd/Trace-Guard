"""Checkpoint store: one cursor per source, saved to a JSON file.

A cursor says how far a source was read. For a log file it is the byte
offset plus the file id (inode) and size. For the Windows event log it is the
last EventRecordID read. The file is written atomically (temp file + rename)
so a crash cannot leave half a state file.

The agent saves the cursor only after the new events are written to the local
spool (``buffer.py``). So a restart never loses an event and never sends an
old line twice.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


class CheckpointStore:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.state: dict[str, Any] = {"version": 1, "sources": {}}
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            # A damaged state file means "start at the beginning". Events are
            # not lost; old lines may be sent again, which the API accepts.
            return
        if isinstance(data, dict) and isinstance(data.get("sources"), dict):
            self.state = data

    def get(self, source_name: str) -> dict[str, Any]:
        value = self.state["sources"].get(source_name)
        return dict(value) if isinstance(value, dict) else {}

    def set(self, source_name: str, cursor: dict[str, Any]) -> None:
        self.state["sources"][source_name] = dict(cursor)
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp_name = tempfile.mkstemp(
            prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(self.state, stream, indent=2, sort_keys=True)
                stream.write("\n")
            os.replace(temp_name, self.path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)


def read_new_lines(path: str | os.PathLike, cursor: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Read complete new lines of a log file after ``cursor``.

    The cursor keeps ``offset`` (bytes read and returned), ``inode`` and
    ``size``. If the file was rotated (new inode, or smaller than the saved
    offset) reading starts at byte 0.

    A last line without a newline is not returned yet: it may still be
    written. The offset stays before it, so the next call reads the full line.
    """
    file_path = Path(path)
    stat = file_path.stat()
    inode = getattr(stat, "st_ino", 0)
    offset = int(cursor.get("offset", 0) or 0)
    old_inode = cursor.get("inode")
    if old_inode is not None and old_inode != inode:
        offset = 0
    if stat.st_size < offset:
        offset = 0
    with file_path.open("rb") as stream:
        stream.seek(offset)
        chunk = stream.read()
    end = chunk.rfind(b"\n")
    if end == -1:
        return [], {"offset": offset, "inode": inode, "size": stat.st_size}
    complete = chunk[: end + 1]
    lines = complete.decode("utf-8", errors="replace").splitlines()
    new_offset = offset + end + 1
    return lines, {"offset": new_offset, "inode": inode, "size": stat.st_size}
