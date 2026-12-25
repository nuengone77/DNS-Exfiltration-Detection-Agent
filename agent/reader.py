"""Read the Windows event log with wevtutil, which is part of Windows. The only Windows-specific part of the agent."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Protocol

from agent.sysmon import Record, split_records
from agent.usage import cpu_of_finished


class ReadError(Exception):
    pass


class Reader(Protocol):
    cpu_s: float  # used so far by programs it started

    def after(self, record_id: int, limit: int) -> list[Record]:
        """The oldest `limit` events with a higher record number, in order. 0: from the oldest in the log."""

    def newest(self) -> Record | None: ...


class WevtutilReader:
    def __init__(self, channel: str, folder: Path, timeout_s: float = 30) -> None:
        self.channel, self.timeout_s, self.cpu_s = channel, timeout_s, 0.0
        self._bookmark = folder / "bookmark.xml"  # only a parameter for wevtutil, written anew every time

    def _run(self, *options: str) -> list[Record]:
        command = ["wevtutil", "qe", self.channel, "/q:*[System[(EventID=22)]]", "/f:xml", "/uni:true", *options]
        try:
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as done:
                try:
                    output, _ = done.communicate(timeout=self.timeout_s)
                except BaseException:
                    done.kill()
                    raise
                self.cpu_s += cpu_of_finished(done)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ReadError(f"wevtutil: {type(e).__name__}") from None
        if done.returncode:
            hint = {5: ": access denied, run the agent as administrator", 15007: ": there is no such log, is Sysmon installed?"}
            raise ReadError(f"wevtutil: error {done.returncode}{hint.get(done.returncode, '')}")
        try:
            return split_records(output.decode("utf-16", errors="replace"))
        except ValueError as e:
            raise ReadError(f"wevtutil: unexpected output, {e}") from None

    def after(self, record_id: int, limit: int) -> list[Record]:
        try:
            self._bookmark.write_text(f"<BookmarkList><Bookmark Channel='{self.channel}' RecordId='{record_id}' IsCurrent='true'/></BookmarkList>",
                                      encoding="ascii")
        except OSError as e:
            raise ReadError(f"bookmark file: {type(e).__name__}") from None
        return self._run(f"/bm:{self._bookmark}", f"/c:{limit}")

    def newest(self) -> Record | None:
        return next(iter(self._run("/rd:true", "/c:1")), None)
