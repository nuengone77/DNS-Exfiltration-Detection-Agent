"""Events on disk, and how far the log has been read. No event is lost or written twice across restarts.

spool-<first seq>.jsonl   {"record_id","record_created","event","prev_hash","hash"}, one line per event
state.json                see State

A line carries its own position in the log, so an event and "this was read" reach the disk together.
state.json is written afterwards. It is needed when events were read but not kept, and when old files are gone.

Hash chain (I4): `hash` is the SHA-256 of the line up to and without `,"hash":`, which includes `prev_hash`.
A changed, removed or inserted line breaks the chain. Someone who may write here can compute a new chain; that
shows only against a chain head the server already has.

Size (A2): when the limit is reached, the oldest files whose events were all sent are deleted. If that is not
enough the spool refuses more (SpoolFull). Nothing is thrown away: the events wait in the Windows log.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, NamedTuple

from agent.config import ConfigError

NO_HASH = "0" * 64
_HASH = b',"hash":"'


class SpoolFull(Exception):
    pass


@dataclass(frozen=True)
class State:
    seq: int = 0                     # of the last event
    record_id: int | None = None     # last log entry that was dealt with; None: nothing read yet
    record_created: str = ""
    unusable: int = 0                # events that the contract cannot express
    breaks: int = 0                  # times the log was cleared or overwritten before it was read
    gap_events: int = 0              # lost events. After an overwritten log this is an upper limit
    chain_head: str = NO_HASH        # hash of the last line
    sent_seq: int = 0                # the server has everything up to here
    lost_seq: int = 0                # missing lines up to here are already in gap_events
    first_seq: int = 1               # oldest event that was not deleted for space ...
    first_prev_hash: str = NO_HASH   # ... and what its prev_hash must be
    batch_seq: int = 0               # number of the last batch
    batch: dict[str, Any] | None = None  # being sent: the batch without its events, and "last" = its last seq
    damaged: int = 0                 # events that were changed or removed before they could be sent
    rejected: int = 0                # events the server did not take


_OF_SENDER = ("sent_seq", "batch_seq", "batch", "damaged", "rejected")  # the collector never changes these


class Waiting(NamedTuple):
    events: list[bytes]
    last: int         # seq of the last one
    chain_head: str   # hash of its line
    damaged: int      # events missing or changed before it


class Spool:
    def __init__(self, folder: Path, file_max_bytes: int, max_bytes: int) -> None:
        self.folder, self.file_max_bytes, self.max_bytes = folder, file_max_bytes, max_bytes
        self._busy = threading.Lock()  # collector and sender both change the state
        self._place: tuple[Path, int, int] | None = None  # sender: file, position in it, seq expected there
        self._lock = open(folder / "agent.lock", "a+b")
        try:
            _lock(self._lock)
        except OSError:
            self._lock.close()
            raise ConfigError(f"another agent is already using {folder}") from None
        try:
            self.problems = verify(folder)  # before anything is repaired
            self.state = self._recover()
        except BaseException:
            self._lock.close()
            raise

    def files(self) -> list[Path]:
        return _files(self.folder)

    def bytes_used(self) -> int:
        """Also from another thread, while the collector removes sent files."""
        total = 0
        for path in self.files():
            try:
                total += path.stat().st_size
            except FileNotFoundError:
                pass
        return total

    def _recover(self) -> State:
        state = read_state(self.folder)
        if state is None:
            if (self.folder / "state.json").exists() and not self.files():
                raise ConfigError(f"{self.folder / 'state.json'} is damaged and there are no spool files to continue from")
            state = State()
        files, last_seq = self.files(), 0
        for path, following in zip(files, files[1:]):  # a deletion for space that was cut off
            if _first_seq(following) <= state.first_seq:
                path.unlink()
        files = self.files()
        while files:
            line = _last_line(files[-1])
            if line is None:  # nothing complete in it
                files.pop().unlink()
                continue
            try:
                last = json.loads(line)
                last_seq, found = last["event"]["seq"], (last["record_id"], last["record_created"], last["hash"])
                if not isinstance(last_seq, int):
                    raise TypeError
            except (ValueError, KeyError, TypeError):
                raise ConfigError(f"the last line of {files[-1]} is damaged or from an older version: "
                                  f"move the folder {self.folder} away and start again") from None
            if last_seq > state.seq:  # stopped between the two writes
                state = replace(state, seq=last_seq, record_id=found[0], record_created=found[1], chain_head=found[2])
            break
        missing = state.seq - max(last_seq, state.sent_seq, state.lost_seq)
        if missing > 0:  # lines at the end are gone, although they had been written
            state = replace(state, gap_events=state.gap_events + missing, lost_seq=state.seq)
        return state

    def save(self, entries: list[dict[str, Any]], state: State) -> None:
        """All entries or none. After an OSError or SpoolFull the caller reads the same events again later."""
        with self._busy:
            self._save(entries, replace(state, **{k: getattr(self.state, k) for k in _OF_SENDER}))

    def _save(self, entries: list[dict[str, Any]], state: State) -> None:
        if entries:
            data, head = b"", self.state.chain_head
            for entry in entries:
                body = json.dumps({**entry, "prev_hash": head}, separators=(",", ":")).encode("ascii")[:-1]
                head = hashlib.sha256(body).hexdigest()
                data += body + _HASH + head.encode() + b'"}\n'
            state = replace(self._make_room(len(data), state), chain_head=head)
            files = self.files()
            path = files[-1] if files and files[-1].stat().st_size < self.file_max_bytes else \
                self.folder / f"spool-{entries[0]['event']['seq']:012d}.jsonl"
            size = path.stat().st_size if path.exists() else 0
            try:
                with open(path, "ab") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
            except OSError:
                os.truncate(path, size)
                raise
        self.state = state
        self._write_state()

    def waiting(self, len_max: int | None, bytes_max: int | None, up_to: int | None = None) -> Waiting:
        """The next events that were not sent, at least one if there is any. Changed lines are left out."""
        state = self.state
        want, end = state.sent_seq + 1, up_to or state.seq
        files = self.files()
        while len(files) > 1 and _first_seq(files[1]) <= want:
            files.pop(0)
        start = self._place[1] if self._place and files and self._place[0] == files[0] and self._place[2] == want else 0
        events: list[bytes] = []
        size = damaged = last = 0
        head = NO_HASH
        for path in files:
            with open(path, "rb") as f:
                f.seek(start)
                start = 0
                while (line := f.readline()).endswith(b"\n"):
                    entry = _check_line(line)
                    if entry is None or entry["event"]["seq"] < want:
                        continue
                    seq = entry["event"]["seq"]
                    event = json.dumps(entry["event"], separators=(",", ":")).encode("ascii")
                    size += len(event) + 1
                    if seq > end or events and (len(events) == len_max or bytes_max is not None and size > bytes_max):
                        return Waiting(events, last, head, damaged)
                    # Lines missing at the end are counted at the start of the agent (lost_seq).
                    damaged += max(0, seq - max(want, state.lost_seq + 1))
                    events.append(event)
                    want, last, head = seq + 1, seq, entry["hash"]
                    self._place = path, f.tell(), want
        return Waiting(events, last, head, damaged)

    def claim(self, batch: dict[str, Any], damaged: int = 0) -> None:
        """This is what will be sent. On disk before anything leaves the machine, or OSError."""
        with self._busy:
            before = self.state
            self.state = replace(before, batch=batch, batch_seq=batch["batch_seq"], damaged=before.damaged + damaged)
            if not self._write_state():
                self.state = before
                raise OSError(0, "state.json")

    def acknowledge(self, seq: int, rejected: int = 0) -> None:
        """The server has every event up to `seq`. Their files may now be deleted when space is needed."""
        with self._busy:
            if not self.state.sent_seq <= seq <= self.state.seq:
                raise ValueError("not an event that is waiting")
            self.state = replace(self.state, sent_seq=seq, batch=None, rejected=self.state.rejected + rejected)
            self._write_state()

    def _make_room(self, needed: int, state: State) -> State:
        """`state` with its new beginning, after deleting sent files if there is not enough room."""
        files, used = self.files(), self.bytes_used()
        delete: list[Path] = []
        # Never the last file: it is the one being written.
        while used + needed > self.max_bytes and len(files) > 1 and _first_seq(files[1]) - 1 <= self.state.sent_seq:
            used -= files[0].stat().st_size
            delete.append(files.pop(0))
        if used + needed > self.max_bytes:
            raise SpoolFull
        if delete:
            begin = {"first_seq": _first_seq(files[0]), "first_prev_hash": _first_prev_hash(files[0])}
            state = replace(state, **begin)
            self.state = replace(self.state, **begin)
            if not self._write_state():  # first the new beginning, then the deletion: _recover() can finish it
                raise OSError(0, "state.json")
            for path in delete:
                path.unlink()
        return state

    def _write_state(self) -> bool:
        temporary = self.folder / "state.json.new"
        for attempt in range(3):
            try:
                with open(temporary, "w", encoding="utf-8") as f:
                    json.dump(asdict(self.state), f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temporary, self.folder / "state.json")
                return True
            except OSError:  # e.g. an antivirus has it open. The spool lines alone are enough to continue
                time.sleep(0.05 * (attempt + 1))
        return False

    def close(self) -> None:
        self._lock.close()


def verify(folder: Path) -> list[str]:
    """What is wrong with the chain; empty if nothing. Also works while the agent is running."""
    state, problems = read_state(folder), []
    files = _files(folder)
    if state is None:
        if files:
            problems.append("state.json is missing or damaged: the beginning and the end cannot be checked")
        head, seq = None, None
    else:
        head, seq = state.first_prev_hash, state.first_seq - 1
        files = [p for p, following in zip(files, [*files[1:], None])
                 if following is None or _first_seq(following) > state.first_seq]
    at_state = head if state and state.seq == seq else None  # hash of the line that state.json says was the last
    for path in files:
        for number, line in _lines(path):
            entry = _check_line(line)
            own_seq, previous, own = (entry["event"]["seq"], entry["prev_hash"], entry["hash"]) if entry else (None, None, None)
            where = f"{path.name} line {number}"
            if entry is None:
                problems.append(f"{where}: changed or unreadable")
            elif head is not None and (previous != head or own_seq != (seq or 0) + 1):
                problems.append(f"{where}: does not follow the line before it, so lines were removed, added or replaced")
            head, seq = own, own_seq
            if state and own_seq == state.seq:
                at_state = own
    if state and state.seq and at_state != state.chain_head:
        problems.append(f"the end is not as it was: event {state.seq} is missing or was replaced")
    return problems


def _check_line(line: bytes) -> dict[str, Any] | None:
    """The entry, or None if the line is not exactly as it was written."""
    body, _, rest = line.rpartition(_HASH)
    try:
        entry = json.loads(line)
        intact = rest == f'{entry["hash"]}"}}\n'.encode() and hashlib.sha256(body).hexdigest() == entry["hash"]
        return entry if intact and isinstance(entry["event"]["seq"], int) and "prev_hash" in entry else None
    except (ValueError, KeyError, TypeError, RecursionError):
        return None


def _lines(path: Path) -> Iterator[tuple[int, bytes]]:
    """Whole lines only: the last one may still be being written."""
    with contextlib.suppress(FileNotFoundError), open(path, "rb") as f:
        for number, line in enumerate(f, 1):
            if line.endswith(b"\n"):
                yield number, line


def _files(folder: Path) -> list[Path]:
    return sorted(folder.glob("spool-*.jsonl"))


def _first_seq(path: Path) -> int:
    try:
        return int(path.stem.removeprefix("spool-"))
    except ValueError:
        raise ConfigError(f"{path} does not belong here") from None


def _first_prev_hash(path: Path) -> str:
    try:
        return str(json.loads(next(_lines(path))[1])["prev_hash"])
    except (StopIteration, ValueError, KeyError, TypeError):
        return NO_HASH  # damaged; verify() reports it


def read_state(folder: Path) -> State | None:
    try:
        return State(**json.loads((folder / "state.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return None


def _last_line(path: Path) -> bytes | None:
    """Cuts off a line that was only half written, then returns the last whole one."""
    with open(path, "r+b") as f:
        end = f.seek(0, os.SEEK_END)
        tail, start = b"", end
        while start and tail.count(b"\n") < 2:
            start = max(0, start - 65536)
            f.seek(start)
            tail = f.read(end - start)
        whole = tail.rfind(b"\n") + 1
        if start + whole < end:
            f.truncate(start + whole)
    return tail[:whole].rstrip(b"\n").rpartition(b"\n")[2] or None


def _lock(file: Any) -> None:
    """Held until the file is closed, also by a crash."""
    if os.name == "nt":
        import msvcrt
        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
