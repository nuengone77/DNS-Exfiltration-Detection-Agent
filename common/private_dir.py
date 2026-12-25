"""A folder that only this account can read (C4). Used by the agent and by scripts/agents.py."""

from __future__ import annotations

import csv
import os
import subprocess
from pathlib import Path


def make_private(folder: Path) -> None:
    """Make the folder if needed. Files made in it later get the same rights. OSError if that fails."""
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        folder.chmod(0o700)
        return
    try:
        user = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True)
        sid = next(csv.reader([user.stdout]))[1]
        subprocess.run(["icacls", str(folder), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
                       capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError, StopIteration, IndexError):
        raise OSError(f"could not limit the access rights of {folder}") from None


def make_private_files(folder: Path, *names: str) -> None:
    """The folder and these files in it. A file that was copied here may have brought other rights along."""
    make_private(folder)
    for name in names:
        if os.name == "posix":
            (folder / name).chmod(0o600)
        elif subprocess.run(["icacls", str(folder / name), "/reset"], capture_output=True).returncode:  # only the folder's rights
            raise OSError(f"could not limit the access rights of {folder / name}")
