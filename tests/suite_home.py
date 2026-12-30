"""The suite's temporary home, and the one way a test writes a `.bashrc` into it (#338).

`isolated_environment` (tests/conftest.py) calls `activate` for each test. A scratch test
outside `tests/` never loads that fixture: it can still import this module, but
`write_bashrc` then refuses instead of replacing the developer's real `~/.bashrc`.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from pathlib import Path

# The directory the running fixture made, held open: a directory that takes its place later
# cannot get the same inode number, and a write relative to the descriptor cannot leave it.
_home_fd: int | None = None


def activate(home: Path) -> Callable[[], None]:
    """Allow `write_bashrc` in ``home`` until the returned function is called."""
    global _home_fd
    outer = _home_fd  # an in-process pytester run nests one fixture in another
    _home_fd = fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)

    def deactivate() -> None:
        global _home_fd
        _home_fd = outer
        os.close(fd)

    return deactivate


def _home_is_the_fixtures() -> bool:
    if _home_fd is None:
        return False
    try:
        return os.path.samestat(os.stat(os.environ["HOME"]), os.fstat(_home_fd))
    except (KeyError, OSError):
        return False


def write_bashrc(text: str) -> None:
    """Replace `.bashrc` in the suite's temporary home; change nothing anywhere else."""
    if not _home_is_the_fixtures():
        raise RuntimeError(
            f"refused to write .bashrc: HOME ({os.environ.get('HOME')!r}) is not the suite's "
            "temporary home. Put the test under tests/ or load tests/conftest.py (AGENTS.md).")
    # No O_TRUNC: a hard link must be refused before the file behind it changes. O_NONBLOCK
    # makes a FIFO fail instead of hang.
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(".bashrc", flags, 0o666, dir_fd=_home_fd)
    except OSError as exc:
        raise RuntimeError("refused to write .bashrc: it is a link or cannot be opened") from exc
    with open(fd, "w", encoding="utf-8") as fh:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_nlink != 1:
            raise RuntimeError("refused to write .bashrc: it is not a plain file of its own")
        fh.truncate(0)
        fh.write(text)
