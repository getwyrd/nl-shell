"""Who can change a policy file (spec ``policy-gate/v1`` §6.5).

``commands.toml``, ``allowlist.toml`` and ``sensitive.toml`` of a target can each lower a class.
The gate therefore uses one only when no account but root and the user it runs as can write the
file, replace it, or lead its path to another file. A file that fails is treated as a missing
one, and the reason says which part of the path failed.

``read`` follows the path from ``/`` with ``lstat`` and follows each symbolic link itself. It
checks every directory it passes, including one that only holds a link, every link, and the
file. A directory is checked before anything is looked up in it, so a part that another user
swaps during the walk cannot pass. The bytes come from the file that was checked: the open
file is compared with it. Nothing but the policy file is opened.

The check also reports whether the file and everything above it belongs to root alone
(``Report.root_only``). Only such a policy can let a command run without a confirm.

Whether a group has other members is a question to the user database, which may be a directory
service that is slow or down. A worker thread asks it, never two at a time, and a call waits
for the answer for at most ``LOOKUP_SECONDS``. Without an answer the group counts as one with
other members.
"""

from __future__ import annotations

import ctypes
import errno
import grp
import os
import pwd
import stat
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

ROOT = 0
# The kernel follows at most this many links in one path.
MAX_LINKS = 40
NOT_ROOTS = "policy files are not root's alone"
NO_ANSWER = "the user database did not answer in time"

# How long an answer about a group's members is kept, counted from when it was asked for.
GROUP_SECONDS = 1.0
# How long a call waits for that answer. The gate runs for every command; a lookup in local
# files takes about 0.1 ms, and a directory service that needs longer must not hold a command.
LOOKUP_SECONDS = 0.1
WORKER = "nl-shell-group-lookup"

_ACL = "system.posix_acl_access"
_GROUPS_KEPT = 64
_groups: dict[tuple[int, int], tuple[float, bool]] = {}
_OTHERS_WRITE = stat.S_IWGRP | stat.S_IWOTH


class Untrusted(Exception):
    """Why a policy file is not used."""


class Report:
    """What one gate call learned about the policy files it read."""

    def __init__(self) -> None:
        # One reason for each file that failed the check.
        self.faults: list[str] = []
        # Every file read, and each folder above it, belongs to root and nobody else can write it.
        self.root_only = True
        # The directories that passed in this call, so that the files of one folder share the
        # check of what is above them: for each, whether it is a shared one and root's alone.
        self.folders: dict[str, tuple[bool, bool]] = {}


class _Found(NamedTuple):
    path: str
    stat: os.stat_result
    root_only: bool


def _user() -> int:
    """The user the gate runs as."""
    return os.geteuid()


class _Passwd(ctypes.Structure):
    """The head of libc's ``struct passwd`` on Linux. Nothing behind the group ID is read."""

    _fields_ = (
        ("pw_name", ctypes.c_char_p),
        ("pw_passwd", ctypes.c_char_p),
        ("pw_uid", ctypes.c_uint32),
        ("pw_gid", ctypes.c_uint32),
    )


# The most accounts one lookup reads. A user database with more is not read to its end: the
# lookup fails, and the group counts as one with other members.
ACCOUNTS_MAX = 1 << 16


def _accounts() -> Iterator[tuple[int, int]]:
    """The user ID and the primary group of each account that the user database lists, one at
    a time, so a caller that has its answer reads no further.

    libc is called through ``ctypes``, which gives up the interpreter lock for each call.
    ``pwd.getpwall`` keeps the lock while libc waits for a directory service: no other thread
    runs then, so no caller could stop waiting at its deadline. ``getpwent`` keeps its place in
    the process, which is safe because only one worker at a time calls it.

    ``getpwent`` gives a null pointer at the end of the list and on an error. ``errno`` tells
    them apart, so it is cleared before each call. glibc leaves ``ENOENT`` at the ordinary end
    too (a service of ``nsswitch.conf`` that has no more entries, or is not there), so that
    value is the end; any other is an error and raises ``OSError``. A list longer than
    ``ACCOUNTS_MAX`` raises it too. A partial list is never given as the whole one."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.getpwent.restype = ctypes.POINTER(_Passwd)
    libc.setpwent()
    try:
        for read in range(ACCOUNTS_MAX + 1):
            ctypes.set_errno(0)
            entry = libc.getpwent()
            if not entry:
                failed = ctypes.get_errno()
                if failed not in (0, errno.ENOENT):
                    raise OSError(failed, "the user database was not read to its end")
                return
            if read == ACCOUNTS_MAX:  # one more than the limit: exactly the limit is read whole
                raise OSError(errno.E2BIG, "the user database lists too many accounts")
            yield entry.contents.pw_uid, entry.contents.pw_gid
    finally:
        libc.endpwent()


def group_is_own(gid: int, user: int) -> bool:
    """Whether every account in the group is root or ``user``: each account that has it as its
    primary group, and each member the group database lists. False when a lookup fails. Many
    systems give each user such a group and a umask that leaves the user's files writable by
    it. This can take as long as the user database takes: ``own_group`` puts a deadline on it."""
    try:
        accounts = _accounts()
        try:
            if any(group == gid and uid not in (ROOT, user) for uid, group in accounts):
                return False
        finally:
            close = getattr(accounts, "close", None)
            if close is not None:
                close()  # ends the enumeration in libc when the answer came early
        return all(pwd.getpwnam(name).pw_uid in (ROOT, user) for name in grp.getgrgid(gid).gr_mem)
    except (KeyError, OSError):
        return False


class _Question:
    """One lookup for a worker, and when it was asked for."""

    def __init__(self, gid: int, user: int, asked: float) -> None:
        self.key = (gid, user)
        self.asked = asked
        self.answer = False
        self.answered = threading.Event()


# Guards `_groups` and `_open`.
_lock = threading.Lock()
# The question whose worker has not ended. While there is one, no other worker is started.
_open: _Question | None = None


def _look_up(question: _Question) -> None:
    """The worker for one question. It is a daemon thread and gives up the interpreter lock
    while it waits in libc, so a lookup that never ends does not keep the process from exiting.
    It ends with its lookup: a thread that stayed would make every later start of a bash
    session a fork in a process with several threads.

    The answer is kept with the time the question was asked. One that comes after its caller
    stopped waiting therefore serves later calls for what is left of ``GROUP_SECONDS`` and no
    longer, as if it had come in time."""
    global _open
    try:
        question.answer = group_is_own(*question.key)
    except Exception:  # not proven; the next question must still find no worker left
        question.answer = False
    with _lock:
        if len(_groups) >= _GROUPS_KEPT:
            _groups.clear()
        _groups[question.key] = (question.asked + GROUP_SECONDS, question.answer)
        _open = None
    question.answered.set()


def own_group(gid: int, user: int) -> bool | None:
    """``group_is_own``, asked at most once in ``GROUP_SECONDS`` for one group and waited for
    no longer than ``LOOKUP_SECONDS``: the lookup reads the whole user database, and the gate
    runs for every command.

    None when the user database has not answered: the deadline of this call passed, or the
    worker of an earlier call has not ended. Then no second worker is started and nothing is
    waited for, so a database that hangs costs one deadline, not one for every command."""
    global _open
    now = time.monotonic()
    with _lock:
        known = _groups.get((gid, user))
        if known is not None and now < known[0]:
            return known[1]
        if _open is not None:
            return None
        question = _Question(gid, user, now)
        # The worker cannot end before the lock is free, so it finds `_open` set.
        threading.Thread(target=_look_up, args=(question,), name=WORKER, daemon=True).start()
        _open = question
    # The clock is read again: an answer that came after the deadline is not this call's.
    if question.answered.wait(LOOKUP_SECONDS) and time.monotonic() < now + LOOKUP_SECONDS:
        return question.answer
    return None


def _has_acl(path: str) -> bool:
    """Whether the object has an access control list, which can name further accounts. With one,
    the group bits of the mode are its mask and say nothing about the group alone."""
    try:
        os.getxattr(path, _ACL, follow_symlinks=False)
    except OSError as exc:
        return exc.errno not in (errno.ENODATA, errno.ENOTSUP)
    return True


def _root_alone(status: os.stat_result) -> bool:
    return status.st_uid == ROOT and not status.st_mode & _OTHERS_WRITE


def _judge(status: os.stat_result, where: str, user: int) -> bool:
    """Check one directory or file. Returns whether it is a shared directory: one with the sticky
    bit that others can write, like ``/tmp``. There only the owner of an entry can rename or
    remove it, and the walk checks the owner of each entry it uses."""
    mode = status.st_mode
    if status.st_uid not in (ROOT, user):
        raise Untrusted(f"{where} belongs to another user")
    if not mode & _OTHERS_WRITE:
        return False
    if stat.S_ISDIR(mode) and mode & stat.S_ISVTX:
        return True
    if mode & stat.S_IWOTH:
        raise Untrusted(f"{where} is writable by others")
    own = own_group(status.st_gid, user)
    if own is None:
        raise Untrusted(f"{where} is writable by its group and {NO_ANSWER}")
    if not own or _has_acl(where):
        raise Untrusted(f"{where} is writable by its group")
    return False


def _pending(path: str) -> list[str]:
    """The names of a path still to walk, the next one last."""
    return [name for name in reversed(path.split("/")) if name not in ("", ".")]


def _walk(way: str, folders: dict[str, tuple[bool, bool]] | None = None) -> _Found:
    """Follow ``way`` as the kernel does and check each part. Returns the regular file it ends at,
    with its path free of links. ``folders`` holds the directories that already passed in this
    gate call (``Report.folders``).

    Each part is read with ``lstat``, from the root down. A directory is checked before anything
    is looked up in it, so once it passed, no other user can swap what the next step finds."""
    if not way.startswith("/") or "\0" in way:
        raise Untrusted("its path is not absolute")
    if folders is None:
        folders = {}
    user = _user()
    pending = _pending(way)
    try:
        if "/" not in folders:
            top = os.lstat("/")
            folders["/"] = (_judge(top, "/", user), _root_alone(top))
        # The directories passed below the root, and for the root and each of them whether it
        # is a shared one.
        real: list[str] = []
        shared = [folders["/"][0]]
        root_only = folders["/"][1]
        links = 0
        while pending:
            name = pending.pop()
            if name == "..":
                del real[-1:]
                del shared[len(real) + 1 :]
                continue
            place = "/" + "/".join([*real, name])
            if place in folders:
                real.append(name)
                shared.append(folders[place][0])
                root_only &= folders[place][1]
                continue
            status = os.lstat(place)
            if stat.S_ISLNK(status.st_mode):
                links += 1
                if links > MAX_LINKS:
                    raise Untrusted(f"{way} leads through too many links")
                if status.st_uid not in (ROOT, user):
                    raise Untrusted(f"{place} belongs to another user")
                root_only &= status.st_uid == ROOT
                target = os.readlink(place)
                if target.startswith("/"):
                    del real[:], shared[1:]
                pending += _pending(target)
                continue
            loose = _judge(status, place, user)
            root_only &= _root_alone(status)
            if stat.S_ISDIR(status.st_mode):
                folders[place] = (loose, _root_alone(status))
                real.append(name)
                shared.append(loose)
                continue
            if pending or not stat.S_ISREG(status.st_mode):
                raise Untrusted(f"{place} is not a regular file")
            if shared[-1]:
                raise Untrusted(f"{'/' + '/'.join(real)} is a shared folder")
            return _Found(place, status, root_only)
        raise Untrusted(f"{'/' + '/'.join(real)} is not a regular file")
    except OSError as exc:
        raise Untrusted(f"{way} cannot be checked ({exc.strerror or exc})") from None


def read(
    way: Path, path: Path, report: Report | None = None, limit: int | None = None
) -> bytes | None:
    """The bytes of the policy file that ``way`` names, at most ``limit + 1`` of them. ``path`` is
    the resolved path the caller accepted. None when the file fails the check, with the reason in
    ``report``: the walk must end at ``path``, and the file opened there must be the one that
    was checked."""
    try:
        found = _walk(os.fspath(way), None if report is None else report.folders)
        if found.path != os.fspath(path):
            raise Untrusted(f"{path} changed during the check")
        with path.open("rb") as stream:
            if not os.path.samestat(os.fstat(stream.fileno()), found.stat):
                raise Untrusted(f"{path} changed during the check")
            contents = stream.read() if limit is None else stream.read(limit + 1)
    except Untrusted as exc:
        if report is not None:
            report.root_only = False
            report.faults.append(f"policy file {way.name} is not used: {exc}")
        return None
    if report is not None:
        report.root_only &= found.root_only
    return contents
