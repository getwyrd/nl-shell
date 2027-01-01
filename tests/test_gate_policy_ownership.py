"""Who can change a policy file (issue #12, spec ``policy-gate/v1`` §6.5).

The gate uses ``commands.toml``, ``allowlist.toml`` and ``sensitive.toml`` only when no account
but root and the user it runs as can write the file, replace it, or lead its path elsewhere.
These tests build real files and folders under ``tmp_path``, set their modes with ``chmod`` and
read the result of ``gate.classify``. Nothing here runs a command.

Three things cannot be built without root, so the tests put them in by a patch:

- a file of another user: ``os.geteuid`` is patched, so that the test's own files are the
  other user's;
- a group with other members: ``shared_groups`` answers for the user database, so that no test
  depends on this host's accounts or on the developer's umask. ``database`` stands in for it
  below the shipped ``own_group`` and can hold its answer back;
- a policy that is root's alone: ``_root_alone`` is patched in the one test that needs it.

``commands.toml`` always comes from ``targets.TARGETS_ROOT``. ``trusted_commands`` points that at
a copy under ``tmp_path``, because a checkout may be writable by the developer's group.
"""

from __future__ import annotations

import errno
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from nl_shell import gate, targets

ID = "ubuntu-26.04"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "gate-allowlist" / ID
SHIPPED = targets.TARGETS_ROOT / ID

GOOD = b'[ls]\nflags = ["-l", "-a"]\n'
# What the swapped file of `test_a_file_swapped_after_the_check_is_not_read` allows.
WIDER = b'[ls]\nflags = ["-l", "-a", "-R"]\n'

NA = "not allowlisted"
LIVE = "live-session resolution not implemented"
CONTEXT = "file assessment context unavailable"
UNAVAILABLE = "sensitive locations unavailable"
NOT_ROOTS = "policy files are not root's alone"
GROUP = "is writable by its group"
NO_ANSWER = GROUP + " and the user database did not answer in time"
# How much longer than the deadline a call may take on a busy host.
MARGIN = 0.5
# How long a lookup that no test lets go is held. A test that fails must end too.
HELD = 5.0
OTHERS = "is writable by others"
ANOTHER = "belongs to another user"


def tighten(top: Path) -> None:
    """0755 for ``top`` and each folder below it and 0644 for each file: a copy keeps the modes
    of the checkout."""
    for folder, _, files in os.walk(top):
        os.chmod(folder, 0o755)
        for name in files:
            os.chmod(os.path.join(folder, name), 0o644)


def make_target(base: Path, allowlist: bytes = GOOD) -> targets.Target:
    """A target in ``base/targets`` with a small allowlist, owned by the user and private."""
    folder = base / "targets" / ID
    shutil.copytree(FIXTURE, folder)
    (folder / "allowlist.toml").write_bytes(allowlist)
    tighten(base)
    return targets.load(ID, base / "targets")


def assess(target, command="ls -la", **kwargs):
    """The commands that reach §7 as ``read-only``, and the result."""
    with mock.patch.object(gate.live, "resolve", wraps=gate.live.resolve) as asked:
        result = gate.classify(command, target=target, **kwargs)
    found = [
        " ".join(word.source for word in call.args[0].words)
        for call in asked.call_args_list
        if call.args[1].cls == "read-only"
    ]
    return found, result


def assert_used(target, command="ls -la"):
    found, result = assess(target, command)
    assert found == [command], result
    assert result == gate.Result("mutating", (LIVE, CONTEXT), False)


def fault(name: str, part: Path | str, why: str) -> str:
    return f"policy file {name} is not used: {part} {why}"


def assert_not_used(target, *faults: str, command="ls -la"):
    """The allowlist gives no match, as if it were missing, and the result says why."""
    found, result = assess(target, command)
    assert found == [], result
    assert result == gate.Result("mutating", (NA, *faults), False)


class Groups:
    """The stand-in for the user database: ``own`` holds the ids of the groups that are the
    user's alone. ``real`` is ``ownership.own_group`` as shipped."""

    def __init__(self, real):
        self.own: set[int] = set()
        self.real = real


@pytest.fixture(autouse=True)
def shared_groups(monkeypatch):
    """Every group counts as one with other members, whatever this host's accounts are, unless
    the test names it in ``own``."""
    ownership = getattr(gate, "ownership", None)
    groups = Groups(getattr(ownership, "own_group", None))
    if ownership is not None:
        monkeypatch.setattr(ownership, "own_group", lambda gid, user: gid in groups.own)
    return groups


@pytest.fixture(autouse=True)
def umask():
    """New files are 0644 and new folders 0755, whatever the developer's umask is."""
    before = os.umask(0o022)
    yield
    os.umask(before)


@pytest.fixture(autouse=True)
def trusted_commands(tmp_path, monkeypatch):
    """The command policy, read from a private copy of the shipped target."""
    root = tmp_path / "shipped"
    shutil.copytree(SHIPPED, root / ID)
    tighten(root)
    monkeypatch.setattr(targets, "TARGETS_ROOT", root)
    return root / ID


# --- what passes ------------------------------------------------------------------------


def test_the_users_own_private_folders_are_used(tmp_path):
    # Like a checkout in the home directory: each folder is the user's, and only the user
    # can write it.
    assert_used(make_target(tmp_path / "home" / "dev" / "nl-shell"))


def test_a_shared_sticky_folder_above_a_private_one_is_accepted(tmp_path):
    # Like /tmp: anyone can create entries, but only its owner can rename or remove one.
    shared = tmp_path / "shared"
    shared.mkdir()
    target = make_target(shared / "mine")
    shared.chmod(0o1777)
    assert_used(target)


def test_a_folder_behind_a_link_is_used_when_the_whole_way_is_safe(tmp_path):
    target = make_target(tmp_path / "real")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    linked = targets.load(ID, tmp_path / "link" / "targets")
    assert linked.folder != target.folder
    assert_used(linked)
    # And a policy file that is a link to another file of the target's folder.
    path = target.folder / "allowlist.toml"
    path.rename(path.with_name("kept.toml"))
    path.symlink_to("kept.toml")
    assert_used(target)


def test_a_file_the_users_own_group_can_write_is_used(tmp_path, shared_groups):
    # Ubuntu gives each user a group of their own and a umask of 002.
    target = make_target(tmp_path)
    for path in (target.folder / "allowlist.toml", target.folder, target.folder.parent):
        path.chmod(path.stat().st_mode | 0o020)
    shared_groups.own.add(target.folder.stat().st_gid)
    assert_used(target)


# --- who else can write -------------------------------------------------------------------


@pytest.mark.parametrize(
    "mode, why", [(0o664, GROUP), (0o646, OTHERS), (0o666, OTHERS), (0o1666, OTHERS)]
)
def test_a_file_that_others_can_write_is_not_used(tmp_path, mode, why):
    target = make_target(tmp_path)
    path = target.folder / "allowlist.toml"
    path.chmod(mode)
    assert_not_used(target, fault("allowlist.toml", path, why))
    path.chmod(0o644)
    assert_used(target)


@pytest.mark.parametrize("mode, why", [(0o775, GROUP), (0o757, OTHERS), (0o777, OTHERS)])
@pytest.mark.parametrize("depth", [0, 1, 2, 3], ids=["folder", "root", "above", "far above"])
def test_a_folder_that_others_can_write_is_not_used(tmp_path, mode, why, depth):
    # In such a folder another user can replace the file, or the folder that leads to it.
    target = make_target(tmp_path / "a" / "b")
    folder = [target.folder, *target.folder.parents][depth]
    folder.chmod(mode)
    assert_not_used(
        target,
        fault("allowlist.toml", folder, why),
        fault("sensitive.toml", folder, why),
    )
    folder.chmod(0o755)
    assert_used(target)


def test_a_shared_sticky_folder_is_not_the_place_for_a_policy_file(tmp_path):
    target = make_target(tmp_path)
    target.folder.chmod(0o1777)
    assert_not_used(
        target,
        fault("allowlist.toml", target.folder, "is a shared folder"),
        fault("sensitive.toml", target.folder, "is a shared folder"),
    )


def test_a_link_to_a_folder_that_fails_is_not_used(tmp_path):
    target = make_target(tmp_path / "real")
    (tmp_path / "real").chmod(0o777)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    linked = targets.load(ID, tmp_path / "link" / "targets")
    assert_not_used(
        linked,
        fault("allowlist.toml", tmp_path / "real", OTHERS),
        fault("sensitive.toml", tmp_path / "real", OTHERS),
    )


def test_a_link_that_others_can_replace_is_not_used(tmp_path):
    # The folders behind the link are safe, but the one that holds the link is not: another
    # user can point the link at a policy of their choice.
    make_target(tmp_path / "real")
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    (loose / "link").symlink_to(tmp_path / "real")
    linked = targets.load(ID, loose / "link" / "targets")
    assert_used(linked)
    loose.chmod(0o777)
    assert_not_used(
        linked,
        fault("allowlist.toml", loose, OTHERS),
        fault("sensitive.toml", loose, OTHERS),
    )


def test_a_file_swapped_after_the_check_is_not_read(tmp_path):
    target = make_target(tmp_path)
    path = target.folder / "allowlist.toml"
    other = tmp_path / "other.toml"
    other.write_bytes(WIDER)
    other.chmod(0o644)
    real_open = Path.open

    def swap_then_open(self, *args, **kwargs):
        if self == path and other.exists():
            other.rename(path)
        return real_open(self, *args, **kwargs)

    assert assess(target, "ls -R")[0] == []
    with mock.patch.object(Path, "open", swap_then_open):
        found, result = assess(target, "ls -R")
    assert path.read_bytes() == WIDER
    assert found == [], result
    assert result == gate.Result(
        "mutating", (NA, fault("allowlist.toml", path, "changed during the check")), False
    )
    # The file that is there now was checked from the start.
    assert assess(target, "ls -R")[0] == ["ls -R"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root owns every file it makes")
def test_a_file_of_another_user_is_not_used(tmp_path, monkeypatch):
    target = make_target(tmp_path)
    assert_used(target)
    # No test can give a file away, so the gate is told it runs as someone else.
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    found, result = assess(target)
    assert found == [], result
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons[:2] == (gate.COULD_NOT_CLASS, "invalid or missing command policy")
    assert result.reasons[2].startswith("policy file commands.toml is not used: /")
    assert result.reasons[2].endswith(f" {ANOTHER}")
    assert len(result.reasons) == 3


def test_an_access_control_list_counts_as_other_writers(tmp_path, shared_groups):
    # With a list, the group bits of the mode are its mask: they no longer tell who can write.
    target = make_target(tmp_path)
    path = target.folder / "allowlist.toml"
    path.chmod(0o664)
    shared_groups.own.add(path.stat().st_gid)
    assert_used(target)
    entries = [(0x01, 6, 0xFFFFFFFF), (0x02, 6, os.getuid() + 1), (0x04, 6, 0xFFFFFFFF),
               (0x10, 6, 0xFFFFFFFF), (0x20, 4, 0xFFFFFFFF)]  # fmt: skip
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    try:
        os.setxattr(path, "system.posix_acl_access", acl)
    except OSError as exc:
        pytest.skip(f"this file system takes no access control list: {exc}")
    assert_not_used(target, fault("allowlist.toml", path, GROUP))


# --- each file -----------------------------------------------------------------------------


def test_a_sensitive_list_that_others_can_write_is_unavailable(tmp_path):
    target = make_target(tmp_path)
    path = target.folder / "sensitive.toml"
    path.chmod(0o664)
    work = tmp_path / "work"
    work.mkdir()
    found, result = assess(target, cwd=str(work), home=str(work))
    assert found == ["ls -la"]
    assert result == gate.Result(
        "mutating", (LIVE, UNAVAILABLE, fault("sensitive.toml", path, GROUP)), False
    )
    path.chmod(0o644)
    assert assess(target, cwd=str(work), home=str(work))[1].reasons == (LIVE,)


@pytest.mark.parametrize("command", ["ls -la", "sudo apt install x", "rm -rf /"])
@pytest.mark.parametrize("loose", ["file", "folder"])
def test_a_command_policy_that_others_can_write_classes_nothing(
    tmp_path, trusted_commands, command, loose
):
    # It holds the classes of the commands that are not read-only.
    target = make_target(tmp_path)
    path = trusted_commands / "commands.toml"
    part = path if loose == "file" else path.parent
    part.chmod(part.stat().st_mode | 0o020)
    found, result = assess(target, command)
    assert found == []
    assert result == gate.Result(
        "privileged",
        (
            gate.COULD_NOT_CLASS,
            "invalid or missing command policy",
            fault("commands.toml", part, GROUP),
        ),
        True,
    )


def test_the_reason_shows_no_control_character(tmp_path):
    target = make_target(tmp_path / "a\x1b[2Jb")
    target.folder.chmod(0o777)
    _, result = assess(target)
    assert len(result.reasons) == 3
    for reason in result.reasons:
        assert "\x1b" not in reason
    assert "a\\x1b[2Jb" in result.reasons[1]


# --- running without a confirm -------------------------------------------------------------


def test_only_a_policy_that_is_roots_alone_can_make_a_command_read_only(tmp_path, monkeypatch):
    """Today the stub of §7 makes every candidate ``mutating``. With a live step that clears a
    candidate, a policy that the user can change must still not let a command run unconfirmed."""
    monkeypatch.setattr(gate.live, "resolve", lambda invocation, verdict: verdict)
    target = make_target(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    kwargs = {"target": target, "cwd": str(work), "home": str(work)}
    assert gate.classify("ls -la", **kwargs) == gate.Result("mutating", (NOT_ROOTS,), False)
    unlisted = gate.classify("ls -R", **kwargs)
    assert unlisted.cls == "mutating" and NOT_ROOTS not in unlisted.reasons
    # A test cannot make root's files, so every part of the path is said to be root's alone.
    monkeypatch.setattr(gate.ownership, "_root_alone", lambda status: True)
    assert gate.classify("ls -la", **kwargs) == gate.Result("read-only", (), False)


def test_what_is_roots_alone():
    from nl_shell.gate import ownership

    def status(uid, mode):
        return os.stat_result((mode, 1, 1, 1, uid, uid, 0, 0, 0, 0))

    assert ownership._root_alone(status(0, 0o040755))
    assert ownership._root_alone(status(0, 0o100644))
    for uid, mode in ((1000, 0o040755), (0, 0o040775), (0, 0o041777), (0, 0o100646)):
        assert not ownership._root_alone(status(uid, mode)), (uid, oct(mode))


# --- the walk and the user database --------------------------------------------------------


def test_the_path_is_followed_as_the_kernel_follows_it(tmp_path):
    from nl_shell.gate import ownership

    target = make_target(tmp_path / "real")
    (tmp_path / "rel").symlink_to("real/targets")
    (tmp_path / "abs").symlink_to(tmp_path / "rel")
    (target.folder / "up").symlink_to("..")
    name = "allowlist.toml"
    ways = [
        target.folder / name,
        tmp_path / "rel" / ID / name,
        tmp_path / "abs" / ID / name,
        tmp_path / "abs" / ".." / "targets" / ID / "." / name,
        target.folder / "up" / ID / "up" / ID / name,
        Path(f"//{tmp_path}//abs/{ID}/./{name}"),
        Path("/..") / tmp_path.relative_to("/") / "rel" / ID / name,
    ]
    for way in ways:
        found = ownership._walk(os.fspath(way))
        assert found.path == os.path.realpath(way) == str(target.folder / name), way
        assert os.path.samestat(found.stat, os.stat(way))
        assert not found.root_only


@pytest.mark.parametrize(
    "way, why",
    [
        ("targets", "its path is not absolute"),
        ("loop/x", "leads through too many links"),
        ("missing/x", "cannot be checked (No such file or directory)"),
        ("real", "is not a regular file"),
        ("real/targets/ubuntu-26.04/allowlist.toml/x", "is not a regular file"),
        ("fifo", "is not a regular file"),
    ],
)
def test_a_path_that_does_not_end_at_a_regular_file_fails(tmp_path, way, why):
    from nl_shell.gate import ownership

    make_target(tmp_path / "real")
    (tmp_path / "loop").symlink_to("loop")
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(ownership.Untrusted, match=re.escape(why)):
        ownership._walk(way if way == "targets" else str(tmp_path / way))


def test_a_group_is_the_users_own_only_when_nobody_else_is_in_it(monkeypatch):
    from collections import namedtuple

    from nl_shell.gate import ownership

    Account = namedtuple("Account", "pw_name pw_uid pw_gid")
    Group = namedtuple("Group", "gr_mem")
    accounts = [Account("root", 0, 0), Account("me", 1000, 1000), Account("you", 1001, 1001)]
    groups = {1000: [], 1001: ["me"], 50: ["me", "root"], 51: ["me", "you"], 52: ["gone"], 0: []}

    def by_name(name):
        return {a.pw_name: a for a in accounts}[name]

    # `pwd.getpwall` keeps the interpreter lock while libc waits, so no deadline could hold.
    monkeypatch.setattr(ownership.pwd, "getpwall", mock.Mock(side_effect=AssertionError))
    monkeypatch.setattr(ownership, "_accounts", lambda: [(a.pw_uid, a.pw_gid) for a in accounts])
    monkeypatch.setattr(ownership.pwd, "getpwnam", by_name)
    monkeypatch.setattr(ownership.grp, "getgrgid", lambda gid: Group(groups[gid]))
    answers = {gid: ownership.group_is_own(gid, 1000) for gid in (*groups, 99)}
    # 1001 is the primary group of another account, 51 lists one, 52 lists a name that no
    # account has, and 99 is in no database.
    assert answers == {1000: True, 1001: False, 50: True, 51: False, 52: False, 0: True, 99: False}
    accounts.append(Account("twin", 1002, 1000))
    assert not ownership.group_is_own(1000, 1000)
    monkeypatch.setattr(ownership, "_accounts", mock.Mock(side_effect=OSError))
    assert not ownership.group_is_own(50, 1000)


class FakeLibc:
    """libc's account enumeration: ``entries`` and then a null pointer with ``end`` in errno.
    An entry that is an integer is an error at that place: a null pointer with that errno."""

    def __init__(self, entries, end=0):
        self.entries = iter(entries)
        self.end = end
        self.calls = []
        # A plain function, as the caller sets `restype` on it.
        self.getpwent = lambda: self._next()

    def setpwent(self):
        self.calls.append("set")

    def endpwent(self):
        self.calls.append("end")

    def _next(self):
        import ctypes

        entry = next(self.entries, None)
        if entry is None or isinstance(entry, int):
            ctypes.set_errno(self.end if entry is None else entry)
            return None
        uid, gid = entry
        return SimpleNamespace(contents=SimpleNamespace(pw_uid=uid, pw_gid=gid))


@pytest.mark.parametrize("end", [0, errno.ENOENT])
def test_the_account_list_ends_where_libc_says_it_ends(monkeypatch, end):
    """glibc leaves ``ENOENT`` at the ordinary end of the list, so that is the end too."""
    from nl_shell.gate import ownership

    libc = FakeLibc([(0, 0), (1000, 1000)], end=end)
    monkeypatch.setattr(ownership.ctypes, "CDLL", lambda name, use_errno: libc)
    monkeypatch.setattr(ownership.grp, "getgrgid", lambda gid: SimpleNamespace(gr_mem=[]))
    assert list(ownership._accounts()) == [(0, 0), (1000, 1000)]
    assert libc.calls == ["set", "end"]
    assert ownership.group_is_own(1000, 1000)


@pytest.mark.parametrize("failed", [errno.EIO, errno.ENOMEM, errno.EMFILE, errno.ERANGE, errno.EINTR])
def test_an_account_list_that_breaks_off_is_not_taken_for_the_whole_one(monkeypatch, failed):
    """``getpwent`` gives a null pointer on an error too. The account that makes the group a
    shared one may be behind that place, so the lookup fails and the group is not the user's
    own."""
    from nl_shell.gate import ownership

    libc = FakeLibc([(0, 0), (1000, 1000), failed, (1001, 1000)])
    monkeypatch.setattr(ownership.ctypes, "CDLL", lambda name, use_errno: libc)
    monkeypatch.setattr(ownership.grp, "getgrgid", lambda gid: SimpleNamespace(gr_mem=[]))
    found = []
    with pytest.raises(OSError) as raised:
        for account in ownership._accounts():
            found.append(account)
    assert raised.value.errno == failed and found == [(0, 0), (1000, 1000)]
    assert libc.calls == ["set", "end"]
    assert not ownership.group_is_own(1000, 1000)


def test_the_account_list_is_read_one_at_a_time_and_to_a_limit(monkeypatch):
    """The worker that reads the list keeps none of it. It stops at the first account that
    answers the question, and a list without end fails the lookup at ``ACCOUNTS_MAX``."""
    import itertools

    from nl_shell.gate import ownership

    monkeypatch.setattr(ownership.grp, "getgrgid", lambda gid: SimpleNamespace(gr_mem=[]))
    read = []

    def endless():
        for uid in itertools.count(2000):
            read.append(uid)
            yield uid, uid

    # Another account in the group comes third: the rest is not read, and libc is told so.
    libc = FakeLibc(itertools.chain([(0, 0), (1000, 1000), (1001, 1000)], endless()))
    monkeypatch.setattr(ownership.ctypes, "CDLL", lambda name, use_errno: libc)
    assert not ownership.group_is_own(1000, 1000)
    assert read == [] and libc.calls == ["set", "end"]
    # Nobody else is in the group, and the list does not end.
    monkeypatch.setattr(ownership, "ACCOUNTS_MAX", 50)
    libc = FakeLibc(endless())
    assert not ownership.group_is_own(1000, 1000)
    assert len(read) == 51 and libc.calls == ["set", "end"]  # the one past the limit is not used
    with pytest.raises(OSError) as raised:
        list(ownership._accounts())
    assert raised.value.errno == errno.E2BIG
    # A list of exactly the limit is read whole; one more account is too many.
    exact = [(0, 0)] + [(1000, 1000)] * 49
    libc = FakeLibc(exact)
    assert list(ownership._accounts()) == exact
    libc = FakeLibc(exact)
    assert ownership.group_is_own(1000, 1000)
    libc = FakeLibc([*exact, (1000, 1000)])
    assert not ownership.group_is_own(1000, 1000)


def test_a_link_on_the_way_to_the_command_policy_counts(tmp_path, trusted_commands, monkeypatch):
    """``commands.toml`` is found below ``targets.TARGETS_ROOT``. When that is reached through
    a link, the folder that holds the link decides where the policy comes from, so it is
    checked like every other folder on the way."""
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    (loose / "targets").symlink_to(trusted_commands.parent)
    monkeypatch.setattr(targets, "TARGETS_ROOT", loose / "targets")
    target = make_target(tmp_path)
    assert_used(target)
    loose.chmod(0o777)
    found, result = assess(target)
    assert found == []
    assert result == gate.Result(
        "privileged",
        (
            gate.COULD_NOT_CLASS,
            "invalid or missing command policy",
            fault("commands.toml", loose, OTHERS),
        ),
        True,
    )


def test_the_accounts_are_read_as_libc_lays_them_out(tmp_path):
    """``_Passwd`` against libc's own reader of a passwd file. No host database is read."""
    import ctypes

    from nl_shell.gate import ownership

    listing = tmp_path / "passwd"
    listing.write_text("me:x:1000:1001:Me,,,:/home/me:/bin/bash\nyou:x:4294967294:65534::/:/sh\n")
    libc = ctypes.CDLL(None)
    libc.fopen.restype = ctypes.c_void_p
    libc.fgetpwent.restype = ctypes.POINTER(ownership._Passwd)
    libc.fgetpwent.argtypes = libc.fclose.argtypes = [ctypes.c_void_p]
    stream = libc.fopen(os.fsencode(listing), b"r")
    try:
        found = []
        while entry := libc.fgetpwent(stream):
            found.append((entry.contents.pw_name, entry.contents.pw_uid, entry.contents.pw_gid))
    finally:
        libc.fclose(stream)
    assert found == [(b"me", 1000, 1001), (b"you", 4294967294, 65534)]


def test_the_user_database_is_not_read_for_every_command(monkeypatch, shared_groups):
    from nl_shell.gate import ownership

    asked = []
    clock = [100.0]
    monkeypatch.setattr(ownership, "own_group", shared_groups.real)
    monkeypatch.setattr(ownership, "_groups", {})
    monkeypatch.setattr(ownership, "LOOKUP_SECONDS", HELD)  # the deadline has its own tests
    monkeypatch.setattr(ownership, "group_is_own", lambda gid, user: asked.append(gid) or True)
    monkeypatch.setattr(ownership.time, "monotonic", lambda: clock[0])
    for _ in range(5):
        assert ownership.own_group(7, 1000)
    assert asked == [7]
    clock[0] += ownership.GROUP_SECONDS
    assert ownership.own_group(7, 1000) and asked == [7, 7]
    # The answers kept are bounded.
    for gid in range(1000):
        ownership.own_group(gid, 1000)
    assert len(ownership._groups) <= ownership._GROUPS_KEPT < 1000


class Database:
    """A user database for the shipped ``own_group``. It answers ``answer`` at once, or when the
    test lets it go after ``hold``."""

    def __init__(self):
        self.asked: list[int] = []
        self.answer = True
        self.go = threading.Event()
        self.go.set()

    def __call__(self, gid, user):
        self.asked.append(gid)
        self.go.wait(HELD)
        return self.answer

    def hold(self):
        self.go.clear()

    def let_go(self):
        """Let the lookup end, and wait until its worker has kept the answer and is gone."""
        self.go.set()
        for worker in workers():
            worker.join(HELD)
        assert not workers()


@pytest.fixture
def database(monkeypatch, shared_groups):
    from nl_shell.gate import ownership

    found = Database()
    monkeypatch.setattr(ownership, "own_group", shared_groups.real)
    monkeypatch.setattr(ownership, "_groups", {})
    monkeypatch.setattr(ownership, "group_is_own", found)
    yield found
    found.let_go()


def workers():
    from nl_shell.gate import ownership

    return [thread for thread in threading.enumerate() if thread.name == ownership.WORKER]


def timed(call, *args):
    start = time.monotonic()
    return call(*args), time.monotonic() - start


def group_writable_target(tmp_path):
    target = make_target(tmp_path)
    path = target.folder / "allowlist.toml"
    path.chmod(0o664)
    return target, path


@pytest.mark.parametrize("own", [True, False])
def test_a_user_database_that_answers_in_time_is_believed(tmp_path, database, own):
    target, path = group_writable_target(tmp_path)
    database.answer = own
    if own:
        assert_used(target)
    else:
        assert_not_used(target, fault("allowlist.toml", path, GROUP))
    assert database.asked == [path.stat().st_gid]
    database.let_go()  # no thread is left behind


def test_a_user_database_that_does_not_answer_holds_no_command(tmp_path, database):
    from nl_shell.gate import ownership

    target, path = group_writable_target(tmp_path)
    unproven = gate.Result("mutating", (NA, fault("allowlist.toml", path, NO_ANSWER)), False)
    database.hold()
    (found, result), took = timed(assess, target)
    assert (found, result) == ([], unproven)
    assert ownership.LOOKUP_SECONDS <= took < ownership.LOOKUP_SECONDS + MARGIN
    assert len(workers()) == 1
    # While that lookup hangs, the next command does not wait, and no second worker is started.
    (found, result), took = timed(assess, target)
    assert (found, result) == ([], unproven)
    assert took < ownership.LOOKUP_SECONDS
    assert len(workers()) == 1 and database.asked == [path.stat().st_gid]
    # Once it has ended, the database is believed again.
    database.let_go()
    assert_used(target)


def test_an_answer_that_comes_late_serves_later_calls_only(monkeypatch, database):
    from nl_shell.gate import ownership

    clock = [100.0]
    monkeypatch.setattr(ownership.time, "monotonic", lambda: clock[0])
    database.hold()
    assert ownership.own_group(7, 1000) is None
    database.let_go()
    # It is kept from when it was asked for, and for that group and user only.
    assert ownership._groups == {(7, 1000): (100.0 + ownership.GROUP_SECONDS, True)}
    clock[0] += ownership.GROUP_SECONDS / 2
    assert ownership.own_group(7, 1000) is True and database.asked == [7]
    # One that comes when that time is over is not used: the database is asked again.
    clock[0] = 200.0
    database.hold()
    assert ownership.own_group(7, 1000) is None
    clock[0] += ownership.GROUP_SECONDS
    database.let_go()
    assert ownership.own_group(7, 1000) is True and database.asked == [7, 7, 7]


def test_an_answer_at_the_deadline_is_not_this_calls(monkeypatch, database):
    from nl_shell.gate import ownership

    clock = [100.0]

    def slow(gid, user):
        clock[0] += ownership.LOOKUP_SECONDS
        return True

    monkeypatch.setattr(ownership.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(ownership, "group_is_own", slow)
    assert ownership.own_group(7, 1000) is None


def test_a_lookup_that_fails_is_no_proof_and_blocks_no_later_one(monkeypatch, database):
    from nl_shell.gate import ownership

    monkeypatch.setattr(ownership, "group_is_own", mock.Mock(side_effect=RuntimeError))
    assert ownership.own_group(7, 1000) is False
    monkeypatch.setattr(ownership, "group_is_own", database)
    assert ownership.own_group(8, 1000) is True


def test_a_lookup_that_hangs_in_libc_does_not_keep_the_process():
    """The worker waits in ``read`` as it would in a call to the user database: inside libc,
    without the interpreter lock."""
    code = """if True:
        import os
        from nl_shell.gate import ownership

        end, _ = os.pipe()
        ownership.group_is_own = lambda gid, user: bool(os.read(end, 1))
        print(ownership.own_group(7, 1000), ownership._open is not None)
    """
    source = Path(gate.__file__).resolve().parents[2]
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=HELD,
        env={**os.environ, "PYTHONPATH": str(source)},
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "None True\n", "")


def test_the_check_reads_metadata_of_the_path_only(tmp_path, monkeypatch):
    """One ``lstat`` for the root and for each part of the path, and no other file opened."""
    from nl_shell.gate import ownership

    target = make_target(tmp_path)
    way = target.folder / "allowlist.toml"
    calls = []
    real_lstat = os.lstat
    monkeypatch.setattr(ownership.os, "lstat", lambda path: calls.append(path) or real_lstat(path))
    with mock.patch.object(os, "open", side_effect=AssertionError("opened")):
        ownership._walk(str(way))
    assert calls == ["/", *(str(p) for p in reversed(way.parents[:-1])), str(way)]
    # The files of one folder share the check of the folders in one gate call.
    folders = {}
    ownership._walk(str(way), folders)
    del calls[:]
    other = way.with_name("sensitive.toml")
    assert ownership._walk(str(other), folders).path == str(other)
    assert calls == [str(other)]
