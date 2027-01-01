"""Who can change a policy file (issue #12, spec ``policy-gate/v1`` §6.5).

The gate uses ``commands.toml``, ``allowlist.toml`` and ``sensitive.toml`` only when no account
but root and the user it runs as can write the file, replace it, or lead its path elsewhere.
These tests build real files and folders under ``tmp_path``, set their modes with ``chmod`` and
read the result of ``gate.classify``. Nothing here runs a command.

Three things cannot be built without root, so the tests put them in by a patch:

- a file of another user: ``os.geteuid`` is patched, so that the test's own files are the
  other user's;
- a group with other members: ``shared_groups`` answers for the user database, so that no test
  depends on this host's accounts or on the developer's umask;
- a policy that is root's alone: ``_root_alone`` is patched in the one test that needs it.

``commands.toml`` always comes from ``targets.TARGETS_ROOT``. ``trusted_commands`` points that at
a copy under ``tmp_path``, because a checkout may be writable by the developer's group.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
from pathlib import Path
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

    monkeypatch.setattr(ownership.pwd, "getpwall", lambda: list(accounts))
    monkeypatch.setattr(ownership.pwd, "getpwnam", by_name)
    monkeypatch.setattr(ownership.grp, "getgrgid", lambda gid: Group(groups[gid]))
    answers = {gid: ownership.group_is_own(gid, 1000) for gid in (*groups, 99)}
    # 1001 is the primary group of another account, 51 lists one, 52 lists a name that no
    # account has, and 99 is in no database.
    assert answers == {1000: True, 1001: False, 50: True, 51: False, 52: False, 0: True, 99: False}
    accounts.append(Account("twin", 1002, 1000))
    assert not ownership.group_is_own(1000, 1000)
    monkeypatch.setattr(ownership.pwd, "getpwall", mock.Mock(side_effect=OSError))
    assert not ownership.group_is_own(50, 1000)


def test_the_user_database_is_not_read_for_every_command(monkeypatch, shared_groups):
    from nl_shell.gate import ownership

    asked = []
    clock = [100.0]
    monkeypatch.setattr(ownership, "own_group", shared_groups.real)
    monkeypatch.setattr(ownership, "_groups", {})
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
