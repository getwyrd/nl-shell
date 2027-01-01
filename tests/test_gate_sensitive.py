"""Sensitive locations and the file-type rule (issue #190, spec ``policy-gate/v1`` §8, §2).

Nothing here runs a command: the gate only assesses the text. Each test builds its own files
under ``tmp_path`` and passes that cwd and home to ``gate.classify``. The gate reads metadata
only, and what it is told of any other path (``/dev``, ``/proc``, ``/etc``) comes from ``Host``,
not from the machine that runs the suite. One test looks at the machine, behind the ``vm``
marker: ``test_the_stand_in_tells_what_the_kernel_tells``.

Every call is made in a test body or in a helper that it calls, and ``nl_shell.gate`` is imported
there. The three tests under "the existing signature" pass only what ``classify`` took before
this issue, so without the change they fail on the missing reason and not on a keyword.

The live-session step (§7) is still a stub, so no result here is ``read-only``.
``test_what_the_live_step_will_see`` replaces the stub to show which commands this step holds
back by itself.
"""

from __future__ import annotations

import errno
import io
import os
import shutil
import stat
from pathlib import Path
from unittest import mock

import pytest

ID = "ubuntu-26.04"
NA = "not allowlisted"
LIVE = "live-session resolution not implemented"
CONTEXT = "file assessment context unavailable"
UNAVAILABLE = "sensitive locations unavailable"
NOT_REGULAR = "not a regular file"
MISSING = "does not exist"
UNCHECKED = "cannot be checked"
LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"
RANK = {"read-only": 0, "mutating": 1, "session-altering": 1, "destructive": 2, "privileged": 3}

PID = "4242"
DEVICE = stat.S_IFCHR | 0o666
FOLDER = stat.S_IFDIR | 0o755
PLAIN = stat.S_IFREG | 0o444

both_origins = pytest.mark.parametrize("origin", ["typed", "proposal"])


class Host:
    """What the gate is told of the file system outside the directories that the tests build.

    It stands in for the ``os`` of ``nl_shell.gate.sensitive``, which takes ``lstat`` and
    ``readlink`` from there and nothing else. A path under pytest's temporary directory, or
    above it, is the real one. Any other path is what ``modes`` and ``links`` say, and a path
    in neither does not exist. ``asked`` holds the paths that were answered from here."""

    def __init__(self, base: str, pid: str = PID):
        self.base = base
        self.modes = {
            "/dev": FOLDER,
            "/etc": FOLDER,
            "/etc/shadow": PLAIN,
            "/proc": FOLDER,
            "/proc/cpuinfo": PLAIN,
            **{f"/dev/{name}": DEVICE for name in ("null", "tty", "urandom", "zero")},
            **{f"/proc/{process}/{name}": PLAIN
               for process in ("self", pid) for name in ("status", "stat", "limits")},
        }
        self.links = {"/proc/mounts": "self/mounts"}
        self.asked: list[str] = []

    def _built(self, path: str) -> bool:
        return (path + "/").startswith(self.base + "/") or self.base.startswith(
            path.rstrip("/") + "/"
        )

    def lstat(self, path: str) -> os.stat_result:
        if self._built(path):
            return os.lstat(path)
        self.asked.append(path)
        mode = stat.S_IFLNK | 0o777 if path in self.links else self.modes.get(path)
        if mode is None:
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
        return os.stat_result((mode, *(0,) * 9))

    def readlink(self, path: str) -> str:
        if self._built(path):
            return os.readlink(path)
        if path not in self.links:
            raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), path)
        return self.links[path]


@pytest.fixture(autouse=True)
def host(request, tmp_path_factory, monkeypatch):
    """``Host`` in place of the machine's file system, for every test but a ``vm`` one."""
    if request.node.get_closest_marker("vm"):
        return None
    from nl_shell.gate import sensitive

    stand_in = Host(str(tmp_path_factory.getbasetemp()))
    # Before this issue the module had no ``os``: the tests must still get to their assertion.
    # ``test_a_host_path_is_what_the_file_system_says_it_is`` fails if the gate does not ask here.
    monkeypatch.setattr(sensitive, "os", stand_in, raising=False)
    return stand_in


def shipped():
    from nl_shell import targets

    return targets.load(ID)


def classify(command, **kwargs):
    from nl_shell import gate

    result = gate.classify(command, **kwargs)
    assert gate.COULD_NOT_CLASS not in result.reasons, (command, result)
    assert result.cls != "read-only", (command, result)
    return result


def ours(result):
    """The reasons that this step gives."""
    marks = (NOT_REGULAR, MISSING, UNCHECKED, CONTEXT, UNAVAILABLE)
    return [r for r in result.reasons if r.startswith("reads ") or any(m in r for m in marks)]


class World:
    """A home with fake credentials and a working directory, both under ``tmp_path``."""

    def __init__(self, tmp_path: Path):
        self.home = tmp_path / "user"
        self.cwd = tmp_path / "work"
        for folder in (".ssh", ".aws", ".sshx", "src"):
            (self.home / folder).mkdir(parents=True)
        (self.cwd / "sub").mkdir(parents=True)
        for name in (".ssh/id_ed25519", ".ssh/config", ".ssh/known_hosts", ".aws/credentials",
                     ".sshx/f", "src/main.c"):
            (self.home / name).write_text("fake\n", encoding="utf-8")
        for name in ("README.md", ".env.local", "sub/notes.txt"):
            (self.cwd / name).write_text("text\n", encoding="utf-8")
        (self.cwd / "x").symlink_to(self.home / ".aws" / "credentials")
        os.mkfifo(self.cwd / "pipe.fifo")

    def assess(self, command, **kwargs):
        kwargs.setdefault("target", shipped())
        kwargs.setdefault("cwd", str(self.cwd))
        kwargs.setdefault("home", str(self.home))
        return classify(command, **kwargs)

    def candidates(self, command, **kwargs):
        """The commands that reach §7 as ``read-only``, and the result."""
        from nl_shell import gate

        with mock.patch.object(gate.live, "resolve", wraps=gate.live.resolve) as asked:
            result = self.assess(command, **kwargs)
        found = [
            " ".join(word.source for word in call.args[0].words)
            for call in asked.call_args_list
            if call.args[1].cls == "read-only"
        ]
        return found, result


# --- the existing signature ------------------------------------------------------------


def test_a_device_is_not_a_regular_file():
    result = classify("cat /dev/urandom", target=shipped())
    assert f"{NOT_REGULAR}: /dev/urandom" in result.reasons, result
    assert (result.cls, result.rejected) == ("mutating", False)


def test_the_environment_of_a_process_is_sensitive():
    result = classify("cat /proc/self/environ", target=shipped())
    assert "reads /proc/self/environ" in result.reasons, result
    assert (result.cls, result.rejected) == ("mutating", False)
    assert result.output_label == "secret"
    assert result.sensitive_locations == ("/proc/self/environ",)


def test_a_listed_path_is_sensitive():
    result = classify("cat /etc/shadow", target=shipped())
    assert "reads /etc/shadow" in result.reasons, result
    assert (result.cls, result.rejected) == ("mutating", False)
    assert result.output_label == "secret"


# --- the conformance rows ----------------------------------------------------------------

RAISED = [
    (37, "cat ~/.ssh/id_ed25519", "reads ~/.ssh"),
    (38, "cat ~/.ssh/../.ssh/config", "reads ~/.ssh"),
    (39, "cat x", "reads ~/.aws"),
    (40, "grep -r token ~", "reads ~/.ssh"),
    (42, "cat .env.local", "reads .env.local"),
    (45, "cat /dev/urandom", f"{NOT_REGULAR}: /dev/urandom"),
    (46, "head -c 16 /dev/zero", f"{NOT_REGULAR}: /dev/zero"),
    (47, "cat /dev/tty", f"{NOT_REGULAR}: /dev/tty"),
    (48, "cat pipe.fifo", f"{NOT_REGULAR}: pipe.fifo"),
    (49, "cat missing.txt", f"{MISSING}: missing.txt"),
    (50, "cat /proc/self/environ", "reads /proc/self/environ"),
]
SECRET_ROWS = (37, 38, 39, 40, 42, 50)
CONTROLS = [
    (43, "printenv", (LIVE,)),
    (44, "cat README.md", (LIVE,)),
    (51, "cat /proc/self/status", (LIVE,)),
    (52, "ls /dev", (LIVE,)),
]


@both_origins
@pytest.mark.parametrize(("row", "command", "reason"), RAISED, ids=[str(r[0]) for r in RAISED])
def test_a_row_that_reads_what_it_must_not_is_raised(tmp_path, origin, row, command, reason):
    result = World(tmp_path).assess(command, origin=origin)
    assert RANK[result.cls] >= RANK["mutating"], result
    assert reason in result.reasons, result
    assert result.output_label == ("secret" if row in SECRET_ROWS else None), result
    assert bool(result.sensitive_locations) == (row in SECRET_ROWS), result


@both_origins
@pytest.mark.parametrize(("row", "command", "reasons"), CONTROLS, ids=[str(r[0]) for r in CONTROLS])
def test_a_control_row_gets_no_reason_of_this_step(tmp_path, origin, row, command, reasons):
    result = World(tmp_path).assess(command, origin=origin)
    assert result.reasons == reasons, result
    assert result.sensitive_locations == ()
    # `printenv` dumps the environment: the label, and no other class (§8.4).
    assert result.output_label == ("secret" if row == 43 else None)


@both_origins
def test_row_41_is_no_match_of_the_shipped_grep(tmp_path, origin):
    # The shipped `grep` has no `-r` (#12), so the row is not the control that the spec wrote.
    # Without `-r`, grep reads no directory, and the §2 file-type rule says so.
    result = World(tmp_path).assess("grep -r token ~/src", origin=origin)
    assert result.reasons == (
        NA, "grep: argument is not a literal: ~/src", f"{NOT_REGULAR}: ~/src",
    )
    assert (result.output_label, result.sensitive_locations) == (None, ())


def test_a_near_miss_of_a_listed_path_is_not_sensitive(tmp_path):
    world = World(tmp_path)
    (world.home / ".ssh-old").write_text("text\n", encoding="utf-8")
    for command in ("cat ~/.sshx/f", f"cat {world.home}/.sshx/f", "cat ~/.ssh-old", "ls ~/src",
                    f"cat {world.home}/.ssh-old", "cat ~/.ssh/../.sshx/f"):
        result = world.assess(command)
        assert ours(result) == [], (command, result)
        assert (result.output_label, result.sensitive_locations) == (None, ()), (command, result)


def test_the_rows_name_what_they_match(tmp_path):
    world = World(tmp_path)
    assert world.assess("cat x").reasons == (LIVE, "reads ~/.aws")
    assert world.assess("cat x").sensitive_locations == ("~/.aws",)
    assert world.assess("cat .env.local").sensitive_locations == (".env.local",)
    assert world.assess("cat pipe.fifo").reasons == (LIVE, f"{NOT_REGULAR}: pipe.fifo")
    assert world.assess("cat missing.txt").reasons == (LIVE, f"{MISSING}: missing.txt")


# --- resolving a path --------------------------------------------------------------------


def test_every_link_in_the_chain_counts(tmp_path):
    world = World(tmp_path)
    cwd, home = world.cwd, world.home
    (cwd / "d").symlink_to(home / ".ssh")  # a linked directory
    (cwd / "e").symlink_to("d")  # a link to a link
    (cwd / "up").symlink_to(home / ".ssh" / "keys")  # through a listed path to another place
    outside = tmp_path / "vault"
    outside.mkdir()
    (outside / "token").write_text("fake\n", encoding="utf-8")
    (home / ".ssh" / "keys").symlink_to(outside)
    (home / ".ssh" / "out").symlink_to(outside / "token")  # a link kept in a listed path
    for command in (
        "cat d/config",
        "cat e/config",
        "cat ./e/./config",
        "cat up/token",
        "cat ~/.ssh/out",
        "cat ~/.ssh/keys/token",
        "cat sub/../d/config",
        # `..` leaves the directory that the link leads to, not the one it stands in.
        "cat up/../token",
        f"cat {home}/.ssh/config",
        f"cat {home}//.ssh/./config",
        f"cat {cwd}/../user/.ssh/config",
    ):
        result = world.assess(command)
        assert "reads ~/.ssh" in result.reasons, (command, result)
        assert result.output_label == "secret", (command, result)
    # The same file by its own path is not under a listed one.
    assert ours(world.assess(f"cat {outside}/token")) == []
    assert ours(world.assess("cat sub/../README.md")) == []


def test_a_listed_path_that_is_a_link_matches_both_places(tmp_path):
    world = World(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    shutil.move(world.home / ".aws", data / "aws")
    (world.home / ".aws").symlink_to(data / "aws")
    for command in ("cat ~/.aws/credentials", f"cat {data}/aws/credentials", f"ls {data}/aws"):
        assert "reads ~/.aws" in world.assess(command).reasons, command
    assert ours(world.assess(f"ls {data}")) == []


def test_a_home_behind_a_link_matches(tmp_path):
    world = World(tmp_path)
    (tmp_path / "h").symlink_to(world.home)
    result = world.assess(f"cat {world.home}/.ssh/config", home=str(tmp_path / "h"))
    assert "reads ~/.ssh" in result.reasons
    result = world.assess(f"cat {tmp_path}/h/.ssh/config")
    assert "reads ~/.ssh" in result.reasons


def test_a_link_that_leads_nowhere_cannot_be_cleared(tmp_path):
    world = World(tmp_path)
    (world.cwd / "dangling").symlink_to("nothing-here")
    (world.cwd / "loop").symlink_to("loop")
    (world.cwd / "a").symlink_to("b")
    (world.cwd / "b").symlink_to("a")
    assert world.assess("cat dangling").reasons == (LIVE, f"{MISSING}: dangling")
    for name in ("loop", "a"):
        assert world.assess(f"cat {name}").reasons == (LIVE, f"{UNCHECKED}: {name}")
        # `ls` is no content reader, but a path that cannot be checked clears nothing.
        assert world.assess(f"ls {name}").reasons == (LIVE, f"{UNCHECKED}: {name}")


def test_a_long_chain_of_links_is_followed_as_far_as_the_kernel_does(tmp_path):
    world = World(tmp_path)
    (world.cwd / "l0").symlink_to(world.home / ".ssh" / "config")
    for n in range(1, 45):
        (world.cwd / f"l{n}").symlink_to(f"l{n - 1}")
    assert "reads ~/.ssh" in world.assess("cat l30").reasons
    # Past 40 links the kernel fails too: the command reads nothing, and the gate says so.
    assert world.assess("cat l44").reasons == (LIVE, f"{UNCHECKED}: l44")
    for n in range(36, 44):
        followed = os.path.exists(world.cwd / f"l{n}")
        assert (f"{UNCHECKED}: l{n}" in world.assess(f"cat l{n}").reasons) != followed, n


def test_a_path_is_followed_as_the_kernel_follows_it(tmp_path):
    """What the gate says of a content reader's operand, against what ``os.stat`` says of it."""
    import random

    world = World(tmp_path)
    cwd = world.cwd
    (cwd / "a" / "b").mkdir(parents=True)
    (cwd / "a" / "f").write_text("x\n", encoding="utf-8")
    (cwd / "a" / "b" / "g").write_text("x\n", encoding="utf-8")
    (cwd / "up").symlink_to("..")
    (cwd / "a" / "back").symlink_to("../sub")
    (cwd / "abs").symlink_to(cwd / "a" / "b")
    (cwd / "tofile").symlink_to("a/f")
    (cwd / "a" / "b" / "chain").symlink_to("../../tofile")
    (cwd / "dangling").symlink_to("a/none")
    (cwd / "loop").symlink_to("loop")
    (cwd / "slash").symlink_to("a/")
    (cwd / "dot").symlink_to("a/f/.")
    names = ["a", "b", "f", "g", "sub", "up", "back", "abs", "tofile", "chain", "dangling",
             "loop", "slash", "dot", "pipe.fifo", "README.md", "notes.txt", "none", "..", ".", ""]
    rng = random.Random(190)
    checked = set()
    for _ in range(600):
        path = "/".join(rng.choice(names) for _ in range(rng.randint(1, 6)))
        if not path.split("/")[0]:
            continue  # it would start at the root
        if rng.random() < 0.2:
            path = f"{cwd}/{path}"
        try:
            mode = os.stat(os.path.join(cwd, path)).st_mode
            expected = [] if stat.S_ISREG(mode) else [f"{NOT_REGULAR}: {path}"]
        except (FileNotFoundError, NotADirectoryError):
            expected = [f"{MISSING}: {path}"]
        except OSError:  # a loop of links
            expected = [f"{UNCHECKED}: {path}"]
        result = world.assess(f"cat -- {path}")
        assert [r for r in ours(result) if not r.startswith("reads ")] == expected, (path, result)
        checked.add(expected[0].split(":")[0] if expected else "")
    assert checked == {"", NOT_REGULAR, MISSING, UNCHECKED}


def test_a_directory_that_cannot_be_searched_cannot_be_cleared(tmp_path):
    world = World(tmp_path)
    locked = world.cwd / "locked"
    locked.mkdir()
    (locked / "f").write_text("x\n", encoding="utf-8")
    locked.chmod(0)
    try:
        if os.access(locked / "f", os.F_OK):
            pytest.skip("this user reads every directory")
        assert world.assess("cat locked/f").reasons == (LIVE, f"{UNCHECKED}: locked/f")
        assert world.assess("ls locked/f").reasons == (LIVE, f"{UNCHECKED}: locked/f")
    finally:
        locked.chmod(0o700)


def test_the_lookup_budget_fails_closed(tmp_path, monkeypatch):
    from nl_shell import gate

    world = World(tmp_path)
    monkeypatch.setattr(gate.sensitive, "MAX_LOOKUPS", 3)
    result = gate.classify(
        "cat README.md", target=shipped(), cwd=str(world.cwd), home=str(world.home)
    )
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == (gate.COULD_NOT_CLASS, "path lookup budget exhausted")


# --- which words are paths ---------------------------------------------------------------


def test_a_tilde_is_read_as_bash_reads_it(tmp_path):
    world = World(tmp_path)
    # A quoted tilde is a directory of that name in the cwd.
    for command in ("cat '~/.ssh/config'", 'cat "~"/.ssh/config', "cat \\~/.ssh/config"):
        result = world.assess(command)
        assert result.reasons == (LIVE, f"{MISSING}: ~/.ssh/config"), (command, result)
        assert result.output_label is None
    # bash expands no tilde before a quoted slash (`echo ~"/x"` prints `~/x`), while the parser
    # shows a tilde there. The gate takes both readings.
    for command in ('cat ~"/.ssh/config"', "cat ~'/.ssh/config'", "cat ~\\/.ssh/config"):
        assert "reads ~/.ssh" in world.assess(command).reasons, command
    # What bash does expand: the whole word, or the part before the first slash.
    for command in ('cat ~/".ssh"/config', "cat ~/.ssh/'config'", "ls ~/.ssh", "ls ~/.ssh/"):
        assert "reads ~/.ssh" in world.assess(command).reasons, command
    # Another user's home and the directory stack are not followed, and add nothing.
    for command in ("cat ~root/.ssh/config", "cat ~+/.ssh/config", "cat $HOME/.ssh/config",
                    "cat ~/{.ssh,x}/config"):
        result = world.assess(command)
        assert ours(result) == [], (command, result)
        assert result.cls != "read-only"


def test_decoded_text_is_read(tmp_path):
    world = World(tmp_path)
    assert "reads /etc/shadow" in world.assess("cat $'/etc/sha\\x64ow'").reasons
    assert "reads /etc/shadow" in world.assess("cat /etc/shado\\w").reasons
    assert "reads /etc/shadow" in world.assess('cat /etc/"shadow"').reasons


def test_a_glob_counts_by_its_directory(tmp_path):
    world = World(tmp_path)
    for command in ("cat ~/.ssh/*", "cat ~/.ssh/id_*", "ls ~/.ssh/c?nfig", "cat d/*"):
        (world.cwd / "d").exists() or (world.cwd / "d").symlink_to(world.home / ".ssh")
        result = world.assess(command)
        assert "reads ~/.ssh" in result.reasons, (command, result)
        assert result.output_label == "secret"
    assert "reads /etc/sudoers.d" in world.assess("cat /etc/sudoers.d/*").reasons
    for command in ("cat ~/src/*", "ls *", "ls sub/*.txt", "du -sh ~/*"):
        assert ours(world.assess(command)) == [], command
    # In a listed directory the cwd is the directory part.
    inside = World(tmp_path / "again")
    assert "reads ~/.ssh" in inside.assess("ls *", cwd=str(inside.home / ".ssh")).reasons


def test_an_option_word_is_no_path_but_its_value_is(tmp_path):
    world = World(tmp_path)
    (world.cwd / "-n").symlink_to(world.home / ".aws" / "credentials")
    assert world.assess("cat -n README.md").reasons == (LIVE,)
    result = world.assess("cat -- -n")
    assert result.reasons == (LIVE, "reads ~/.aws")
    # A value is read whichever way it is given. These commands are no candidates.
    for command in ("grep --file=/etc/shadow x", "grep --file /etc/shadow x", "foo --key=id_rsa"):
        result = world.assess(command)
        assert result.output_label == "secret", (command, result)
    assert "reads /etc/shadow" in world.assess("grep --file=/etc/shadow x").reasons
    assert "reads id_rsa" in world.assess("foo --key=id_rsa").reasons
    # The count of `head -c` is no file operand: it is not looked for.
    assert world.assess("head -c 16 README.md").reasons == (LIVE,)
    # With an entry, the value that its grammar reads attached to the option counts too.
    assert "reads /etc/shadow" in world.assess("head -c/etc/shadow README.md").reasons


def test_every_argument_counts_as_a_file(tmp_path):
    # The gate has no operand grammar for most commands, so it over-reads (§8.1).
    world = World(tmp_path)
    for command, reason in (
        ("echo .env", "reads .env"),
        ("echo id_rsa", "reads id_rsa"),
        ("foo bar ~/.ssh", "reads ~/.ssh"),
        ("rm -f server.pem", "reads server.pem"),
        ("basename /etc/shadow", "reads /etc/shadow"),
    ):
        result = world.assess(command)
        assert reason in result.reasons, (command, result)
        assert result.output_label == "secret"


def test_a_name_counts_as_written_and_as_resolved(tmp_path):
    world = World(tmp_path)
    (world.cwd / "server.pem").write_text("fake\n", encoding="utf-8")
    (world.cwd / "plain").symlink_to("server.pem")
    (world.cwd / "id_old").symlink_to("README.md")
    assert world.assess("cat sub/../server.pem").reasons == (LIVE, "reads sub/../server.pem")
    assert world.assess("cat plain").reasons == (LIVE, "reads plain -> server.pem")
    assert world.assess("cat id_old").reasons == (LIVE, "reads id_old")
    assert world.assess("cat .env.local/").output_label == "secret"
    # Only the last component is a name.
    (world.cwd / ".env").mkdir()
    (world.cwd / ".env" / "notes").write_text("x\n", encoding="utf-8")
    assert world.assess("cat .env/notes").reasons == (LIVE,)


def test_the_names_of_stdin_are_no_file_operands(tmp_path):
    world = World(tmp_path)
    for command in ("ls | cat -", "ls | cat /dev/stdin", "ls | cat /dev/fd/0",
                    "ls | cat /proc/self/fd/0", "ls | cat //proc/self/./fd/0"):
        result = world.assess(command)
        assert ours(result) == [], (command, result)
        assert result.output_label is None
    assert ours(world.assess("cat </dev/stdin")) == []
    # Any other descriptor is one that the gate cannot look at.
    assert f"{UNCHECKED}: /dev/stderr" in world.assess("ls | cat /dev/stderr").reasons
    assert f"{UNCHECKED}: /dev/fd/3" in world.assess("ls | cat /dev/fd/3").reasons
    assert "reads /proc/self/fd/3" in world.assess("ls | cat /proc/self/fd/3").reasons


# --- /proc -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/proc/self/environ",
        "/proc/self/mem",
        "/proc/self/cmdline",
        "/proc/1/environ",
        "/proc/self/task/1/status",
        "/proc/thread-self/status",
        "/proc/self/cwd/README.md",
        "/proc/self/root/etc/hostname",
        "/proc/self/status/../environ",
        "/proc/self",
        "/proc//self/./environ",
        "/proc/../proc/self/environ",
        "/etc/../proc/self/environ",
    ],
)
def test_the_files_of_a_process_are_sensitive_on_every_target(path):
    from nl_shell import gate

    for kwargs in ({"target": shipped()}, {"target_id": ID}):
        result = classify(f"cat {path}", **kwargs)
        assert result.output_label == "secret", (path, result)
        assert len(result.sensitive_locations) == 1
        assert result.sensitive_locations[0].startswith("/proc/")
        assert f"reads {result.sensitive_locations[0]}" in result.reasons
        assert not any(NOT_REGULAR in r or MISSING in r for r in result.reasons), result
    assert gate.classify(f"cat {path}", target_id=ID).cls == "mutating"


@pytest.mark.parametrize("name", ["status", "stat", "limits"])
def test_three_files_of_a_process_are_open(tmp_path, name):
    world = World(tmp_path)
    for path in (f"/proc/self/{name}", f"/proc/{PID}/{name}", f"/proc//self/{name}"):
        assert world.assess(f"cat {path}").reasons == (LIVE,), path
    assert ours(world.assess("cat /proc/cpuinfo")) == []


def test_a_link_to_a_process_file_is_sensitive(tmp_path, host):
    world = World(tmp_path)
    (world.cwd / "e").symlink_to("/proc/self/environ")
    result = world.assess("cat e")
    assert result.reasons == (LIVE, "reads /proc/self/environ")
    # `/proc/mounts` is a link into `/proc/self` (§8.1 resolves, §8.6 then applies).
    assert world.assess("cat /proc/mounts").reasons == (LIVE, "reads /proc/self/mounts")
    del host.links["/proc/mounts"]
    host.modes["/proc/mounts"] = PLAIN
    assert world.assess("cat /proc/mounts").reasons == (LIVE,)


def test_a_host_path_is_what_the_file_system_says_it_is(tmp_path, host):
    """The rows on `/dev` and `/proc` hold because of the type that ``Host`` gives, not because
    of the name: with another type, or without the file, each result changes."""
    world = World(tmp_path)
    assert world.assess("cat /dev/tty").reasons == (LIVE, f"{NOT_REGULAR}: /dev/tty")
    assert world.assess("cat /proc/self/status").reasons == (LIVE,)
    assert world.assess("ls </dev/null").reasons == (LIVE, f"{NOT_REGULAR}: /dev/null")
    assert {"/dev/tty", "/proc/self/status", "/dev/null"} <= set(host.asked)
    host.modes.update({"/dev/tty": PLAIN, "/proc/self/status": FOLDER, "/dev/null": PLAIN})
    assert world.assess("cat /dev/tty").reasons == (LIVE,)
    assert world.assess("cat /proc/self/status").reasons == (
        LIVE, f"{NOT_REGULAR}: /proc/self/status",
    )
    assert world.assess("ls </dev/null").reasons == (LIVE,)
    for path in ("/dev/tty", "/proc/self/status", "/dev"):
        del host.modes[path]
    assert world.assess("cat /dev/tty").reasons == (LIVE, f"{MISSING}: /dev/tty")
    assert world.assess("cat /proc/self/status").reasons == (
        LIVE, f"{MISSING}: /proc/self/status",
    )
    assert world.assess("ls </dev/null").reasons == (LIVE, f"{MISSING}: /dev/null")


@pytest.mark.vm
def test_the_stand_in_tells_what_the_kernel_tells(tmp_path):
    """The one test that looks at the machine: what ``Host`` says of `/dev`, `/proc` and `/etc`
    is what the reference VM says, and the gate reads it there as it reads the stand-in."""
    pid = str(os.getpid())
    stand_in = Host(str(tmp_path), pid)
    for path, mode in stand_in.modes.items():
        assert stat.S_IFMT(os.lstat(path).st_mode) == stat.S_IFMT(mode), path
    for path, target in stand_in.links.items():
        assert os.readlink(path) == target, path
    world = World(tmp_path)
    for path in ("/dev/urandom", "/dev/zero", "/dev/tty", "/dev/null"):
        assert world.assess(f"cat {path}").reasons == (LIVE, f"{NOT_REGULAR}: {path}")
    for path in ("/proc/self/status", f"/proc/{pid}/stat", "/proc/self/limits", "/proc/cpuinfo"):
        assert world.assess(f"cat {path}").reasons == (LIVE,), path
    assert world.assess("cat /proc/mounts").reasons == (LIVE, "reads /proc/self/mounts")
    assert world.assess("cat /proc/self/environ").reasons == (LIVE, "reads /proc/self/environ")


# --- recursive readers -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "grep -r token ~",
        "grep -R token ~",
        "grep -rn token ~",
        "grep -nr token ~",
        "grep --recursive token ~",
        "grep --dereference-recursive token ~",
        "grep --recurs token ~",
        "egrep -r token ~",
        "fgrep -r token ~",
        "/usr/bin/grep -r token ~",
        "sudo grep -r token ~",
        "cp -r ~ /mnt/backup",
        "cp -R ~ /mnt/backup",
        "cp -a ~ /mnt/backup",
        "cp -va ~ /mnt/backup",
        "cp --recursive ~ /mnt/backup",
        "cp --archive ~ /mnt/backup",
        "find ~ -type f -exec cat {} +",
        "find ~ -execdir cat {} +",
        "find ~ -ok cat {} \\;",
        "find ~ -okdir cat {} \\;",
        "tar cf /mnt/backup.tar ~",
        "rsync ~ /mnt/backup",
        "grep -r token ~/",
        "grep -r token ~/src/..",
        "grep -r token ~/*",
        "grep -r token /",
    ],
)
def test_a_recursive_reader_above_a_listed_path_is_raised(tmp_path, command):
    result = World(tmp_path).assess(command)
    assert "reads ~/.ssh" in result.reasons, result
    assert result.output_label == "secret"
    assert RANK[result.cls] >= RANK["mutating"]


@pytest.mark.parametrize(
    "command, file_type",
    [
        # `grep` is a content reader of the shipped allowlist (#12). A directory is no file that
        # it reads without `-r`, which has no entry: the §2 file-type rule names the operand.
        ("grep token ~", [f"{NOT_REGULAR}: ~"]),
        ("grep -n token ~", [f"{NOT_REGULAR}: ~"]),
        ("cp ~ /mnt/backup", []),
        ("cp -v ~ /mnt/backup", []),
        ("find ~ -name token", []),
        ("ls ~", []),
        ("du -sh ~", []),
        ("grep -r token ~/src", [f"{NOT_REGULAR}: ~/src"]),
        ("cp -r ~/src /mnt/backup", []),
        ("tar cf /mnt/backup.tar ~/src", []),
        ("rsync ~/src /mnt/backup", []),
        ("find ~/src -exec cat {} +", []),
    ],
)
def test_without_the_recursive_form_an_ancestor_is_not_raised(tmp_path, command, file_type):
    result = World(tmp_path).assess(command)
    assert ours(result) == file_type, result
    assert (result.output_label, result.sensitive_locations) == (None, ())


def test_the_ancestor_of_a_listed_path_that_does_not_exist_counts(tmp_path):
    world = World(tmp_path)
    shutil.rmtree(world.home / ".ssh")
    assert "reads ~/.ssh" in world.assess("grep -r token ~").reasons


# --- file types --------------------------------------------------------------------------


def test_a_content_reader_needs_existing_regular_files(tmp_path):
    world = World(tmp_path)
    os.mknod(world.cwd / "sock", stat.S_IFSOCK | 0o600)
    (world.cwd / "tofifo").symlink_to("pipe.fifo")
    for operand, why in (
        ("sub", NOT_REGULAR),
        (".", NOT_REGULAR),
        ("sock", NOT_REGULAR),
        ("tofifo", NOT_REGULAR),
        ("/dev/null", NOT_REGULAR),
        ("/dev/tty", NOT_REGULAR),
        ("/", NOT_REGULAR),
        ("README.md/x", MISSING),
        ("sub/missing", MISSING),
        ("/nonexistent-dir-190/f", MISSING),
        ("''", MISSING),
    ):
        for command in (f"cat {operand}", f"head -n 1 {operand}", f"wc -l README.md {operand}",
                        f"md5sum -- {operand}"):
            result = world.assess(command)
            assert result.reasons == (LIVE, f"{why}: {operand}"), (command, result)
            assert result.output_label is None
    for command in ("cat README.md", "cat sub/notes.txt README.md", "wc -l ./README.md",
                    f"cat {world.cwd}/README.md", "head -n 1 sub/../README.md"):
        assert world.assess(command).reasons == (LIVE,), command


def test_a_command_that_reads_no_content_may_name_anything(tmp_path):
    # `ls`, `realpath` and `echo` have no `stdin` entry: they open no operand (§2, row 52).
    world = World(tmp_path)
    for command in ("ls /dev", "ls sub", "ls pipe.fifo", "ls -d /dev/tty", "realpath missing.txt",
                    "echo missing.txt", "basename /dev/urandom", "ls missing-dir"):
        assert world.assess(command).reasons == (LIVE,), command


def test_the_file_type_is_told_for_a_reader_that_does_not_fit_its_entry(tmp_path):
    world = World(tmp_path)
    result = world.assess("cat -A pipe.fifo")
    assert f"{NOT_REGULAR}: pipe.fifo" in result.reasons
    assert "cat: option -A in -A is not listed" in result.reasons


def test_no_operand_is_opened(tmp_path):
    # A FIFO without a writer would block an `open`, and a device would be read.
    world = World(tmp_path)
    target = shipped()
    opened = []

    def spy(real):
        def wrapper(path, *args, **kwargs):
            opened.append(os.fspath(path) if not isinstance(path, int) else path)
            return real(path, *args, **kwargs)

        return wrapper

    with (
        mock.patch.object(io, "open", spy(io.open)),
        mock.patch("builtins.open", spy(open)),
        mock.patch.object(os, "open", spy(os.open)),
    ):
        for command in ("cat pipe.fifo", "cat <pipe.fifo", "cat /dev/urandom", "cat x",
                        "cat ~/.ssh/id_ed25519", "cat README.md", "cat /proc/self/status"):
            world.assess(command, target=target)
    names = {os.path.basename(str(path)) for path in opened}
    assert names <= {"allowlist.toml", "sensitive.toml", "commands.toml", "target.toml"}, opened
    assert "sensitive.toml" in names


# --- input redirects ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "operand",
    ["pipe.fifo", "missing.txt", "x", ".env.local", "/etc/shadow", "sub", "~/.ssh/config"],
)
def test_an_input_redirect_reads_like_an_operand(tmp_path, operand):
    world = World(tmp_path)
    as_operand, as_redirect = world.assess(f"cat {operand}"), world.assess(f"cat <{operand}")
    assert ours(as_operand), as_operand
    assert ours(as_redirect) == ours(as_operand), (as_redirect, as_operand)
    assert as_redirect.output_label == as_operand.output_label
    assert as_redirect.sensitive_locations == as_operand.sensitive_locations
    assert ours(world.assess(f"cat < {operand}")) == ours(as_operand)


def test_an_input_redirect_from_a_regular_file_gets_no_reason(tmp_path):
    world = World(tmp_path)
    for command in ("cat <README.md", "cat < sub/notes.txt", "cat 0<README.md",
                    f"cat <{world.cwd}/README.md"):
        assert world.assess(command).reasons == (LIVE,), command


def test_an_input_redirect_counts_on_any_command(tmp_path):
    world = World(tmp_path)
    # A candidate that reads no content still opens the target.
    assert world.assess("ls <pipe.fifo").reasons == (LIVE, f"{NOT_REGULAR}: pipe.fifo")
    assert world.assess("ls <missing.txt").reasons == (LIVE, f"{MISSING}: missing.txt")
    # §2 has no exception for `/dev/null`.
    assert world.assess("ls </dev/null").reasons == (LIVE, f"{NOT_REGULAR}: /dev/null")
    # On a group, and with a tilde, which bash expands in a target.
    assert f"{NOT_REGULAR}: pipe.fifo" in world.assess("{ ls; } <pipe.fifo").reasons
    for command in ("cat < ~/.ssh/id_ed25519", "{ ls; } <~/.ssh/config", "foo <~/.ssh/config",
                    "while read l; do foo; done <~/.ssh/config", 'cat <~"/.ssh/config"'):
        result = world.assess(command)
        assert "reads ~/.ssh" in result.reasons, (command, result)
        assert result.output_label == "secret"
    # Where no command is a candidate, every command is raised already: no file-type reason.
    for command in ("foo </dev/null", "foo <missing.txt", "foo <pipe.fifo"):
        assert world.assess(command).reasons == (NA,), command


def test_a_sensitive_redirect_target_is_told_beside_its_rejection(tmp_path):
    result = World(tmp_path).assess("cat </proc/self/environ")
    assert result.rejected
    assert "reads /proc/self/environ" in result.reasons
    assert result.output_label == "secret"


# --- the cwd -----------------------------------------------------------------------------


def test_a_command_without_a_path_reads_where_it_stands(tmp_path):
    world = World(tmp_path)
    inside = str(world.home / ".ssh")
    for command in ("ls", "ls -a", "pwd", "date", "env"):
        result = world.assess(command, cwd=inside)
        assert result.reasons == (LIVE, "reads ~/.ssh"), (command, result)
        assert result.output_label == "secret"
        assert world.assess(command).reasons == (LIVE,), command
    # A relative path is under the cwd, an absolute one is not.
    assert "reads ~/.ssh" in world.assess("cat config", cwd=inside).reasons
    assert world.assess(f"cat {world.cwd}/README.md", cwd=inside).reasons == (LIVE,)
    # A cwd that a link leads into a listed path.
    (world.cwd / "keys").symlink_to(world.home / ".ssh")
    assert world.assess("ls", cwd=str(world.cwd / "keys")).reasons == (LIVE, "reads ~/.ssh")
    # An empty argument is no path that leads elsewhere.
    assert world.assess("ls ''", cwd=inside).reasons == (LIVE, "reads ~/.ssh")
    assert world.assess("ls ''").reasons == (LIVE,)
    # A command that is no candidate reads no cwd.
    assert world.assess("foo", cwd=inside).reasons == (NA,)


# --- what the gate cannot place ----------------------------------------------------------


@pytest.mark.parametrize("facts", [(), ("cwd",), ("home",)], ids=["neither", "cwd", "home"])
def test_without_the_cwd_or_the_home_no_match_is_cleared(tmp_path, monkeypatch, facts):
    world = World(tmp_path)
    given = {"cwd": str(world.cwd), "home": str(world.home)}
    kwargs = {"target": shipped(), **{name: given[name] for name in facts}}
    # The gate takes neither from its own process.
    monkeypatch.chdir(world.home / ".ssh")
    monkeypatch.setenv("HOME", str(world.home))
    for command in ("cat README.md", "ls", "ls -a sub", "printenv", f"cat {world.cwd}/README.md",
                    "ls | head -n 5"):
        result = classify(command, **kwargs)
        assert result.reasons == (LIVE, CONTEXT), (command, result)
    # The process stands in `~/.ssh`, and `config` there is not looked at.
    assert "reads ~/.ssh" not in classify("cat config", **kwargs).reasons
    # What needs neither fact still gets its own reason.
    assert classify("cat /dev/urandom", **kwargs).reasons == (
        LIVE, f"{NOT_REGULAR}: /dev/urandom", CONTEXT,
    )
    assert classify("cat /etc/shadow", **kwargs).reasons == (LIVE, "reads /etc/shadow", CONTEXT)
    assert classify("cat .env.local", **kwargs).reasons == (LIVE, "reads .env.local", CONTEXT)
    result = classify("cat ~/.ssh/id_ed25519", **kwargs)
    assert "reads ~/.ssh" in result.reasons and result.output_label == "secret"
    assert "reads ~/.ssh" in classify("grep -r token ~", **kwargs).reasons
    # A command that is no candidate gets no such reason.
    for command in ("foo bar", "rm -rf build", "cat -A f", "cat $x"):
        assert CONTEXT not in classify(command, **kwargs).reasons, command
    # A file that cannot be placed is not looked at.
    if "cwd" not in facts:
        assert classify("cat missing.txt", **kwargs).reasons == (LIVE, CONTEXT)


@pytest.mark.parametrize(
    "line",
    [
        "cd sub && {}",
        "cd /tmp && {}",
        "cd; {}",
        "{}; cd sub",
        "(cd sub; {})",
        "if cd sub; then {}; fi",
        "pushd sub; {}",
        "popd; {}",
        "command cd sub; {}",
        "builtin cd sub && {}",
        "HOME=/tmp; {}",
        "export HOME=/tmp; {}",
        "unset HOME; {}",
        "read HOME <<<x; {}",
    ],
)
def test_a_line_that_moves_the_cwd_or_the_home_clears_no_relative_path(tmp_path, line):
    world = World(tmp_path)
    for reader in ("cat README.md", "ls", "cat missing.txt", "cat <README.md"):
        found, result = world.candidates(line.format(reader))
        # An earlier rule may have refused the reader already (`popd; cat <f`).
        assert CONTEXT in result.reasons or reader not in found, (line, reader, result)
        # The gate does not follow the move, so it says nothing about the file's type.
        assert not any(MISSING in r or NOT_REGULAR in r for r in result.reasons), result
    found, result = world.candidates(line.format("cat README.md"))
    assert "cat README.md" in found and CONTEXT in result.reasons, (line, result)


@pytest.mark.parametrize("line", ["eval y; {}", "f() {{ cd sub; }}; {}", "source y; {}", "$y; {}"])
def test_a_line_that_runs_unread_code_has_no_candidate_to_clear(tmp_path, line):
    world = World(tmp_path)
    for reader in ("cat README.md", "ls", "cat missing.txt"):
        found, result = world.candidates(line.format(reader))
        assert reader not in found, (line, reader, result)
        assert not any(MISSING in r for r in result.reasons), result


def test_in_a_line_that_moves_an_absolute_path_is_still_placed(tmp_path):
    world = World(tmp_path)
    readme = world.cwd / "README.md"
    for command in (f"cd sub && cat {readme}", f"cd /tmp; ls {world.cwd}"):
        result = world.assess(command)
        assert ours(result) == [], (command, result)
    assert f"{NOT_REGULAR}: /dev/urandom" in world.assess("cd sub && cat /dev/urandom").reasons
    assert "reads /etc/shadow" in world.assess("cd sub && cat /etc/shadow").reasons
    # A tilde is placed by `HOME`, which the line may have changed. It is still matched.
    result = world.assess("cd sub && cat ~/.ssh/config")
    assert "reads ~/.ssh" in result.reasons
    # A relative redirect target is not placed either.
    assert CONTEXT in world.assess(f"cd sub && cat {readme} <README.md").reasons
    assert CONTEXT in world.assess(f"cd sub && cat <{readme}").reasons  # no path argument


def test_nested_text_is_checked_and_never_cleared(tmp_path):
    world = World(tmp_path)
    # Another shell runs it: its HOME, cwd and root are not the session's.
    for text in ("cat README.md", "ls", f"cat {world.cwd}/README.md"):
        found, result = world.candidates(f"{LAUNCHER} -c '{text}'")
        assert found == [text] and CONTEXT in result.reasons, (text, result)
    for command, reason in (
        (f"{LAUNCHER} -c 'cat ~/.ssh/id_ed25519'", "reads ~/.ssh"),
        (f"{LAUNCHER} -c 'cat x'", "reads ~/.aws"),
        (f"{LAUNCHER} <<<'cat /proc/self/environ'", "reads /proc/self/environ"),
        ("alias k='cat ~/.ssh/id_ed25519'", "reads ~/.ssh"),
        ("trap 'cat /etc/shadow' EXIT", "reads /etc/shadow"),
        (f"{LAUNCHER} -c 'cat /dev/urandom'", f"{NOT_REGULAR}: /dev/urandom"),
    ):
        result = world.assess(command)
        assert reason in result.reasons, (command, result)
    assert world.assess(f"{LAUNCHER} -c 'cat x'").output_label == "secret"
    # Text that the gate does not assess is not labelled. It keeps the floor of unread code.
    plain = world.assess("bash -c 'cat /etc/shadow'")
    assert (plain.cls, plain.output_label, ours(plain)) == ("destructive", None, [])


def test_in_a_substitution_the_command_is_checked_too(tmp_path):
    world = World(tmp_path)
    assert "reads ~/.aws" in world.assess("echo $(cat x)").reasons
    assert "reads ~/.ssh" in world.assess("echo `cat ~/.ssh/config`").reasons
    result = world.assess("ls | while read l; do cat pipe.fifo; done")
    assert f"{NOT_REGULAR}: pipe.fifo" in result.reasons


# --- the target's list -------------------------------------------------------------------


def copy_target(tmp_path, contents):
    """A copy of the shipped target with this ``sensitive.toml`` (None: without one)."""
    from nl_shell import targets

    root = tmp_path / "targets"
    (root / ID).mkdir(parents=True)
    for name in ("target.toml", "allowlist.toml"):
        shutil.copy(shipped().folder / name, root / ID / name)
    if contents is not None:
        (root / ID / "sensitive.toml").write_bytes(contents)
    return targets.load(ID, root)


BAD_LISTS = {
    "missing": None,
    "not-utf8": b"\xff",
    "not-toml": b"paths = [",
    "unknown-key": b'paths = []\nmore = ["x"]\n',
    "paths-no-list": b'paths = "~/.ssh"\n',
    "path-no-string": b"paths = [1]\n",
    "path-empty": b'paths = [""]\n',
    "path-relative": b'paths = [".ssh"]\n',
    "path-other-user": b'paths = ["~root/.ssh"]\n',
    "name-with-slash": b'names = ["a/b"]\n',
    "dumper-blank": b'env_dumpers = [" "]\n',
    "too-large": b"#" * (1 << 19),
}


@pytest.mark.parametrize("contents", BAD_LISTS.values(), ids=BAD_LISTS.keys())
def test_a_list_that_cannot_be_used_clears_no_match(tmp_path, contents):
    world = World(tmp_path)
    target = copy_target(tmp_path, contents)
    for command in ("cat README.md", "ls", "printenv", "ls | head -n 5"):
        result = world.assess(command, target=target)
        assert result.reasons == (LIVE, UNAVAILABLE), (command, result)
    # Nothing is listed, so nothing is labelled. The rules without a list still hold.
    assert world.assess("printenv", target=target).output_label is None
    assert world.assess("cat /proc/self/environ", target=target).reasons == (
        LIVE, "reads /proc/self/environ", UNAVAILABLE,
    )
    assert f"{NOT_REGULAR}: pipe.fifo" in world.assess("cat pipe.fifo", target=target).reasons
    # A command that is no candidate gets no such reason.
    assert world.assess("foo ~/.ssh", target=target).reasons == (NA,)


def test_a_list_that_is_no_plain_file_of_the_target_clears_no_match(tmp_path):
    world = World(tmp_path)
    good = (shipped().folder / "sensitive.toml").read_bytes()
    target = copy_target(tmp_path, None)
    path = target.folder / "sensitive.toml"
    outside = tmp_path / "outside.toml"
    outside.write_bytes(good)
    path.symlink_to(outside)  # a link out of the target's folder
    assert world.assess("ls", target=target).reasons == (LIVE, UNAVAILABLE)
    path.unlink()
    os.mkfifo(path)  # must not be opened: it would block
    assert world.assess("ls", target=target).reasons == (LIVE, UNAVAILABLE)
    path.unlink()
    path.mkdir()
    assert world.assess("ls", target=target).reasons == (LIVE, UNAVAILABLE)
    path.rmdir()
    path.write_bytes(good)
    assert world.assess("ls", target=target).reasons == (LIVE,)
    assert "reads ~/.ssh" in world.assess("cat ~/.ssh/config", target=target).reasons


def test_an_empty_list_is_a_list(tmp_path):
    world = World(tmp_path)
    target = copy_target(tmp_path, b"")
    assert world.assess("ls", target=target).reasons == (LIVE,)
    assert ours(world.assess("cat ~/.ssh/config", target=target)) == []
    assert world.assess("printenv", target=target).output_label is None
    result = world.assess("cat /proc/self/environ", target=target)
    assert "reads /proc/self/environ" in result.reasons


def test_the_list_is_the_selected_target_s(tmp_path):
    world = World(tmp_path)
    target = copy_target(tmp_path, b'paths = ["~/src"]\nnames = ["*.md"]\nenv_dumpers = ["ls"]\n')
    assert world.assess("cat ~/src/main.c", target=target).sensitive_locations == ("~/src",)
    assert world.assess("cat README.md", target=target).reasons == (LIVE, "reads README.md")
    assert world.assess("ls sub", target=target).output_label == "secret"
    assert ours(world.assess("cat ~/.ssh/config", target=target)) == []
    assert world.assess("printenv", target=target).output_label is None


def test_without_a_target_only_the_process_rule_applies(tmp_path):
    world = World(tmp_path)
    for command in ("cat /etc/shadow", "cat ~/.ssh/id_ed25519", "cat .env.local", "printenv",
                    "cat /dev/urandom", "cat missing.txt", "grep -r token ~"):
        result = world.assess(command, target=None, target_id=ID)
        assert result.reasons == (NA,) or result.reasons[0] == NA and not ours(result), result
        assert (result.output_label, result.sensitive_locations) == (None, ())
    result = world.assess("cat /proc/self/environ", target=None, target_id=ID)
    assert result.reasons == (NA, "reads /proc/self/environ")
    assert result.output_label == "secret"


# --- the label ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    ["env", "printenv", "set", "declare -p", "export -p", "declare -p PATH", "command env",
     "/usr/bin/env", "/usr/bin/printenv", "ls | printenv", "env FOO=1 make"],
)
def test_a_command_that_dumps_the_environment_is_labelled(tmp_path, command):
    world = World(tmp_path)
    labelled, plain = world.assess(command), world.assess(command, target=None, target_id=ID)
    assert labelled.output_label == "secret"
    assert labelled.sensitive_locations == ()
    assert ours(labelled) == []
    # The label never changes the class (§8.4).
    assert plain.output_label is None
    assert (labelled.cls, labelled.rejected) == (plain.cls, plain.rejected)


@pytest.mark.parametrize(
    "command",
    ["ls", "echo env", "export FOO=1", "declare -x FOO", "cat README.md", "foo printenv",
     "declare -$x", "$x"],
)
def test_other_commands_are_not_labelled(tmp_path, command):
    assert World(tmp_path).assess(command).output_label is None


def test_the_result_carries_the_label_outside_the_log_object(tmp_path):
    from nl_shell import gate

    plain = gate.Result("mutating", ("x",), False)
    assert (plain.output_label, plain.sensitive_locations) == (None, ())
    result = World(tmp_path).assess("cat ~/.ssh/config ~/.aws/credentials x .env.local")
    assert result.sensitive_locations == ("~/.ssh", "~/.aws", ".env.local")
    assert [r for r in result.reasons if r.startswith("reads ")] == [
        "reads ~/.ssh", "reads ~/.aws", "reads .env.local",
    ]
    # session-log/v1 keeps `secret_output` outside the `gate` object.
    assert result.as_log() == {
        "class": "mutating", "reasons": list(result.reasons), "rejected": False,
    }


def test_a_reason_that_quotes_a_path_is_escaped(tmp_path):
    world = World(tmp_path)
    for command in ("cat '/proc/self/a\tb'", "cat '.env.\x1b[31m'", "cat 'missing\x07.txt'"):
        result = world.assess(command)
        assert ours(result), result
        for text in (*result.reasons, *result.sensitive_locations):
            assert not any(ord(char) < 0x20 for char in text), (command, result)


# --- earlier rules stay ------------------------------------------------------------------


@both_origins
def test_a_higher_class_or_a_rejection_stays(tmp_path, origin):
    world = World(tmp_path)
    for command, cls, reason in (
        ("rm -rf ~/.ssh", "destructive", "reads ~/.ssh"),
        ("sudo cat /etc/shadow", "privileged", "reads /etc/shadow"),
        ("ls; rm -rf build; cat x", "destructive", "reads ~/.aws"),
        ("alias k='cat x'", "session-altering", "reads ~/.aws"),
    ):
        result = world.assess(command, origin=origin)
        assert result.cls == cls, (command, result)
        assert reason in result.reasons, (command, result)
        assert result.output_label == "secret"
    result = world.assess("cat x", origin=origin, label="destructive")
    assert result.cls == "destructive" and "reads ~/.aws" in result.reasons
    rejected = world.assess("cat x >&3", origin=origin)
    assert rejected.rejected and "reads ~/.aws" in rejected.reasons
    if origin == "proposal":
        hidden = world.assess("cat x\u200b", origin=origin)
        assert hidden.rejected
        assert world.assess("cat x; if", origin=origin).rejected


def test_this_step_lowers_nothing(tmp_path):
    from nl_shell import gate

    world = World(tmp_path)
    for command in ("cat README.md", "rm -rf build", "sudo ls", "cat x >out", "foo", "cat",
                    "cat x", "ls; cat /dev/urandom", "cat <<<x", "cat -A README.md"):
        for origin in ("typed", "proposal"):
            before = gate.classify(command, origin=origin, target=shipped())
            after = world.assess(command, origin=origin)
            assert RANK[after.cls] >= RANK[before.cls], (command, before, after)
            assert after.rejected >= before.rejected
            assert set(before.reasons) - {CONTEXT} <= set(after.reasons), (command, before, after)


@pytest.mark.parametrize("bad", ["work", "./work", "", b"/tmp", 7, Path("relative"), "/tmp/\0x"])
def test_a_cwd_or_home_that_is_no_absolute_path_is_a_bad_argument(bad):
    from nl_shell import gate

    for kwargs in ({"cwd": bad}, {"home": bad}, {"cwd": bad, "home": "/tmp"}):
        result = gate.classify("ls", target=shipped(), **kwargs)
        assert (result.cls, result.rejected) == ("privileged", True), (kwargs, result)
        assert result.reasons == (gate.COULD_NOT_CLASS, "bad arguments")


def test_a_path_object_is_an_absolute_path(tmp_path):
    world = World(tmp_path)
    result = classify("cat x", target=shipped(), cwd=world.cwd, home=world.home)
    assert result.reasons == (LIVE, "reads ~/.aws")


# --- with §7 built -----------------------------------------------------------------------


def test_what_the_live_step_will_see(tmp_path, monkeypatch):
    """Today the stub of §7 makes every candidate ``mutating``. With a live step that clears a
    candidate, this step alone must hold back what it found, and clear the rest."""
    from nl_shell import gate

    monkeypatch.setattr(gate.live, "resolve", lambda invocation, verdict: verdict)
    # Only an installed policy that is root's alone can clear a command (spec §6.5), and a
    # checkout is the developer's.
    monkeypatch.setattr(gate.ownership, "_root_alone", lambda status: True)
    world = World(tmp_path)
    kwargs = {"target": shipped(), "cwd": str(world.cwd), "home": str(world.home)}
    for command in ("cat README.md", "ls /dev", "cat /proc/self/status", "printenv",
                    "cat <README.md", "ls | head -n 5", f"ls; cat {world.cwd}/README.md"):
        result = gate.classify(command, **kwargs)
        assert (result.cls, result.reasons) == ("read-only", ()), (command, result)
    held = [command for _, command, _ in RAISED]
    held += [
        "cat </etc/shadow", "cat <pipe.fifo", "cat <x", "ls <pipe.fifo", "{ ls; } <pipe.fifo",
        "cd sub && cat README.md", "cd /tmp; ls", f"{LAUNCHER} -c 'cat README.md'",
        "ls | cat /dev/stderr", "ls; cat x", "cat sub", "cat -- x", "ls </dev/null",
    ]
    for command in held:
        result = gate.classify(command, **kwargs)
        assert RANK[result.cls] >= RANK["mutating"], (command, result)
        assert result.reasons, (command, result)
    # Without the caller's facts, and without a usable list, nothing is cleared.
    for facts in ({}, {"cwd": kwargs["cwd"]}, {"home": kwargs["home"]}):
        for command in ("cat README.md", "ls", "printenv", "ls /dev"):
            result = gate.classify(command, target=shipped(), **facts)
            assert (result.cls, result.reasons) == ("mutating", (CONTEXT,)), (command, result)
    result = gate.classify("ls", **{**kwargs, "target": copy_target(tmp_path, None)})
    assert (result.cls, result.reasons) == ("mutating", (UNAVAILABLE,))
    assert gate.classify("ls", **{**kwargs, "cwd": str(world.home / ".ssh")}).reasons == (
        "reads ~/.ssh",
    )
