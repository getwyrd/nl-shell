#!/usr/bin/env python3
"""Build, restore and check the disposable Ubuntu 26.04 reference VM (#22).

Standard library only. A host tool for contributors with libvirt; nl-shell never imports
or runs it. The operator's guide is docs/reference-vm.md.

    python3 scripts/reference_vm.py build NAME --pool POOL --media-volume VOLUME [--dry-run]
    python3 scripts/reference_vm.py restore NAME [--snapshot clean]
    python3 scripts/reference_vm.py verify NAME [--snapshot clean]
    python3 scripts/reference_vm.py ssh NAME -- COMMAND...

build    checks the installer volume against the SHA-256 pinned in the package-set file
         (targets/ubuntu-26.04/reference-vm.toml), installs Ubuntu unattended, installs the
         package set and the Python requirements of pyproject.toml, turns automatic updates
         off, shuts the guest down, takes the snapshot, and records the known state.
         `--dry-run` prints every command and the installer's answers and runs nothing.
restore  reverts the guest to its snapshot.
verify   starts the guest if needed and compares its state with the recorded one.
ssh      starts the guest if needed and runs a command in it as the management login.

What the script keeps to:

- It reaches libvirt only through `virsh` and `virt-install`, always with an explicit
  connection URI. Media, disks and every file QEMU opens are pool volumes; the script
  never opens a path inside a pool and never runs `sudo` on the host.
- It refuses the name `nl-shell-26.04` (the hand-made bootstrap guest) before it calls
  anything. `build` refuses a name that already has a domain, a volume or a state
  directory. The other subcommands act only on a domain whose libvirt metadata carries the
  build id that `build` stored in the state directory.
- It never deletes or overwrites a domain or a volume. docs/reference-vm.md says how to
  remove a disposable guest by hand.
- The guest's key pair and known-hosts file live in
  $XDG_STATE_HOME/nl-shell/reference-vm/NAME/ (mode 0700), never in ~/.ssh and never in the
  repository. The guest has no password. Its address is asked from libvirt on every run.
- "Known state" is two SHA-256 values computed as root in the guest by one program
  (KNOWN_STATE_PROGRAM), at recording and at verifying: the sorted `dpkg-query -W` list,
  and a listing of /etc (type, mode, owner, group, content hash or link target; no times).

Exit status: 0 = done; 1 = failed or could not check; 2 = usage; 3 = `verify` found a
difference; 4 = refused (protected name, or not a guest this script built). `ssh` returns
the remote command's status when the command ran.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PACKAGE_SET = REPO_ROOT / "targets" / "ubuntu-26.04" / "reference-vm.toml"
DEFAULT_PYPROJECT = REPO_ROOT / "pyproject.toml"
DEFAULT_CONNECT = "qemu:///system"
DEFAULT_SNAPSHOT = "clean"

# The hand-made bootstrap guest. No subcommand may touch it.
PROTECTED_NAMES = frozenset({"nl-shell-26.04"})

LOGIN = "nlvm"            # the management login in the guest: key only, no password
VENV = "nl-shell-venv"    # relative to the login's home directory
KEY_FILE = "id_ed25519"
MARKER_URI = "https://github.com/getwyrd/nl-shell/reference-vm"
MARKER_KEY = "nlshell"
MARKER_TAG = "reference-vm"

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_MISMATCH, EXIT_REFUSED = 0, 1, 2, 3, 4

POLL_SECONDS = 5
VIRSH_TIMEOUT = 120              # one ordinary virsh call
TRANSFER_TIMEOUT = 1800          # reading the media volume, or one upload
CONNECT_TIMEOUT = 10             # ssh's own connection timeout
MEDIA_CAP = 16 * 1024**3         # most bytes read from a media volume without a pinned size
GUEST_OUTPUT_CAP = 64 * 1024**2  # most bytes read from the known-state program, both streams
CAPTURE_CAP = 16 * 1024**2       # most bytes kept of any other program's output, both streams
DIFF_LINES = 20                  # most differing entries printed per part
MIN_INSTALLED_BYTES = 512 * 1024**2

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")
UUID_FORM_RE = re.compile(r"[0-9A-Fa-f]{32}\Z")  # a UUID's digits, its hyphens taken out
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]+\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
IMAGE_PATH_RE = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\Z")
GUEST_PATH_RE = re.compile(r"(/[A-Za-z0-9._+-]+)+\Z")  # also safe in a virt-install option
PLAIN_PATH_RE = re.compile(r"[A-Za-z0-9_./+@:,=-]+\Z")
PUBLIC_KEY_RE = re.compile(r"ssh-ed25519 [A-Za-z0-9+/=]+( [\x21-\x7e]+)?\Z")
# The marker element as libvirt hands it back: with or without a namespace prefix or
# declaration, and with the build id this script wrote.
MARKER_RE = re.compile(r'\s*<(?:[A-Za-z_][\w.-]*:)?' + re.escape(MARKER_TAG)
                       + r'(?:\s[^<>]*)?\sbuild="([0-9a-f]{32})"[^<>]*>')

# Runs in the guest as root, for recording and for verifying alike. It prints one JSON
# object: for `packages` and `etc` the SHA-256 and the lines it was computed over (the
# lines let `verify` say which entries differ; the hash is what is compared).
KNOWN_STATE_PROGRAM = r'''
import hashlib, json, os, stat, subprocess, sys

def esc(raw):
    # Printable ASCII stays; every other byte, the space and "%" become %XX.
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b != 0x25 else "%%%02X" % b for b in raw)

def packages():
    out = subprocess.run(["dpkg-query", "-W"], check=True, stdout=subprocess.PIPE,
                         env=dict(os.environ, LC_ALL="C")).stdout
    lines = sorted(out.splitlines())  # bytes: the C locale's order
    digest = hashlib.sha256(b"".join(line + b"\n" for line in lines)).hexdigest()
    return {"sha256": digest, "lines": [line.decode("ascii", "backslashreplace") for line in lines]}

def content(path):
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()

def tree(root):
    paths, todo = [], [root]
    while todo:
        path = todo.pop()
        paths.append(path)
        if stat.S_ISDIR(os.lstat(path).st_mode):  # lstat: a symlink is never followed
            todo.extend(path + b"/" + name for name in os.listdir(path))
    lines = []
    for path in sorted(paths):  # bytewise order of the whole path
        st = os.lstat(path)
        mode = st.st_mode
        if stat.S_ISREG(mode):
            kind, detail = "f", content(path)
        elif stat.S_ISLNK(mode):
            kind, detail = "l", esc(os.readlink(path)) or "-"
        elif stat.S_ISDIR(mode):
            kind, detail = "d", "-"
        elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            kind = "c" if stat.S_ISCHR(mode) else "b"
            detail = "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        elif stat.S_ISFIFO(mode):
            kind, detail = "p", "-"
        elif stat.S_ISSOCK(mode):
            kind, detail = "s", "-"
        else:
            raise SystemExit("unknown file type: %r" % path)
        lines.append("%s %04o %d %d %s %s" % (kind, stat.S_IMODE(mode), st.st_uid, st.st_gid,
                                              detail, esc(path)))
    digest = hashlib.sha256("".join(line + "\n" for line in lines).encode("ascii")).hexdigest()
    return {"sha256": digest, "lines": lines}

if sys.argv[1:2] != ["known-state"]:
    raise SystemExit("usage: known-state [ROOT]")
try:  # measure after the boot has finished, when that can be known
    subprocess.run(["systemctl", "is-system-running", "--wait"], timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
except (OSError, subprocess.TimeoutExpired):
    pass
root = os.fsencode(sys.argv[2]) if len(sys.argv) > 2 else b"/etc"
json.dump({"packages": packages(), "etc": tree(root)}, sys.stdout)
'''

# Runs in the guest as root before anything is installed, so that no background apt job
# holds the package lock, and so that nothing changes the packages or /etc after a restore.
UPDATES_OFF_SCRIPT = """\
units="apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service"
units="$units unattended-upgrades.service"
systemctl mask $units
systemctl stop $units 2>/dev/null || true
cat > /etc/apt/apt.conf.d/99nl-shell-reference-vm <<'EOF'
APT::Periodic::Enable "0";
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF
# A snap refresh rewrites mount units under /etc/systemd/system.
if command -v snap >/dev/null 2>&1; then snap refresh --hold; fi
"""


class Failed(Exception):
    """The step could not be done or checked (exit 1)."""


class TimedOut(Failed):
    """A bounded wait ran out."""


class TooLarge(Failed):
    """A program sent more bytes than it may."""


class Refused(Exception):
    """The script will not act on this guest (exit 4)."""


# -- inputs ------------------------------------------------------------------------------


@dataclass(frozen=True)
class PackageSet:
    media_sha256: str
    media_size: int | None
    kernel: str
    initrd: str
    osinfo: str
    machine: str
    vcpus: int
    memory_mib: int
    disk_gib: int
    packages: tuple[str, ...]
    required_files: tuple[str, ...]


def _need(condition: bool, path: Path, message: str) -> None:
    if not condition:
        raise Failed(f"{path}: {message}")


def load_package_set(path: Path) -> PackageSet:
    """Read and check the package-set file. Every value that ends up in a command line is
    matched against a plain pattern here, so nothing in the file can add an option or a
    shell word."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise Failed(f"cannot read the package-set file {path}: {exc}") from None
    _need(data.get("schema_version") == 1, path, "schema_version must be 1")
    media, guest = data.get("media"), data.get("guest")
    packages, snapshot = data.get("packages"), data.get("snapshot", {})
    for table, label in ((media, "media"), (guest, "guest"), (packages, "packages"),
                         (snapshot, "snapshot")):
        _need(isinstance(table, dict), path, f"[{label}] must be a table")

    def text(table: dict, key: str, pattern: re.Pattern, label: str) -> str:
        value = table.get(key)
        _need(isinstance(value, str) and pattern.match(value) is not None, path,
              f"[{label}] {key} is missing or not of the expected form")
        return value

    def number(table: dict, key: str, label: str) -> int:
        value = table.get(key)
        _need(type(value) is int and value > 0, path, f"[{label}] {key} must be a positive integer")
        return value

    def names(table: dict, key: str, pattern: re.Pattern, label: str) -> tuple[str, ...]:
        value = table.get(key)
        _need(isinstance(value, list) and all(isinstance(item, str) and pattern.match(item)
                                              for item in value), path,
              f"[{label}] {key} must be a list of plain names")
        _need(len(set(value)) == len(value), path, f"[{label}] {key} lists a name twice")
        return tuple(value)

    kernel = text(media, "kernel", IMAGE_PATH_RE, "media")
    initrd = text(media, "initrd", IMAGE_PATH_RE, "media")
    _need(".." not in (kernel + "/" + initrd).split("/"), path, "[media] paths must not hold '..'")
    ubuntu = names(packages, "ubuntu", PACKAGE_RE, "packages")
    _need(bool(ubuntu), path, "[packages] ubuntu must not be empty")
    return PackageSet(
        media_sha256=text(media, "sha256", SHA256_RE, "media"),
        media_size=number(media, "size", "media") if "size" in media else None,
        kernel=kernel,
        initrd=initrd,
        osinfo=text(guest, "osinfo", WORD_RE, "guest"),
        machine=text(guest, "machine", WORD_RE, "guest"),
        vcpus=number(guest, "vcpus", "guest"),
        memory_mib=number(guest, "memory_mib", "guest"),
        disk_gib=number(guest, "disk_gib", "guest"),
        packages=ubuntu,
        required_files=names(snapshot, "required_files", GUEST_PATH_RE, "snapshot")
        if "required_files" in snapshot else (),
    )


def python_requirements(path: Path) -> tuple[str, ...]:
    """The requirement strings of pyproject.toml: [project].dependencies, then the `dev`
    extra, exactly as written there."""
    try:
        project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        found = [*project["dependencies"], *project["optional-dependencies"]["dev"]]
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise Failed(f"cannot read the Python requirements from {path}: {exc!r}") from None
    for item in found:
        if not (isinstance(item, str) and re.match(r"[A-Za-z0-9][\x20-\x7e]*\Z", item)):
            raise Failed(f"{path}: not a plain requirement string: {item!r}")
    return tuple(found)


def state_base() -> Path:
    configured = os.environ.get("XDG_STATE_HOME", "")
    root = Path(configured) if os.path.isabs(configured) else Path.home() / ".local" / "state"
    return root / "nl-shell" / "reference-vm"


def tilde(path: Path) -> str:
    """The path with the home directory written as `~`, for messages."""
    try:
        return "~/" + str(path.relative_to(Path.home()))
    except ValueError:
        return str(path)


def write_private(path: Path, text: str) -> None:
    """Write a file only its owner can read, replacing it in one step."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(text)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def mac_address(name: str) -> str:
    """A fixed address in QEMU's range for this guest name, so that the installer run and
    the installed guest have the same interface and a dry run can print it."""
    digest = hashlib.sha256(b"nl-shell reference VM " + name.encode("ascii")).digest()
    return "52:54:00:" + ":".join(f"{byte:02x}" for byte in digest[:3])


def autoinstall_user_data(public_key: str) -> str:
    """The installer's answers, as cloud-init user data. JSON is YAML, so it is written as
    JSON: no quoting rules of our own. There is no `identity` section, hence no password
    and no password hash: the installed system's first boot creates the management login
    from the nested `user-data`, with a locked password and this one authorised key."""
    data = {
        "autoinstall": {
            "version": 1,
            "locale": "en_US.UTF-8",
            "keyboard": {"layout": "us"},
            # The installer's documented default, spelled out so that the installed
            # system matches its interface by pattern and not by one device name.
            "network": {"version": 2, "ethernets": {
                "all-en": {"match": {"name": "en*"}, "dhcp4": True},
                "all-eth": {"match": {"name": "eth*"}, "dhcp4": True}}},
            # One plain partition, no LVM: LVM keeps its own backups under /etc/lvm.
            "storage": {"layout": {"name": "direct"}},
            "ssh": {"install-server": True, "allow-pw": False},
            "shutdown": "poweroff",
            "user-data": {
                "hostname": "reference-vm",
                "users": [{
                    "name": LOGIN,
                    "gecos": "nl-shell reference VM management login",
                    "shell": "/bin/bash",
                    "lock_passwd": True,
                    "sudo": "ALL=(ALL) NOPASSWD:ALL",
                    "ssh_authorized_keys": [public_key],
                }],
            },
        },
    }
    return "#cloud-config\n" + json.dumps(data, indent=2) + "\n"


# -- the host side: libvirt and ssh --------------------------------------------------------


def read_capped(argv: list[str], *, what: str, timeout: float, cap: int,
                stdin_text: str | None = None, sink=None, stderr: bool = True,
                ) -> tuple[int, bytes, bytes]:
    """Run one program and read what it prints as it comes: at most `cap` bytes, stdout
    and stderr counted together, within `timeout` seconds for the whole run. `sink` is
    called with each piece of stdout in place of keeping it. With `stderr` false the
    program writes to our stderr, and that is not counted.

    Returns the exit status, stdout and stderr. One byte over the cap raises TooLarge and
    the deadline raises TimedOut, whatever the program's exit status would have been. On
    every way out the program has been killed if it still ran, it has been waited for and
    its pipes are closed. The one loop below does all the reading and writing; there is no
    reader thread."""
    end = time.monotonic() + timeout
    late = f"timed out after {timeout:.0f} s waiting for: {what}"
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL if stdin_text is None else subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE if stderr else None,
            env={**os.environ, "LC_ALL": "C"})
    except FileNotFoundError:
        raise Failed(f"{argv[0]} is not on PATH") from None
    try:
        unsent = None if stdin_text is None else memoryview(stdin_text.encode())
        out, err = bytearray(), bytearray()
        kept = {proc.stdout.fileno(): out}
        if stderr:
            kept[proc.stderr.fileno()] = err
        reading, total = set(kept), 0
        while reading or unsent is not None:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise TimedOut(late)
            readable, writable, _ = select.select(
                list(reading), [] if unsent is None else [proc.stdin], [], remaining)
            if writable:  # a pipe that select calls writable takes PIPE_BUF bytes at once
                try:
                    unsent = unsent[os.write(proc.stdin.fileno(), unsent[:select.PIPE_BUF]):]
                except BrokenPipeError:  # the program does not read its stdin (any more)
                    unsent = unsent[:0]
                if not unsent:
                    proc.stdin.close()
                    unsent = None
            for descriptor in readable:
                chunk = os.read(descriptor, min(1 << 20, cap - total + 1))
                if not chunk:
                    reading.discard(descriptor)
                    continue
                total += len(chunk)
                if total > cap:
                    raise TooLarge(f"more than the {cap} bytes allowed came from: {what}")
                if sink is not None and kept[descriptor] is out:
                    sink(chunk)
                else:
                    kept[descriptor].extend(chunk)
        try:
            status = proc.wait(timeout=max(0.0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise TimedOut(late) from None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()
    return status, bytes(out), bytes(err)


class Host:
    """Runs the external programs. Each call names what is waited for and has a time
    limit. With `dry`, it prints the commands to stdout and runs nothing."""

    def __init__(self, connect: str, *, dry: bool = False, boot_timeout: int = 600,
                 ssh_timeout: int = 1800) -> None:
        self.connect = connect
        self.dry = dry
        self.boot_timeout = boot_timeout
        self.ssh_timeout = ssh_timeout
        self.out = sys.stdout if dry else sys.stderr
        self.deadline: float | None = None  # while `wait_until` polls: when its time is up
        self.masks: list[tuple[str, str]] = []  # (text, what to print in its place)
        self._ssh_options_shown: set[tuple[str, ...]] = set()

    # printing

    def mask(self, text: str, shown: str) -> None:
        if (text, shown) not in self.masks:
            self.masks.append((text, shown))

    def _masked(self, text: str) -> str:
        for hidden, shown in self.masks:
            text = text.replace(hidden, shown)
        return text

    def say(self, message: str) -> None:
        prefix = "# " if self.dry else "reference-vm: "
        print(prefix + self._masked(message), file=self.out, flush=True)

    def show(self, argv: list[str], stdin_text: str | None = None) -> None:
        """Print a command before it runs. The long option list of ssh is printed in full
        the first time and as `[options as above]` afterwards."""
        shown = shlex.join(argv)
        login = next((i for i, word in enumerate(argv) if word.startswith(f"{LOGIN}@")), 0)
        if argv[0] == "ssh" and login:
            options = tuple(argv[1:login])
            if options in self._ssh_options_shown:
                shown = "ssh [options as above] " + shlex.join(argv[login:])
            self._ssh_options_shown.add(options)
        line = "+ " + self._masked(shown)
        if stdin_text is None:
            print(line, file=self.out, flush=True)
        elif self.dry:
            print(f"{line} <<'STDIN'\n{stdin_text.strip()}\nSTDIN", file=self.out, flush=True)
        else:
            print(f"{line}  (program on stdin, {len(stdin_text.splitlines())} lines)",
                  file=self.out, flush=True)

    # running

    def run(self, argv: list[str], *, what: str, timeout: float, stdin_text: str | None = None,
            check: bool = True, stream: bool = False, show: bool = True,
            cap: int | None = None) -> subprocess.CompletedProcess:
        """Run one program. `stream` sends its output to our stderr as it comes (long
        installs); otherwise the output is captured and returned. No more than `cap` bytes
        of captured output are read, on any exit status (`read_capped`): CAPTURE_CAP
        unless the caller names another limit. A login attempt and a libvirt query are
        answered by the guest or by libvirt, so neither decides how much memory this
        script takes. Inside `wait_until` the program gets no more than the time that wait
        has left, and is not started when none is left."""
        if show:
            self.show(argv, stdin_text)
        if self.dry:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if self.deadline is not None:
            timeout = min(timeout, self.deadline - time.monotonic())
            if timeout <= 0:
                raise TimedOut(f"no time left for: {what}")
        try:
            if not stream:
                status, out, err = read_capped(
                    argv, what=what, timeout=timeout, stdin_text=stdin_text,
                    cap=CAPTURE_CAP if cap is None else cap)
                proc = subprocess.CompletedProcess(argv, status, out.decode(errors="replace"),
                                                   err.decode(errors="replace"))
            else:  # nothing is kept: the output goes to our stderr as it comes
                proc = subprocess.run(
                    argv, input=stdin_text, text=True, errors="replace", timeout=timeout,
                    stdin=None if stdin_text is not None else subprocess.DEVNULL,
                    stdout=sys.stderr, stderr=None,
                    env={**os.environ, "LC_ALL": "C"},
                )
        except FileNotFoundError:
            raise Failed(f"{argv[0]} is not on PATH") from None
        except subprocess.TimeoutExpired:
            raise TimedOut(f"timed out after {timeout:.0f} s waiting for: {what}") from None
        if check and proc.returncode != 0:
            detail = "" if stream else ": " + (proc.stderr or proc.stdout or "").strip()[-2000:]
            raise Failed(self._masked(f"{what} failed (exit {proc.returncode}){detail}"))
        return proc

    def virsh_argv(self, *args: str) -> list[str]:
        return ["virsh", "-c", self.connect, *args]

    def virsh(self, *args: str, what: str, timeout: float = VIRSH_TIMEOUT, check: bool = True,
              show: bool = True) -> subprocess.CompletedProcess:
        return self.run(self.virsh_argv(*args), what=what, timeout=timeout, check=check, show=show)

    def wait_until(self, done, *, timeout: float, what: str, hint: str = "") -> None:
        """Poll `done(first)` until it is true; fail when `timeout` seconds have passed.
        The deadline is checked before each call of `done` and again before its answer is
        taken, so a true answer that comes late is a timeout too. Every program `done`
        starts through `run` is stopped at the same deadline."""
        if self.dry:
            done(True)
            self.say(f"repeat every {POLL_SECONDS} s until: {what} (at most {timeout:.0f} s)")
            return
        late = TimedOut(f"timed out after {timeout:.0f} s waiting for: {what}{hint}")
        end = self.deadline = time.monotonic() + timeout
        first = True
        try:
            while True:
                if time.monotonic() >= end:
                    raise late
                try:
                    finished = done(first)
                except TimedOut:
                    if time.monotonic() < end:
                        raise  # a call's own time limit, with time left in this wait
                    raise late from None
                first = False
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise late
                if finished:
                    return
                time.sleep(min(POLL_SECONDS, remaining))
        finally:
            self.deadline = None

    # libvirt queries

    def domains(self, *, show: bool = True) -> list[str]:
        proc = self.virsh("list", "--all", "--name", what="the list of libvirt domains", show=show)
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    def volumes(self, pool: str) -> list[str]:
        """The volume names of a pool, from the `Name  Path` table of `virsh vol-list`."""
        proc = self.virsh("vol-list", "--pool", pool, what=f"the volume list of pool {pool}")
        if self.dry:
            return []
        lines = proc.stdout.splitlines()
        for index, line in enumerate(lines):
            if line.split()[:2] == ["Name", "Path"]:
                column = line.index("Path")
                return [row[:column].strip() for row in lines[index + 2:] if row.strip()]
        raise Failed(f"cannot read the volume list of pool {pool}")

    def state(self, name: str, *, show: bool = True) -> str:
        proc = self.virsh("domstate", name, what=f"the state of guest {name}", show=show)
        return proc.stdout.strip()

    def marker(self, name: str) -> str | None:
        """The build id in the domain's persistent metadata, or None."""
        proc = self.virsh("metadata", name, "--uri", MARKER_URI, "--config", check=False,
                          what=f"the metadata of guest {name}")
        if proc.returncode != 0:
            return None
        found = MARKER_RE.match(proc.stdout)
        return found.group(1) if found else None

    def addresses(self, name: str, *, show: bool = True) -> list[str]:
        """The guest's IPv4 addresses, from libvirt's DHCP leases."""
        proc = self.virsh("domifaddr", name, "--source", "lease", check=False, show=show,
                          what=f"the address of guest {name}")
        found = []
        for line in proc.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[2] == "ipv4":
                try:
                    found.append(str(ipaddress.IPv4Address(fields[3].split("/")[0])))
                except ValueError:
                    continue
        return found

    # the guest

    def ssh_argv(self, state: Path, name: str, address: str, *,
                 accept_new: bool = False) -> list[str]:
        """ssh with nothing taken from ~/.ssh: no configuration file, no agent, this
        guest's own key and known-hosts file. The host key is stored under the guest's
        name, not its address. Only `build` accepts a key it has not seen."""
        return [
            "ssh", "-F", "none", "-T", "-i", str(state / KEY_FILE),
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            "-o", f"UserKnownHostsFile={state / 'known_hosts'}",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"StrictHostKeyChecking={'accept-new' if accept_new else 'yes'}",
            "-o", f"HostKeyAlias={name}", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
            "-o", "ControlPath=none", "-o", "ForwardAgent=no",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
            "-o", f"ConnectTimeout={CONNECT_TIMEOUT}", "-o", "LogLevel=ERROR",
            f"{LOGIN}@{address}",
        ]

    def wait_for_ssh(self, state: Path, name: str, *, accept_new: bool = False) -> str:
        """The address at which the management login answers, within the boot time limit."""
        answered: list[str] = []

        def try_login(first: bool) -> bool:
            addresses = self.addresses(name, show=first)
            for address in ["<guest-address>"] if self.dry else addresses:
                self.mask(address, "<guest-address>")
                if accept_new and not self.dry:
                    # Keep the host key of the first login that works, not of an earlier
                    # attempt made while the guest was still setting itself up.
                    (state / "known_hosts").unlink(missing_ok=True)
                argv = [*self.ssh_argv(state, name, address, accept_new=accept_new), "true"]
                try:
                    proc = self.run(argv, what="one SSH login attempt", check=False, show=first,
                                    timeout=3 * CONNECT_TIMEOUT)
                except TimedOut:
                    continue
                if proc.returncode == 0:
                    answered.append(address)
                    return True
            return False

        self.wait_until(try_login, timeout=self.boot_timeout,
                        what=f"guest {name} to get an address from libvirt and answer the "
                             f"SSH login of {LOGIN}")
        return answered[0]

    def ensure_running(self, name: str) -> None:
        state = self.state(name)
        if state == "shut off":
            self.virsh("start", name, what=f"starting guest {name}")
        elif state != "running":
            raise Failed(f"guest {name} is in state {state!r}; expected running or shut off")

    def guest(self, state: Path, name: str, address: str, remote: str, *, what: str,
              stdin_text: str | None = None, stream: bool = True, check: bool = True,
              cap: int | None = None) -> subprocess.CompletedProcess:
        """Run one shell command line in the guest as the management login."""
        return self.run([*self.ssh_argv(state, name, address), remote], what=what,
                        timeout=self.ssh_timeout, stdin_text=stdin_text, stream=stream,
                        check=check, cap=cap)

    def known_state(self, state: Path, name: str, address: str) -> dict:
        """Run KNOWN_STATE_PROGRAM in the guest and check the shape of what it prints. The
        guest's answer is cut off at GUEST_OUTPUT_CAP while it is read, not afterwards."""
        try:
            proc = self.guest(state, name, address, "sudo -n python3 -I - known-state",
                              stdin_text=KNOWN_STATE_PROGRAM, stream=False, cap=GUEST_OUTPUT_CAP,
                              what=f"computing the package and /etc hashes in guest {name}")
        except TooLarge:
            raise Failed("the guest's known-state answer is too large: more than "
                         f"{GUEST_OUTPUT_CAP} bytes on stdout and stderr together") from None
        if self.dry:
            return {}
        try:
            answer = json.loads(proc.stdout)
            for part in ("packages", "etc"):
                if not SHA256_RE.match(answer[part]["sha256"]):
                    raise ValueError(part)
                if not all(isinstance(line, str) for line in answer[part]["lines"]):
                    raise ValueError(part)
            return {part: answer[part] for part in ("packages", "etc")}
        except (ValueError, KeyError, TypeError):
            raise Failed("the guest's known-state answer is not of the expected form") from None


# -- guards -------------------------------------------------------------------------------


def check_name(name: str, what: str = "guest") -> None:
    if name in PROTECTED_NAMES:
        raise Refused(f"{name} is the hand-made bootstrap guest; this script never touches it")
    if not NAME_RE.match(name):
        raise Failed(f"not a usable {what} name: {name!r} (letters, digits, '.', '_', '-'; "
                     "at most 63 characters; starts with a letter or digit)")
    # virsh takes a guest argument as a domain ID when it is a number and as a UUID when it
    # has a UUID's form, and only then as a name. Such a name could address another guest
    # than the one of that name, past the ownership check.
    if what == "guest" and (name.isdigit() or UUID_FORM_RE.match(name.replace("-", ""))):
        raise Failed(f"not a usable {what} name: {name!r} (virsh would read it as a domain "
                     "ID or UUID, not as a name; use a name with a letter that is not a "
                     "hexadecimal digit)")


def state_dir(name: str) -> Path:
    path = state_base() / name
    if not PLAIN_PATH_RE.match(str(path)):
        raise Failed(f"the state directory {path} holds characters that ssh options cannot "
                     "carry; set XDG_STATE_HOME to a plain path")
    return path


def require_built(host: Host, name: str) -> Path:
    """The state directory of a guest this script built, or Refused. The domain must exist
    and its metadata must carry the build id stored in the state directory."""
    state = state_dir(name)
    try:
        recorded = json.loads((state / "state.json").read_text(encoding="utf-8"))["build_id"]
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused(f"{name} was not built by this script here: no build record in "
                      f"{tilde(state)}") from None
    if not (isinstance(recorded, str) and re.match(r"[0-9a-f]{32}\Z", recorded)):
        raise Refused(f"{name}: the build record in {tilde(state)} is damaged")
    host.mask(str(state), "$STATE")
    if name not in host.domains():
        raise Failed(f"there is no libvirt domain named {name} on {host.connect}")
    if host.marker(name) != recorded:
        raise Refused(f"the domain {name} does not carry this script's build marker; "
                      "it is not the guest that was built here")
    return state


# -- build --------------------------------------------------------------------------------


def fetch_media(host: Host, pool: str, volume: str, spec: PackageSet, destination: Path) -> str:
    """Copy the media volume out through libvirt, hashing the bytes as they come. Returns
    the SHA-256; raises unless it is the pinned one. The copy is what the kernel and initrd
    are taken from, so they come from checked bytes."""
    # virsh ends every command with a newline on stdout unless it is quiet. Here stdout is
    # the media itself, so that newline would be one byte too many for the pinned size and
    # would change the hash.
    argv = host.virsh_argv("-q", "vol-download", "--pool", pool, volume, "/dev/stdout")
    host.show(argv)
    if host.dry:
        host.say(f"the bytes are hashed as they arrive and kept in {destination}; "
                 f"build stops here unless their SHA-256 is {spec.media_sha256}")
        return spec.media_sha256
    limit = spec.media_size or MEDIA_CAP
    digest = hashlib.sha256()
    with open(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        def keep(chunk: bytes) -> None:
            digest.update(chunk)
            out.write(chunk)

        try:  # virsh's own messages go to our stderr and do not count as media
            status, _, _ = read_capped(argv, timeout=TRANSFER_TIMEOUT, cap=limit, sink=keep,
                                       stderr=False,
                                       what=f"libvirt to send media volume {pool}/{volume}")
        except TooLarge:
            raise Failed(f"media volume {pool}/{volume} is larger than the "
                         f"{limit} bytes allowed; nothing was created") from None
        size = out.tell()
    if status != 0:
        raise Failed(f"libvirt could not read media volume {pool}/{volume} (exit {status}); "
                     "nothing was created")
    found = digest.hexdigest()
    if spec.media_size is not None and size != spec.media_size:
        raise Failed(f"media volume {pool}/{volume} has {size} bytes, the package-set file "
                     f"pins {spec.media_size}; nothing was created")
    if found != spec.media_sha256:
        raise Failed(f"media volume {pool}/{volume} has SHA-256 {found}, the package-set "
                     f"file pins {spec.media_sha256}; nothing was created")
    return found


def upload(host: Host, pool: str, volume: str, source: Path) -> None:
    """Create a raw volume of the file's size and copy the file into it. `vol-create-as`
    fails if the name exists, so an existing volume is never written to."""
    size = "<size of the file in bytes>" if host.dry else str(source.stat().st_size)
    host.virsh("vol-create-as", pool, volume, size, "--format", "raw",
               what=f"creating volume {pool}/{volume}")
    host.virsh("vol-upload", "--pool", pool, volume, str(source), timeout=TRANSFER_TIMEOUT,
               what=f"uploading to volume {pool}/{volume}")


def provision(host: Host, state: Path, name: str, address: str, spec: PackageSet,
              requirements: tuple[str, ...]) -> None:
    """Install the package set and the Python requirements in the freshly installed guest.
    Any failing step raises, so no snapshot is taken of a half-installed guest."""
    def guest(remote: str, what: str, **more) -> None:
        host.guest(state, name, address, remote, what=what, **more)

    guest("cloud-init status --wait >/dev/null 2>&1 || true",
          "cloud-init in the guest to finish its first boot")
    guest("sudo -n sh -eu -s", "turning automatic updates off in the guest",
          stdin_text=UPDATES_OFF_SCRIPT)
    guest("sudo -n apt-get update", "apt-get update in the guest")
    guest(shlex.join(["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o",
                      "DPkg::Lock::Timeout=300", "install", "-y", *spec.packages]),
          "installing the Ubuntu packages of the package set in the guest")
    # Again, now that command-not-found is installed: this update builds its database.
    guest("sudo -n apt-get update", "the second apt-get update in the guest")
    if spec.required_files:
        guest(" && ".join(shlex.join(["test", "-s", path]) for path in spec.required_files),
              "the files the snapshot must hold (" + ", ".join(spec.required_files) + ")")
    guest(shlex.join(["python3", "-m", "venv", VENV]),
          "creating the virtual environment in the guest")
    guest(shlex.join([f"{VENV}/bin/python", "-m", "pip", "install", "--no-input",
                      "--disable-pip-version-check", *requirements]),
          "installing the Python requirements of pyproject.toml in the guest")


def cmd_build(args: argparse.Namespace) -> int:
    name, pool, snapshot = args.name, args.pool, args.snapshot
    check_name(name)
    check_name(snapshot, "snapshot")
    for value, label in ((pool, "pool"), (args.media_volume, "media volume"),
                         (args.network, "network")):
        if not WORD_RE.match(value):
            raise Failed(f"not a usable {label} name: {value!r}")
    spec = load_package_set(args.package_set)
    requirements = python_requirements(args.pyproject)
    host = Host(args.connect, dry=args.dry_run, boot_timeout=args.boot_timeout,
                ssh_timeout=args.ssh_timeout)
    state = state_dir(name)
    base = state.parent
    disk, seed = f"{name}.qcow2", f"{name}-seed.iso"
    kernel, initrd = f"{name}-vmlinuz", f"{name}-initrd"
    host.mask(str(state), "$STATE")
    if host.dry:
        print("# Dry run: nothing below is run and nothing is created.\n"
              f"# $STATE is {tilde(state)}; $WORK is a temporary directory beside it.")

    # Refuse before anything is created.
    if state.exists():
        raise Refused(f"{tilde(state)} exists: {name} was built before, or a build of it "
                      "failed. Remove the guest by hand first (docs/reference-vm.md)")
    if name in host.domains():
        raise Refused(f"a libvirt domain named {name} exists; build never overwrites one")
    existing = sorted({disk, seed, kernel, initrd} & set(host.volumes(pool)))
    if existing:
        raise Refused(f"pool {pool} already holds {', '.join(existing)}; build never "
                      "overwrites a volume")

    if host.dry:
        work = base / ".work-XXXXXX"
    else:
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix=".work-", dir=base))
    host.mask(str(work), "$WORK")
    try:
        # 1. The media, checked before anything exists in libvirt.
        media_copy = work / "media.iso"
        media_sha256 = fetch_media(host, pool, args.media_volume, spec, media_copy)
        host.say(f"media volume {pool}/{args.media_volume}: SHA-256 {media_sha256} "
                 "is the pinned value")
        host.run(["xorriso", "-osirrox", "on", "-indev", str(media_copy),
                  "-extract", "/" + spec.kernel, str(work / "vmlinuz"),
                  "-extract", "/" + spec.initrd, str(work / "initrd")],
                 what="extracting the installer's kernel and initrd", timeout=VIRSH_TIMEOUT)
        if not host.dry:
            media_copy.unlink()
            for extracted in (work / "vmlinuz", work / "initrd"):
                if not (extracted.is_file() and extracted.stat().st_size > 0):
                    raise Failed(f"xorriso did not extract {extracted.name} from the media")

        # 2. This guest's credentials and the installer's answers, outside the repository.
        build_id = "<build id>" if host.dry else secrets.token_hex(16)
        if not host.dry:
            try:
                state.mkdir(mode=0o700)
            except FileExistsError:
                raise Refused(f"{tilde(state)} appeared during the build") from None
            args.created = True  # from here on a failure leaves things behind
            (state / "seed").mkdir(mode=0o700)
        host.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                  f"nl-shell-reference-vm:{name}", "-f", str(state / KEY_FILE)],
                 what="generating the guest's key pair", timeout=VIRSH_TIMEOUT)
        if host.dry:
            public_key = f"<the one line of $STATE/{KEY_FILE}.pub>"
        else:
            public_key = (state / f"{KEY_FILE}.pub").read_text(encoding="utf-8").strip()
            if not PUBLIC_KEY_RE.match(public_key):
                raise Failed("ssh-keygen did not write an ed25519 public key")
        user_data = autoinstall_user_data(public_key)
        meta_data = f"instance-id: nl-shell-reference-vm-{name}\n"
        if host.dry:
            print(f"# $STATE/seed/meta-data:\n{meta_data}# $STATE/seed/user-data:\n{user_data}",
                  end="")
        else:
            write_private(state / "seed" / "user-data", user_data)
            write_private(state / "seed" / "meta-data", meta_data)
            write_private(state / "state.json", json.dumps({
                "schema_version": 1, "name": name, "build_id": build_id,
                "connect": args.connect, "pool": pool,
                "volumes": [disk, seed, kernel, initrd],
                "media_volume": args.media_volume, "media_sha256": media_sha256,
            }, indent=2) + "\n")
        # cloud-init reads its answers from a volume labelled CIDATA.
        host.run(["xorriso", "-as", "mkisofs", "-output", str(state / "seed.iso"),
                  "-volid", "CIDATA", "-joliet", "-rock",
                  str(state / "seed" / "user-data"), str(state / "seed" / "meta-data")],
                 what="writing the seed image", timeout=VIRSH_TIMEOUT)

        # 3. The volumes: the empty disk, and the three files the installer boots from.
        host.virsh("vol-create-as", pool, disk, f"{spec.disk_gib}GiB", "--format", "qcow2",
                   what=f"creating the disk volume {pool}/{disk}")
        upload(host, pool, kernel, work / "vmlinuz")
        upload(host, pool, initrd, work / "initrd")
        upload(host, pool, seed, state / "seed.iso")
        boot = []
        for volume in (kernel, initrd):
            path = host.virsh("vol-path", "--pool", pool, volume,
                              what=f"the path of volume {pool}/{volume}").stdout.strip()
            if host.dry:
                path = f"<path of {pool}/{volume}>"
            elif not GUEST_PATH_RE.match(path):  # it goes into a comma-separated option
                raise Failed(f"libvirt gave an unusable path for volume {pool}/{volume}")
            boot.append(path)
    finally:
        if not host.dry:
            shutil.rmtree(work, ignore_errors=True)

    install_seconds = args.install_timeout * 60

    # 4. The installer, as a guest that is gone once it powers off. `autoinstall` on the
    # kernel command line is what makes the installer run without asking; the words after
    # `---` stay on the installed system's command line.
    shape = ["--memory", str(spec.memory_mib), "--vcpus", str(spec.vcpus),
             "--machine", spec.machine, "--osinfo", spec.osinfo,
             "--network", f"network={args.network},model=virtio,mac={mac_address(name)}",
             "--graphics", "none", "--noautoconsole"]
    host.run(["virt-install", "--connect", args.connect, "--name", name, "--transient", *shape,
              "--disk", f"vol={pool}/{disk},bus=virtio",
              "--disk", f"vol={pool}/{args.media_volume},device=cdrom",
              "--disk", f"vol={pool}/{seed},device=cdrom",
              "--boot", f"kernel={boot[0]},initrd={boot[1]},"
                        'kernel_args="autoinstall console=ttyS0 --- console=ttyS0"',
              "--events", "on_reboot=destroy"],
             what="virt-install to start the installer guest", timeout=install_seconds,
             stream=True)
    host.wait_until(
        lambda first: name not in host.domains(show=first), timeout=install_seconds,
        what=f"the installer in guest {name} to finish and power off",
        hint=f". It is still there: watch it with `virsh -c {args.connect} console {name}`, "
             f"stop it with `virsh -c {args.connect} destroy {name}`")
    info = host.virsh("vol-info", "--bytes", "--pool", pool, disk, check=False,
                      what=f"the size of the installed disk {pool}/{disk}")
    allocated = re.search(r"^Allocation:\s+(\d+)\b", info.stdout, re.MULTILINE)
    # Only a hint for the operator; the real check is that the login below answers.
    if allocated and int(allocated.group(1)) < MIN_INSTALLED_BYTES:
        raise Failed(f"the installer guest stopped but wrote only {allocated.group(1)} bytes "
                     f"to {pool}/{disk}: it did not install")

    # 5. The guest proper: the installed disk and nothing else, marked as ours.
    host.run(["virt-install", "--connect", args.connect, "--name", name, "--import", *shape,
              "--disk", f"vol={pool}/{disk},bus=virtio"],
             what="defining and starting the installed guest", timeout=VIRSH_TIMEOUT, stream=True)
    host.virsh("metadata", name, "--uri", MARKER_URI, "--key", MARKER_KEY, "--set",
               f'<{MARKER_TAG} build="{build_id}"/>', "--config",
               what=f"marking guest {name} as built by this script")
    address = host.wait_for_ssh(state, name, accept_new=True)

    # 6. The package set. A failure here ends the build before any snapshot.
    provision(host, state, name, address, spec, requirements)

    # 7. Shut down, snapshot, and record what a boot from that snapshot looks like. The
    # record is made after a fresh start, which is also what `verify` sees after a restore.
    host.virsh("shutdown", name, what=f"asking guest {name} to shut down")
    host.wait_until(lambda first: host.state(name, show=first) == "shut off",
                    timeout=host.boot_timeout,
                    what=f"guest {name} to shut down")
    host.virsh("snapshot-create-as", name, snapshot, "--description",
               "nl-shell reference VM: package set installed, automatic updates off",
               what=f"taking snapshot {snapshot} of guest {name}")
    host.virsh("start", name, what=f"starting guest {name}")
    address = host.wait_for_ssh(state, name)
    current = host.known_state(state, name, address)
    if host.dry:
        host.say(f"the two hashes are written to $STATE/snapshots/{snapshot}.json")
        return EXIT_OK
    (state / "snapshots").mkdir(mode=0o700, exist_ok=True)
    write_private(state / "snapshots" / f"{snapshot}.json",
                  json.dumps({"schema_version": 1, "snapshot": snapshot, **current}) + "\n")
    print(f"guest: {name}\nmedia sha256: {media_sha256}\nsnapshot: {snapshot}\n"
          f"packages sha256: {current['packages']['sha256']}\n"
          f"etc sha256: {current['etc']['sha256']}")
    host.say(f"built. The guest is running. Its key, known-hosts file and the recorded "
             f"hashes are in {tilde(state)}")
    return EXIT_OK


# -- restore, verify, ssh -----------------------------------------------------------------


def cmd_restore(args: argparse.Namespace) -> int:
    check_name(args.name)
    check_name(args.snapshot, "snapshot")
    host = Host(args.connect)
    require_built(host, args.name)
    listed = host.virsh("snapshot-list", args.name, "--name",
                        what=f"the snapshots of guest {args.name}").stdout.split()
    if args.snapshot not in listed:
        raise Failed(f"guest {args.name} has no snapshot named {args.snapshot}; nothing changed")
    host.virsh("snapshot-revert", args.name, args.snapshot,
               what=f"reverting guest {args.name} to snapshot {args.snapshot}")
    host.say(f"guest {args.name} is back at snapshot {args.snapshot}")
    return EXIT_OK


def differing(recorded: list[str], current: list[str]) -> list[str]:
    """What differs between two listings: `-` was recorded, `+` is there now."""
    before, now = set(recorded), set(current)
    lines = [f"  - {line}" for line in before - now] + [f"  + {line}" for line in now - before]
    lines.sort(key=lambda line: line[4:])
    if len(lines) > DIFF_LINES:
        lines = [*lines[:DIFF_LINES], f"  ... and {len(lines) - DIFF_LINES} more"]
    return lines


def cmd_verify(args: argparse.Namespace) -> int:
    check_name(args.name)
    check_name(args.snapshot, "snapshot")
    host = Host(args.connect, boot_timeout=args.boot_timeout, ssh_timeout=args.ssh_timeout)
    state = require_built(host, args.name)
    record_file = state / "snapshots" / f"{args.snapshot}.json"
    try:
        record = json.loads(record_file.read_text(encoding="utf-8"))
        recorded = {part: (record[part]["sha256"], list(record[part]["lines"]))
                    for part in ("packages", "etc")}
        if not all(SHA256_RE.match(digest) for digest, _ in recorded.values()):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise Failed(f"no usable record of snapshot {args.snapshot} in {tilde(record_file)}; "
                     "cannot check") from None
    host.ensure_running(args.name)
    address = host.wait_for_ssh(state, args.name)
    current = host.known_state(state, args.name, address)
    differs = []
    for part in ("packages", "etc"):
        then, lines = recorded[part]
        now = current[part]["sha256"]
        if now == then:
            print(f"{part}: MATCH {now}")
            continue
        differs.append(part)
        print(f"{part}: MISMATCH recorded {then} current {now}")
        print("\n".join(differing(lines, current[part]["lines"])))
    if differs:
        print(f"guest {args.name} differs from snapshot {args.snapshot} in: {', '.join(differs)}")
        return EXIT_MISMATCH
    print(f"guest {args.name} is in the recorded state of snapshot {args.snapshot}")
    return EXIT_OK


def cmd_ssh(args: argparse.Namespace) -> int:
    check_name(args.name)
    if not args.command:
        raise Failed("ssh needs a command: reference_vm.py ssh NAME -- COMMAND...")
    host = Host(args.connect, boot_timeout=args.boot_timeout)
    state = require_built(host, args.name)
    host.ensure_running(args.name)
    address = host.wait_for_ssh(state, args.name)
    argv = [*host.ssh_argv(state, args.name, address), *args.command]
    host.show(argv)
    try:  # stdin, stdout and stderr are ours; the remote status is returned as it is
        return subprocess.run(argv, timeout=args.timeout,
                              env={**os.environ, "LC_ALL": "C"}).returncode
    except FileNotFoundError:
        raise Failed("ssh is not on PATH") from None
    except subprocess.TimeoutExpired:
        raise Failed(f"timed out after {args.timeout} s waiting for: the command in guest "
                     f"{args.name}") from None


# -- command line -------------------------------------------------------------------------


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="reference_vm.py",
        description="Build, restore and check the disposable Ubuntu 26.04 reference VM. "
                    "See docs/reference-vm.md.")
    commands = top.add_subparsers(dest="subcommand", required=True)

    def add(name: str, handler, summary: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=summary, description=summary)
        sub.set_defaults(handler=handler)
        sub.add_argument("name", metavar="NAME",
                         help="the libvirt domain name of the disposable guest")
        sub.add_argument("--connect", default=DEFAULT_CONNECT, metavar="URI",
                         help=f"the libvirt connection (default {DEFAULT_CONNECT})")
        sub.add_argument("--boot-timeout", type=int, default=600, metavar="SECONDS",
                         help="longest wait for the guest to boot and answer SSH, or to shut "
                              "down (default 600)")
        return sub

    def snapshot_option(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--snapshot", default=DEFAULT_SNAPSHOT, metavar="SNAPSHOT",
                         help=f"the snapshot name (default {DEFAULT_SNAPSHOT})")

    def ssh_timeout_option(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--ssh-timeout", type=int, default=1800, metavar="SECONDS",
                         help="longest time for one command run in the guest (default 1800)")

    build = add("build", cmd_build, "Build a guest from the installer volume and snapshot it.")
    build.add_argument("--pool", required=True, help="the libvirt storage pool for all volumes")
    build.add_argument("--media-volume", required=True, metavar="VOLUME",
                       help="the Ubuntu installer image, a volume in that pool")
    build.add_argument("--package-set", type=Path, default=DEFAULT_PACKAGE_SET, metavar="FILE",
                       help="the package-set file (default targets/ubuntu-26.04/reference-vm.toml)")
    build.add_argument("--pyproject", type=Path, default=DEFAULT_PYPROJECT, metavar="FILE",
                       help="where the Python requirements are read from (default pyproject.toml)")
    build.add_argument("--network", default="default", metavar="NETWORK",
                       help="the libvirt network of the guest (default `default`)")
    build.add_argument("--install-timeout", type=float, default=60, metavar="MINUTES",
                       help="longest wait for the unattended install (default 60)")
    build.add_argument("--dry-run", action="store_true",
                       help="print every command and the installer's answers; run nothing")
    snapshot_option(build)
    ssh_timeout_option(build)

    restore = add("restore", cmd_restore, "Revert a guest this script built to its snapshot.")
    snapshot_option(restore)

    verify = add("verify", cmd_verify, "Compare the guest's packages and /etc with the record.")
    snapshot_option(verify)
    ssh_timeout_option(verify)

    ssh = add("ssh", cmd_ssh, "Run a command in the guest: ssh NAME -- COMMAND...")
    ssh.add_argument("--timeout", type=int, default=3600, metavar="SECONDS",
                     help="longest time for the command (default 3600)")
    return top


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:  # everything after `--` is the guest command of `ssh`
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1:]
    top = parser()
    args = top.parse_args(argv)
    if command and args.subcommand != "ssh":
        top.error("only `ssh` takes a command after `--`")
    args.command = command
    try:
        return args.handler(args)
    except Refused as exc:
        print(f"reference-vm: refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except (Failed, KeyboardInterrupt) as exc:
        reason = "interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        print(f"reference-vm: failed: {reason}", file=sys.stderr)
        if getattr(args, "created", False):
            print("reference-vm: what this build created is still there, and no snapshot was "
                  "recorded. Remove it by hand before building this name again "
                  "(docs/reference-vm.md, \"Removing a guest\").", file=sys.stderr)
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
