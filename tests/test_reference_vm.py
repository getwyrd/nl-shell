"""The reference-VM tool (scripts/reference_vm.py, #22), against stand-ins.

Each test runs the script as a subprocess whose PATH holds only a directory of stand-ins
for `virsh`, `virt-install`, `xorriso`, `ssh`, `ssh-keygen` and `sudo`. A stand-in records
its arguments and answers from a small description of a libvirt host (`world.json`) that
the test sets up. A program without a stand-in is not found, so the test fails; no real
libvirt, guest or network is reached, on a machine with libvirt or without.

These tests show what the script asks for and in which order. They cannot show that a real
installer runs unattended or that a real snapshot reverts: that is the operator's run in
docs/reference-vm.md.

The script and the shipped package-set file are looked for inside each test, and never
imported or read at module top, so a tree without them fails every test instead of
breaking collection.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import threading
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "reference_vm.py"
SHIPPED = REPO_ROOT / "targets" / "ubuntu-26.04" / "reference-vm.toml"
PYPROJECT = REPO_ROOT / "pyproject.toml"

BOOTSTRAP = "nl-shell-26.04"
URI = "test:///stand-in"
POOL = "images"
MEDIA_VOLUME = "installer.iso"
MEDIA = b"nl-shell stand-in installer image\n" * 512
PINNED_SHA256 = "dec49008a71f6098d0bcfc822021f4d042d5f2db279e4d75bdd981304f1ca5d9"
FIRST_PACKAGES = ["openssh-server", "python3", "python3-venv", "python3-pip", "bash",
                  "sudo-rs", "command-not-found", "unicode-data", "git"]
ADDRESS = "192.0.2.10"  # a documentation address; nothing connects to it

OK, FAILED, MISMATCH, REFUSED = 0, 1, 3, 4

UNTOUCHED_BOOTSTRAP = {"state": "shut off", "marker": None, "snapshots": ["clean"]}
PACKAGES_HASH, ETC_HASH = "a" * 64, "b" * 64
KNOWN_STATE = {
    "packages": {"sha256": PACKAGES_HASH, "lines": ["bash\t5.3-1", "python3\t3.14.0-1"]},
    "etc": {"sha256": ETC_HASH,
            "lines": ["d 0755 0 0 - /etc", f"f 0644 0 0 {'c' * 64} /etc/hostname"]},
}

# One program under every stand-in name. It keeps a log (calls.jsonl) and the state of the
# pretended libvirt host (world.json) beside its directory.
STAND_IN = r'''
import json, os, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
WORLD, LOG = HERE / "world.json", HERE / "calls.jsonl"
tool, args = Path(sys.argv[0]).name, sys.argv[1:]
world = json.loads(WORLD.read_text())
domains, pools = world["domains"], world["pools"]

def save():
    # The script kills a `virsh vol-download` that sends too much. Replace the file in one
    # step, so that a stand-in killed here never leaves half a world behind.
    temporary = WORLD.with_name("world.json.%d" % os.getpid())
    temporary.write_text(json.dumps(world))
    os.replace(temporary, WORLD)

def fail(message, status=1):
    sys.stderr.write("error: " + message + "\n")
    sys.exit(status)

entry = {"tool": tool, "argv": args}
if tool == "ssh":
    login = next(i for i, word in enumerate(args) if word.startswith("nlvm@"))
    entry["remote"] = remote = " ".join(args[login + 1:])
    entry["stdin"] = stdin = sys.stdin.read()
with LOG.open("a") as log:
    log.write(json.dumps(entry) + "\n")

for rule in world["fail"]:
    if rule["tool"] == tool and rule["contains"] in " ".join(args):
        fail("scripted failure", rule.get("status", 1))

if tool == "sudo":
    sys.exit(99)

elif tool == "virsh":
    if args[0] != "-c" or args[1] != world["uri"]:
        fail("virsh was called without the connection URI", 64)
    # Real virsh writes a newline to stdout after every command unless it is told `-q`.
    # The other answers below end with that newline already; a download needs it spelled
    # out, because there stdout is the volume's content.
    quiet = args[2] == "-q"
    command, rest = args[2 + quiet], args[3 + quiet:]
    if command == "list" and rest == ["--all", "--name"]:
        print("".join(name + "\n" for name in domains))
    elif command == "vol-list":
        names = list(pools[rest[1]])
        width = max([len(name) for name in names] + [4]) + 3
        print(" " + "Name".ljust(width) + "Path")
        print("-" * (width + 30))
        for name in names:
            print(" " + name.ljust(width) + "/pool/" + name)
        print()
    elif command == "vol-download":
        volume = pools[rest[1]].get(rest[2])
        if volume is None:
            fail("Storage volume not found")
        with open(rest[3], "wb") as out:
            out.write(Path(volume["content"]).read_bytes())
        if not quiet:
            sys.stdout.write("\n")
    elif command == "vol-create-as":
        if rest[1] in pools[rest[0]]:
            fail("storage volume exists already")
        pools[rest[0]][rest[1]] = {"capacity": rest[2], "format": rest[rest.index("--format") + 1]}
    elif command == "vol-upload":
        if rest[2] not in pools[rest[1]]:
            fail("Storage volume not found")
        pools[rest[1]][rest[2]]["uploaded"] = Path(rest[3]).read_bytes().decode("latin-1")
    elif command == "vol-path":
        print("/pool/" + rest[1] + "/" + rest[2] + "\n")
    elif command == "vol-info":
        volume = pools[rest[2]][rest[3]]
        print("Name:           %s\nCapacity:       26843545600 bytes\nAllocation:     %d bytes\n"
              % (rest[3], volume.get("allocation", 0)))
    elif command == "domstate":
        if rest[0] not in domains:
            fail("failed to get domain")
        print(domains[rest[0]]["state"] + "\n")
    elif command in ("start", "shutdown"):
        domains[rest[0]]["state"] = "running" if command == "start" else "shut off"
    elif command == "domifaddr":
        print(" Name       MAC address          Protocol     Address")
        print("-" * 75)
        if domains[rest[0]]["state"] == "running" and world["address"]:
            print(" vnet0      52:54:00:00:00:01    ipv4         %s/24" % world["address"])
        print()
    elif command == "metadata":
        if "--set" in rest:
            domains[rest[0]]["marker"] = rest[rest.index("--set") + 1]
        elif domains[rest[0]].get("marker") is None:
            fail("metadata not found: Requested metadata element is not present")
        else:
            print(domains[rest[0]]["marker"] + "\n")
    elif command == "snapshot-create-as":
        domains[rest[0]]["snapshots"].append(rest[1])
    elif command == "snapshot-list" and rest[1:] == ["--name"]:
        print("".join(name + "\n" for name in domains[rest[0]]["snapshots"]))
    elif command == "snapshot-revert":
        if rest[1] not in domains[rest[0]]["snapshots"]:
            fail("Domain snapshot not found")
        domains[rest[0]]["state"] = "shut off"
    else:
        fail("the stand-in has no answer for: virsh " + command, 64)
    save()

elif tool == "virt-install":
    name = args[args.index("--name") + 1]
    if name in domains:
        fail("Guest name is already in use")
    if "--transient" in args:
        # The installer runs and powers off; a transient guest is then gone.
        disk = [word for word in args if word.endswith(".qcow2,bus=virtio")][0]
        pool, volume = disk[len("vol="):-len(",bus=virtio")].split("/")
        pools[pool][volume]["allocation"] = world["installed_bytes"]
        if world["installer_stays"]:
            domains[name] = {"state": "running", "marker": None, "snapshots": []}
    elif "--import" in args:
        domains[name] = {"state": "running", "marker": None, "snapshots": []}
    else:
        fail("the stand-in has no answer for this virt-install", 64)
    save()

elif tool == "xorriso":
    if "-extract" in args:
        for index, word in enumerate(args):
            if word == "-extract":
                Path(args[index + 2]).write_text("extracted " + args[index + 1] + "\n")
    elif args[:2] == ["-as", "mkisofs"]:
        output = args[args.index("-output") + 1]
        Path(output).write_text("".join(Path(path).name + "\n" + Path(path).read_text()
                                        for path in args[-2:]))
    else:
        fail("the stand-in has no answer for this xorriso", 64)

elif tool == "ssh-keygen":
    key = Path(args[args.index("-f") + 1])
    key.write_text("STAND-IN PRIVATE KEY\n")
    comment = args[args.index("-C") + 1]
    Path(str(key) + ".pub").write_text("ssh-ed25519 AAAAC3NzaStandIn " + comment + "\n")

elif tool == "ssh":
    for answer in world["ssh_answers"]:
        if answer["contains"] in remote:
            time.sleep(answer.get("sleep", 0))
            sys.stdout.write(answer.get("stdout", "") + (stdin if answer.get("echo_stdin") else ""))
            for name, mib in answer.get("flood_mib", {}).items():
                stream = getattr(sys, name)
                for _ in range(mib):
                    stream.write("x" * 2**20)
                stream.flush()
            if "flood_mib" in answer:  # only a stand-in that nobody stopped gets here
                (HERE / "flood-sent").write_text("")
            sys.exit(answer.get("status", 0))
    if remote.endswith(" known-state"):
        sys.stdout.write(json.dumps(world["known_state"]))

elif tool == "dpkg-query":
    sys.stdout.write("".join(line + "\n" for line in world["dpkg_lines"]))

elif tool != "systemctl":
    fail("no stand-in behaviour for " + tool, 64)
'''

HOST_TOOLS = ("virsh", "virt-install", "xorriso", "ssh", "ssh-keygen", "sudo")
GUEST_TOOLS = ("dpkg-query", "systemctl")  # for the known-state program only

# What changes something, as opposed to asking about it.
CHANGING_VIRSH = {"vol-create-as", "vol-upload", "start", "shutdown", "snapshot-create-as",
                  "snapshot-revert", "destroy", "undefine", "define", "create", "vol-delete"}


class StandIns:
    """A directory of stand-ins, the pretended libvirt host, and a temporary home."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.bin = root / "bin"
        self.home = root / "home"
        self.state_home = self.home / ".local" / "state"
        self.bin.mkdir()
        self.state_home.mkdir(parents=True)
        media = root / "media.img"
        media.write_bytes(MEDIA)
        for name in HOST_TOOLS:
            self.install(self.bin, name)
        (root / "calls.jsonl").write_text("")
        self.world = {
            "uri": URI,
            "address": ADDRESS,
            "pools": {POOL: {MEDIA_VOLUME: {"content": str(media)}}},
            # The hand-made guest is there, so a test can show that nothing touched it.
            "domains": {BOOTSTRAP: dict(UNTOUCHED_BOOTSTRAP)},
            "known_state": KNOWN_STATE,
            "installed_bytes": 3 * 1024**3,
            "installer_stays": False,
            "fail": [],
            "ssh_answers": [],
            "dpkg_lines": [],
        }
        self.save()

    def install(self, directory: Path, name: str) -> None:
        path = directory / name
        path.write_text(f"#!{sys.executable} -IS\n{STAND_IN}", encoding="utf-8")
        path.chmod(0o755)

    def save(self) -> None:
        (self.root / "world.json").write_text(json.dumps(self.world))

    def load(self) -> dict:
        self.world = json.loads((self.root / "world.json").read_text())
        return self.world

    def calls(self, tool: str | None = None) -> list[dict]:
        lines = (self.root / "calls.jsonl").read_text().splitlines()
        found = [json.loads(line) for line in lines]
        return [call for call in found if tool is None or call["tool"] == tool]

    def forget_calls(self) -> None:
        (self.root / "calls.jsonl").write_text("")

    def changes(self) -> list[str]:
        """Every recorded call that changes libvirt, a guest or a key, in order."""
        found = []
        for call in self.calls():
            if call["tool"] == "virsh":
                command = call["argv"][2]
                if command in CHANGING_VIRSH or (command == "metadata" and "--set" in call["argv"]):
                    found.append(f"virsh {command}")
            elif not (call["tool"] == "ssh" and call["remote"] == "true"):
                found.append(call["tool"])
        return found

    def state_dir(self, name: str) -> Path:
        return self.state_home / "nl-shell" / "reference-vm" / name

    def run(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        """Run the script with only the stand-ins on PATH. Called from the test function,
        so a missing script is a failed test."""
        assert SCRIPT.is_file(), f"{SCRIPT} is missing"
        env = {"PATH": str(self.bin), "HOME": str(self.home),
               "XDG_STATE_HOME": str(self.state_home)}
        result = subprocess.run(
            [sys.executable, str(SCRIPT), *args], env=env, input=stdin, capture_output=True,
            text=True, timeout=120, stdin=None if stdin is not None else subprocess.DEVNULL,
        )
        assert "Traceback" not in result.stderr, result.stderr
        return result


@pytest.fixture
def host(tmp_path):
    return StandIns(tmp_path)


def package_set(directory: Path, label: str, packages: list[str], *,
                media: bytes = MEDIA, required_files: tuple[str, ...] = ()) -> Path:
    """A fixture package-set file that pins the hash of `media`."""
    path = directory / f"{label}.toml"
    path.write_text(
        "schema_version = 1\n"
        f'[media]\nsha256 = "{hashlib.sha256(media).hexdigest()}"\nsize = {len(media)}\n'
        'kernel = "casper/vmlinuz"\ninitrd = "casper/initrd"\n'
        '[guest]\nosinfo = "ubuntu25.10"\nmachine = "pc"\nvcpus = 2\nmemory_mib = 2048\n'
        "disk_gib = 10\n"
        f"[packages]\nubuntu = {json.dumps(packages)}\n"
        f"[snapshot]\nrequired_files = {json.dumps(list(required_files))}\n",
        encoding="utf-8",
    )
    return path


def build(host: StandIns, name: str = "ref-a", *, packages: list[str] | None = None,
          extra: tuple[str, ...] = (), **more) -> subprocess.CompletedProcess:
    spec = package_set(host.root, f"set-{name}", packages or ["bash", "python3"], **more)
    return host.run("build", name, "--connect", URI, "--pool", POOL,
                    "--media-volume", MEDIA_VOLUME, "--package-set", str(spec), *extra)


def built(host: StandIns, name: str = "ref-a") -> None:
    """A finished build, with the call log emptied so that a test sees only what follows."""
    result = build(host, name)
    assert result.returncode == OK, result.stderr
    host.forget_calls()
    host.load()


def remote_words(host: StandIns, *needles: str) -> list[list[str]]:
    """The guest commands holding every needle, each split as the guest's shell would."""
    found = []
    for call in host.calls("ssh"):
        words = shlex.split(call["remote"])
        if all(needle in words for needle in needles):
            found.append(words)
    return found


def test_shipped_package_set_pins_the_media_and_lists_the_first_packages():
    assert SHIPPED.is_file(), f"{SHIPPED} is missing"
    data = tomllib.loads(SHIPPED.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["media"]["sha256"] == PINNED_SHA256
    assert data["media"]["size"] == 2918598656
    assert data["packages"]["ubuntu"] == FIRST_PACKAGES
    text = SHIPPED.read_text(encoding="utf-8").lower()
    for word in ("password", "passwd", "private key"):
        assert word not in text


def test_build_with_the_shipped_package_set_stops_at_other_media(host):
    # The stand-in media is not the Ubuntu image, so the shipped pin must stop the build.
    result = host.run("build", "ref-a", "--connect", URI, "--pool", POOL,
                      "--media-volume", MEDIA_VOLUME)
    assert result.returncode == FAILED
    assert "the package-set file pins" in result.stderr and "nothing was created" in result.stderr
    assert host.changes() == []


def test_build_reads_the_media_through_libvirt_before_it_creates_anything(host):
    result = build(host)
    assert result.returncode == OK, result.stderr
    calls = host.calls()
    # `-q`: without it virsh adds a newline to the content it writes to stdout.
    read = ["-q", "vol-download", "--pool", POOL, MEDIA_VOLUME, "/dev/stdout"]
    download = next(index for index, call in enumerate(calls)
                    if call["tool"] == "virsh" and call["argv"][2:] == read)
    first_change = next(index for index, call in enumerate(calls)
                        if call["tool"] != "virsh" or call["argv"][2] in CHANGING_VIRSH)
    assert download < first_change
    assert f"media sha256: {hashlib.sha256(MEDIA).hexdigest()}" in result.stdout
    # Nothing of the image stays on the host once the kernel and initrd are out of it.
    leftovers = [path.name for path in host.state_dir("ref-a").parent.iterdir()]
    assert leftovers == ["ref-a"]


@pytest.mark.parametrize("volume_bytes", [MEDIA + b"x", MEDIA[:-1], MEDIA[:-1] + b"X", b""])
def test_build_creates_nothing_when_the_media_hash_differs(host, volume_bytes):
    (host.root / "media.img").write_bytes(volume_bytes)
    result = build(host)
    assert result.returncode == FAILED
    assert "nothing was created" in result.stderr
    assert host.changes() == []
    assert not host.state_dir("ref-a").exists()
    assert list(host.load()["pools"][POOL]) == [MEDIA_VOLUME]
    assert list(host.world["domains"]) == [BOOTSTRAP]


def test_build_creates_nothing_when_libvirt_cannot_read_the_media(host):
    host.world["fail"] = [{"tool": "virsh", "contains": "vol-download"}]
    host.save()
    result = build(host)
    assert result.returncode == FAILED
    assert host.changes() == []
    assert not host.state_dir("ref-a").exists()


def test_build_asks_for_exactly_the_packages_of_the_file_it_was_given(host):
    first, second = ["bash", "python3", "htop"], ["bash", "unicode-data"]
    requests = {}
    for name, packages in (("ref-a", first), ("ref-b", second)):
        host.forget_calls()
        result = build(host, name, packages=packages)
        assert result.returncode == OK, result.stderr
        (words,) = remote_words(host, "apt-get", "install")
        assert words[:2] == ["sudo", "-n"]
        requests[name] = [word for word in words[words.index("install") + 1:]
                          if not word.startswith("-")]
    assert requests == {"ref-a": first, "ref-b": second}


def test_build_asks_for_exactly_the_python_requirements_of_pyproject(host):
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    expected = [*project["dependencies"], *project["optional-dependencies"]["dev"]]
    assert "bashwalker==0.3.0" in expected and any(item.startswith("pytest") for item in expected)
    result = build(host)
    assert result.returncode == OK, result.stderr
    (venv,) = remote_words(host, "venv")
    (words,) = remote_words(host, "pip", "install")
    assert words[0] == f"{venv[-1]}/bin/python"
    asked = [word for word in words[words.index("install") + 1:] if not word.startswith("-")]
    assert asked == expected


def test_build_takes_the_snapshot_after_the_install_and_records_both_hashes(host):
    result = build(host, required_files=("/var/lib/command-not-found/commands.db",))
    assert result.returncode == OK, result.stderr
    calls = host.calls()

    def position(tool: str, needle: str) -> int:
        (found,) = [index for index, call in enumerate(calls) if call["tool"] == tool
                    and needle in (call.get("remote") or " ".join(call["argv"]))]
        return found

    installer = position("virt-install", "--transient")
    imported = position("virt-install", "--import")
    updates_off = position("ssh", "sudo -n sh -eu -s")
    apt = position("ssh", "apt-get -o DPkg::Lock::Timeout=300 install")
    database = position("ssh", "test -s /var/lib/command-not-found/commands.db")
    pip = position("ssh", "pip install")
    shutdown = position("virsh", " shutdown ref-a")
    snapshot = position("virsh", "snapshot-create-as ref-a clean")
    hashes = position("ssh", "known-state")
    assert installer < imported < updates_off < apt < database < pip < shutdown < snapshot < hashes
    assert "unattended-upgrades.service" in calls[updates_off]["stdin"]
    assert 'APT::Periodic::Unattended-Upgrade "0";' in calls[updates_off]["stdin"]

    installer_argv = calls[installer]["argv"]
    assert f"vol={POOL}/{MEDIA_VOLUME},device=cdrom" in installer_argv
    assert f"vol={POOL}/ref-a-seed.iso,device=cdrom" in installer_argv
    boot = installer_argv[installer_argv.index("--boot") + 1]
    assert boot.startswith(f"kernel=/pool/{POOL}/ref-a-vmlinuz,initrd=/pool/{POOL}/ref-a-initrd,")
    assert 'kernel_args="autoinstall ' in boot
    # The installed guest has its disk only: no installer image, no seed, no kernel boot.
    assert "cdrom" not in " ".join(calls[imported]["argv"])
    assert "--boot" not in calls[imported]["argv"]

    record = json.loads((host.state_dir("ref-a") / "snapshots" / "clean.json").read_text())
    assert record["packages"]["sha256"] == PACKAGES_HASH and record["etc"]["sha256"] == ETC_HASH
    assert f"packages sha256: {PACKAGES_HASH}" in result.stdout
    assert f"etc sha256: {ETC_HASH}" in result.stdout
    world = host.load()
    assert world["domains"]["ref-a"]["snapshots"] == ["clean"]
    assert world["domains"][BOOTSTRAP] == UNTOUCHED_BOOTSTRAP
    assert not any(BOOTSTRAP in " ".join(call["argv"]) for call in calls)


@pytest.mark.parametrize("failing", [
    "apt-get -o DPkg::Lock::Timeout=300 install", "pip install", "sudo -n sh -eu -s",
    "test -s /var/lib/command-not-found/commands.db", "python3 -m venv",
])
def test_a_failed_install_means_no_snapshot(host, failing):
    host.world["fail"] = [{"tool": "ssh", "contains": failing, "status": 100}]
    host.save()
    result = build(host, required_files=("/var/lib/command-not-found/commands.db",))
    assert result.returncode == FAILED
    assert "failed (exit 100)" in result.stderr
    assert "virsh snapshot-create-as" not in host.changes()
    assert host.load()["domains"]["ref-a"]["snapshots"] == []
    assert not (host.state_dir("ref-a") / "snapshots").exists()
    assert "Remove it by hand" in result.stderr  # the script itself deletes nothing


def test_an_installer_that_wrote_nothing_means_no_guest(host):
    host.world["installed_bytes"] = 196624
    host.save()
    result = build(host)
    assert result.returncode == FAILED
    assert "did not install" in result.stderr
    assert "ref-a" not in host.load()["domains"]
    assert not any("--import" in call["argv"] for call in host.calls("virt-install"))


def test_the_install_wait_is_bounded_and_says_what_it_waited_for(host):
    host.world["installer_stays"] = True
    host.save()
    result = build(host, extra=("--install-timeout", "0.05"))
    assert result.returncode == FAILED
    assert "timed out after 3 s waiting for: the installer in guest ref-a" in result.stderr
    assert "virsh snapshot-create-as" not in host.changes()
    assert not any("--import" in call["argv"] for call in host.calls("virt-install"))


def test_build_keeps_credentials_out_of_the_repository_and_out_of_dot_ssh(host):
    result = build(host)
    assert result.returncode == OK, result.stderr
    state = host.state_dir("ref-a")
    assert state.stat().st_mode & 0o777 == 0o700
    (keygen,) = host.calls("ssh-keygen")
    assert keygen["argv"][keygen["argv"].index("-f") + 1] == str(state / "id_ed25519")
    assert keygen["argv"][keygen["argv"].index("-N") + 1] == ""

    user_data = (state / "seed" / "user-data").read_text()
    assert user_data.startswith("#cloud-config\n")
    answers = json.loads(user_data.split("\n", 1)[1])["autoinstall"]
    assert "identity" not in answers  # the section that would need a password hash
    assert answers["ssh"] == {"install-server": True, "allow-pw": False}
    assert answers["shutdown"] == "poweroff"
    (user,) = answers["user-data"]["users"]
    assert user["lock_passwd"] is True
    assert user["ssh_authorized_keys"] == [(state / "id_ed25519.pub").read_text().strip()]
    assert not any(key in user for key in ("passwd", "hashed_passwd", "plain_text_passwd"))
    assert "STAND-IN PRIVATE KEY" not in user_data
    seed = host.load()["pools"][POOL]["ref-a-seed.iso"]["uploaded"]
    assert "user-data\n#cloud-config" in seed and "STAND-IN PRIVATE KEY" not in seed

    # ssh takes nothing from ~/.ssh, and the guest's address is stored nowhere.
    for call in host.calls("ssh"):
        argv = call["argv"]
        assert argv[:2] == ["-F", "none"]
        assert argv[argv.index("-i") + 1] == str(state / "id_ed25519")
        assert f"UserKnownHostsFile={state / 'known_hosts'}" in argv
        assert "IdentityAgent=none" in argv and "HostKeyAlias=ref-a" in argv
    assert not (host.home / ".ssh").exists()
    for path in state.rglob("*"):
        if path.is_file():
            assert ADDRESS not in path.read_text(), path
    assert ADDRESS not in result.stdout + result.stderr
    assert REPO_ROOT not in state.parents


def test_only_build_accepts_an_unseen_host_key(host):
    assert build(host).returncode == OK
    modes = [next(word for word in call["argv"] if word.startswith("StrictHostKeyChecking="))
             for call in host.calls("ssh")]
    assert modes[0] == "StrictHostKeyChecking=accept-new"
    assert set(modes[1:]) == {"StrictHostKeyChecking=yes"}
    host.forget_calls()
    assert host.run("verify", "ref-a", "--connect", URI).returncode == OK
    assert {word for call in host.calls("ssh") for word in call["argv"]
            if word.startswith("StrictHostKeyChecking=")} == {"StrictHostKeyChecking=yes"}


@pytest.mark.parametrize("changed, named", [
    ((), ()), (("packages",), ("packages",)), (("etc",), ("etc",)),
    (("packages", "etc"), ("packages", "etc")),
])
def test_verify_compares_both_hashes_with_the_record(host, changed, named):
    built(host)
    if "packages" in changed:
        host.world["known_state"]["packages"] = {
            "sha256": "d" * 64, "lines": [*KNOWN_STATE["packages"]["lines"], "hello\t2.10-5"]}
    if "etc" in changed:
        host.world["known_state"]["etc"] = {
            "sha256": "e" * 64, "lines": [*KNOWN_STATE["etc"]["lines"], "f 0644 0 0 - /etc/added"]}
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI)
    assert result.returncode == (MISMATCH if changed else OK), result.stderr
    for part, recorded, current in (("packages", PACKAGES_HASH, "d" * 64),
                                    ("etc", ETC_HASH, "e" * 64)):
        if part in named:
            assert f"{part}: MISMATCH recorded {recorded} current {current}" in result.stdout
        else:
            assert f"{part}: MATCH {recorded}" in result.stdout
    if "packages" in named:
        assert "  + hello\t2.10-5" in result.stdout
    if "etc" in named:
        assert "  + f 0644 0 0 - /etc/added" in result.stdout
    if named:
        assert f"differs from snapshot clean in: {', '.join(named)}" in result.stdout
    # verify starts the guest (build left it running; a restore would not) and changes nothing else
    assert host.changes() == ["ssh"]


def test_verify_starts_a_guest_that_is_shut_off(host):
    built(host)
    assert host.run("restore", "ref-a", "--connect", URI).returncode == OK
    assert host.load()["domains"]["ref-a"]["state"] == "shut off"
    host.forget_calls()
    result = host.run("verify", "ref-a", "--connect", URI)
    assert result.returncode == OK, result.stderr
    assert host.changes() == ["virsh start", "ssh"]


@pytest.mark.parametrize("answer", [
    {"status": 1}, {"stdout": "not json"}, {"stdout": json.dumps({"packages": {"sha256": "zz"}})},
    {"stdout": json.dumps({"packages": KNOWN_STATE["packages"]})},
])
def test_verify_that_cannot_check_is_not_a_mismatch_and_not_a_match(host, answer):
    built(host)
    host.world["ssh_answers"] = [{"contains": "known-state", **answer}]
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI)
    assert result.returncode == FAILED
    assert "MATCH" not in result.stdout


# More than the cap on one stream, or only on the two together, with either exit status.
@pytest.mark.parametrize("stdout_share, stderr_share, status", [(1, 0, 0), (1, 0, 1), (0, 1, 1),
                                                                (0.5, 0.5, 0)])
def test_verify_stops_reading_a_known_state_answer_at_the_cap(host, stdout_share, stderr_share,
                                                              status):
    built(host)
    over = load_script().GUEST_OUTPUT_CAP // 2**20 + 8
    flood = {"stdout": int(over * stdout_share), "stderr": int(over * stderr_share)}
    host.world["ssh_answers"] = [{"contains": "known-state", "flood_mib": flood, "status": status}]
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI)
    assert result.returncode == FAILED
    assert "known-state answer is too large" in result.stderr
    assert "MATCH" not in result.stdout
    # The stand-in notes when it has sent everything; the script must stop it before that.
    assert not (host.root / "flood-sent").exists()


def test_verify_without_a_record_cannot_check(host):
    built(host)
    result = host.run("verify", "ref-a", "--connect", URI, "--snapshot", "other")
    assert result.returncode == FAILED
    assert "no usable record of snapshot other" in result.stderr
    assert host.changes() == []


def test_waits_for_the_guest_are_bounded_and_say_what_they_waited_for(host):
    built(host)
    host.world["address"] = None  # libvirt never reports a lease
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI, "--boot-timeout", "1")
    assert result.returncode == FAILED
    assert "timed out after 1 s waiting for: guest ref-a to get an address" in result.stderr

    # A login that answers only after the time is up is a timeout, not a late success.
    host.world["address"] = ADDRESS
    host.world["ssh_answers"] = [{"contains": "true", "sleep": 2}]
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI, "--boot-timeout", "1")
    assert result.returncode == FAILED
    assert "timed out after 1 s waiting for: guest ref-a to get an address" in result.stderr
    assert [call["remote"] for call in host.calls("ssh")] == ["true"]
    host.forget_calls()

    host.world["ssh_answers"] = [{"contains": "known-state", "sleep": 30}]
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI, "--ssh-timeout", "1")
    assert result.returncode == FAILED
    assert "timed out after 1 s waiting for: computing the package and /etc hashes" in result.stderr


def reverts(host: StandIns) -> list[list[str]]:
    return [call["argv"] for call in host.calls("virsh") if call["argv"][2] == "snapshot-revert"]


def test_restore_reverts_the_named_guest_to_the_named_snapshot(host):
    built(host)
    result = host.run("restore", "ref-a", "--connect", URI)
    assert result.returncode == OK, result.stderr
    assert host.changes() == ["virsh snapshot-revert"]
    (revert,) = reverts(host)
    assert revert == ["-c", URI, "snapshot-revert", "ref-a", "clean"]

    host.load()["domains"]["ref-a"]["snapshots"].append("second")
    host.save()
    host.forget_calls()
    assert host.run("restore", "ref-a", "--connect", URI, "--snapshot", "second").returncode == OK
    (revert,) = reverts(host)
    assert revert == ["-c", URI, "snapshot-revert", "ref-a", "second"]


def test_restore_fails_without_a_change_when_the_snapshot_is_missing(host):
    built(host)
    result = host.run("restore", "ref-a", "--connect", URI, "--snapshot", "no-such-snapshot")
    assert result.returncode == FAILED
    assert "no snapshot named no-such-snapshot" in result.stderr
    assert host.changes() == []


def test_restore_fails_without_a_change_when_the_guest_is_missing(host):
    built(host)
    del host.world["domains"]["ref-a"]
    host.save()
    result = host.run("restore", "ref-a", "--connect", URI)
    assert result.returncode == FAILED
    assert "no libvirt domain named ref-a" in result.stderr
    assert host.changes() == []
    # A name that was never built has no record at all: refused before libvirt is asked.
    result = host.run("restore", "never-built", "--connect", URI)
    assert result.returncode == REFUSED
    assert host.changes() == []


def test_restore_reports_a_failing_revert_and_does_nothing_else(host):
    built(host)
    host.world["fail"] = [{"tool": "virsh", "contains": "snapshot-revert", "status": 1}]
    host.save()
    result = host.run("restore", "ref-a", "--connect", URI)
    assert result.returncode == FAILED
    assert "reverting guest ref-a to snapshot clean failed" in result.stderr
    assert host.changes() == ["virsh snapshot-revert"]


@pytest.mark.parametrize("subcommand, more", [
    ("build", ("--pool", POOL, "--media-volume", MEDIA_VOLUME)),
    ("build", ("--pool", POOL, "--media-volume", MEDIA_VOLUME, "--dry-run")),
    ("restore", ()),
    ("restore", ("--snapshot", "clean")),
    ("verify", ()),
    ("ssh", ("--", "true")),
])
def test_every_subcommand_refuses_the_bootstrap_guest_before_any_call(host, subcommand, more):
    # Even with a build record and a marker that would pass for any other name.
    assert SCRIPT.is_file(), f"{SCRIPT} is missing"
    build_id = "0123456789abcdef0123456789abcdef"
    state = host.state_dir(BOOTSTRAP)
    (state / "snapshots").mkdir(parents=True)
    (state / "state.json").write_text(json.dumps({"build_id": build_id}))
    (state / "snapshots" / "clean.json").write_text(json.dumps(KNOWN_STATE))
    host.world["domains"][BOOTSTRAP]["marker"] = f'<reference-vm build="{build_id}"/>'
    host.save()
    before = host.load()
    result = host.run(subcommand, BOOTSTRAP, "--connect", URI, *more)
    assert result.returncode == REFUSED, result.stderr
    assert "never touches it" in result.stderr
    assert host.calls() == []
    assert host.load() == before


def test_build_refuses_a_name_that_has_a_domain(host):
    host.world["domains"]["ref-a"] = {"state": "shut off", "marker": None, "snapshots": []}
    host.save()
    result = build(host)
    assert result.returncode == REFUSED
    assert "never overwrites" in result.stderr
    assert host.changes() == []
    assert not host.state_dir("ref-a").exists()


@pytest.mark.parametrize("volume", ["ref-a.qcow2", "ref-a-seed.iso", "ref-a-vmlinuz",
                                    "ref-a-initrd"])
def test_build_refuses_a_name_that_has_a_volume(host, volume):
    host.world["pools"][POOL][volume] = {"capacity": "1"}
    host.save()
    result = build(host)
    assert result.returncode == REFUSED
    assert volume in result.stderr and "never overwrites" in result.stderr
    assert host.changes() == []
    assert host.load()["pools"][POOL][volume] == {"capacity": "1"}


def test_build_refuses_a_name_that_was_built_before(host):
    built(host)
    # Even when the domain and its volumes are gone, the old key and record are not overwritten.
    del host.world["domains"]["ref-a"]
    host.world["pools"][POOL] = {MEDIA_VOLUME: host.world["pools"][POOL][MEDIA_VOLUME]}
    host.save()
    key = (host.state_dir("ref-a") / "id_ed25519.pub").read_text()
    result = build(host)
    assert result.returncode == REFUSED
    assert host.calls() == []
    assert (host.state_dir("ref-a") / "id_ed25519.pub").read_text() == key


@pytest.mark.parametrize("marker", [
    None, '<reference-vm build="ffffffffffffffffffffffffffffffff"/>', "<reference-vm/>",
    '<other build="{build}"/>', '<reference-vm-old build="{build}"/>',
    '<reference-vm rebuild="{build}"/>', '<x><reference-vm build="{build}"/></x>', "not xml",
])
def test_a_domain_without_this_builds_marker_is_refused(host, marker):
    built(host)
    state = json.loads((host.state_dir("ref-a") / "state.json").read_text())
    assert f'build="{state["build_id"]}"' in host.world["domains"]["ref-a"]["marker"]
    if marker is not None:
        marker = marker.replace("{build}", state["build_id"])
    host.world["domains"]["ref-a"]["marker"] = marker
    host.save()
    for arguments in (("restore",), ("verify",), ("ssh", "--", "true")):
        result = host.run(arguments[0], "ref-a", "--connect", URI, *arguments[1:])
        assert result.returncode == REFUSED, result.stderr
        assert "build marker" in result.stderr
    assert host.changes() == []
    assert host.calls("ssh") == []


@pytest.mark.parametrize("opening", [
    '<reference-vm xmlns="https://github.com/getwyrd/nl-shell/reference-vm" ',
    '<nlshell:reference-vm xmlns:nlshell="https://github.com/getwyrd/nl-shell/reference-vm" ',
    "<nlshell:reference-vm ",
])
def test_the_marker_is_recognised_however_libvirt_writes_the_namespace(host, opening):
    built(host)
    marker = host.world["domains"]["ref-a"]["marker"]
    assert marker.startswith("<reference-vm ")
    host.world["domains"]["ref-a"]["marker"] = marker.replace("<reference-vm ", opening)
    host.save()
    result = host.run("verify", "ref-a", "--connect", URI)
    assert result.returncode == OK, result.stderr


@pytest.mark.parametrize("arguments", [("restore",), ("verify",), ("ssh", "--", "true")])
def test_a_domain_this_script_did_not_build_is_refused(host, arguments):
    host.world["domains"]["someone-elses"] = {"state": "running", "marker": None,
                                              "snapshots": ["clean"]}
    host.save()
    result = host.run(arguments[0], "someone-elses", "--connect", URI, *arguments[1:])
    assert result.returncode == REFUSED, result.stderr
    assert host.calls() == []


def test_ssh_passes_stdin_stdout_and_the_exit_status_through(host):
    built(host)
    assert host.run("restore", "ref-a", "--connect", URI).returncode == OK  # now shut off
    host.forget_calls()
    host.load()
    host.world["ssh_answers"] = [{"contains": "tar -xf -", "stdout": "got:", "echo_stdin": True,
                                  "status": 7}]
    host.save()
    result = host.run("ssh", "ref-a", "--connect", URI, "--", "tar", "-xf", "-", "-C", "tree",
                      stdin="archive bytes")
    assert result.returncode == 7
    assert result.stdout == "got:archive bytes"
    assert host.changes() == ["virsh start", "ssh"]
    assert host.calls("ssh")[-1]["remote"] == "tar -xf - -C tree"
    assert host.calls("ssh")[-1]["argv"][-5:] == ["tar", "-xf", "-", "-C", "tree"]


def test_ssh_needs_a_command_and_only_ssh_takes_one(host):
    built(host)
    assert host.run("ssh", "ref-a", "--connect", URI).returncode == FAILED
    assert host.run("restore", "ref-a", "--connect", URI, "--", "true").returncode == 2
    assert host.changes() == []


def test_dry_run_prints_the_commands_and_the_answers_and_runs_nothing(host):
    result = build(host, extra=("--dry-run",))
    assert result.returncode == OK, result.stderr
    assert host.calls() == []
    assert not host.state_dir("ref-a").exists()
    assert list(host.load()["pools"][POOL]) == [MEDIA_VOLUME]
    out = result.stdout
    assert "nothing below is run" in out.splitlines()[0]
    for expected in (
        f"+ virsh -c {URI} -q vol-download --pool {POOL} {MEDIA_VOLUME} /dev/stdout",
        f"+ virsh -c {URI} vol-create-as {POOL} ref-a.qcow2 10GiB --format qcow2",
        f"+ virt-install --connect {URI} --name ref-a --transient ",
        f"+ virt-install --connect {URI} --name ref-a --import ",
        f"+ virsh -c {URI} snapshot-create-as ref-a clean ",
        "#cloud-config", '"autoinstall": {', '"lock_passwd": true',
        "apt-get -o DPkg::Lock::Timeout=300 install -y bash python3",
        "pip install", "bashwalker==0.3.0", "known-state", "def tree(root):",
    ):
        assert expected in out, expected
    assert str(host.home) not in out and ADDRESS not in out


def test_no_run_invokes_sudo_and_every_libvirt_call_names_the_connection(host):
    built_result = build(host)
    assert built_result.returncode == OK, built_result.stderr
    assert host.run("verify", "ref-a", "--connect", URI).returncode == OK
    assert host.run("restore", "ref-a", "--connect", URI).returncode == OK
    assert host.run("ssh", "ref-a", "--connect", URI, "--", "true").returncode == OK
    calls = host.calls()
    assert {call["tool"] for call in calls} == set(HOST_TOOLS) - {"sudo"}
    for call in calls:
        if call["tool"] == "virsh":
            assert call["argv"][:2] == ["-c", URI]
        if call["tool"] == "virt-install":
            assert call["argv"][:2] == ["--connect", URI]
    # The stand-in virsh itself rejects a call without the URI, and records every sudo.
    assert host.calls("sudo") == []
    assert not (host.home / ".ssh").exists()


def test_the_default_connection_is_the_system_one(host):
    host.world["uri"] = "qemu:///system"
    host.save()
    spec = package_set(host.root, "set", ["bash"])
    result = host.run("build", "ref-a", "--pool", POOL, "--media-volume", MEDIA_VOLUME,
                      "--package-set", str(spec))
    assert result.returncode == OK, result.stderr
    assert all(call["argv"][:2] == ["-c", "qemu:///system"] for call in host.calls("virsh"))


@pytest.mark.parametrize("name", ["", "a/b", "../x", ".hidden", "a b", "a" * 64, "x;y",
                                  "caf\u00e9"])
def test_a_name_that_is_not_plain_is_rejected_before_anything_is_called(host, name):
    for arguments in (("restore", name), ("verify", name), ("ssh", name, "--", "true"),
                      ("build", name, "--pool", POOL, "--media-volume", MEDIA_VOLUME),
                      ("restore", "ref-a", "--snapshot", name)):
        result = host.run(*arguments)
        assert result.returncode == FAILED, (arguments, result.stderr)
        assert "not a usable" in result.stderr
    assert host.calls() == []
    assert not (host.state_home / "nl-shell").exists()


@pytest.mark.parametrize("name", ["1", "42", "007", "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9",
                                  "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9",
                                  "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
                                  "0a1b2c3d4e5f6071-8293a4b5c6d7e8f9"])
def test_a_guest_name_virsh_reads_as_an_id_or_a_uuid_is_rejected_before_anything_is_called(
        host, name):
    """virsh looks a guest argument up as a domain ID, then as a UUID, then as a name. A
    guest named `1` would be the running domain with ID 1 to every later virsh call."""
    for arguments in (("restore", name), ("verify", name), ("ssh", name, "--", "true"),
                      ("build", name, "--pool", POOL, "--media-volume", MEDIA_VOLUME)):
        result = host.run(*arguments)
        assert result.returncode == FAILED, (arguments, result.stderr)
        assert "domain ID or UUID" in result.stderr
    assert host.calls() == []
    assert not (host.state_home / "nl-shell").exists()


@pytest.mark.parametrize("name", ["ref-1", "1a", "vm42", "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8fg",
                                  "0a1b2c3d4e5f60718293a4b5c6d7e8f", "deadbeef"])
def test_a_guest_name_that_only_looks_like_an_id_or_a_uuid_is_taken(host, name):
    result = host.run("verify", name)
    assert "not a usable" not in result.stderr, result.stderr


def test_a_snapshot_may_be_named_like_a_number(host):
    """A snapshot is looked up by name only, so the rule is for guest names."""
    result = host.run("restore", "ref-a", "--snapshot", "1")
    assert "not a usable" not in result.stderr, result.stderr


@pytest.mark.parametrize("old, new, message", [
    (hashlib.sha256(MEDIA).hexdigest(), "abc", "[media] sha256"),
    (hashlib.sha256(MEDIA).hexdigest(), "A" * 64, "[media] sha256"),
    ('kernel = "casper/vmlinuz"', 'kernel = "../vmlinuz"', "[media]"),
    ("vcpus = 2", 'vcpus = "2"', "[guest] vcpus"),
    ("schema_version = 1", "schema_version = 2", "schema_version"),
    ("[packages]", "[packages", "cannot read"),
])
def test_a_broken_package_set_file_stops_the_build_before_any_call(host, old, new, message):
    text = package_set(host.root, "good", ["bash"]).read_text()
    assert old in text
    path = host.root / "broken.toml"
    path.write_text(text.replace(old, new))
    result = host.run("build", "ref-a", "--connect", URI, "--pool", POOL, "--media-volume",
                      MEDIA_VOLUME, "--package-set", str(path))
    assert result.returncode == FAILED
    assert message in result.stderr
    assert host.calls() == []


@pytest.mark.parametrize("package", ["--allow-unauthenticated", "bash; reboot", "Bash", "a b"])
def test_a_package_name_cannot_carry_an_option_or_a_shell_word(host, package):
    result = build(host, packages=["bash", package])
    assert result.returncode == FAILED
    assert host.calls() == []


def load_script():
    """The script as a module, loaded inside the test that asks for it."""
    import importlib.util

    assert SCRIPT.is_file(), f"{SCRIPT} is missing"
    spec = importlib.util.spec_from_file_location("reference_vm_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


def known_state_program() -> str:
    """The program `build` and `verify` run in the guest, read out of the script."""
    return load_script().KNOWN_STATE_PROGRAM


def run_in_pretended_guest(program: str, tree: Path, path: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-", "known-state", str(tree)], input=program,
                          env={"PATH": str(path)}, capture_output=True, text=True, timeout=60)


def known_state_of(host: StandIns, tree: Path) -> dict:
    """Run the guest program on a directory of the test, with stand-ins for what it calls."""
    program = known_state_program()
    guest_bin = host.root / "guest-bin"
    if not guest_bin.exists():
        guest_bin.mkdir()
        for name in GUEST_TOOLS:
            host.install(guest_bin, name)
    result = run_in_pretended_guest(program, tree, guest_bin)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_the_known_state_program_hashes_the_sorted_package_list(host):
    host.world["dpkg_lines"] = ["zsh\t5.9-8", "bash\t5.3-1", "adduser\t3.152",
                                "bash-completion\t1:2.16"]
    host.save()
    answer = known_state_of(host, host.root / "bin")["packages"]
    ordered = ["adduser\t3.152", "bash\t5.3-1", "bash-completion\t1:2.16", "zsh\t5.9-8"]
    assert answer["lines"] == ordered
    listing = "".join(f"{line}\n" for line in ordered).encode()
    assert answer["sha256"] == hashlib.sha256(listing).hexdigest()


def test_the_known_state_program_lists_a_tree_without_times_or_links(host, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "secret").write_text("not under the tree")
    tree = tmp_path_factory.mktemp("tree") / "etc"
    (tree / "a").mkdir(parents=True)
    (tree / "a" / "b").write_text("one\n")
    (tree / "a-b").write_text("two\n")
    (tree / "new\nline").write_text("")
    (tree / "link").symlink_to(outside)
    (tree / "dangling").symlink_to("no/such target")
    (tree / "a" / "b").chmod(0o640)

    first = known_state_of(host, tree)["etc"]
    paths = [line.split(" ")[5] for line in first["lines"]]
    # Bytewise order of whole paths: "a-b" sorts before "a/b".
    assert paths == [str(tree), f"{tree}/a", f"{tree}/a-b", f"{tree}/a/b", f"{tree}/dangling",
                     f"{tree}/link", f"{tree}/new%0Aline"]
    by_path = {line.split(" ")[5]: line.split(" ") for line in first["lines"]}
    uid, gid = str(os.getuid()), str((tree / "a" / "b").stat().st_gid)
    assert by_path[f"{tree}/a/b"] == ["f", "0640", uid, gid, hashlib.sha256(b"one\n").hexdigest(),
                                      f"{tree}/a/b"]
    assert by_path[f"{tree}/link"][:1] + by_path[f"{tree}/link"][4:5] == ["l", str(outside)]
    assert by_path[f"{tree}/dangling"][4] == "no/such%20target"
    assert by_path[f"{tree}/a"][0] == "d"
    assert not any("secret" in line for line in first["lines"])
    assert first["sha256"] == hashlib.sha256(
        "".join(f"{line}\n" for line in first["lines"]).encode()).hexdigest()

    # Times are not part of the state.
    os.utime(tree / "a" / "b", (1, 1))
    os.utime(tree / "a", (2, 2))
    assert known_state_of(host, tree)["etc"] == first

    # Content, mode, a link's target and a new path each are.
    seen = {first["sha256"]}
    (tree / "a" / "b").write_text("ONE\n")
    seen.add(known_state_of(host, tree)["etc"]["sha256"])
    (tree / "a-b").chmod(0o600)
    seen.add(known_state_of(host, tree)["etc"]["sha256"])
    (tree / "dangling").unlink()
    (tree / "dangling").symlink_to("elsewhere")
    seen.add(known_state_of(host, tree)["etc"]["sha256"])
    (tree / "a" / "added").write_text("")
    seen.add(known_state_of(host, tree)["etc"]["sha256"])
    assert len(seen) == 5


def test_the_known_state_program_fails_when_the_package_list_cannot_be_read(host, tmp_path):
    program = known_state_program()
    guest_bin = tmp_path / "empty-bin"
    guest_bin.mkdir()
    result = run_in_pretended_guest(program, tmp_path, guest_bin)
    assert result.returncode != 0
    assert result.stdout == ""


# Writes its process id to a file, then the asked number of bytes to stdout and to stderr,
# and then stays: it ends only when somebody kills it.
SENDS_AND_STAYS = r"""
import os, sys, time
with open(sys.argv[1], "w") as note:
    note.write(str(os.getpid()))
for stream, count in ((sys.stdout, int(sys.argv[2])), (sys.stderr, int(sys.argv[3]))):
    stream.write("x" * count)
    stream.flush()
time.sleep(60)
"""


def gone(pid: int) -> bool:
    """True when no process has this id: it is not running and it is not a zombie."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


@pytest.mark.parametrize("stdout_bytes, stderr_bytes", [(400_000, 0), (0, 400_000),
                                                        (200_000, 200_000)])
def test_the_capped_reader_kills_and_reaps_a_program_that_sends_too_much(
        tmp_path, stdout_bytes, stderr_bytes):
    script = load_script()
    note = tmp_path / "pid"
    threads = threading.active_count()
    argv = [sys.executable, "-c", SENDS_AND_STAYS, str(note), str(stdout_bytes), str(stderr_bytes)]
    with pytest.raises(script.TooLarge, match="a program that stays"):
        script.read_capped(argv, what="a program that stays", timeout=30, cap=300_000)
    assert gone(int(note.read_text()))
    assert threading.active_count() == threads


@pytest.mark.parametrize("stdout_bytes, stderr_bytes", [(400_000, 0), (0, 400_000)])
def test_a_captured_call_without_a_limit_of_its_own_is_capped_too(
        tmp_path, monkeypatch, stdout_bytes, stderr_bytes):
    """A login attempt or a libvirt query names no cap. Its output is still not read
    without end: the guest or libvirt decides how much of it there is."""
    script = load_script()
    monkeypatch.setattr(script, "CAPTURE_CAP", 300_000)
    note = tmp_path / "pid"
    argv = [sys.executable, "-c", SENDS_AND_STAYS, str(note), str(stdout_bytes), str(stderr_bytes)]
    host = script.Host("stand-in:///", boot_timeout=30)
    host.out = open(os.devnull, "w")
    with host.out, pytest.raises(script.TooLarge, match="one SSH login attempt"):
        host.run(argv, what="one SSH login attempt", check=False, show=False, timeout=30)
    assert gone(int(note.read_text()))


def test_a_captured_call_returns_text_and_status_as_before():
    script = load_script()
    host = script.Host("stand-in:///")
    proc = host.run([sys.executable, "-c",
                     "import sys; print('out'); print('err', file=sys.stderr); sys.exit(4)"],
                    what="a small program", check=False, show=False, timeout=30)
    assert (proc.returncode, proc.stdout, proc.stderr) == (4, "out\n", "err\n")
    with pytest.raises(script.Failed, match=r"a small program failed \(exit 4\): err"):
        host.run(proc.args, what="a small program", show=False, timeout=30)


def test_the_capped_reader_returns_status_and_both_streams_up_to_the_cap():
    script = load_script()
    echo = ("import sys\nfor line in sys.stdin:\n    sys.stdout.write(line)\n"
            "sys.stderr.write('warned')\nsys.exit(3)\n")
    sent = "one line of it\n" * 20_000  # more than a pipe holds: reading and writing take turns
    argv = [sys.executable, "-c", echo]
    answer = script.read_capped(argv, what="an echo", timeout=30, cap=len(sent) + len("warned"),
                                stdin_text=sent)
    assert answer == (3, sent.encode(), b"warned")
    with pytest.raises(script.TooLarge):  # one byte less is too little, also on a nonzero exit
        script.read_capped(argv, what="an echo", timeout=30, cap=len(sent) + len("warned") - 1,
                           stdin_text=sent)


def test_the_capped_reader_reaps_a_program_that_closes_its_output_and_stays():
    script = load_script()
    seen = []
    with pytest.raises(script.TimedOut, match="waiting for: a program that went quiet"):
        script.read_capped(["/bin/sh", "-c", "echo $$; exec sleep 60 >&- 2>&-"], sink=seen.append,
                           what="a program that went quiet", timeout=0.3, cap=1000)
    assert gone(int(b"".join(seen)))


class Clock:
    """In place of the script's `time`: the test moves it, and a sleep takes no real time."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def polled(monkeypatch):
    """The script, its clock, a Host, and a `done` that takes `seconds` and says `answer`."""
    script = load_script()
    clock = Clock()
    monkeypatch.setattr(script, "time", clock)
    calls = []

    def done_after(seconds: float, answer):
        def done(first: bool):
            calls.append(first)
            clock.now += seconds
            if isinstance(answer, Exception):
                raise answer
            return answer
        return done

    return script, clock, script.Host(URI), calls, done_after


def test_a_wait_does_not_take_an_answer_that_comes_after_its_deadline(monkeypatch):
    script, clock, host, calls, done_after = polled(monkeypatch)
    with pytest.raises(script.TimedOut, match="timed out after 1 s waiting for: a late yes"):
        host.wait_until(done_after(2, True), timeout=1, what="a late yes")
    assert calls == [True] and host.deadline is None
    host.wait_until(done_after(0.5, True), timeout=1, what="a yes in time")

    # After a pause that ends at the deadline, `done` is not called once more.
    calls.clear()
    with pytest.raises(script.TimedOut, match="timed out after 1 s waiting for: a no"):
        host.wait_until(done_after(0.25, False), timeout=1, what="a no")
    assert calls == [True]


def test_a_wait_tells_its_own_timeout_from_the_time_limit_of_one_call(monkeypatch):
    script, clock, host, calls, done_after = polled(monkeypatch)
    own = script.TimedOut("timed out after 120 s waiting for: one call")
    with pytest.raises(script.TimedOut, match="waiting for: one call"):
        host.wait_until(done_after(120, own), timeout=600, what="the wait")
    with pytest.raises(script.TimedOut, match="timed out after 60 s waiting for: the wait"):
        host.wait_until(done_after(60, own), timeout=60, what="the wait")
    assert host.deadline is None


def test_a_wait_gives_the_programs_it_runs_only_the_time_it_has_left(monkeypatch):
    script, clock, host, calls, done_after = polled(monkeypatch)
    given = []

    def virsh_takes_eight_seconds(argv, **options):
        given.append(options["timeout"])
        clock.now += 8
        return 0, b"running\n", b""

    # A captured call is read by `read_capped`, which gets the time limit.
    monkeypatch.setattr(script, "read_capped", virsh_takes_eight_seconds)
    with pytest.raises(script.TimedOut, match="timed out after 20 s waiting for: the shutdown"):
        host.wait_until(lambda first: host.state("ref-a", show=False) == "shut off", timeout=20,
                        what="the shutdown")
    # 20 s at first; after 8 s of virsh and a 5 s pause, 7 s. Never virsh's usual 120 s.
    assert given == [20, 7]
    assert host.state("ref-a", show=False) == "running" and given[-1] == script.VIRSH_TIMEOUT
