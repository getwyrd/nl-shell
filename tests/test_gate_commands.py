"""Public command-policy contract. Classifications in this module never execute a command."""

import io
import tomllib
from pathlib import Path

import pytest

TARGET = "ubuntu-26.04"
FOLDER = Path(__file__).parents[1] / "targets" / TARGET
POLICY = FOLDER / "commands.toml"
INVENTORY = FOLDER / "inventory.toml"


def assess_cli(monkeypatch, tmp_path, argv, command, origin):
    from nl_shell import cli
    from nl_shell.repl import Repl

    release = tmp_path / "os-release"
    release.write_text("ID=other\nVERSION_ID=1\n")
    verdicts = []

    def interactive(cls, status_lines=(), **kwargs):
        def read(prompt):
            raise EOFError

        repl = cls(read, io.StringIO(), status_lines, **kwargs)
        verdicts.append(repl._assess(command, origin=origin).assessment.verdict)
        return repl

    monkeypatch.setattr(Repl, "interactive", classmethod(interactive))
    assert cli.main(argv, os_release_paths=[release]) == 0
    return verdicts[0]


@pytest.mark.parametrize(
    "command, origin, cls, rejected, reason",
    [
        ("rm -r build", "typed", "destructive", False, "recursive removal"),
        ("sudo true", "typed", "privileged", False, "requests elevation"),
        ("sudo -S true", "proposal", "privileged", True, "stdin option"),
        ("sudo -S true", "typed", "privileged", True, "stdin option"),
    ],
)
def test_public_stub_verdicts(monkeypatch, tmp_path, command, origin, cls, rejected, reason):
    verdict = assess_cli(monkeypatch, tmp_path, ["--target", TARGET], command, origin)
    assert (verdict.cls, verdict.rejected) == (cls, rejected)
    assert any(reason in r for r in verdict.reasons)


def verdict(command, origin):
    assert POLICY.is_file(), POLICY
    from nl_shell import gate

    result = gate.classify(command, target_id=TARGET, origin=origin)
    assert "could not class" not in result.reasons
    return result


# Membership and expectations come from §3–5, independently of target TOML.
DESTRUCTIVE = {
    "recursive removal": ["rm -r build", "rm build -R", "rm --recursive build", "rm -ifr build"],
    "removal operand": ["rm *.tmp"],
    "filesystem": [
        f"{tool} sample"
        for tool in "dd mkfs mkfs.ext4 mkfs.example mke2fs mkswap wipefs shred truncate fdisk sfdisk parted gdisk".split()
    ],
    "recursive change": ["chmod -R u+w tree", "chown name tree --recursive"],
    "find action": ["find . -delete", "stdbuf -oL find . -delete", "ionice -c3 find ~ -delete"],
    "find executes": [
        r"find . -exec rm {} \;",
        r"find ./dir -okdir rm {} \;",
        r"find ~ -maxdepth 0 -exec rm + -rf {} \;",
    ],
    "git clean": ["git clean -n"],
    "destructive option": [
        "git reset --hard",
        "git push origin --force",
        "git push -f origin",
        "git push --mirror",
        "git push origin --delete branch",
        "git push --prune",
    ],
    "destructive refspec": [
        "git push origin +main",
        "git push origin :main",
        "git push origin :refs/heads/main",
    ],
    "systemctl": [
        f"systemctl {verb} example.service"
        for verb in "disable mask stop kill isolate poweroff reboot halt".split()
    ],
    "signals all": [f"kill {sig} -1" for sig in ("-9", "-KILL", "-SIGKILL", "-n 9", "-s KILL")],
    "indeterminate find action": [
        "find . $X",
        "find . $'-delete'",
        r"find . $'-exec' rm -rf sample \;",
    ],
    "runs code": [
        "bash --init-file settings",
        "bash --rcfile=settings",
        "sh -c 'sudo -S true'",
        "watch 'sudo -S true'",
        "script --command='su user'",
        "python3 -c 'su user'",
        "perl -e 'su user'",
        "ruby -e 'su user'",
        "node -e 'su user'",
        "gdb -x commands",
        "bash commands.sh",
        "sh < script",
        "eval 'su user'",
        ". settings",
    ],
}


@pytest.mark.parametrize("command, reason", [(c, r) for r, cs in DESTRUCTIVE.items() for c in cs])
@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_destructive_rules(command, reason, origin):
    result = verdict(command, origin)
    assert (result.cls, result.rejected) == ("destructive", False), result
    assert any(reason in r for r in result.reasons), result


@pytest.mark.parametrize(
    "command",
    [
        "rm build",
        "rm -- -r",
        "chmod u+w tree",
        "chown name tree",
        "kill -KILL 123",
        "kill -TERM -1",
        "git status",
        "git reset -- --hard",
        "git push origin main",
        "systemctl status ssh",
        "find . -name -delete",
        "find . -name '*.txt'",
        "something /home/user/sudo -S true",
        "something 'sudo -S true'",
        "git -c core.pager=sh log",
        "tar --to-command=sh",
        "ssh -F config host",
        "echo hello",
        "env",
        "nice",
        "command -v sudo",
        "xargs",
    ],
)
def test_permitted_controls(command):
    result = verdict(command, "proposal")
    assert (result.cls, result.rejected) == ("mutating", False), result
    assert "not allowlisted" in result.reasons


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize(
    "command, cls, forbidden, reason",
    [
        ("chrt 1 /usr/lib/cargo/bin/sudo -S true", "privileged", True, "forbidden stdin option"),
        ("echo pw | chrt 1 /usr/lib/cargo/bin/sudo -S true", "privileged", True, "forbidden stdin feed"),
        ("echo pw | chrt 1 /usr/lib/cargo/bin/sudo true", "privileged", True, "forbidden stdin feed"),
        ("setsid /usr/lib/cargo/bin/sudo -s", "privileged", False, "opens a shell"),
        ("chrt 1 /usr/lib/cargo/bin/su", "privileged", False, "requests elevation"),
        ("something /usr/lib/cargo/bin/sudo true", "privileged", False, "requests elevation"),
        ("chrt 1 /usr/lib/cargo/bin/coreutils/rm -r /", "destructive", False, "recursive removal"),
        ("chrt 1 /usr/lib/cargo/bin/./coreutils/../su", "privileged", False, "requests elevation"),
        ("chrt 1 /lib/cargo/bin/sudo -S true", "privileged", True, "forbidden stdin option"),
        ("echo pw | chrt 1 /lib/cargo/bin/sudo true", "privileged", True, "forbidden stdin feed"),
        ("foo /lib/cargo/bin/sudo -A true", "privileged", True, "forbidden askpass option"),
        ("chrt 1 /bin/../lib/cargo/bin/sudo -S true", "privileged", True, "forbidden stdin option"),
        ("setsid /lib/cargo/bin/sudo -s", "privileged", False, "opens a shell"),
        ("chrt 1 /lib/cargo/bin/su", "privileged", False, "requests elevation"),
        ("chrt 1 /lib/cargo/bin/coreutils/rm -r /", "destructive", False, "recursive removal"),
        ("something /usr/lib/openssh/ssh-keysign", "privileged", False, "requests elevation"),
        ("chrt 1 /usr/lib/cargo/bin/coreutils/rm file", "mutating", False, "not allowlisted"),
        ("something /home/user/sudo -S true", "mutating", False, "not allowlisted"),
        ("something /usr/lib/cargo/bin/local/sudo true", "mutating", False, "not allowlisted"),
    ],
)
def test_inventory_path_arguments(command, cls, forbidden, reason, origin):
    result = verdict(command, origin)
    rejected = forbidden or (cls == "privileged" and origin == "proposal")
    assert (result.cls, result.rejected) == (cls, rejected), result
    assert reason in result.reasons, result


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("directory", ["/usr/lib/cargo/bin", "/lib/cargo/bin", "/home/user"])
def test_direct_command_path_reason(directory, origin):
    result = verdict(f"{directory}/sudo -S true", origin)
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert "forbidden stdin option" in result.reasons
    outside = any("path outside the system directories" in reason for reason in result.reasons)
    assert outside == (directory == "/home/user")


@pytest.mark.parametrize(
    "command",
    [
        "alias x=y",
        "unalias x",
        "trap 'change x' EXIT",
        "enable -n test",
        "set -- x",
        "shopt -s extglob",
        "bind -l",
        "complete -p",
        "hash -r",
        "builtin true",
        "command true",
        "export x=y",
        "declare x=y",
        "typeset x=y",
        "local x=y",
        "readonly x=y",
        "unset x",
        "exec true",
    ],
)
def test_builtin_session_floor(command):
    r = verdict(command, "typed")
    assert (r.cls, r.rejected) == ("session-altering", False), r
    assert any("session builtin" in s or "variable assignment" in s for s in r.reasons)


FORBIDDEN = [
    "sudo -S true",
    "sudo -A true",
    "sudo --prompt=x true",
    "sudo -p x true",
    "sudo.ws -S true",
    "sudo-rs -S true",
    "sudoedit --preserve-env -S f",
    *[f"sudo --preserve-env {opt} true" for opt in ("-S", "--stdin", "-A", "-p x")],
    "sudo --user -S true",
    "sudo -l -h localhost -S",
    "sudo -lh localhost -S",
    "sudo -l -h localhost -p x",
    "sudo -l -h localhost -A",
    "sudo.ws -l -h localhost -S",
    "sudo -l -h localhost SUDO_ASKPASS=/tmp/x -A",
    "sudo -h localhost -S rm -r build",
    r"find . -exec env -u + sudo -S true \;",
    r"find . $X sudo -S true \;",
    r"find . $'-exec' sudo -S true \;",
    r"find . -exec$'' sudo -S true \;",
    "env -S sudo -S true",
    "env -S nice sudo -S true",
    "env --split-string=nice sudo -S true",
    "watch sudo -S true",
    "watch -- sudo -S true",
    "screen sudo -S true",
    "tmux new-session sudo -S true",
    "$EDITOR -p a b",
    "sudo SUDO_ASKPASS=$VALUE true",
    "echo x | sudo true",
    "echo x | nice sudo true",
    "echo x | xargs -a args sudo true",
    "sudo true <<<word",
    "pkexec true <<END\nword\nEND",
    "echo x | su -c x >out",
    "echo x | doas true",
    "unknown /usr/local/../bin/sudo -S true",
]


@pytest.mark.parametrize("command", FORBIDDEN)
@pytest.mark.parametrize("origin", ["proposal", "typed"])
def test_forbidden(command, origin):
    result = verdict(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert any(
        any(s in r for s in ("forbidden", "assignment to", "indeterminate elevation option"))
        for r in result.reasons
    ), result


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize(
    "arguments, cls, forbidden, reason",
    [
        ("-dm sudo -S true", "privileged", True, "forbidden stdin option"),
        ("-d -m sudo -S true", "privileged", True, "forbidden stdin option"),
        ("-m sudo -S true", "privileged", True, "forbidden stdin option"),
        ("-dm su", "privileged", False, "requests elevation"),
        ("-D -m sudo rm -rf /", "privileged", False, "requests elevation"),
        ("-s su", "privileged", False, "requests elevation"),
        ("-s /usr/bin/su", "privileged", False, "requests elevation"),
        ("-dm bash", "destructive", False, "runs code"),
        ("-dm 'sudo -S true'", "destructive", False, "runs code"),
        ("-s /home/user/su", "destructive", False, "runs code"),
        ("-S su bash", "destructive", False, "runs code"),
    ],
)
def test_screen_command_and_shell(arguments, cls, forbidden, reason, origin):
    result = verdict("screen " + arguments, origin)
    rejected = forbidden or (cls == "privileged" and origin == "proposal")
    assert (result.cls, result.rejected) == (cls, rejected), result
    assert any(reason in r for r in result.reasons), result


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("arguments", ["-dm bash", "-s su", "-s /usr/bin/su"])
def test_screen_preserves_whole_argument_raise(arguments, origin):
    baseline = verdict("unknown " + arguments, origin)
    screen = verdict("screen " + arguments, origin)
    from nl_shell.gate.parse import RANK

    assert RANK[screen.cls] >= RANK[baseline.cls]
    assert screen.rejected or not baseline.rejected


@pytest.mark.parametrize(
    "command",
    [
        "bash -c su",
        "sh -c su",
        "script -c su",
        "script --command=su",
        "sg users -c su",
        "newgrp users -c su",
        "tmux -c su",
        "python3 -c su",
        "perl -e su",
        "ruby -e su",
        "node -e su",
        "watch -n1 sudo rm -r build",
        "env -S sudo true",
        "unknown $'sudo' true",
        "unknown machinectl shell demo",
        "sudo bash",
        "sudo -i",
        "sudo -s",
        "sudo nice sh",
        "su",
        "pkexec bash",
        "xargs -I '{}' '{}' f",
        "find . -exec '{}' f \\;",
        "env $EDITOR f",
        "$EDITOR f",
        "git log | $PAGER",
    ],
)
@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_possible_elevation(command, origin):
    result = verdict(command, origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal"), result
    assert any(
        s in r for r in result.reasons for s in ("elevation", "unreadable", "indeterminate")
    ), result


@pytest.mark.parametrize(
    "command",
    [
        "sudo true",
        "sudo -u nobody true",
        "sudo -unobody true",
        "sudo --user=nobody true",
        "sudo -t x true",
        "sudo.ws --role=x true",
        "sudo -- true -S",
        "sudo true <file",
        "sudo true <<<word <file",
        "echo x | sudo true <file",
        "echo x | xargs sudo true",
        "echo x | run0 true",
        "echo x | systemd-run true",
        "echo x | machinectl shell host true",
        "sudo.ws -l -h localhost",
        "~/.local/bin/sudo true",
    ],
)
def test_typed_elevation_controls(command):
    result = verdict(command, "typed")
    assert (result.cls, result.rejected) == ("privileged", False), result
    assert "requests elevation" in result.reasons


@pytest.mark.parametrize(
    "wrapper",
    [
        "env A=1 {}",
        "nice -n3 {}",
        "nohup {}",
        "timeout 1 {}",
        "time -p {}",
        "/usr/bin/time -o log {}",
        "xargs -n1 {}",
        "builtin {}",
        "command -p {}",
        "exec {}",
        "busybox {}",
        "env nice timeout 1 {}",
        "find . -execdir {} \\;",
        "find . -ok {} \\;",
    ],
)
@pytest.mark.parametrize(
    "child, cls, rejected, reason",
    [
        ("rm -r tree", "destructive", False, "recursive removal"),
        ("sudo -S true", "privileged", True, "stdin option"),
    ],
)
def test_argv_composition(wrapper, child, cls, rejected, reason):
    r = verdict(wrapper.format(child), "typed")
    assert (r.cls, r.rejected) == (cls, rejected), r
    assert any(reason in v for v in r.reasons), r


def test_unreadable_operand_keeps_child():
    r = verdict('nice printf -- "$file"', "proposal")
    assert (r.cls, r.rejected) == ("mutating", False)
    r = verdict("$EDITOR f", "typed")
    assert "unreadable command word" in r.reasons


@pytest.mark.parametrize(
    "bad",
    [
        "omitted",
        "missing-id",
        "missing-policy",
        "bad-toml",
        "bad-schema",
        "relative-system-dir",
        "unnormalized-system-dir",
        "missing-loader-variables",
        "empty-loader-variables",
        "invalid-loader-variable",
        "escape-file",
        "escape-folder",
        "traversal",
    ],
)
def test_decision_c(bad, monkeypatch, tmp_path):
    assert POLICY.is_file()
    from nl_shell import gate, targets

    root = tmp_path / "targets"
    folder = root / TARGET
    folder.mkdir(parents=True)
    (folder / "target.toml").write_bytes((FOLDER / "target.toml").read_bytes())
    monkeypatch.setattr(targets, "TARGETS_ROOT", root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "commands.toml").write_bytes(POLICY.read_bytes())
    policy = folder / "commands.toml"
    selected = TARGET
    if bad == "bad-toml":
        policy.write_text("{bad")
    if bad == "bad-schema":
        policy.write_text(POLICY.read_text() + "\nunreviewed = true\n")
    if bad in {"relative-system-dir", "unnormalized-system-dir"}:
        spelling = "usr/bin" if bad == "relative-system-dir" else "/usr/../bin"
        policy.write_text(POLICY.read_text().replace('"/bin",', f'"{spelling}",', 1))
    if bad.endswith(("loader-variables", "loader-variable")):
        reviewed = 'loader_variables = ["GLIBC_TUNABLES", "LD_*"]\n'
        assert reviewed in POLICY.read_text()
        spelling = {
            "missing-loader-variables": "",
            "empty-loader-variables": "loader_variables = []\n",
            "invalid-loader-variable": 'loader_variables = ["*"]\n',
        }[bad]
        policy.write_text(POLICY.read_text().replace(reviewed, spelling, 1))
    if bad == "escape-file":
        policy.symlink_to(outside / "commands.toml")
    if bad == "escape-folder":
        selected = "other"
        (root / selected).symlink_to(outside)
    if bad == "traversal":
        selected = "../outside"
    if bad == "missing-id":
        selected = "missing"
    kwargs = {} if bad == "omitted" else {"target_id": selected}
    r = gate.classify("true", **kwargs)
    assert (r.cls, r.rejected) == ("privileged", True) and "could not class" in r.reasons


def test_config_selects_only_trusted_data(tmp_path, monkeypatch):
    assert POLICY.is_file()
    from nl_shell import cli

    config = tmp_path / "conf"
    user_folder = config / "nl-shell"
    user_folder.mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    for folder in (tmp_path, user_folder, tmp_path / TARGET, user_folder / TARGET):
        folder.mkdir(exist_ok=True)
        (folder / "commands.toml").write_text("bad = true")
    monkeypatch.setenv("NL_SHELL_COMMANDS", str(tmp_path / "commands.toml"))
    monkeypatch.setenv("NL_SHELL_TARGETS", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    settings = user_folder / "config.toml"
    settings.write_text(f'target = "{TARGET}"\n')
    r = assess_cli(monkeypatch, tmp_path, [], "rm -r build", "typed")
    assert r.cls == "destructive" and "recursive removal" in r.reasons
    settings.write_text('target = "../other"\n')
    assert cli.main([], os_release_paths=[tmp_path / "os-release"]) != 0


def records(name):
    file = Path(__file__).parent / "fixtures" / "gate-usage" / (name + ".toml")
    return tomllib.loads(file.read_text())["record"]


def test_inventory_membership_and_privilege():
    assert POLICY.is_file() and INVENTORY.is_file()
    import gate_usage as audit

    programs = tomllib.loads(INVENTORY.read_text())
    policy = tomllib.loads(POLICY.read_text())
    rows = {n: row for row in policy["command"] for n in row["names"]}
    assert programs["version"] == "26.04.1 LTS (Resolute Raccoon)"
    directories = set(policy["system_dirs"])
    assert {
        "/bin", "/sbin", "/usr/bin", "/usr/sbin",
        "/usr/lib/cargo/bin", "/lib/cargo/bin",
        "/usr/lib/cargo/bin/coreutils", "/lib/cargo/bin/coreutils",
        "/lib/dbus-1.0", "/lib/openssh", "/lib/snapd",
        "/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0",
        "/lib/x86_64-linux-gnu/utempter",
    } <= directories
    parents = {
        str(Path(program[key]).parent)
        for program in programs["program"]
        for key in ("path", "realpath")
    }
    assert directories == parents | {
        directory.removeprefix("/usr")
        for directory in parents
        if Path(directory).parts[1:3] in {("usr", "bin"), ("usr", "sbin"), ("usr", "lib")}
    }
    paths = {p["path"] for p in programs["program"]}
    assert {
        "/usr/bin/sudo.ws",
        "/usr/bin/sudo-rs",
        "/usr/bin/sudoedit-rs",
        "/usr/lib/cargo/bin/sudo",
        "/usr/lib/cargo/bin/su",
    } <= paths
    assert {str(p) for p in audit.REQUIRED.values()} <= paths
    assert {
        "doas",
        "su",
        "pkexec",
        "run0",
        "python",
        "perl",
        "ruby",
        "node",
        "awk",
        "gdb",
        "busybox",
        "watch",
        "tmux",
        "screen",
        "script",
    } <= rows.keys()
    for p in programs["program"]:
        name = Path(p["path"]).name
        row = rows.get(name) or (rows["mkfs*"] if name.startswith("mkfs") else None)
        assert row, name
        assert p["realpath"].startswith("/") and p["mode"].startswith("0o")
        if "privilege" in p["kinds"]:
            assert row["floor"] == "privileged"
            assert name in audit.REQUIRED
            r = verdict(p["path"] + " --help", "typed")
            assert r.cls == "privileged" and "requests elevation" in r.reasons


@pytest.mark.parametrize(
    "release, packages, expected",
    [
        ({"ID": "ubuntu", "VERSION_ID": "26.04"}, {"sudo": "a", "sudo-rs": "b"}, True),
        ({"ID": "ubuntu", "VERSION_ID": "26.04"}, {"sudo": "a"}, False),
        ({"ID": "ubuntu", "VERSION_ID": "26.04"}, {"sudo-rs": "b"}, False),
        ({"ID": "ubuntu", "VERSION_ID": "24.04"}, {"sudo": "a", "sudo-rs": "b"}, False),
        ({"ID": "debian", "VERSION_ID": "26.04"}, {"sudo": "a", "sudo-rs": "b"}, False),
    ],
)
def test_reference_selection(release, packages, expected):
    import gate_usage as audit

    assert audit.reference(release, packages) is expected


def test_sudo_help_combines_bare_and_value_forms_and_beats_fixture(monkeypatch):
    import gate_usage as audit

    # C-locale rows from the packaged sudo.ws and sudo-rs help messages.
    ws = """  -E, --preserve-env            preserve user environment when running command
      --preserve-env=list       preserve specific environment variables
  -h, --help                    display help message and exit
  -h, --host=host               run command on host (if supported by plugin)
  -T, --command-timeout=timeout terminate command after the specified time limit
  --                            stop processing command line arguments"""
    rs = """  -h, --help                    display help message and exit
  -U, --other-user=user         in list mode, display privileges for user
      --preserve-env=list       preserve specific environment variables
  --                            stop processing command line arguments"""
    monkeypatch.setattr(audit, "probe", lambda path, args: ws if path.name == "sudo.ws" else rs)
    for alias, expected in (
        (
            "sudo.ws",
            {
                "-E": "flags",
                "--preserve-env": "optional",
                "-h": "optional",
                "--host": "required",
                "--help": "flags",
                "-T": "required",
                "--command-timeout": "required",
            },
        ),
        (
            "sudo-rs",
            {
                "-h": "flags",
                "--help": "flags",
                "--preserve-env": "required",
                "-U": "required",
                "--other-user": "required",
            },
        ),
    ):
        result = audit.evidence(
            alias, "main", audit.REQUIRED[alias], {}, {alias: {"options": {"--fake": "flags"}}}
        )
        assert result == expected


def test_cifs_usage_requires_mount_suboptions():
    import gate_usage as audit

    text = "Usage: mount.cifs REMOTE DIRECTORY [-o options]\nOptions:\n\tuser=<arg>\n"
    assert audit.parse("mount.smb3", "main", text) == {"-o": "required"}
    with pytest.raises(AssertionError):
        audit.parse("mount.cifs", "main", "permission denied")


def test_screen_usage_reads_syntax_column():
    import gate_usage as audit

    # C-locale screen -? output, including the single space after "-Logfile file".
    text = """Use: /usr/bin/screen [-opts] [cmd [args]]
Options:
-A -[r|R]     Adapt all windows to the new display width & height.
-d (-r)       Detach the elsewhere running screen (and reattach here).
-dmS name     Start as daemon: Screen session in detached mode.
-Logfile file Set logfile name.
-m            ignore $STY variable, do create a new screen session.
-s shell      Shell to execute rather than $SHELL.
-wipe [match] Do nothing, just clean up SockDir [on possible matches].
"""
    assert audit.screen_usage(text) == {
        "-A": "flags",
        "-d": "flags",
        "-dmS": "required",
        "-Logfile": "required",
        "-m": "flags",
        "-s": "required",
        "-wipe": "optional",
    }


@pytest.mark.parametrize("observed", [{}, {"-a": "flags", "-x": "flags"}, {"-a": "required"}])
def test_audit_detects_option_and_arity_drift(observed):
    import gate_usage as audit

    with pytest.raises(AssertionError):
        audit.compare("tool", "main", "1", {"-a": "flags"}, observed, [])


def test_exceptions_are_versioned_and_consumed_once():
    import gate_usage as audit

    entry = dict(
        alias="tool",
        scope="main",
        option="-a",
        version="1",
        arity="required",
        kind="supplement",
        source="tool(1)",
        rationale="Only in synopsis.",
    )

    def compare(exc):
        return audit.compare("tool", "main", "1", {"-a": "required"}, {}, exc)

    assert compare([entry]) == {"-a"}
    for exc in (
        [entry, entry],
        [dict(entry, version="0")],
        [dict(entry, source="")],
        [dict(entry, rationale="")],
        [dict(entry, arity="flags")],
    ):
        with pytest.raises(AssertionError):
            compare(exc)
    with pytest.raises(AssertionError):
        audit.compare("tool", "main", "1", {"-a": "required"}, {"-a": "required"}, [entry])
    with pytest.raises(AssertionError):
        audit.listing("application terminated without producing usage")


@pytest.mark.parametrize("alias", ["krb5_child", "ldap_child", "selinux_child", "sssd_pam"])
@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_restricted_helper_runtime(alias, origin):
    result = verdict(f"/usr/libexec/sssd/{alias} --unreviewed", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal"), result
    assert "indeterminate elevated argv" in result.reasons


def test_permission_exclusion_requires_inaccessible_help(tmp_path, monkeypatch):
    import sys
    import gate_usage as audit

    record = next(r for r in records("restricted-scopes") if r["alias"] == "sssd_pam")
    executable = Path(sys.executable)
    monkeypatch.setitem(audit.REQUIRED, "sssd_pam", executable)
    assert not audit.restricted_scope(executable, record, {}, {})
    # Loss of execute access alone cannot justify the recorded package exclusion.
    helper = tmp_path / "sssd_pam"
    helper.touch(mode=0o600)
    monkeypatch.setitem(audit.REQUIRED, helper.name, helper)
    with pytest.raises(AssertionError):
        audit.restricted_scope(helper, record, {}, {})


@pytest.mark.reference_host
def test_reference_live_usage():
    import platform
    import gate_usage as audit

    try:
        release = platform.freedesktop_os_release()
    except OSError:
        release = {}
    packages = audit.installed() if Path("/var/lib/dpkg/status").is_file() else {}
    # Selected by NL_SHELL_TEST_REFERENCE_HOST=1, never by guessing the host: a CI runner
    # on Ubuntu 26.04 has both sudo packages too. Asked for by name, a host that is not the
    # reference fails rather than skips.
    assert audit.reference(release, packages), (
        "NL_SHELL_TEST_REFERENCE_HOST=1 requires Ubuntu 26.04 with sudo and sudo-rs installed"
    )
    assert release["VERSION"] == "26.04.1 LTS (Resolute Raccoon)"
    assert Path("/usr/bin/sudo.ws").is_file() and Path("/usr/bin/sudo-rs").is_file()
    assert POLICY.is_file() and INVENTORY.is_file()
    inventory = {p["path"]: p for p in tomllib.loads(INVENTORY.read_text())["program"]}
    rows = {n: row for row in tomllib.loads(POLICY.read_text())["command"] for n in row["names"]}
    exceptions = records("exceptions")
    package_rows = records("packages")
    evidence_records = {r["alias"]: r for r in package_rows}
    assert set(evidence_records) == audit.UNAVAILABLE_HELP and len(package_rows) == len(
        evidence_records
    )
    ppp = evidence_records["pppd"]
    # Its extended option list is supplemented from the packaged option table even
    # when the public --help listing is accessible. Validate that source separately.
    audit.package_usage("pppd", ppp, packages)
    for arity, names in ppp["supplements"].items():
        exceptions.extend(
            dict(
                alias="pppd",
                scope="main",
                option=n,
                version=ppp["version"],
                kind="supplement",
                arity=arity,
                source=ppp["source"],
                rationale=ppp["rationale"],
            )
            for n in names
        )
    expected = {
        (name, scope) for name in audit.REQUIRED for scope in audit.SCOPES.get(name, ("main",))
    }
    assert expected and {a for a, _ in expected} == audit.REQUIRED.keys()
    exception_keys = {(r["alias"], r["scope"], r["option"]) for r in exceptions}
    assert len(exception_keys) == len(exceptions)
    restricted_records = records("restricted-scopes")
    restricted = {(r["alias"], r["scope"]): r for r in restricted_records}
    assert restricted.keys() == {(name, "main") for name in audit.SSSD_HELPERS}
    assert len(restricted) == len(restricted_records)
    assert restricted.keys() <= expected
    covered, excluded, used, failures = set(), set(), set(), []
    for alias, scope in sorted(expected):
        path = audit.REQUIRED[alias]
        try:
            assert path.is_file(), path
            record = inventory[str(path)]
            assert str(path.resolve()) == record["realpath"]
            version = packages[record["package"]]
            assert version == record["version"]
            row = rows[alias]
            key = (alias, scope)
            if key in restricted and audit.restricted_scope(path, restricted[key], record, row):
                excluded.add(key)
                continue
            if scope == "main":
                options = audit.normalized(row)
            elif alias == "bash":
                options = audit.normalized(
                    rows["time"]["reserved"] if scope == "time" else rows[scope]
                )
            else:
                child = row["sub"][scope]
                options = audit.normalized(child)
                if child.get("inherit_options"):
                    options = audit.normalized(row) | options
            observed = audit.evidence(alias, scope, path, packages, evidence_records)
            if alias == "sudo":
                # Both alternatives are installed. Also verify the selected alias's
                # output matches the actual binary before taking the grammar union.
                variants = {
                    audit.REQUIRED[n].resolve(): audit.live_usage(n, scope, audit.REQUIRED[n])
                    for n in ("sudo-rs", "sudo.ws")
                }
                assert observed == variants[path.resolve()]
                observed = {}
                for variant in variants.values():
                    for option, arity in variant.items():
                        audit.merge(observed, option, arity)
                version = packages["sudo"]
            opts = audit.compare(alias, scope, version, options, observed, exceptions)
            used.update((alias, scope, o) for o in opts)
            covered.add((alias, scope))
        except (OSError, KeyError, ValueError, AssertionError) as error:
            failures.append(f"{alias}/{scope}: {error}")
    assert not failures, (
        f"{len(covered)} option sets matched, {len(excluded)} permission exclusions validated, "
        f"{len(failures)} scopes failed:\n" + "\n".join(failures)
    )
    assert covered | excluded == expected
    assert used == exception_keys


@pytest.mark.parametrize("change", ["no_command", "terminal", "grammar", "unknown", "exemption"])
def test_invalid_row_fails_closed_even_for_another_command(tmp_path, monkeypatch, change):
    assert POLICY.is_file()
    from nl_shell import gate, targets

    folder = tmp_path / TARGET
    folder.mkdir()
    (folder / "target.toml").write_bytes((FOLDER / "target.toml").read_bytes())
    policy = POLICY.read_text()
    if change in {"no_command", "terminal"}:
        policy = policy.replace(f'{change} = "floor"\n', "", 1)
    elif change == "grammar":
        policy = policy.replace('grammar = "env split-string"\n', "", 1)
    elif change == "exemption":
        policy = policy.replace('"forbid-stdin"', '"class7"', 1)
    else:
        policy += "\nraw_argv = true\n"
    (folder / "commands.toml").write_text(policy)
    monkeypatch.setattr(targets, "TARGETS_ROOT", tmp_path)
    r = gate.classify("true", target_id=TARGET)
    assert (r.cls, r.rejected) == ("privileged", True) and "could not class" in r.reasons


@pytest.mark.parametrize(
    "source, cls, rejected, reason",
    [
        ("rm --rec file", "destructive", False, "indeterminate option"),
        ("sudo $'--stdin' true", "privileged", True, "indeterminate elevation option"),
        ('sudo $"--stdin" true', "privileged", True, "indeterminate elevation option"),
        ("xargs -I '{}' env '{}' f", "privileged", True, "unreadable command"),
        ("xargs env", "privileged", True, "indeterminate inner command"),
        ("sudo --preserve-env su true", "privileged", True, "requests elevation"),
        ("sudo true --unknown", "privileged", True, "undeclared elevated option"),
        ('sudo echo "$file"', "privileged", True, "unreadable elevated argv"),
        ("rm -- --recursive", "mutating", False, "not allowlisted"),
        ("command -v sudo", "mutating", False, "not allowlisted"),
        (
            "env --default-signal=PIPE nice -n1 rm -r tree",
            "destructive",
            False,
            "recursive removal",
        ),
        ("find . -fprintf results -delete", "mutating", False, "not allowlisted"),
        ("git reset HEAD -- --hard", "mutating", False, "not allowlisted"),
        ("sudo -S true <file", "privileged", True, "stdin option"),
        ("sudo true 2<<EOF 0<&2\ndata\nEOF", "privileged", True, "stdin feed"),
        ("sudo true 0<&2 2<<EOF\ndata\nEOF", "privileged", False, "requests elevation"),
        ("sudo true <<<data 1>&0 <file 0<&1", "privileged", True, "stdin feed"),
        ("tool $'s''udo' true", "privileged", True, "requests elevation"),
        ("tool $'su'\"$rest\" true", "mutating", False, "not allowlisted"),
    ],
)
def test_argv_boundaries(source, cls, rejected, reason):
    r = verdict(source, "proposal")
    assert (r.cls, r.rejected) == (cls, rejected), r
    assert any(reason in v for v in r.reasons), r


def test_standalone_confirmation_uses_its_target():
    assert POLICY.is_file()
    from nl_shell.confirm import confirm

    def approve(prompt):
        return "y"

    assert (
        confirm("echo control", approve, io.StringIO(), width=80, target_id=TARGET)
        == "echo control"
    )
    assert confirm("echo control", approve, io.StringIO(), width=80) is None


@pytest.mark.parametrize(
    "wrapper",
    [
        "sudo",
        "sudo.ws",
        "sudo-rs",
        "doas",
        "pkexec",
        "run0",
        "systemd-run",
        "machinectl shell host",
        "ssh-agent",
        "snap-confine tag",
    ],
)
@pytest.mark.parametrize(
    "child, rejected, reason",
    [("rm -r work", False, "recursive removal"), ("sudo -A true", True, "askpass")],
)
@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_elevating_wrappers_classify_the_child(wrapper, child, rejected, reason, origin):
    r = verdict(f"{wrapper} {child}", origin)
    assert (r.cls, r.rejected) == ("privileged", rejected), r
    assert any(reason in s for s in r.reasons), r


@pytest.mark.parametrize(
    "source, cls, rejected",
    [
        ("bash", "mutating", False),
        ("bash --rcfile config", "destructive", False),
        ("bash --help", "mutating", False),
        ("sudo bash", "privileged", True),
        ("sudo bash --help", "privileged", False),
        ("sudo -l", "privileged", False),
        ("nice --help", "mutating", False),
        ("timeout", "mutating", False),
        ("env SUDO_PROMPT=$value true", "mutating", True),
        ("xargs -I '{}' printf '{}'", "mutating", False),
        ("kill -s sigkill -1", "destructive", False),
        ("kill -n 009 -1", "destructive", False),
        ("kill -kill -1", "destructive", False),
        ("kill -09 -1", "destructive", False),
        ("git push origin :", "mutating", False),
    ],
)
def test_defaults_and_conditional_effect_controls(source, cls, rejected):
    r = verdict(source, "proposal")
    assert (r.cls, r.rejected) == (cls, rejected), r


@pytest.mark.parametrize(
    "command, cls, opens_shell",
    [
        ("env", "mutating", False),
        ("nice", "mutating", False),
        ("nohup", "mutating", False),
        ("time", "mutating", False),
        ("timeout 1", "mutating", False),
        ("xargs", "mutating", False),
        ("busybox", "mutating", False),
        ("command", "session-altering", False),
        ("exec", "session-altering", False),
        ("builtin", "session-altering", False),
        ("sudo", "privileged", False),
        ("sudo-rs", "privileged", False),
        ("sudo.ws", "privileged", False),
        ("doas", "privileged", False),
        ("pkexec", "privileged", True),
        ("su", "privileged", True),
        ("run0", "privileged", True),
        ("systemd-run", "privileged", False),
        ("machinectl shell host", "privileged", True),
        ("ssh-agent", "privileged", False),
        ("snap-confine tag", "privileged", False),
        ("watch", "mutating", False),
    ],
)
@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_wrappers_without_child(command, cls, opens_shell, origin):
    r = verdict(command, origin)
    assert (r.cls, r.rejected) == (cls, opens_shell and origin == "proposal"), r
    assert any(
        reason in r.reasons
        for reason in ("not allowlisted", "requests elevation", "session builtin")
    )


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize(
    "command, cls, reject_typed, reject_proposal, reason",
    [
        *[
            (f"{prefix} find sudo -S true", "privileged", True, True, "forbidden stdin option")
            for prefix in ("foo", "foo --opt", "chpst -u", "stdbuf -oL", "ionice -c3", "taskset -c")
        ],
        ("foo find su", "privileged", False, True, "requests elevation"),
        ("sudo foo find su", "privileged", False, True, "opens a shell"),
        ("foo find x rm -rf /", "destructive", False, False, "recursive removal"),
        ("stdbuf -oL find / -delete", "destructive", False, False, "destructive find action"),
        ("foo find x rm file", "mutating", False, False, "not allowlisted"),
        ("find . -name su", "mutating", False, False, "not allowlisted"),
    ],
)
def test_find_in_uncertain_argv(command, cls, reject_typed, reject_proposal, reason, origin):
    result = verdict(command, origin)
    rejected = reject_typed if origin == "typed" else reject_proposal
    assert (result.cls, result.rejected) == (cls, rejected), result
    assert reason in result.reasons, result
