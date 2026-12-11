"""Read C-locale package usage. Probe only the explicitly reviewed, non-executing modes."""

import os
import re
import stat
import subprocess
from pathlib import Path


def installed():
    fields = {}
    packages = {}
    for line in (Path("/var/lib/dpkg/status").read_text() + "\n").splitlines():
        if not line:
            if fields.get("Status") == "install ok installed":
                packages[fields["Package"]] = fields["Version"]
            fields = {}
        elif not line.startswith(" ") and ": " in line:
            key, value = line.split(": ", 1)
            fields[key] = value
    return packages


def reference(release, packages):
    return (
        release.get("ID") == "ubuntu"
        and release.get("VERSION_ID") == "26.04"
        and bool(packages.get("sudo"))
        and bool(packages.get("sudo-rs"))
    )


def probe(path, args):
    p = subprocess.run(
        [str(path), *args],
        cwd="/",
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        timeout=5,
        env={
            "LC_ALL": "C",
            "PATH": "/usr/bin:/usr/sbin",
            "SYSTEMD_COLORS": "0",
            "TERM": "dumb",
            "HOME": "/nonexistent",
            "COLUMNS": "160",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        },
    )
    return p.stdout + p.stderr


def merge(out, name, arity):
    # A bare row plus a separate value-bearing row (sudo -h and --preserve-env).
    old = out.get(name, arity)
    out[name] = arity if old == arity else "optional"


# Match the documented option field, including a single space before the prose.
_NAME = r"--(?:\[no-\])?[\w][\w.-]*|-[\w?@]|-(?=,)"
_VALUE = r"<[^>]+>(?:[:=]<[^>]+>)*|/proc/<pid>/ns/user|\([^()]+\)|[A-Z][A-Z_0-9,-]*(?:\.{3})?"
_FORM = re.compile(
    rf"(?P<name>{_NAME})(?P<value>\[=[^\s]*\]|\[(?:<[^>]+>|[A-Z][\w-]*)\]|=[^\s,]*"
    rf"|[ ](?:{_VALUE})(?=\s|,|$))?"
)


def listing(text):
    result = {}
    saw = False
    if "Options:\n" in text:
        text = text.partition("Options:\n")[2].split("\nExit status:", 1)[0]
    for raw in text.splitlines():
        line = raw.expandtabs().strip()
        if not line.startswith("-") or raw.startswith(" " * 20):
            continue
        if re.match(r"^--(?:\s|$)", line):
            saw = True
            continue
        forms = []
        while True:
            match = _FORM.match(line)
            assert match, raw
            spelling, value = match.groups()
            forms.append((spelling.removesuffix("..."), value or ""))
            tail = line[match.end() :]
            alias = re.match(r"^(?:,\s*| +)(?=-\S)", tail)
            if alias:
                line = tail[alias.end() :]
                continue
            assert not tail or tail[0].isspace(), raw
            break
        saw = True
        arity = (
            "optional"
            if any(v.startswith("[") for _, v in forms)
            else ("required" if any(v for _, v in forms) else "flags")
        )
        for name, _ in forms:
            if "[no-]" in name:
                merge(result, name.replace("[no-]", ""), arity)
                merge(result, name.replace("[no-]", "no-"), "flags")
            else:
                merge(result, name, arity)
    assert saw and result, "unrecognized option listing: " + text[:160]
    return result


def cifs_suboptions(text):
    assert re.search(r"(?im)^\s*(?:usage:.*)?mount\.(?:cifs|smb3)\b", text), text[:200]
    assert re.search(r"(?im)^\s*Options:\s*\n\s*user=", text), text[:200]
    assert "-o" in text
    return {"-o": "required"}


def synopsis(text, heading):
    block = text.split("\n\n", 1)[0]
    assert heading in block
    tokens = re.findall(r"(?<![\w-])(--[\w-]+|-[a-zA-Z0-9]+)(\[=|=|\s*<|\s+[a-z]+(?=\]))?", block)
    assert tokens
    result = {}
    for name, arg in tokens:
        merge(result, name, "optional" if arg == "[=" else "required" if arg else "flags")
    return result


def find_usage(text):
    assert (
        "Expression may consist of:" in text and "Actions:" in text and "-execdir COMMAND" in text
    )
    block = text.split("Operators (", 1)[1].partition("Valid arguments for -D")[0]
    before = "\n".join(line for line in block.splitlines() if line.startswith(" "))
    result = {}
    for name, value in re.findall(
        r"(?<![\w-])(--?[a-zA-Z0-9_-]+)(?: ([A-Z][A-Z0-9]*|\[bcdpfls|\[-/\]MODE))?", before
    ):
        if name in {"-and", "-a", "-or", "-o"}:
            value = ""
        result[name] = "required" if value and not value.startswith("EXPR") else "flags"
    result.pop("-Olevel", None)
    result.pop("-D", None)
    assert "[-H] [-L] [-P] [-Olevel] [-D debugopts]" in text
    assert "-fprintf FILE FORMAT" in text
    result.update(dict.fromkeys(("-H", "-L", "-P"), "flags"))
    result.update({"-O": "required", "-D": "required", "-regextype": "required", "-fprintf": "two"})
    return result


def parse(alias, scope, text):
    if alias in {"mount.cifs", "mount.smb3"}:
        return cifs_suboptions(text)
    if alias in {"mount.ntfs", "mount.ntfs-3g", "ntfs-3g"}:
        assert re.search(r"Usage:\s+ntfs-3g \[-o option\[,\.\.\.\]\]", text)
        return {"-o": "required"}
    if alias == "find":
        return find_usage(text)
    if alias == "pkexec":
        return synopsis(text, "pkexec --version")
    if alias == "git" and scope == "main":
        return synopsis(text, "usage: git")
    return listing(text)


def compare(alias, scope, version, policy, evidence, exceptions):
    """Apply each reviewed delta exactly once to the option side it documents."""
    expected = dict(policy)
    actual = dict(evidence)
    used = set()
    for entry in exceptions:
        if (alias, scope) != (entry["alias"], entry["scope"]):
            continue
        option = entry["option"]
        assert option not in used
        used.add(option)
        assert version and version == entry["version"]
        assert entry["source"].strip() and entry["rationale"].strip()
        arity = entry["arity"]
        assert arity in {"flags", "optional", "required", "maybe_next", "two"}
        if entry["kind"] == "supplement":
            assert option not in actual and expected[option] == arity
            actual[option] = arity
        elif entry["kind"] == "exclude":
            assert entry["runtime"].strip() and option not in actual
            assert expected.pop(option) == arity
        else:
            assert entry["kind"] == "arity" and entry["runtime"].strip()
            assert actual[option] == entry["observed"] != arity and expected[option] == arity
            actual[option] = arity
    assert actual == expected, (
        alias,
        scope,
        expected.items() - actual.items(),
        actual.items() - expected.items(),
    )
    return used


def short_synopsis(text, program):
    """BSD-style synopsis, e.g. [-DdTU] [-a bind_address]."""
    start = text.index("usage: " + program)
    block = text[start:].split("\n\n")[0]
    result = {}
    for letters, value in re.findall(r"(?<!\w)-([a-zA-Z]+)(?: ([a-z_]+)(?=\]))?", block):
        if len(letters) > 1:
            assert not value
        for c in letters:
            result["-" + c] = "required" if value else "flags"
    assert result
    return result


# Probe paths and scopes are independent of the inventory and the production table.
BIN = """sudo sudo.ws sudo-rs sudoedit sudoedit-rs su su-rs pkexec env nice timeout nohup
time xargs find git systemctl machinectl run0 systemd-run busybox newgrp sg chage chfn
chsh crontab expiry fusermount fusermount3 gpasswd mount mtr-packet newgidmap newuidmap
ntfs-3g passwd ping ping4 ping6 ssh-agent umount script watch screen bash""".split()
SBIN = (
    "mount.cifs mount.smb3 mount.ntfs mount.ntfs-3g pam_extrausers_chkpwd pppd unix_chkpwd".split()
)
REQUIRED = {n: Path("/usr/bin") / n for n in BIN} | {n: Path("/usr/sbin") / n for n in SBIN}
REQUIRED.update(
    {
        "dbus-daemon-launch-helper": Path("/usr/lib/dbus-1.0/dbus-daemon-launch-helper"),
        "ssh-keysign": Path("/usr/lib/openssh/ssh-keysign"),
        "snap-confine": Path("/usr/lib/snapd/snap-confine"),
        "utempter": Path("/usr/lib/x86_64-linux-gnu/utempter/utempter"),
        "gst-ptp-helper": Path(
            "/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper"
        ),
        "camel-lock-helper-1.2": Path("/usr/libexec/camel-lock-helper-1.2"),
        "spice-client-glib-usb-acl-helper": Path("/usr/libexec/spice-client-glib-usb-acl-helper"),
    }
)
SSSD_HELPERS = {"krb5_child", "ldap_child", "selinux_child", "sssd_pam"}
for _name in SSSD_HELPERS:
    REQUIRED[_name] = Path("/usr/libexec/sssd") / _name

SCOPES = {
    "git": ("main", "clean", "reset", "push", "status"),
    "systemctl": (
        "main",
        "disable",
        "mask",
        "stop",
        "kill",
        "isolate",
        "poweroff",
        "reboot",
        "halt",
    ),
    "machinectl": ("main", "shell"),
    "bash": ("main", "builtin", "command", "exec", "time"),
}
UNAVAILABLE_HELP = {
    "dbus-daemon-launch-helper",
    "pam_extrausers_chkpwd",
    "unix_chkpwd",
    "utempter",
    "mtr-packet",
    "pppd",
    "ssh-keysign",
    "camel-lock-helper-1.2",
    "spice-client-glib-usb-acl-helper",
    "gst-ptp-helper",
    "snap-confine",
}


def package_usage(alias, record, versions):
    # This route is selected only for a named private protocol or inaccessible helper.
    # A failed ordinary public help probe must fail the audit.
    import gzip

    assert versions[record["package"]] == record["version"]
    assert record["alias"] == alias and record["source"].strip() and record["rationale"].strip()
    path = Path(record["source"])
    contents = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    if "sha256" in record:
        import hashlib

        assert hashlib.sha256(contents).hexdigest() == record["sha256"]
    assert record["witnesses"] and all(w.encode() in contents for w in record["witnesses"]), alias
    assert record["usage"].strip() and isinstance(record["options"], dict)
    return record["options"]


def normalized(row):
    return {
        option: ("optional" if arity == "union" else arity)
        for arity in ("flags", "required", "optional", "union", "maybe_next", "two")
        for option in row.get(arity, ())
    }


def restricted_scope(path, record, inventory, row):
    """Validate a reviewed permission exclusion, only while live help is inaccessible."""
    if os.access(path, os.X_OK):
        return False
    alias = record["alias"]
    assert alias in SSSD_HELPERS and path == REQUIRED[alias] and record["scope"] == "main"
    assert stat.S_IMODE(path.stat().st_mode) == 0o750
    package = record["package"]
    assert package == inventory["package"] and record["version"] == inventory["version"]
    source = Path(record["source"])
    assert source == Path("/var/lib/dpkg/info") / f"{package}.md5sums"
    assert re.fullmatch(r"[a-f0-9]{32}", record["digest"])
    entry = record["digest"] + "  " + str(path.relative_to("/"))
    assert entry in source.read_text().splitlines()
    assert record["rationale"].strip() and record["runtime"].strip()
    assert row["mode"] == "operands" and row["floor"] == "privileged" and not normalized(row)
    return True


def screen_usage(text):
    assert "Options:" in text and "[-opts] [cmd [args]]" in text
    opts = {}
    for line in text.partition("Options:\n")[2].splitlines():
        if not line.startswith("-"):
            continue
        # screen -? prints a 14-column syntax field, even when the description
        # begins with a lowercase verb. Only the syntax can consume an argv word.
        assert line[13:14] == " " and line[14:].strip(), line
        name, _, argument = line[:14].strip().partition(" ")
        if not argument or argument in {"-[r|R]", "(-r)", "-RR"}:
            arity = "flags"
        elif re.fullmatch(r"\[[a-z]+\]", argument):
            arity = "optional"
        else:
            assert re.fullmatch(r"[a-z]+", argument), line
            arity = "required"
        merge(opts, name, arity)
    assert opts
    return opts


def bash_usage(text):
    assert "GNU long options:" in text and "Shell options:" in text
    long, short = text.split("GNU long options:")[1].split("Shell options:")
    result = {name: "flags" for name in long.split()}
    for line in short.splitlines()[:3]:
        for group in re.findall(r"(?<!\S)-([a-zA-Z]+)", line):
            result.update({"-" + c: "flags" for c in group})
        for opt in re.findall(r"(-[a-zA-Z]) (?:command|shopt_option|option)", line):
            result[opt] = "required"
    return result


def live_usage(alias, scope, path):
    if alias == "bash" and scope != "main":
        # Only fixed Bash help builtins; classifier input cannot reach this process.
        assert scope in SCOPES["bash"]
        usage = probe(path, ["--noprofile", "--norc", "-c", "help -s " + scope]).strip()
        assert usage.startswith(scope + ": " + scope + " ")
        if scope == "builtin":
            assert usage.endswith("[shell-builtin [arg ...]]")
            return {}
        return short_synopsis("usage: " + usage.split(": ", 1)[1], scope)
    if alias == "git" and scope != "main":
        return listing(probe(path, [scope, "-h"]))
    if alias in {"systemctl", "machinectl"} and scope != "main":
        # Options are global for these commands. Check presence of this verb in
        # the same live help that supplies its inherited option grammar.
        text = probe(path, ["--help"])
        assert re.search(r"^  " + re.escape(scope) + r"(?:\s|$)", text, re.M), scope
        return listing(text)
    if alias in {"newuidmap", "newgidmap"}:
        text = probe(path, [])
        assert re.search(r"<pid>.*<.*id>.*<.*id>.*<count>", text, re.I), text
        return {}
    if alias == "pppd":
        text = probe(path, ["--help"])
        assert "where options are:" in text and "See pppd(8) for more options." in text
        entries = re.findall(r"^   ([a-z][a-z-]+)( <[^>]+>)? {2,}\S", text, re.M)
        assert entries
        return {name: "required" if value else "flags" for name, value in entries}
    if alias == "ssh-agent":
        return short_synopsis(probe(path, ["-?"]), alias)
    if alias == "screen":
        return screen_usage(probe(path, ["-?"]))
    if alias == "bash":
        return bash_usage(probe(path, ["--help"]))
    text = probe(path, ["-h"] if alias in {"ping", "ping4", "ping6", "crontab"} else ["--help"])
    if alias == "busybox":
        assert "busybox --list[-full]" in text and "busybox --install [-s] [DIR]" in text
        return {"--list": "flags", "--list-full": "flags", "--install": "optional", "-s": "flags"}
    if alias in {"sg", "newgrp"}:
        assert "<group> [[-c] <command>]" in text
        return listing(text) | {"-c": "required"}
    return parse(alias, scope, text)


def evidence(alias, scope, path, packages, records):
    if alias in UNAVAILABLE_HELP:
        if alias in {"pppd", "dbus-daemon-launch-helper"}:
            # Their packaged helpers have no general-user execute bit. Do not mask
            # newly available public help if package permissions change.
            if os.access(path, os.X_OK):
                return live_usage(alias, scope, path)
        return package_usage(alias, records[alias], packages)
    return live_usage(alias, scope, path)
