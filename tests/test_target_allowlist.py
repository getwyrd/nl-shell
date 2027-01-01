"""Pin the reviewed Ubuntu candidate data, without loading a runtime gate."""

from pathlib import Path
import tomllib

ALLOWLIST = Path(__file__).resolve().parents[1] / "targets/ubuntu-26.04/allowlist.toml"

# policy-gate/v1 §6.2. These literals are reviewed separately from the TOML.
FIELDS = {
    "flags", "options", "subcommands", "max_operands", "stdin", "text_operands", "text_options",
}
EXPECTED = {
    "cat": {
        "flags": ["-b", "--number-nonblank", "-n", "--number", "-s", "--squeeze-blank"],
        "stdin": True,
    },
    "head": {
        "flags": ["-q", "--quiet", "-v", "--verbose"],
        "options": ["-c", "--bytes", "-n", "--lines"],
        "stdin": True,
    },
    "wc": {
        "flags": ["-c", "--bytes", "-m", "--chars", "-l", "--lines", "-w", "--words"],
        "stdin": True,
    },
    "ls": {"flags": ["-1", "-a", "--all", "-A", "--almost-all", "-d", "--directory"]},
    "realpath": {
        "flags": ["-e", "--canonicalize-existing", "-m", "--canonicalize-missing"],
    },
    "readlink": {
        "flags": [
            "-f", "--canonicalize", "-e", "--canonicalize-existing",
            "-m", "--canonicalize-missing",
        ],
    },
    "basename": {"max_operands": 2},
    "dirname": {"max_operands": 1},
    "cut": {
        "flags": ["-s", "--only-delimited"],
        "options": [
            "-b", "--bytes", "-c", "--characters", "-d", "--delimiter", "-f", "--fields",
        ],
        "max_operands": 1,
        "stdin": True,
    },
    "base64": {
        "flags": ["-d", "--decode", "-i", "--ignore-garbage"],
        "options": ["-w", "--wrap"],
        "max_operands": 1,
        "stdin": True,
    },
    # #12: the first operand is the pattern. No option with a value (see the TOML).
    "grep": {
        "flags": [
            "-E", "--extended-regexp", "-F", "--fixed-strings", "-G", "--basic-regexp",
            "-i", "--ignore-case", "--no-ignore-case", "-v", "--invert-match",
            "-w", "--word-regexp", "-x", "--line-regexp",
            "-c", "--count", "-L", "--files-without-match", "-l", "--files-with-matches",
            "-o", "--only-matching", "-q", "--quiet", "--silent", "-s", "--no-messages",
            "-b", "--byte-offset", "-H", "--with-filename", "-h", "--no-filename",
            "-n", "--line-number", "-T", "--initial-tab", "-Z", "--null",
            "-a", "--text", "-I", "-U", "--binary", "-z", "--null-data", "--line-buffered",
        ],
        "text_operands": 1,
        "stdin": True,
    },
    # #12: both operands are sets. tr opens no file.
    "tr": {
        "flags": [
            "-c", "--complement", "-d", "--delete", "-s", "--squeeze-repeats",
            "-t", "--truncate-set1",
        ],
        "max_operands": 2,
        "text_operands": 2,
        "stdin": True,
    },
    "md5sum": {"stdin": True},
    "sha256sum": {"stdin": True},
    "pwd": {"flags": ["-L", "-P"], "max_operands": 0},
    "echo": {"flags": ["-n", "-e", "-E"]},
    "dirs": {"flags": ["-l", "-p", "-v"], "max_operands": 0},
    "uname": {
        "flags": [
            "-a", "--all", "-s", "--kernel-name", "-n", "--nodename", "-r",
            "--kernel-release", "-v", "--kernel-version", "-m", "--machine",
        ],
        "max_operands": 0,
    },
    "nproc": {"flags": ["--all"], "max_operands": 0},
    "hostname": {"flags": ["-s", "--short"], "max_operands": 0},
    "date": {"flags": ["-u", "--universal", "-R", "--rfc-email"], "max_operands": 0},
    "env": {"max_operands": 0},
    "printenv": {"max_operands": 0},
}

OMITTED = {
    "tree", "stat", "file",
    "cd", "pushd", "popd",
    "tail", "nl", "od", "strings", "cmp", "diff",
    "egrep", "fgrep", "sort",
    "uniq", "column", "xxd", "jq", "printf",
    "du", "df", "free", "uptime", "id", "whoami", "groups",
    "lsblk", "lscpu", "lsusb", "lspci", "ps",
    "type", "command", "which", "history",
    "man", "less", "more", "systemctl", "journalctl", "ip", "ss",
    "apt", "apt-cache", "dpkg", "dpkg-query", "nvidia-smi", "rocminfo", "vulkaninfo",
    "git", "awk", "sed", "find", "xargs", "watch", "timeout",
}

# A prohibited option must be absent in both the no-value and required-value
# fields. For omitted commands that includes all the listed shapes.
FORBIDDEN_OPTIONS = {
    "ls": {"-l", "--long", "-R", "--recursive", "--color", "--color=auto"},
    "tree": {"-o"},
    "stat": {"-c", "--format"},
    "file": {"-C", "--compile", "-m", "--magic-file"},
    "dirs": {"-c"},
    "tail": {"-f", "-F", "+f", "--follow", "--retry", "--pid"},
    "wc": {"--files0-from"},
    "md5sum": {"-c", "--check"},
    "sha256sum": {"-c", "--check"},
    "diff": {"--from-file", "--to-file"},
    "grep": {
        "--pre", "--color", "--color=auto", "-r", "-R", "-f", "--file",
        # Every option with a value: with POSIXLY_CORRECT set, grep reads what follows the
        # first operand as files, also an option and its value.
        "-e", "--regexp", "-m", "--max-count", "-A", "--after-context", "-B",
        "--before-context", "-C", "--context", "-d", "--directories", "-D", "--devices",
        "--label", "--binary-files", "--include", "--exclude", "--exclude-from",
        "--exclude-dir", "--group-separator", "-P", "--perl-regexp",
    },
    "egrep": {"--pre", "-r", "-R"},
    "fgrep": {"--pre", "-r", "-R"},
    "sort": {"-o", "--output", "--compress-program", "-T", "--temporary-directory"},
    "xxd": {"-r", "-revert"},
    "jq": {"--rawfile", "--slurpfile", "-L", "-f", "--from-file"},
    "printf": {"-v"},
    "hostname": {"-F", "--file", "-b", "--boot", "-f", "--fqdn", "-i", "--ip-address"},
    "date": {"-s", "--set", "-f", "--file", "-r", "--reference"},
    "env": {"-S", "--split-string", "-f", "--file"},
    "history": {"-a", "-w", "-c", "-d", "-r", "-n", "-s", "-p"},
    "man": {"-P", "--pager", "-H", "--html", "-k"},
    "less": {"-P", "-o", "-O"},
    "more": {"-p"},
    "journalctl": {"--vacuum-time", "--vacuum-size", "--vacuum-files", "--rotate", "--flush"},
    "ss": {"-K", "--kill"},
    "apt": {"-o", "--option", "-c", "--config-file"},
    "apt-cache": {"-o", "--option", "-c", "--config-file"},
    "nvidia-smi": {"-f", "--filename", "-pm", "--persistence-mode", "--gpu-reset"},
}
FORBIDDEN_SUBCOMMANDS = {
    "apt": {"install", "remove", "upgrade", "update", "download", "source"},
    "apt-cache": {"gencaches"},
    "ip": {"addr", "a", "route", "r", "link", "l", "neigh", "add", "del", "set", "flush"},
    "nvidia-smi": {"daemon", "drain"},
    "systemctl": {"start", "stop", "restart", "enable", "disable", "daemon-reload"},
}


def test_ubuntu_allowlist_matches_reviewed_v1_data():
    assert ALLOWLIST.is_file(), f"missing shipped Ubuntu policy: {ALLOWLIST}"
    with ALLOWLIST.open("rb") as stream:
        entries = tomllib.load(stream)

    for word, entry in entries.items():
        assert isinstance(entry, dict), word
        assert entry.keys() <= FIELDS, (word, entry.keys() - FIELDS)
        for field in entry.keys() & {"flags", "options", "subcommands"}:
            values = entry[field]
            assert isinstance(values, list), (word, field)
            assert all(isinstance(value, str) and value for value in values), (word, field)
            assert len(values) == len(set(values)), (word, field)
        if "max_operands" in entry:
            assert type(entry["max_operands"]) is int and entry["max_operands"] >= 0, word
        if "stdin" in entry:
            assert entry["stdin"] is True, word
        if "text_operands" in entry:
            assert type(entry["text_operands"]) is int and entry["text_operands"] >= 1, word
            assert entry.get("stdin") is True and "subcommands" not in entry, word
        # No shipped entry lets an option bring the text: its value would be a second place
        # for a pattern or a file.
        assert "text_options" not in entry, word

    assert entries.keys().isdisjoint(OMITTED), entries.keys() & OMITTED
    for word, options in FORBIDDEN_OPTIONS.items():
        entry = entries.get(word, {})
        assert options.isdisjoint(entry.get("flags", ())), word
        assert options.isdisjoint(entry.get("options", ())), word
    for word, subcommands in FORBIDDEN_SUBCOMMANDS.items():
        assert subcommands.isdisjoint(entries.get(word, {}).get("subcommands", ())), word
    for word in ("env", "printenv", "hostname", "date"):
        assert entries[word]["max_operands"] == 0, word
    for word in ("cut", "base64"):
        assert entries[word]["max_operands"] == 1, word
    assert "options" not in entries["grep"] and "options" not in entries["tr"]
    assert entries == EXPECTED
