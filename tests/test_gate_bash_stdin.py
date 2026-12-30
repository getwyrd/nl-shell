"""Public classifier decisions for the reviewed Ubuntu Bash stdin launcher."""

import random
import shlex
import subprocess
import sys
from itertools import product
from typing import NamedTuple

import pytest

from nl_shell import gate

LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"
OPAQUE = "runs code the gate cannot read"


@pytest.fixture(params=["typed", "proposal"])
def origin(request):
    return request.param


def classify(command, origin):
    return gate.classify(command, target_id="ubuntu-26.04", origin=origin)


def here(script):
    return f"{LAUNCHER} <<< {shlex.quote(script)}"


@pytest.mark.parametrize("feed", ["<<< 'true'", "<<'EOF'\ntrue\nEOF", '<<"EOF"\ntrue\nEOF'])
def test_literal_true(feed, origin):
    direct = classify("true", origin)
    assert (direct.cls, direct.rejected, direct.reasons) == (
        "mutating", False, ("not allowlisted",)
    )
    assert classify(f"{LAUNCHER} {feed}", origin) == direct


@pytest.mark.parametrize(
    ("feed", "effective"),
    [
        ("<<< 'true' <<< 'export SUDO_PROMPT=x'", "export SUDO_PROMPT=x"),
        ("<<< 'export SUDO_PROMPT=x' <<< 'true'", "true"),
        ("<<'EOF'\ntrue\nexport SUDO_ASKPASS=x\nEOF", "true\nexport SUDO_ASKPASS=x"),
        ("<<< 'export PATH=/tmp; false; :'", "export PATH=/tmp; false; :"),
    ],
)
def test_effective_script(feed, effective, origin):
    result = classify(f"{LAUNCHER} {feed}", origin)
    direct = classify(effective, origin)
    assert (result.cls, result.rejected) == (direct.cls, direct.rejected)
    assert set(result.reasons) == {*direct.reasons, "not allowlisted"}
    if "SUDO_" in effective:
        assert result.rejected
        assert any("assignment to SUDO_" in reason for reason in result.reasons)


@pytest.mark.parametrize(
    "feed",
    [
        '<<< "$x"',
        "<<EOF\n$x\nEOF",
        "<<EOF\ntrue\nEOF",
        "<<< 'true' <file",
        "<<< 'true' 1>&0",
        "<<< 'true' 0<&-",
        "-s arg <<< 'true'",
        "-c 'true' <<< 'true'",
    ],
)
def test_unproven_feed_or_launcher(feed, origin):
    result = classify(f"{LAUNCHER} {feed}", origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        f"echo true | {LAUNCHER}",
        "bash --noprofile --norc <<< 'true'",
        f"PATH=. {LAUNCHER} <<< 'true'",
        f"f() {{ :; }}; {LAUNCHER} <<< 'true'",
    ],
)
def test_unproven_context(command, origin):
    result = classify(command, origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    "script",
    [
        "read x; true",
        "trap ':' EXIT; true",
        "env -i cat",
        "env true",
        "export -f x",
        "export PATH=/tmp; env -i true",
        "true; env -i true",
        "env -i true # x",
        "env -i true",
        "env -i /usr/bin/true",
        "/usr/bin/env -i true",
        "/usr/bin/env -i env -i /usr/bin/true",
        "/bin/env -i /usr/bin/true",
        "/usr/bin/env --ignore-environment /usr/bin/true",
        "/usr/bin/env -i /usr/bin/true # x",
        "true; /usr/bin/env -i /usr/bin/true",
        "/usr/bin/env -i /usr/bin/true\ntrue",
        "case x in x) /usr/bin/env -i /usr/bin/true;; esac",
        "export LC_ALL=C; true",
        "export LC_CTYPE=en_US.UTF-8\ntrue",
        "export LANG=C; true",
        "LC_ALL=C true",
        "true <file",
        "true 1>&0",
        "true | true",
        "true &",
        "true; # true",
        "for x in a; do true; done",
        "f() { true; }; f",
        "true $(read x)",
        "export SUDO_PROMPT=$x",
        "export PATH=x LANG=C; true",
    ],
)
def test_unproven_stream_is_opaque(script, origin):
    result = classify(here(script), origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    ("feed", "features"),
    [
        (r"<<\EOF" + "\ntrue\nEOF", ["here-doc delimiter is not a plain or fully quoted word"]),
        (
            "<<E'O'F\ntrue\nEOF",
            [
                "syntax error",
                "here-doc delimiter is not a plain or fully quoted word",
                "here-doc the parser did not place",
            ],
        ),
        ("<<-'EOF'\n\ttrue\nEOF", ["here-doc with <<-"]),
    ],
)
def test_untrusted_delimiter_preserves_parse_verdict(feed, features, origin):
    result = classify(f"{LAUNCHER} {feed}", origin)
    assert (result.cls, result.rejected) == ("destructive", origin == "proposal")
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    assert OPAQUE in result.reasons
    for feature in features:
        assert f"{prefix}: {feature}" in result.reasons


def test_descriptor_rejection_survives(origin):
    result = classify(f"{LAUNCHER} <<< 'true' 0<&3", origin)
    assert (result.cls, result.rejected) == ("destructive", True)
    assert OPAQUE in result.reasons
    assert any("duplicates a descriptor other than 0, 1 or 2" in r for r in result.reasons)


@pytest.mark.parametrize("feed", ["<<< 'true'", '<<< "$x"'])
def test_elevated_feed_is_rejected(feed, origin):
    result = classify(f"sudo {LAUNCHER} {feed}", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin feed" in result.reasons
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    ("script", "reason"),
    [("sudo -S true", "forbidden stdin option"), ("true >/dev/fd/3", "redirection rejected")],
)
def test_independent_rejection_in_uncertain_script(script, reason, origin):
    result = classify(here(script), origin)
    assert result.rejected
    assert OPAQUE in result.reasons
    assert any(reason in r for r in result.reasons)


def test_outer_label_retains_nested_rejection():
    result = gate.classify(
        here("export SUDO_PROMPT=x"), target_id="ubuntu-26.04", origin="proposal", label="privileged"
    )
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "model labelled it privileged" in result.reasons
    assert "assignment to SUDO_PROMPT is rejected" in result.reasons
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize(
    ("script", "reason"),
    [
        pytest.param("; ".join([":"] * 679), "work budget exceeded", id="walker"),
        pytest.param(
            "/usr/bin/env -i " * 128 + "/usr/bin/true",
            "command work budget exhausted",
            id="command",
        ),
    ],
)
def test_mixed_scripts_share_allowance(script, reason, origin):
    string = f"{LAUNCHER} -c {shlex.quote(script)}"
    stdin = here(script)
    direct = classify("true", origin)
    assert classify(string, origin) == classify(stdin, origin) == direct
    for pair in (f"{string}; {stdin}", f"{stdin}; {string}"):
        result = classify(pair, origin)
        assert (result.cls, result.rejected) == ("privileged", True)
        assert result.reasons == ("could not class", reason)


def test_default_path_does_not_certify_an_env_chain(origin):
    script = "env -i " * 128 + "true"
    string = f"{LAUNCHER} -c {shlex.quote(script)}"
    assert classify(string, origin) == classify("true", origin)
    result = classify(here(script), origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert OPAQUE in result.reasons
    pair = classify(f"{string}; {here(script)}", origin)
    assert (pair.cls, pair.rejected) == ("privileged", True)
    assert pair.reasons == ("could not class", "command work budget exhausted")


# --- The feed that holds a script is the stdin of its commands (§4.1, inherited feeds) ---

FEED = "forbidden stdin feed"
ELEVATES = "requests elevation"
NOT_ALLOWLISTED = "not allowlisted"
HERE = "here-input to non-allowlisted command"
ARGV = "unreadable elevated argv"
FINDS = "find executes a command"
BUILTIN = "session builtin"
FIND_OPEN = "indeterminate find action"
UNSEEN_CODE = "shell code the walker does not see may change how bash reads the line"
NOT_A_NUMBER = "arithmetic on a value the walker cannot prove is a number"
LONE_DOLLAR = "lone `$` the parser joined to the word after it"


class Before(NamedTuple):
    """The verdict of one command as the gate gave it before it followed the feed inward. The
    tables below hold what revision 4786094 returned, for each command and both origins. ``HERE``
    came later (#198): a command that is not a full allowlist match also gets it for here-input."""

    cls: str
    reasons: tuple[str, ...]
    rejects: tuple[str, ...] = ()  # the origins
    proposal: tuple[str, ...] = ()  # reasons that only a proposal had
    features: tuple[str, ...] = ()  # what the walk does not trust, worded per origin

    def plus(self, *reasons):
        return self._replace(reasons=(*self.reasons, *reasons))

    def rejecting(self, *origins):
        return self._replace(rejects=origins)

    def unparsed(self, *features):
        return self._replace(features=features)

    def verdict(self, origin):
        reasons = {*self.reasons, *(self.proposal if origin == "proposal" else ())}
        unparseable = "unparseable proposal" if origin == "proposal" else "unparseable"
        reasons.update(f"{unparseable}: {feature}" for feature in self.features)
        return self.cls, origin in self.rejects, reasons


DIRECT = Before("privileged", (NOT_ALLOWLISTED, ELEVATES))
SHOWN = DIRECT.plus(OPAQUE)
POSSIBLE = SHOWN.rejecting("proposal")  # an elevation that the gate only takes for possible
POSSIBLE_ARGV = POSSIBLE._replace(proposal=(ARGV,))
REJECTED = SHOWN.rejecting("typed", "proposal")
UNSEEN = Before("destructive", (NOT_ALLOWLISTED, OPAQUE))  # shows no elevation
# A wrapper whose command the gate cannot place, and that shows no elevation either.
UNPLACED = Before(
    "privileged", (NOT_ALLOWLISTED, OPAQUE, "indeterminate inner command"), rejects=("proposal",)
)


def string(command):
    return f"{LAUNCHER} -c {shlex.quote(command)}"


def cases(before, *commands):
    return [pytest.param(before, command, id=command) for command in commands]


def assert_refused(command, before, origin):
    """The feed adds its refusal. Every reason from before stands, and no other one is new."""
    _, _, reasons = before.verdict(origin)
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert set(result.reasons) == reasons | {FEED}


def assert_as_before(command, before, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected, set(result.reasons)) == before.verdict(origin)


REFUSED_SCRIPTS = [
    *cases(
        SHOWN,
        "sudo ls",
        "doas ls",
        "pkexec ls",
        "true; sudo ls",
        "sudo ls | cat",
        "(sudo ls)",
        "if true; then sudo ls; fi",
        "echo $(sudo ls)",
        "sudo ls <&0",
    ),
    *cases(SHOWN.plus(BUILTIN), "exec sudo ls"),
    *cases(POSSIBLE.plus("opens a shell"), "su", "sudo su", "sudo bash"),
    # The walker does not know their stdin, and bash passes the feed on.
    *cases(SHOWN.plus(BUILTIN), "exec 2>/dev/null; sudo ls"),
    *cases(POSSIBLE.plus("command word is not a literal: $x", "unreadable command word"), "$x ls"),
    *cases(POSSIBLE.plus(BUILTIN), "eval sudo ls"),
    *cases(
        POSSIBLE.unparsed(UNSEEN_CODE).plus(BUILTIN),
        "source f; sudo ls",
    ),
    *cases(SHOWN.plus("function definition: f"), "f() { sudo ls; }; f"),
    *cases(SHOWN, "sudo ls | cat &", "{ sudo ls; } <&0", "sudo ls 0<&0-"),
    *cases(
        POSSIBLE.unparsed(NOT_A_NUMBER),
        "echo $((x)); sudo ls",
    ),
    # The feed by name, or a copy of it with the cwd in /dev.
    *cases(
        SHOWN,
        "sudo ls </dev/stdin",
        "sudo ls </dev//stdin",
        "sudo ls </dev/./stdin",
        "sudo ls <//dev/stdin",
        "sudo ls <stdin",
        "sudo ls <dev/stdin",
        "sudo ls <fd/0",
        "sudo ls </dev/null </dev/stdin",
        "sudo ls 2>/dev/null",
    ),
    *cases(
        SHOWN.plus("output redirection: 2<&0"),
        "sudo ls 2<&0 <stderr",
        "sudo ls 2<&0 <fd/2",
        "sudo ls 2<&0 </dev/stderr",
    ),
    *cases(SHOWN.plus("output redirection: 1<&0"), "sudo ls 1<&0 <./stdout", "sudo ls 1<&0 <1"),
    *cases(
        REJECTED.plus("redirection rejected (target is under /dev, /proc or /sys): </dev/fd/0"),
        "sudo ls </dev/fd/0",
    ),
    *cases(
        REJECTED.plus("redirection rejected (target has a '..' component): </tmp/../dev/stdin"),
        "sudo ls </tmp/../dev/stdin",
    ),
    # Wrappers that pass it on.
    *cases(
        SHOWN,
        "env sudo ls",
        "nohup sudo ls",
        "systemd-run --pipe sudo ls",
        "systemd-run --pty sudo ls",
        "systemd-run --scope sudo ls",
        "systemd-run -t sudo ls",
        "run0 sudo ls",
    ),
    *cases(POSSIBLE, "setsid sudo ls", "flock f sudo ls"),
    *cases(POSSIBLE_ARGV, "xargs -a f sudo ls", "xargs -a - -a f sudo ls", "busybox xargs sudo ls"),
    *cases(SHOWN.plus(FINDS), r"find . -exec sudo ls \;"),
    *cases(POSSIBLE.plus("opens a shell"), "systemd-run --shell sudo ls"),
    # A service property can name another stdin.
    *cases(
        SHOWN,
        "systemd-run -p StandardInput=data sudo ls",
        "systemd-run -pStandardInputText=y sudo ls",
        "systemd-run --property=StandardInput=tty sudo ls",
    ),
    # A name that may be data proves nothing.
    *cases(
        POSSIBLE,
        "flock bash sudo ls",
        "flock /bin/sh sudo ls",
        "flock xargs sudo ls",
        "strace -o sh sudo ls",
        "unshare -R run0 -u sudo ls",
    ),
    *cases(POSSIBLE.plus(FINDS), r"flock find . -ok sudo ls \;"),
    *cases(POSSIBLE_ARGV, "ionice systemd-run xargs sudo ls"),
    # Nor does a wrapper whose words are not all known. The walk hides the argument `\ `.
    *cases(
        POSSIBLE_ARGV.plus("indeterminate inner command", "unreadable command word"),
        "xargs $o sudo ls",
    ),
    *cases(POSSIBLE, r"xargs -I \  -a f sudo ls", "nice -n $x which sudo"),
    *cases(
        UNSEEN,
        r"xargs -a f -I \  sudo ls",
        "xargs -a $x -I sudo ls",
        r"nice -n \  sudo",
        r"watch -n \  sudo ls",
    ),
    *cases(POSSIBLE.plus(BUILTIN), r"exec -a \  sudo which sudo"),
    *cases(POSSIBLE_ARGV.unparsed(LONE_DOLLAR).plus(HERE), "xargs <<<$ -a f sudo ls"),
    *cases(
        POSSIBLE.plus("indeterminate inner command", "unreadable command word"),
        "xargs --arg-f=f env $x ls",
    ),
    *cases(
        POSSIBLE.plus("indeterminate elevated argv", "indeterminate inner command"),
        "systemd-run --pip sudo ls",
    ),
    *cases(
        POSSIBLE.plus(
            "indeterminate elevated argv",
            "indeterminate inner command",
            "unreadable command word",
        ),
        "systemd-run $o sudo ls",
    ),
    # Find actions beside words that are not all known.
    *cases(
        SHOWN.plus(FINDS),
        r"find . -name \  -exec strace -o -ok sudo ls \;",
        r"find . -name $x -ok sudo ls \;",
        r"find . -newermt x -ok sudo ls \;",
        r"find . -ok echo $x \; -ok sudo ls \;",
    ),
    *cases(POSSIBLE.plus("indeterminate find action", FINDS), r"find $x -ok sudo ls \;"),
    *cases(
        POSSIBLE.plus(
            "indeterminate find action",
            FINDS,
            "indeterminate inner command",
            "unreadable command word",
        ),
        r"find $x -ok env $y ls \;",
    ),
    *cases(UNSEEN, r"find . -samefile -name -exec sudo ls \;"),
    *cases(
        POSSIBLE.plus(FINDS, "indeterminate option"),
        r"""find . -exec sh -c '"$3" "$4"' {} \  + sudo ls \;""",
    ),
    *cases(
        POSSIBLE.plus(FINDS),
        r"find . -ok echo $x sudo ls \;",
        r"find . -exec echo $x sudo ls \;",
    ),
    *cases(UNSEEN.plus(FINDS), r"find . -exec echo $x \; -name -exec sudo ls \;"),
    # An unreadable command word there is a recipient too. In the first script bash runs `sudo ls`.
    *cases(
        UNSEEN.plus(FIND_OPEN),
        r'x="! -name"; y=sudo; find . $x -name -exec $y ls \;',
        r"find . $x -name -exec $y ls \;",
        r"find . $x -fprintf a -exec env $y ls \;",
        r"find . $x -name -exec xargs env $y ls \;",
        r"find . -name \  -exec $y ls \;",
    ),
    *cases(
        UNSEEN.plus(FIND_OPEN, FINDS),
        r"find . $x -ok echo {} + -exec $y ls \;",
    ),
    *cases(UNSEEN.plus(FINDS), r"find . -exec echo $x -exec $y ls \;"),
    *cases(UNSEEN.plus(FINDS, FIND_OPEN), r"find . -exec echo $x \; -name -ok $y ls \;"),
    # Find ends an action at `{} +`, however it is spelled and wherever it stands.
    *cases(SHOWN.plus(FINDS), r"find . -exec echo {} + -exec sudo ls \;"),
    *cases(
        POSSIBLE.plus(FINDS),
        r"x=1; find . -exec echo {} + -exec sudo ls \;",
        r"(find . -exec echo {} + -exec sudo ls \;)",
        r'find . -exec echo {}"" + -exec sudo ls \;',
        r"(setsid find . -exec echo {} + -exec sudo ls \;)",
        r"setsid find . -ok true \; -exec sudo ls \;",
    ),
    *cases(
        POSSIBLE_ARGV.plus(FINDS),
        r"if true; then find . -type f -exec grep -l x {} + -exec sudo ls {} \; ; fi",
    ),
    *cases(
        POSSIBLE.plus(FINDS, "unreadable command word"),
        r"(find . -execdir which '{}' '+' -execdir $x ls \;)",
    ),
    *cases(
        POSSIBLE_ARGV.plus(FINDS, "indeterminate inner command", "unreadable command word"),
        r"(find . -exec xargs {} + -exec sudo ls \;)",
    ),
    # A brace list that holds the action or the command. Bash makes the words of the list first.
    *cases(
        UNSEEN,
        r"find . -name {x,-exec} sudo ls \;",
        r"find . -name {x,-execdir} sudo ls \;",
        r"find . -name {x,-exec,sudo} ls \;",
        r"find . -name -exe{c,c} sudo ls \;",
        r"find . -name -exe{b..c} sudo ls \;",
        r"find . -name {x,'-exec'} sudo ls \;",
        r"find . -name {x,{-exec,sudo}} ls \;",
        r"find . -name {x,-exec} env -S 'sudo ls' \;",
        # Bash can make an action of a word in the list. Find reads `-ok$z` as an expansion too.
        r"find x -name {x,-exec$z} sudo ls \;",
        r"find x -name {x,-execdir$z} sudo ls \;",
        r"find x -name {x,-ok$z} sudo ls \;",
        r"find x -name {x,-okdir$z} sudo ls \;",
        r'find x -name {x,-e"$z"} sudo ls \;',
        r"find x -name {x,$z} sudo ls \;",
        r"find x -name -exec{$z,c} sudo ls \;",
        r"xargs -a f -I X find x -name {x,-execX} sudo ls \;",
        # A range from `a` to `Z` makes a backslash, which quotes the next character and is gone.
        "flock {a..Z..5}sudo ls",
        "flock sudo{a..Z..5} ls",
        "flock {f,{a..Z..5}sudo} ls",
        "flock su{Y..a..3}do ls",
        r"find . -name {a..Z..5}-exec sudo ls \;",
        r"find . -name -exec{Y..a..3} sudo ls \;",
        r"find . -name -ex{Y..a..3}ecdir sudo ls \;",
        # A `..` right before a brace starts no range, so the list goes on.
        "flock {x..},sudo} ls",
        r"find . -name {x..},-exec} sudo ls \;",
        # A zero after a `+` is no padding: this list makes `run0`.
        "flock run{+00..+00} $y ls",
        # Bash ignores leading zeros, also more than the gate reads.
        "flock {a..Z..0000000000000000005}sudo ls",
        "setsid {a..Z..0000000000000000005}sudo ls",
        r"find . -name {a..Z..0000000000000000005}-exec sudo ls \;",
        "y=sudo; flock run{+0000000000000000000..+0} $y ls",
        # Bash can split a word of the list, which may then hold the command too.
        r"find . -name {.,-true$z-exec} sudo ls \;",
        r"find . -name {.,-true$z-okdir} sudo ls \;",
        r"find . -name {.,-exec${z}sudo} ls \;",
        r"find . -name {.,-exec$z'sudo'} ls \;",
        r"find . -name {.,-exec$z\sudo} ls \;",
        r"find . -name {.,-true$z-exec$z$y} ls \;",
        r"find . -name {.,-exec${z}sudo$w-exec} ls \;",
    ),
    *cases(POSSIBLE, r"setsid find x -name {x,-exec$z} sudo ls \;"),
    *cases(
        UNSEEN.plus(FIND_OPEN),
        r"y=sudo; find . -name {x,-exec} $y ls \;",
        r"y=sudo; find . -name {x,-execdir} $y ls \;",
        r"y=sudo; find . -name -exe{c,c} $y ls \;",
        r"y=sudo; find . -maxdepth 0 {-exec,env} $y ls \;",
        r"find . {-exec,sudo} ls \;",
        r"find . {-execdir,sudo} ls \;",
        r"find {1..3000} {-exec,sudo} ls \;",
        r"find . $x -name {-exec,env} $y ls \;",
        r"y=sudo; find x -name {x,-exec$z} $y ls \;",
        r"y=sudo; find x -name {x,-okdir$z} $y ls \;",
        r"y=sudo; find x -name {x,$'-exec'} $y ls \;",
        r"find . $x -name {-exec$z,env} $y ls \;",
        r"y=sudo; find . -name {a..Z..5}-exec $y ls \;",
        r"y=sudo; find . $'-exec' $y ls \;",
        # An expansion beside the action can split the word, in quotes also `"$@"` or a nameref.
        r'z=" "; y=sudo; find . -maxdepth 0 -name {.,-true$z-exec} $y ls \;',
        r'z=" "; y=sudo; find . -maxdepth 0 -name {.,-true$z-execdir} $y ls \;',
        r'z=" "; y=sudo; find . -maxdepth 0 -name {.,-true$z-ok} $y ls \;',
        r'z=" "; y=sudo; find . -maxdepth 0 -name {.,-true$z-okdir} $y ls \;',
        r'z=" "; y=sudo; find . -maxdepth 0 {.,.$z-exec} $y ls \;',
        r"find . -name {.,-true${z}-exec$w} $y ls \;",
        r"find . -name {.,-true$1-ex'ec'$w} $y ls \;",
        r"find . -name {.,-true$(f)-exec} $y ls \;",
        r"find . -name {.,-true`f`-exec`f`} $y ls \;",
        r"find . -name {.,-true$[1]-exec} $y ls \;",
        r"find . -name {.,-true$z$'\x2dexec'} $y ls \;",
        r"""find . -name {.,-true"$@"-exec} $y ls \;""",
        r"env find . -name {.,-true$z-exec} $y ls \;",
    ),
    *cases(
        UNSEEN.plus(FIND_OPEN)
        .unparsed("word the parser read across whitespace")
        .rejecting("proposal"),
        r"find . -name {.,-true${z:- -exec}} $y ls \;",
    ),
    *cases(
        UNSEEN.plus(FINDS),
        r"find . -exec echo {\;,-exec} $y ls \;",
        r"find . -exec echo $x {sudo,ls} \;",
        r"find . -exec echo $x {-exec$z,env} $y ls \;",
        r"find . -exec echo {x,\;$z-exec} $y ls \;",
    ),
    *cases(
        UNPLACED,
        "timeout {5,sudo} ls",
        "timeout {5,$y} ls",
        "timeout {5,env} A=1 $y ls",
        "timeout {b..Z..6}sudo ls",
        """sh -c '"$@"' _ timeout {5,sudo} ls""",
    ),
    # `find` puts a file name into the list, and `xargs` a line of its input.
    *cases(UNPLACED.plus(FINDS), r"find . -exec timeout {5,{}} ls \;"),
    *cases(UNPLACED, "xargs -a f -I X timeout {5,X} ls"),
    *cases(
        POSSIBLE.plus("indeterminate inner command", "unreadable command word"),
        "env {-i,sudo} ls",
        "nohup {sudo,ls}",
        "timeout {-k,5} {5,sudo} ls",
    ),
    *cases(
        UNSEEN,
        "nice -n {5,sudo} ls",
        "flock {f,sudo} ls",
        "setsid {xargs,-a} f $y ls",
        """sh -c '"$@"' _ {timeout,5,sudo} ls""",
        """sh -c '"$@"' _ {timeout,5} $y ls""",
    ),
    # Accepted false positives: more words than the gate follows, and a start directory that may be
    # an action.
    *cases(UNSEEN, "flock {a..z}{a..z}{a..z} ls", "flock {a..z}{a..z} {a..z}{a..z} ls"),
    *cases(UNSEEN.plus(FIND_OPEN), 'find "$dir"{,/sub} -name x'),
    # Text read inside the script.
    *cases(
        SHOWN,
        string("sudo ls"),
        string(string("sudo ls")),
        here("sudo ls"),
        "env -S 'sudo ls'",
        "sh -c '$0 ls' sudo",
    ),
    # Accepted false positives.
    *cases(
        SHOWN,
        "sudo ls &",
        "{ sudo ls; } </dev/null",
        "{ sudo ls <&0; } </dev/null",
        "sudo ls <&2",
    ),
    *cases(SHOWN.plus(BUILTIN), "exec </dev/null; sudo ls"),
    *cases(
        POSSIBLE,
        "sh -c '$0 ls </dev/null' sudo",
        "setsid -w xargs sudo ls",
        "ionice xargs sudo ls",
    ),
    *cases(
        POSSIBLE.unparsed("backslash-newline", NOT_A_NUMBER),
        "which \\\n sudo",
        "apt install -y vim \\\n sudo",
    ),
    *cases(
        POSSIBLE_ARGV.unparsed("backslash-newline", NOT_A_NUMBER),
        "xargs \\\n sudo ls",
    ),
    # A name that is data only to a reviewed command.
    *cases(
        POSSIBLE,
        "setsid which sudo",
        "man -P sudo ls",
        "man $x sudo",
        "cat sudo",
        "echo sudo; sudo ls",
    ),
    *cases(
        POSSIBLE.unparsed(LONE_DOLLAR).plus(
            "unparseable: redirection in untrusted text: <&2", HERE
        ),
        "man <<<$ -P sudo <&2",
    ),
    *cases(POSSIBLE.plus(FINDS), r"setsid find . -exec which sudo \;"),
    # `dpkg --pre-invoke su` runs `su`. The last one hides an argument from the walk.
    *cases(
        POSSIBLE.plus("opens a shell"),
        "dpkg --configure -a --pre-invoke su",
        "dpkg --pre-invoke sudo -i x.deb",
    ),
    *cases(POSSIBLE, "dpkg --list sudo", "dpkg $x sudo", r"dpkg \  -l sudo"),
    # The script may change what a name finds or loads.
    *cases(POSSIBLE.plus("function definition: echo"), "echo() { sudo ls; }; echo sudo"),
    *cases(POSSIBLE.plus("function definition: which"), "which() { :; }; which sudo"),
    *cases(POSSIBLE_ARGV.plus("function definition: xargs"), "xargs() { :; }; xargs sudo ls"),
    *cases(POSSIBLE.plus("assignment to PATH"), "PATH=/tmp; echo sudo"),
    *cases(POSSIBLE_ARGV.plus("assignment to PATH"), "PATH=/tmp; xargs sudo ls"),
    *cases(POSSIBLE.plus("prefix assignment: A"), "A=1 which sudo"),
    *cases(
        POSSIBLE.unparsed("hash -p, which changes what a command name runs").plus(BUILTIN),
        "hash -p /tmp/x which; which sudo",
    ),
    *cases(
        POSSIBLE_ARGV.unparsed("hash -p, which changes what a command name runs").plus(BUILTIN),
        "hash -p /tmp/x xargs; xargs sudo ls",
    ),
    *cases(
        POSSIBLE.unparsed(UNSEEN_CODE).plus(BUILTIN),
        "source f; which sudo",
    ),
    *cases(POSSIBLE.plus("assignment to LD_PRELOAD", BUILTIN), "export LD_PRELOAD=/x; which sudo"),
    *cases(
        POSSIBLE_ARGV.plus("assignment to LD_PRELOAD", BUILTIN),
        "export LD_PRELOAD=/x; xargs sudo ls",
    ),
    *cases(
        POSSIBLE.plus("command word is a path outside the system directories: /tmp/which"),
        "/tmp/which sudo",
    ),
    *cases(
        POSSIBLE_ARGV.plus("command word is a path outside the system directories: /tmp/xargs"),
        "/tmp/xargs sudo ls",
    ),
    # So may a wrapper.
    *cases(
        POSSIBLE,
        "env A=1 which sudo",
        "env -i which sudo",
        "env PATH=/tmp which sudo",
        "env LD_PRELOAD=/x which sudo",
        "machinectl shell h which sudo",
        "snap-confine s which sudo",
    ),
    *cases(
        POSSIBLE_ARGV,
        "env LD_PRELOAD=/x xargs sudo ls",
        "env -f vars xargs sudo ls",
        "xargs --process-slot-var=LD_PRELOAD -a f xargs sudo ls",
    ),
    # A service manager gives its command an environment, a root and settings of its own.
    *cases(
        POSSIBLE,
        "systemd-run --pipe -E LD_PRELOAD=/x which sudo",
        "systemd-run --pipe -p Environment=LD_PRELOAD=/x which sudo",
        "systemd-run --pipe --property=Environment=LD_PRELOAD=/x which sudo",
        "systemd-run --pipe -p EnvironmentFile=/tmp/e which sudo",
        "systemd-run --pipe -M c which sudo",
        "systemd-run --pipe --root-directory=/x which sudo",
        "systemd-run --pipe which sudo",
        "run0 --property=Environment=LD_PRELOAD=/x which sudo",
        "run0 --machine=c which sudo",
        "run0 --via-shell which sudo",
    ),
    *cases(
        POSSIBLE_ARGV,
        "systemd-run --pipe -p Environment=LD_PRELOAD=/x xargs sudo ls",
        "systemd-run --pipe -E 'Y=-a f' xargs '$Y' sudo ls",
    ),
]

@pytest.mark.parametrize(("before", "script"), REFUSED_SCRIPTS)
def test_script_feed_reaches_elevation(before, script, origin):
    assert_refused(here(script), before, origin)


REFUSED_COMMANDS = [
    *cases(SHOWN, f"{LAUNCHER} <<'EOF'\nsudo ls\nEOF", string(here("sudo ls"))),
    *cases(
        POSSIBLE.plus("assignment to LD_PRELOAD", BUILTIN),
        string("export LD_PRELOAD=/x; " + here("which sudo")),
    ),
    # Partly readable command text, whatever the feed.
    *cases(
        POSSIBLE_ARGV,
        "echo y | bash -c 'sudo ls $x'",
        "echo y | bash -c 'which sudo vim $x'",
    ),
    *cases(
        POSSIBLE_ARGV.plus(HERE),
        "bash -c 'sudo ls $x' <<< y",
        "bash -c 'sudo ls $x' <<< \"$y\"",
        "bash -c 'sudo ls $x' <<EOF\n$y\nEOF",
        "bash -c 'env -u PATH xargs sudo ls $x' <<< y",
    ),
    *cases(
        POSSIBLE_ARGV.plus("prefix assignment: PATH", HERE),
        "PATH=/tmp bash -c 'xargs sudo ls $x' <<< y",
    ),
    *cases(
        POSSIBLE_ARGV.plus(
            "command word is a path outside the system directories: /tmp/bash", HERE
        ),
        "/tmp/bash -c 'xargs sudo ls $x' <<< y",
    ),
    # Also where that text adds nothing else: past an end-of-options marker and for code.
    *cases(
        UNSEEN.plus(HERE),
        "bash -c 'sudo rm -- -f $x' <<< y",
        "bash -c 'sudo -- -S $x' <<< y",
        "bash -c 'flock -- -f sudo ls $x' <<< y",
        "bash -c 'flock bash sudo ls $x' <<< y",
        "bash -c 'su root $x' <<< y",
    ),
]

@pytest.mark.parametrize(("before", "command"), REFUSED_COMMANDS)
def test_feed_of_another_shell_reaches_elevation(before, command, origin):
    assert_refused(command, before, origin)


SAME_SCRIPTS = [
    # Its own redirect replaces stdin.
    *cases(
        SHOWN,
        "sudo ls </dev/null",
        "sudo ls </tmp/f",
        "sudo ls <data/f",
        "sudo ls <data/1",
        "sudo ls <data/stdin",
        "sudo ls <&-",
        "sudo ls <& -",
        "sudo ls <&0 </dev/null",
        "sudo ls </dev/null <&0",
        "sudo ls </dev/null &",
        string("sudo ls </dev/null"),
    ),
    *cases(SHOWN.plus(BUILTIN), "exec 2>/dev/null; sudo ls </dev/null"),
    *cases(
        POSSIBLE.plus("command word is not a literal: $x", "unreadable command word"),
        "$x ls </dev/null",
    ),
    *cases(POSSIBLE.plus(BUILTIN), "eval sudo ls </dev/null"),
    # So does the row of a wrapper, also right after `setsid`.
    *cases(
        POSSIBLE_ARGV,
        "xargs sudo ls",
        "xargs -a - sudo ls",
        "xargs -I {} sudo mv {} /x",
        "xargs --process-slot-var=A -a f xargs sudo ls",
        "env A=1 xargs sudo ls",
        "env -S 'xargs sudo ls'",
        "env -S xargs sudo ls",
        "if xargs sudo ls; then true; fi",
    ),
    *cases(SHOWN.plus(FINDS), r"find . -ok sudo ls \;", r"(find . -ok sudo ls \;)"),
    *cases(POSSIBLE_ARGV.plus(FINDS), r"find . -exec echo {} \; -ok sudo mv {} /x \;"),
    *cases(
        POSSIBLE.plus(FINDS),
        r"x=1; find . -exec which {} + -ok sudo ls \;",
        r"(find . -exec cat {} + -ok sudo ls \;)",
        r"setsid find . -ok sudo ls \;",
    ),
    *cases(SHOWN, "systemd-run sudo ls", "systemd-run -p MemoryMax=1G sudo ls"),
    *cases(POSSIBLE, "setsid xargs sudo ls"),
    # Not recipients: they matter only for the stdin of their command.
    *cases(SHOWN, "systemd-run ls", "systemd-run --pipe ls", "run0 ls"),
    # The name is only data.
    *cases(
        POSSIBLE,
        "which sudo",
        "/usr/bin/which sudo",
        "man sudo",
        "man 8 sudo",
        "apt install sudo",
        "apt-get install -y sudo",
        "dpkg -l sudo",
        "if dpkg -s sudo >/dev/null 2>&1; then true; fi",
        "echo sudo",
        "echo $(date) sudo",
        "printf %s sudo",
        "type sudo",
        "grep -r sudo /etc",
        "ls -l /usr/bin/sudo",
        "[ -x /usr/bin/sudo ] && true",
        "if which sudo; then true; fi",
        "env which sudo",
        "timeout 5 which sudo",
        "x=1; env which sudo",
        "cd /tmp; which sudo",
        string("which sudo"),
    ),
    *cases(
        POSSIBLE.plus(FINDS),
        r"find . -exec which sudo \;",
        r"(find . -exec echo {} + -exec which sudo \;)",
    ),
    *cases(POSSIBLE.plus(BUILTIN), "exec 2>/dev/null; which sudo"),
    # Nothing elevates, or the walk does not read it.
    *cases(
        UNSEEN.plus(BUILTIN),
        "exec 2>/dev/null; true",
        "exec 2>/dev/null; " + string("sudo ls"),
    ),
    *cases(
        UNSEEN,
        string("true"),
        string("sudo ls") + " </dev/null",
        "find . -name -exec -name sudo",
        "sh -c 'sudo ls'",
    ),
    *cases(
        UNSEEN.plus(FINDS),
        "find . -exec echo {} + -name sudo",
        r"find . -exec echo $x -exec true \;",
        r"find . -exec echo -exec $y ls \;",
    ),
    *cases(
        UNSEEN.plus(FIND_OPEN),
        r"find . -name -exec $y ls \;",
        r"find . $x -name -exec true \;",
        "find $x -name $y",
    ),
    # A brace list that holds neither an action nor a command, or whose command gets another stdin.
    *cases(
        UNSEEN,
        "find . -name {a,b} -name sudo",
        "find . -name {x,-name} sudo",
        r"find . -name {x,-ok} sudo ls \;",
        r"find . -name {x,-exec} which sudo \;",
        "xargs -n {1,sudo} ls",
        "setsid {xargs,sudo} ls",
        "flock '{f,sudo}' ls",
        "echo {a,sudo}",
        "apt install {vim,sudo}",
        "dpkg -l {vim,sudo}",
        "touch f{1..3000}",
        "touch {A..z}",
        r"find . -name {x,-exec$z} true \;",
        "find . -name {a$z,-e$z.c} -name sudo",
        "find . -name {*.c,*.h} -name sudo",
        "find . -name {A..Z} -name sudo",
        "find . -name {x,$'y'} -name sudo",
        "flock su{d..{d,e}}o ls",  # bash makes no second list of `su{d..d}o`
        "nice -n 5 ls {a,sudo}",
        "flock run{+01..05} $y ls",
        "flock run{+00..+00} ls",
        r"find . -name {.,-true$z-exec} true \;",
        r"find . -name {.,-true$z-exec$w} true \;",
        "find . -name {a$z,pre-exec$z} -name sudo",
        "find . -name {a$z,-exec.c$z} -name sudo",
        "find . -name {a$z,b'$z'-exec} -name sudo",
        "find . -name {x,$'a$z-exec'} -name sudo",
        "find . -name {x,a{}-exec} -name sudo",
        r'find . -name {x,-exec"$z"} true \;',
    ),
    *cases(UNSEEN.plus(FINDS), r"find . -exec echo {x,-exec$z} $y ls \;"),
    *cases(UNSEEN.plus(FIND_OPEN), 'find "$dir"/{pre-exec,post-exec} -name $y'),
    *cases(UNSEEN.plus(FIND_OPEN), 'find "$HOME"/{src,doc} -name $y'),
    *cases(UNSEEN.plus(FIND_OPEN), "find /usr/{bin,sbin} -name x"),
    *cases(UNSEEN.plus(FIND_OPEN, FINDS), r"find /usr/{bin,sbin} -exec true \;"),
    *cases(UNPLACED, "timeout {5,ls} x", "timeout {5,which,sudo}"),
    # Documented gaps: bash does pass the feed on here, and the gate does not see it (§4.1).
    *cases(
        UNSEEN,
        r"find . -name $x sudo ls \;",
        """y=sudo; sh -c '"$@"' _ "$y" ls""",
        "y=sudo; xargs -a {f,-E} x $y ls",
        r'z=" sudo"; find . -maxdepth 0 -name {.,-exec$z} ls \;',
        r'z=" "; find . -maxdepth 0 -name .$z-exec sudo ls \;',
        "y=sudo; flock run{-10..10} $y ls",
        "flock run{-10..10}{,$y} ls",
    ),
    *cases(
        UNSEEN.plus(FIND_OPEN),
        r'z=" -exec"; y=sudo; find . -maxdepth 0 -name {.,-true$z} $y ls \;',
        r'z="ec "; y=sudo; find . -maxdepth 0 -name {.,-ex${z}x} $y ls \;',
        r'z=" "; y=sudo; find . -maxdepth 0 -name .$z-exec $y ls \;',
    ),
    *cases(UNSEEN.plus("indeterminate option"), "y=sudo; sh -c '$0 ls' \"$y\""),
    *cases(UNSEEN.plus(FIND_OPEN), r"y=sudo; find . -exec$z $y ls \;"),
    # The command has a feed of its own, which is refused as before.
    *cases(REJECTED.plus(FEED), "echo x | sudo ls"),
    *cases(REJECTED.plus(FEED, HERE), "sudo ls <<< y"),
]

@pytest.mark.parametrize(("before", "script"), SAME_SCRIPTS)
def test_script_without_its_feed_at_elevation_is_as_before(before, script, origin):
    assert_as_before(here(script), before, origin)


@pytest.mark.parametrize("end", [r"\;", "{} +"])
def test_long_find_action_keeps_its_verdict(end, origin):
    """Judging the feed of this action spends no more of the allowance than reading it once."""
    script = "find . -exec " + "/usr/bin/env -i " * 128 + "/usr/bin/true " + end
    assert_as_before(here(script), UNSEEN.plus(FINDS), origin)


def test_long_commands_with_a_brace_list_keep_their_verdict(origin):
    prefixes = "/usr/bin/env -i " * 128
    script = f"find /usr/{{bin,sbin}} -exec {prefixes}/usr/bin/true \\;"
    assert_as_before(here(script), UNSEEN.plus(FIND_OPEN, FINDS), origin)
    # Only the last wrapper has the list among its own words.
    assert_as_before(here(prefixes + "nice -n {5,timeout} true"), UNSEEN, origin)
    # Each wrapper with a list of its own adds one reading, and does not double the work.
    assert_as_before(here("timeout {5,env} " * 20 + "true"), UNPLACED, origin)


def test_nested_find_actions_spend_the_shared_allowance(origin):
    """The numbers in policy-gate v1, *Work limits*: a short command can use the allowance up."""
    find = "find $x -exec "
    assert_as_before(here(find * 7 + r"true \;"), UNSEEN.plus(FIND_OPEN, FINDS), origin)
    result = classify(here(find * 8 + r"true \;"), origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == ("could not class", "command work budget exhausted")


@pytest.mark.parametrize(
    ("before", "prefix"),
    [(UNSEEN, "env " * 200), (UNPLACED, "timeout {5,env} " * 20)],
    ids=["no list", "a list that shows a command"],
)
def test_lists_with_too_many_words_take_little_work(before, prefix, origin):
    """Counted in Python calls: about 120,000, and 100,000 when the gate reads no list at all. The
    wrappers have either no list among their own words, or one that makes the gate read the rest."""
    calls = 0

    def count(frame, event, arg):
        nonlocal calls
        calls += event == "call"
        if calls > 500_000:
            pytest.fail("the gate reads these lists again and again")

    command = here(prefix + "true" + (" " + "{a,b}" * 11) * 60)
    outer = sys.getprofile()
    sys.setprofile(count)
    try:
        assert_refused(command, before, origin)
    finally:
        sys.setprofile(outer)


THOUSAND = "{a,b}" * 10  # makes 1,024 words


@pytest.mark.parametrize(
    "script",
    [
        "; ".join(f"touch {n}{THOUSAND}" for n in range(40)),
        "; ".join(["touch " + "{" * 70 + f"{n},b}}" for n in range(40)]),  # much text, few words
        "; ".join([f"touch {THOUSAND}"] * 40),  # read once, but looked through each time
    ],
    ids=["words", "text", "one list"],
)
def test_brace_lists_spend_the_shared_allowance(script, origin):
    result = classify(here(script), origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == ("could not class", "command work budget exhausted")


def test_brace_lists_are_read_once_and_only_when_needed(origin):
    assert_as_before(here("; ".join([f"touch {THOUSAND}"] * 13)), UNSEEN, origin)
    # `xargs` gives its command another stdin, so nothing here depends on these lists.
    later = " ".join(f"{n}{THOUSAND}" for n in range(20))
    assert_as_before(here(f"env xargs touch {later}"), UNSEEN, origin)
    # Lists that are not followed, for their long words or for the number of all words.
    assert_refused(here("; ".join([f"flock {THOUSAND}{'x' * 400}"] * 3)), UNSEEN, origin)
    assert_refused(here("timeout {5,env} true" + f" {THOUSAND}" * 40), UNPLACED, origin)


PLAIN_PIECES = [*"abc103-", "{}", "{a,b}", "{1..3}", "','", '"}"', "\\{"]
# Ranges that make a character between `Z` and `a`, which acts on the text after them.
RANGE_PIECES = [
    *("{Y..a..3}", "{a..Z..5}", "{b..Z..6}", "{X..a..3}", "{a..Z..4}", "{Z..a..5}"),
    *("sudo", "-exec", "a", "{a,b}", "\\{", "\\\\"),
]


UNFOLLOWED = object()


def assert_words_of_real_bash(words, cwd):
    """Returns how many of ``words`` hold a brace list that the gate follows. One that it does not
    follow passes, because the gate rejects the command then."""
    from nl_shell.gate import braces, parse

    def expand(word):
        try:
            return braces.expand(word)
        except braces.Unfollowed:
            return UNFOLLOWED

    made = [expand(word) for word in words]
    show = """w() { for a; do printf '%s\\0' "$a"; done; printf '\\n\\0'; }\n"""
    done = subprocess.run(
        ["/usr/bin/bash", "--noprofile", "--norc"],
        input=show + "".join(f"w {word}\n" for word in words),
        env={"PATH": "", "LC_ALL": "C.UTF-8"},
        capture_output=True,
        text=True,
        timeout=60,
        cwd=cwd,  # empty: a `[` that a range makes can start a pattern for file names
    )
    found = done.stdout.split("\n\0")[:-1]
    assert (done.returncode, done.stderr, len(found)) == (0, "", len(words))
    for word, new, seen in zip(words, made, found):
        if new is UNFOLLOWED:
            continue
        new = [word] if new is None else new
        assert [parse.make_word(w).text for w in new] == seen.split("\0")[:-1], word
    return sum(new is not None and new is not UNFOLLOWED for new in made)


@pytest.mark.parametrize("own", [PLAIN_PIECES, RANGE_PIECES], ids=["plain", "ranges"])
def test_brace_lists_make_the_words_of_real_bash(own, tmp_path):
    pieces = random.Random(305)
    parts = [*"{{{}}},,,", "..", "..", *own]
    words = ["".join(pieces.choices(parts, k=pieces.randint(2, 8))) for _ in range(600)]
    words += ["left{Y..a..3}right", "{a..Z..5}sudo", "sudo{a..Z..5}", "{a..Z..5}", "{x..},sudo}"]
    assert assert_words_of_real_bash(words, tmp_path) > 100


def test_padding_of_ranges_is_that_of_real_bash(tmp_path):
    """Every pair of ends with no sign, `+` or `-` and zero, one or two leading zeros."""
    forms = [sign + zeros for sign in ("", "+", "-") for zeros in ("", "0", "00")]
    words = [
        f"run{{{a}{first}..{b}{last}{step}}}"
        for a, b in product(forms, repeat=2)
        for first, last in (("0", "0"), ("1", "3"), ("9", "11"))
        for step in ("", "..+02")
        if (a[:1] == "-") == (b[:1] == "-") or first != "9"  # not more than eight numbers
    ]
    assert assert_words_of_real_bash(words, tmp_path) == len(words)


@pytest.mark.parametrize("zeros", [17, 18, 19, 40, 5000])
def test_long_range_numbers_are_not_taken_for_text(zeros, tmp_path):
    """Ends and steps with 18, 19 and more digits, in ranges of numbers and of letters. The gate
    follows 18 digits, and says that it does not follow more."""
    signs = ("", "+", "-")
    words = []
    for sign, n in product(signs, (0, 2, 5)):
        long = f"{sign}{'0' * zeros}{n}"
        words += [f"run{{{long}..{other}1}}" for other in signs]
        words += [f"run{{{other}1..{long}}}" for other in signs]
        words += [f"run{{{long}..{long}}}", f"run{{1..4..{long}}}", f"{{A..D..{long}}}sudo"]
        if n:  # in single steps this range makes a backtick, which starts a substitution
            words += [f"{{a..Z..{long}}}sudo", f"left{{Y..a..{long}}}right"]
    assert assert_words_of_real_bash(words, tmp_path) == (len(words) if zeros == 17 else 0)


def test_large_range_numbers_are_not_taken_for_text(tmp_path):
    """Numbers without leading zeros, up to the largest that bash reads and beyond it."""
    largest = 2**63 - 1
    words = [
        f"run{{{sign}{first}..{sign}{first + 2}}}"
        for first in (10**17, 10**18 - 3, 10**18 - 2, 10**18, largest - 2, largest, 10**19)
        for sign in ("", "+", "-")
    ]
    words += [f"{{a..Z..{sign}{step}}}sudo" for sign in ("", "-") for step in (largest, 10**19)]
    assert assert_words_of_real_bash(words, tmp_path) == 6


@pytest.mark.parametrize(
    "word",
    ["\"${m:-it's a, {b}}\"", "${m,,}", "${m:-{a,b}", "$(f {a,b})", '"`f {a,b}`"', "$'{a,b\\'}'"],
)
def test_quoted_text_and_expansions_hold_no_brace_list(word):
    from nl_shell.gate import braces

    assert braces.expand(word) is None


def test_backslash_of_a_range_leaves_an_empty_argument():
    from nl_shell.gate import braces

    assert braces.expand("{a..Z..5}") == ("a", "''")
    assert braces.expand("$v{a..Z..5}") == ("$va", "$v''")


@pytest.mark.parametrize("word", ["{a,b}" * 20, "{" * 4000 + ",", "{a,b}" * 9 + "{" * 4000, "{a,'"])
def test_brace_list_beyond_the_limits_is_not_followed(word):
    from nl_shell.gate import braces

    with pytest.raises(braces.Unfollowed):
        braces.expand(word)


SAME_COMMANDS = [
    # No feed.
    *cases(
        DIRECT,
        "sudo ls",
        "sudo ls &",
        string("sudo ls"),
    ),
    *cases(DIRECT.plus(BUILTIN), "exec 2>/dev/null; sudo ls"),
    *cases(POSSIBLE_ARGV, "bash -c 'sudo ls $x'", "bash -c 'sudo ls $x' </tmp/f"),
    *cases(UNSEEN, "bash -c 'sudo rm -- -f $x'", "bash -c 'sudo -- -S $x'"),
    *cases(
        DIRECT.rejecting("proposal").plus(FINDS),
        r"(find . -exec echo {} + -exec sudo ls \;)",
    ),
    *cases(
        DIRECT.rejecting("proposal"),
        "systemd-run --pipe -p Environment=LD_PRELOAD=/x which sudo",
    ),
    # A feed to a wrapper that replaces it, or to text that is not read.
    *cases(POSSIBLE_ARGV.plus(HERE), "bash -c 'xargs sudo ls $x' <<< y"),
    *cases(
        UNSEEN.plus(HERE),
        'bash -c "sudo ls $x" <<< y',
        "bash -c 'sudo ls' <<< y",
        string("sudo ls") + " <<< x",
    ),
    *cases(UNSEEN, "echo x | " + string("sudo ls")),
    # Refused as before.
    *cases(
        DIRECT.rejecting("typed", "proposal").plus(FEED, HERE),
        "sudo ls <<< y",
        "which sudo <<< y",
        "flock bash sudo ls <<< y",
        "setsid xargs sudo ls <<< y",
    ),
    *cases(
        Before(
            "privileged",
            (ELEVATES, "command word is not a literal: $x", "unreadable command word", FEED, HERE),
            rejects=("typed", "proposal"),
        ),
        "$x ls <<< y",
    ),
]

@pytest.mark.parametrize(("before", "command"), SAME_COMMANDS)
def test_command_without_a_shell_feed_is_as_before(before, command, origin):
    assert_as_before(command, before, origin)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('starts_next_word = ["setsid"]', ""),
        ('starts_next_word = ["setsid"]', 'starts_next_word = ["env"]'),
        ('data_without_options = ["man"]', "data_without_options = true"),
        ('data_without_long_options = ["dpkg"]', ""),
        ('passes_stdin = ["--pipe"', 'passes_stdin = ["--undeclared"'),
        ('"--property StandardInput*"', '"--undeclared StandardInput*"'),
        ('null_stdin_actions = ["-ok"', 'null_stdin_actions = ["-print"'),
        ("names_unproven = true  # the root", "names_unproven = false  # the root"),
    ],
)
def test_invalid_feed_facts_fail_closed(old, new, tmp_path, monkeypatch):
    from nl_shell import targets

    source = targets.TARGETS_ROOT / "ubuntu-26.04"
    folder = tmp_path / "ubuntu-26.04"
    folder.mkdir()
    (folder / "target.toml").write_bytes((source / "target.toml").read_bytes())
    policy = (source / "commands.toml").read_text()
    assert policy.count(old) == 1
    (folder / "commands.toml").write_text(policy.replace(old, new))
    monkeypatch.setattr(targets, "TARGETS_ROOT", tmp_path)
    result = classify("true", "typed")
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "could not class" in result.reasons
