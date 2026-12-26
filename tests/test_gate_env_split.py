"""Ubuntu 26.04 ``env -S``/``--split-string``: the uutils split grammar and what it proves.

Every command here is classification data. None of them runs.
"""

import shlex

import pytest

from nl_shell import gate

OPAQUE = "runs code the gate cannot read"
NA = "not allowlisted"
CLEAN = "LC_MESSAGES=C /usr/bin/bash --noprofile --norc -c"
LAUNCHER = f"/usr/bin/env -i {CLEAN}"
# The same launcher without `-c` reads its script from fd 0.
STDIN_CLEAN = CLEAN.removesuffix(" -c")

both_origins = pytest.mark.parametrize("origin", ["typed", "proposal"])


def classify(command, origin="typed"):
    return gate.classify(command, target_id="ubuntu-26.04", origin=origin)


def split_launcher(text):
    """The clean launcher as one split string. ``text`` holds nothing double quotes change."""
    return "/usr/bin/env -S " + shlex.quote(f'-i {CLEAN} "{text}"')


def assert_opaque(result):
    assert result.cls in {"destructive", "privileged"}, result
    assert OPAQUE in result.reasons, result
    assert "could not class" not in result.reasons


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "env -S 'true'",
        "env -Strue",
        "env --split-string=true",
        "env --split-string 'true'",
        "env -S '' true",
        "env -S '\"true\"'",
        "env -S \"'true'\"",
        "/usr/bin/env -S 'true'",
        "env -i -u HOME -C /tmp -S 'A=1 true'",
        "env --unset HOME --chdir /tmp -S 'true'",
        "env -S 'env -S true'",
    ],
)
def test_benign_split_equals_the_direct_command(origin, command):
    direct = classify("true", origin)
    assert (direct.cls, direct.rejected, direct.reasons) == ("mutating", False, (NA,))
    assert classify(command, origin) == direct


@both_origins
@pytest.mark.parametrize(
    ("command", "direct"),
    [
        ("env -S '-i rm -r x'", "env -i rm -r x"),
        # Unquoted `\_` separates; the arguments after the string are kept.
        (r"env -S '-i\_rm' -r x", "env -i rm -r x"),
        ("env -S 'rm -r' x", "env rm -r x"),
        # Quoting, escapes and joined pieces.
        ("env -S 'r\"m\" -r x'", "env rm -r x"),
        (r"env -S 'rm\t-r x'", "env 'rm\t-r' x"),
        (r"env -S '\"rm\" -r x'", """env '"rm"' -r x"""),
        (r"env -S '\"rm\_-r\" x'", """env '"rm' '-r"' x"""),
        ("""env -S '"rm\\_-r" x'""", "env 'rm -r' x"),
        ("env -S 'echo a#b rm -r x'", "env echo a#b rm -r x"),
        (r"env -S 'rm \r\n\f\v\#\$ -r x'", "env rm y -r x"),
        ("env -S 'r\\\nm -r x'", "env rm -r x"),
        ("env -S '\"r\\\nm\" -r x'", "env rm -r x"),
        # Every split option of the original argv counts, also after an assignment.
        ("env -S '-i' -S 'rm -r x'", "env -i rm -r x"),
        ("env A=1 -S 'rm -r x'", "env A=1 rm -r x"),
        ("env -S '-i' -- rm -r x", "env -i -- rm -r x"),
        ("env -S '' env -S 'rm -r x'", "env rm -r x"),
        ("env -S \"env -S 'rm -r x'\"", "env rm -r x"),
        # After the command word nothing is split.
        ("env -S 'printf %s' x -S 'rm -r y'", "env printf %s x -S 'rm -r y'"),
        ("env -S 'SUDO_ASKPASS=/x sudo true'", "env SUDO_ASKPASS=/x sudo true"),
        ("env -S 'sudo -S true'", "env sudo -S true"),
        ("env -S 'sudo true'", "env sudo true"),
        ("env --bogus -S 'rm -r x'", "env --bogus rm -r x"),
        ("env -S 'sh -c y'", "env sh -c y"),
        # These start a proven env with a proven argv.
        ("xargs env -S 'rm -r' x", "xargs env rm -r x"),
        ("find . -exec env -S 'rm -r' x \\;", "find . -exec env rm -r x \\;"),
        # The rules for a decoded argv end with it.
        (
            "find . -exec env -S true \\; -exec env -u {} true \\;",
            "find . -exec env true \\; -exec env -u {} true \\;",
        ),
        ("sh -c '\"$@\"' _ env -S 'rm -r x'", "sh -c '\"$@\"' _ env rm -r x"),
    ],
)
def test_split_equals_the_argv_it_gives(origin, command, direct):
    assert classify(command, origin) == classify(direct, origin)


@both_origins
@pytest.mark.parametrize(
    ("payload", "direct", "removes"),
    [
        # A backslash before a line break goes, as it does outside single quotes.
        ("'r\\\nm' -r x", "env rm -r x", True),
        # Only `\\` and `\'` are escapes. Any other backslash stays in the word.
        (r"'r\m' -r x", r"env 'r\m' -r x", False),
        (r"'rm\_-r' x", r"env 'rm\_-r' x", False),
        (r"'rm\c' -r x", r"env 'rm\c' -r x", False),
        # The word goes on after `\'` and ends after `\\'`.
        (r"rm 'x\' -r y'", 'env rm "x\' -r y"', False),
        (r"rm 'x\\' -r y", r"env rm 'x\' -r y", True),
        # `$` names no variable.
        ("'${X}' -r x", "env '${X}' -r x", False),
    ],
)
def test_single_quoted_text(origin, payload, direct, removes):
    result = classify("env -S " + shlex.quote(payload), origin)
    assert result == classify(direct, origin)
    assert OPAQUE not in result.reasons
    assert ("recursive removal" in result.reasons) is removes


@both_origins
@pytest.mark.parametrize("blank", [" ", "\t", "\r", "\n", "\v", "\f"])
def test_every_blank_separates_words(origin, blank):
    result = classify(f"env -S 'rm{blank}-r{blank}x'", origin)
    assert "recursive removal" in result.reasons
    assert OPAQUE not in result.reasons


@both_origins
@pytest.mark.parametrize("home", ["", "HOME=A=1; ", "HOME=-i; "])
@pytest.mark.parametrize("word", ["~", "~/x"])
def test_split_after_a_tilde_word_keeps_the_floor(origin, home, word):
    # `HOME` can make the word an assignment or an option, and env then splits what follows.
    for payload in ("sudo -S true", "true"):
        assert_opaque(classify(f"{home}env {word} -S '{payload}'", origin))
    # Without a split option after it the word stays a command name, as in the direct form.
    result = classify(f"{home}env {word} true", origin)
    assert OPAQUE not in result.reasons


# The split pass stops at `X`, but env takes `X` as the value of `-u` and reads on.
@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "/usr/bin/env -S '-u' X -u $Y printf x",
        "/usr/bin/env -S '-u' X -C $Y printf x",
        "/usr/bin/env -i -S '-u' X -u $Y /usr/bin/printf --version",
        "/usr/bin/env -S '-u' X A=$Y printf x",
        # Also when the option needs no command, or there is none.
        "/usr/bin/env -S '-u' X -u $Y --version",
        "/usr/bin/env -S '-u' X -u $Y",
        # A quoted name can still be a nameref to an array.
        "/usr/bin/env -S '-u' X -u \"$Y\" printf x",
        # The command word itself.
        "/usr/bin/env -S '-u' X $Y printf x",
        "/usr/bin/env -S '-u' X ~ sh -c y",
        "/usr/bin/env -S '-i' -- ~/x sh -c y",
        # A wrapper that the string starts reads its own options.
        "/usr/bin/env -S 'env -u' X -u $Y printf x",
        "/usr/bin/env -S 'nice -n' 5 -n $Y printf x",
        "/usr/bin/env -S 'timeout -k' 1 -k 1 ~ printf x",
        "/usr/bin/env -S 'timeout -k' 1 5 ~ sh -c y",
        "/usr/bin/env -S 'timeout 5' -- $Y",
        "/usr/bin/env -S 'xargs -n' 1 -n $Y printf x",
    ],
)
def test_runtime_value_up_to_the_command_word_keeps_the_floor(origin, command):
    assert_opaque(classify(command, origin))


@both_origins
def test_runtime_value_after_the_command_word_equals_the_direct_form(origin):
    for command, direct in (
        ("env -S 'printf %s' x $Y ~", "env printf %s x $Y ~"),
        ("env -S 'nice -n' 5 printf $Y", "env nice -n 5 printf $Y"),
        ("env -S 'timeout -k' 1 5 printf ~", "env timeout -k 1 5 printf ~"),
    ):
        result = classify(command, origin)
        assert result == classify(direct, origin)
        assert (result.cls, result.rejected) == ("mutating", False)
        assert OPAQUE not in result.reasons


@both_origins
@pytest.mark.parametrize(
    ("command", "direct", "declared"),
    [
        (
            "env -S 'ionice -c' 3 -c $Y printf x",
            "env ionice -c 3 -c $Y printf x",
            "env -S 'nice -n' 3 -n $Y printf x",
        ),
        (
            "env -S 'ionice -c' 3 ~ printf x",
            "env ionice -c 3 ~ printf x",
            "env -S 'nice -n' 3 ~ printf x",
        ),
        (
            "env -S 'ionice -c 3' -- printf x",
            "env ionice -c 3 -- printf x",
            "env -S 'timeout 5' -- printf x",
        ),
    ],
)
def test_wrapper_without_a_row_equals_the_direct_form(origin, command, direct, declared):
    # The target has no row for `ionice`, so the gate cannot tell where its command starts.
    expected = classify(direct, origin)
    assert (expected.cls, expected.rejected, expected.reasons) == ("mutating", False, (NA,))
    assert classify(command, origin) == expected
    # A wrapper with a row keeps the floor for the same kind of argument.
    assert_opaque(classify(declared, origin))


@both_origins
def test_runtime_value_in_the_split_pass_keeps_the_floor_for_any_command(origin):
    # env itself reaches `$Y` here, before the target rows matter.
    assert_opaque(classify("env -S 'setsid' $Y printf x", origin))


@both_origins
@pytest.mark.parametrize("option", ["--block-signal", "--default-signal", "--ignore-signal"])
@pytest.mark.parametrize("value", ["", "=INT"])
def test_signal_options_beside_a_split_keep_the_floor(origin, option, value):
    assert_opaque(classify(f"env {option}{value} -S 'true'", origin))
    assert_opaque(classify(f"env -S '{option}{value} true'", origin))
    assert_opaque(classify(f"env -S '' {option}{value} true", origin))


@both_origins
def test_decoded_policy_reasons(origin):
    assert "recursive removal" in classify(r"env -S '-i\_rm' -r x", origin).reasons

    result = classify("env -S 'SUDO_ASKPASS=/x sudo true'", origin)
    assert result.rejected
    assert "assignment to SUDO_ASKPASS is rejected" in result.reasons

    # An unknown option makes env fail: the argv is known, its meaning is not.
    result = classify("env --bogus -S 'rm -r x'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {"indeterminate inner command", "recursive removal"} <= set(result.reasons)


@both_origins
@pytest.mark.parametrize(
    "text",
    ["rm # sudo -S true", r"rm\c sudo -S true", r"rm \c sudo -S true"],
)
def test_ignored_text_adds_nothing_and_the_real_operands_stay(origin, text):
    result = classify(f"env -S '{text}' -r x", origin)
    assert result == classify("env rm -r x", origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert "recursive removal" in result.reasons


@both_origins
def test_comment_ends_at_the_newline(origin):
    result = classify("env -S '# sudo -S true\nrm -r x'", origin)
    assert result == classify("env rm -r x", origin)
    assert "recursive removal" in result.reasons


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        # Refused by env, or read from its environment.
        "env -S '${X} true'",
        "env -S '\"${X}\" true'",
        "env -S 'true $X'",
        "env -S \"'true\"",
        "env -S '\"true'",
        r"""env -S '"true\c"'""",
        r"""env -S '"tr\'"'"'ue"'""",
        r"env -S 'true \x'",
        "env -S 'true \\'",
        # Runtime values where env still looks for options.
        'env -S "$x"',
        "env -S \"`cat f`\"",
        "env -S *",
        "env -S 'true' ~/x",
        "env -S 'true' \"$x\"",
        "env -C \"$d\" -S 'true'",
        "env A=$x -S 'true'",
        # A split option that the split itself gave is not split again.
        "env -S '-S true' rm",
        "env -S '-S' 'true' x",
        # Spellings that are not reviewed.
        "env -iS 'true' x",
        "env -vS 'true'",
        "env A=1 -vS 'true'",
        "env A=1 -vvS 'true'",
        "env --split-stringtrue",
        # Only the long form drops a leading `=`.
        "env -S=true",
        # What env does with these words is not proven.
        "env -S '1A=x sh -c y'",
        "env -S '- sh -c y'",
        "env -S 'A=1 -u X' sh",
        "env -S 'env 1A=x sh -c y'",
        "env -S 'timeout 5 -- sh -c y'",
        "env -S '-a rm coreutils x'",
        "env -f vars -S 'true'",
        "env -S '-i' -- -S 'true'",
        # A child env that may be another program or hold other code.
        "/usr/bin/env -S 'PATH=/x env -S true'",
        "/usr/bin/env -S 'PATH=/x /usr/bin/env -S true'",
        "env -S 'LD_PRELOAD=/x env -S true'",
        "env -S '-i env -S true'",
        "/usr/bin/env A=$Y env -S 'true'",
        "env --bogus env -S 'true'",
        # The reviewed program itself is not established, or another one starts it.
        "/home/u/env -S 'true'",
        "./env -S 'true'",
        "export PATH=/x; env -S 'true'",
        "A=1 env -S 'true'",
        "f() { :; }; env -S 'true'",
        "nice env -S 'true'",
        "busybox env -S 'true'",
        "sudo env -S 'true'",
        # The published words are not proven to be the whole argv.
        "env -S 'true' \\  x",
    ],
)
def test_unproven_split_keeps_the_floor(origin, command):
    assert_opaque(classify(command, origin))


@both_origins
def test_unproven_split_keeps_independent_rejections(origin):
    result = classify("env SUDO_ASKPASS=/x -S '${X}'", origin)
    assert result.rejected
    assert_opaque(result)
    assert "assignment to SUDO_ASKPASS is rejected" in result.reasons


@both_origins
def test_whole_word_elevation_refusal_stays(origin):
    result = classify("env -S sudo true", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert "requests elevation" in result.reasons

    # The refusal of a whole word stands even where the decoded argv says otherwise: env
    # splits the second string too, so what runs is `sudo true`.
    result = classify("env -S sudo -S true", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin option" in result.reasons


@both_origins
def test_stdin_reaches_the_decoded_command(origin):
    feed = "forbidden stdin feed"
    result = classify("env -S 'sudo ls' <<< x", origin)
    assert result == classify("env sudo ls <<< x", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert feed in result.reasons

    result = classify("env -S 'sudo ls' </dev/null", origin)
    assert result == classify("env sudo ls </dev/null", origin)
    assert feed not in result.reasons


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        split_launcher("true"),
        f"/usr/bin/env -i -S '{CLEAN} true'",
        f"/usr/bin/env -S '' -i {CLEAN} true",
        f"/usr/bin/env -S '-i {CLEAN}' true",
    ],
)
def test_decoded_clean_launcher_is_read(origin, command):
    assert classify(command, origin) == classify(f"{LAUNCHER} true", origin)
    assert classify(command, origin) == classify("true", origin)


@both_origins
def test_decoded_launcher_text_is_assessed(origin):
    result = classify(split_launcher("export SUDO_PROMPT=x"), origin)
    assert result.rejected
    assert "assignment to SUDO_PROMPT is rejected" in result.reasons
    assert OPAQUE not in result.reasons


@both_origins
@pytest.mark.parametrize(
    ("quoted", "text", "rejected"),
    [
        # The text Bash gets decides what is quoted in it, so each escape matters.
        (r": \'; export SUDO_PROMPT=x\'", ": '; export SUDO_PROMPT=x'", False),
        (r": \\; export SUDO_PROMPT=x", r": \; export SUDO_PROMPT=x", False),
        (r": \\\\; export SUDO_PROMPT=x", r": \\; export SUDO_PROMPT=x", True),
    ],
)
def test_single_quoted_launcher_text_is_decoded(origin, quoted, text, rejected):
    command = "/usr/bin/env -S " + shlex.quote(f"-i {CLEAN} '{quoted}'")
    result = classify(command, origin)
    assert result == classify(f"{LAUNCHER} {shlex.quote(text)}", origin)
    assert OPAQUE not in result.reasons
    assert result.rejected is rejected
    assert ("assignment to SUDO_PROMPT is rejected" in result.reasons) is rejected


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        f"/usr/bin/env -S '{CLEAN} true'",
        f"env -S '-i {CLEAN} true'",
        f"/usr/bin/env -S '-i -u HOME {CLEAN} true'",
        f"/usr/bin/env -S '-i {CLEAN} true x'",
        f"env -S '{LAUNCHER} true'",
        f"env -S 'LD_PRELOAD=/x {LAUNCHER} true'",
        f"env -S '-i {STDIN_CLEAN}' <<< ':'",
        f"env -S '/usr/bin/env -i {STDIN_CLEAN}' <<< ':'",
        # Forwarding scripts are not followed through a split string.
        f"/usr/bin/env -S '-i {CLEAN}' '\"$@\"' _ ls",
        # Only a top-level env can be the launcher.
        f"sh -c '\"$@\"' _ {split_launcher('true')}",
        f"find . -exec {split_launcher('true')} \\;",
    ],
)
def test_other_decoded_launchers_stay_opaque(origin, command):
    assert_opaque(classify(command, origin))


@both_origins
@pytest.mark.parametrize(
    ("feed", "cls", "rejected", "reason"),
    [
        ("<<< ':'", "mutating", False, NA),
        ("<<'E'\n:\nE", "mutating", False, NA),
        ("<<< 'rm -r x'", "destructive", False, "recursive removal"),
        (
            "<<< 'export SUDO_PROMPT=x'",
            "session-altering",
            True,
            "assignment to SUDO_PROMPT is rejected",
        ),
    ],
)
def test_decoded_launcher_script_on_stdin_is_read(origin, feed, cls, rejected, reason):
    direct = classify(f"/usr/bin/env -i {STDIN_CLEAN} {feed}", origin)
    assert (direct.cls, direct.rejected) == (cls, rejected)
    assert reason in direct.reasons
    assert classify(f"/usr/bin/env -S '-i {STDIN_CLEAN}' {feed}", origin) == direct
    assert classify(f"/usr/bin/env -i -S '{STDIN_CLEAN}' {feed}", origin) == direct


@both_origins
def test_forwarding_script_on_stdin_is_not_followed_through_a_split(origin):
    script = "<<< '\"$@\"'"
    direct = classify(f"/usr/bin/env -i {STDIN_CLEAN} -s -- /usr/bin/true {script}", origin)
    assert direct == classify("true", origin)
    for command in (
        f"/usr/bin/env -S '-i {STDIN_CLEAN} -s --' /usr/bin/true {script}",
        f"/usr/bin/env -S '-i {STDIN_CLEAN} -s -- /usr/bin/true' {script}",
    ):
        assert_opaque(classify(command, origin))


@both_origins
@pytest.mark.parametrize("name", ["LD_PRELOAD", "LD_AUDIT"])
def test_loader_variable_for_the_command_equals_the_direct_form(origin, name):
    direct = classify(f"env {name}=/x true", origin)
    assert (direct.cls, direct.rejected, direct.reasons) == ("mutating", False, (NA,))
    for command in (
        f"env -S '{name}=/x true'",
        f"/usr/bin/env -S '{name}=/x true'",
        f"env {name}=/x -S 'true'",
    ):
        assert classify(command, origin) == direct

    # The floor is for a variable that the env which splits starts with.
    for command in (
        f"{name}=/x env -S 'true'",
        f"export {name}=/x; env -S 'true'",
        f"env {name}=/x env -S 'true'",
    ):
        assert_opaque(classify(command, origin))


@both_origins
def test_path_text_in_the_string_keeps_the_floor_for_a_bare_env(origin):
    # Stricter than the direct form: the lookup check for a bare name matches the text `PATH`.
    direct = classify("env LD_LIBRARY_PATH=/x true", origin)
    assert (direct.cls, direct.rejected, direct.reasons) == ("mutating", False, (NA,))
    result = classify("env -S 'LD_LIBRARY_PATH=/x true'", origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert OPAQUE in result.reasons
    # The name of the exact path needs no lookup.
    assert classify("/usr/bin/env -S 'LD_LIBRARY_PATH=/x true'", origin) == direct


@both_origins
def test_loader_variable_keeps_the_floor(origin):
    stdin_launcher = f"/usr/bin/env -S '-i {STDIN_CLEAN}' <<< ':'"
    for command in ("env -S 'true'", split_launcher("true"), stdin_launcher):
        control = classify(f"export FOO=/x; {command}", origin)
        assert control.cls == "session-altering" and OPAQUE not in control.reasons
        assert_opaque(classify(f"export LD_PRELOAD=/x; {command}", origin))

    # The decoded argv is still assessed beside the floor.
    result = classify("export LD_PRELOAD=/x; env -S 'SUDO_ASKPASS=/x true'", origin)
    assert result.rejected and OPAQUE in result.reasons


def assert_exhausted(command, reason):
    result = classify(command)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == ("could not class", reason)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("; ".join([":"] * 800), "work budget exceeded"),
        ("env -i " * 128 + "true", "command work budget exhausted"),
    ],
)
def test_decoded_launcher_shares_the_root_budgets(text, reason):
    decoded = split_launcher(text)
    sibling = f"{LAUNCHER} {shlex.quote(text)}"
    assert classify(decoded) == classify(text)
    assert classify(sibling) == classify(text)
    pair = f"{decoded}; {sibling}"
    assert len(pair) < 8192
    assert_exhausted(pair, reason)
    assert_exhausted(f"{sibling}; {decoded}", reason)
    assert classify(split_launcher("true")) == classify("true")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('split_grammar = "uutils"', 'split_grammar = "other"'),
        ('split_unproven = ["--argv0"', 'split_unproven = ["--unknown"'),
        ('split_grammar = "uutils"\n', ""),
    ],
)
def test_invalid_split_policy_fails_closed(tmp_path, monkeypatch, old, new):
    from nl_shell import targets

    source = targets.TARGETS_ROOT / "ubuntu-26.04"
    folder = tmp_path / "ubuntu-26.04"
    folder.mkdir()
    (folder / "target.toml").write_bytes((source / "target.toml").read_bytes())
    policy = (source / "commands.toml").read_text()
    assert policy.count(old) == 1
    (folder / "commands.toml").write_text(policy.replace(old, new))
    monkeypatch.setattr(targets, "TARGETS_ROOT", tmp_path)
    assert_exhausted("true", "invalid or missing command policy")
