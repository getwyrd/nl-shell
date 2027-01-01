"""Puts the fake `sudo` (tests/fakes/sudo) on PATH for the tests that ask for it (#13).

`isolated_environment` (tests/conftest.py) puts guard scripts for `sudo`, `su`, `pkexec`
and `doas` first on PATH. `environment` returns a copy of the test's environment with one
more directory in front of them, holding only `sudo`: a launcher that runs the fake with
the interpreter that runs pytest. The other three names still reach their guards, and a
test that does not use this helper still reaches the guard for `sudo`.

The fake goes in front of the guards only, never in front of the real programs:
`environment` refuses when any of the four names on PATH is not the suite's guard script,
as it is for a scratch test outside `tests/` or a test with the `sudo` marker.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shlex
import shutil
import stat
import sys
from pathlib import Path

FAKE = Path(__file__).resolve().parent / "fakes" / "sudo"

# The same parameters as in the fake, which imports nothing from here.
SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


def guards_in_force() -> bool:
    """Whether `sudo`, `su`, `pkexec` and `doas` on PATH are all the suite's guard script."""
    try:
        import conftest
        names, script = conftest.GUARDED, conftest.GUARD_SCRIPT
    except (ImportError, AttributeError):
        return False
    for name in names:
        found = shutil.which(name)
        try:
            if found is None or Path(found).read_text(encoding="utf-8") != script:
                return False
        except (OSError, ValueError):
            return False
    return True


def environment(directory: Path, *, password: str | None = None, prompt: str | None = None,
                warm: bool = False) -> dict[str, str]:
    """The current environment with the fake first on PATH; its launcher is
    ``directory / "sudo"``.

    ``password`` is the one the fake accepts. Only a key derived from it with scrypt and a
    fresh salt goes into the environment, so the password itself is nowhere in the
    environment of the program under test.
    ``prompt`` becomes ``SUDO_PROMPT``; without it the variable is removed and the fake
    writes the stock prompt. ``warm`` makes the fake act as with a warm credential cache.
    """
    if not guards_in_force():
        raise RuntimeError(
            "refused to put the fake sudo on PATH: the suite's guard scripts are not in "
            "force. Put the test under tests/ or load tests/conftest.py (AGENTS.md).")
    directory.mkdir(parents=True, exist_ok=True)
    launcher = directory / "sudo"
    # -I: the fake imports only the standard library, and nothing from the environment or
    # the working directory can take a module's place.
    launcher.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I {shlex.quote(str(FAKE))} "$@"\n',
        encoding="utf-8")
    launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env = dict(os.environ)
    env["PATH"] = f"{directory}{os.pathsep}{env.get('PATH', '')}"
    for name in ("SUDO_PROMPT", "NL_SHELL_FAKE_SUDO_PASSWORD_KEY", "NL_SHELL_FAKE_SUDO_WARM"):
        env.pop(name, None)
    if password is not None:
        salt = secrets.token_bytes(16)
        key = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
        env["NL_SHELL_FAKE_SUDO_PASSWORD_KEY"] = f"{salt.hex()}:{key.hex()}"
    if prompt is not None:
        env["SUDO_PROMPT"] = prompt
    if warm:
        env["NL_SHELL_FAKE_SUDO_WARM"] = "1"
    return env
