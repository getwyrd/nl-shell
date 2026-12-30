import importlib
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from conftest import GUARD_EXIT, GUARDED

TESTS = Path(__file__).resolve().parent
NOT_THE_SUITE_HOME = "is not the suite's temporary home"
REFUSED = r"^refused to write \.bashrc: "


def test_home_and_history_are_temporary(tmp_path_factory):
    home = Path(os.environ["HOME"])
    assert home.is_relative_to(tmp_path_factory.getbasetemp())
    assert Path(os.environ["HISTFILE"]) == home / ".bash_history"
    assert Path(os.path.expanduser("~")) == home


def test_xdg_directories_are_inside_the_temporary_home():
    home = Path(os.environ["HOME"])
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        assert Path(os.environ[var]).is_relative_to(home)
        assert Path(os.environ[var]).is_dir()


def test_bash_history_lands_in_the_temporary_home():
    if shutil.which("bash") is None:
        pytest.skip("bash not available")
    subprocess.run(["bash", "-ic", "history -s 'echo marker'; history -w"],
                   check=True, capture_output=True, env=os.environ)
    assert "echo marker" in (Path(os.environ["HOME"]) / ".bash_history").read_text()


@pytest.mark.parametrize("name", GUARDED)
def test_privilege_commands_hit_the_guard(name):
    found = shutil.which(name)
    assert found is not None
    result = subprocess.run([name, "true"], capture_output=True, text=True)
    assert result.returncode == GUARD_EXIT
    assert "blocked outside the reference VM" in result.stderr


@pytest.mark.parametrize("marker,env", [("sudo", "NL_SHELL_TEST_VM"), ("vm", "NL_SHELL_TEST_VM"),
                                        ("gpu", "NL_SHELL_TEST_GPU"), ("teacher", "NL_SHELL_TEST_TEACHER"),
                                        ("reference_host", "NL_SHELL_TEST_REFERENCE_HOST")])
def test_environment_markers_skip_unless_enabled(pytester, monkeypatch, marker, env):
    pytester.makeconftest((TESTS / "conftest.py").read_text())
    pytester.makepyfile(suite_home=(TESTS / "suite_home.py").read_text())  # it imports this
    pytester.makepyfile(f"""
        import pytest

        @pytest.mark.{marker}
        def test_needs_env():
            pass
    """)
    pytester.makeini(f"[pytest]\nmarkers =\n    {marker}: x\n")

    monkeypatch.delenv(env, raising=False)
    pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(skipped=1)

    monkeypatch.setenv(env, "1")
    pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(passed=1)


# ---- .bashrc is written only into the home the fixture made (#338) --


@pytest.fixture(params=["test_session", "test_session_terminal"])
def write_bashrc(request):
    """The helper as each of the two session test modules offers it."""
    return importlib.import_module(request.param)._write_bashrc


@pytest.mark.parametrize("own_conftest", [False, True], ids=["no-conftest", "unrelated-conftest"])
@pytest.mark.parametrize("before", [b"original\n", None], ids=["existing", "missing"])
def test_scratch_test_outside_the_suite_cannot_write_bashrc(tmp_path, before, own_conftest):
    home = tmp_path / "home"  # stands in for the developer's real home
    scratch = tmp_path / "scratch"
    home.mkdir()
    scratch.mkdir()
    if before is not None:
        (home / ".bashrc").write_bytes(before)
    if own_conftest:
        (scratch / "conftest.py").write_text("UNRELATED = True\n", encoding="utf-8")
    (scratch / "test_scratch.py").write_text(f"""
import test_session
import test_session_terminal
{"from conftest import UNRELATED" if own_conftest else ""}

def test_through_session():
    test_session._write_bashrc("PS1=X")

def test_through_session_terminal():
    test_session_terminal._write_bashrc("PS1=X")
""", encoding="utf-8")

    # The child gets none of the caller's pytest settings, but every directory this process
    # imports from: pytest may be in ~/.local, which the child's HOME hides.
    env = {name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")}
    env.update(HOME=str(home), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
               PYTHONPATH=os.pathsep.join([str(TESTS.parent / "src"), str(TESTS), *sys.path]))
    report = tmp_path / "report.xml"
    child = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         # Without --confcutdir, pytest also searches every directory above the scratch one.
         f"--rootdir={scratch}", f"--confcutdir={scratch}", f"--junitxml={report}",
         str(scratch / "test_scratch.py")],
        cwd=scratch, env=env, capture_output=True, text=True, timeout=60)

    # A collection error would be an "error" here: the import works, the call is refused.
    assert report.exists(), child.stdout + child.stderr
    suite = ET.parse(report).find("testsuite")
    counts = {name: suite.get(name) for name in ("tests", "failures", "errors", "skipped")}
    assert counts == {"tests": "2", "failures": "2", "errors": "0", "skipped": "0"}, child.stdout
    for failure in suite.iter("failure"):
        assert NOT_THE_SUITE_HOME in failure.get("message")
    _assert_bashrc(home, before)


def _home_is_another_directory(home, outside, monkeypatch):
    monkeypatch.setenv("HOME", str(outside))


def _home_was_replaced_by_a_link(home, outside, monkeypatch):
    home.rename(home.with_name(home.name + "-moved"))
    home.symlink_to(outside)


def _bashrc_is_a_symbolic_link(home, outside, monkeypatch):
    (home / ".bashrc").symlink_to(outside / ".bashrc")


@pytest.mark.parametrize("before", [b"original\n", None], ids=["existing", "missing"])
@pytest.mark.parametrize("redirect", [_home_is_another_directory, _home_was_replaced_by_a_link,
                                      _bashrc_is_a_symbolic_link])
def test_bashrc_is_not_written_outside_the_fixture_home(tmp_path, monkeypatch, write_bashrc,
                                                        redirect, before):
    outside = tmp_path / "outside"
    outside.mkdir()
    if before is not None:
        (outside / ".bashrc").write_bytes(before)
    redirect(Path(os.environ["HOME"]), outside, monkeypatch)
    with pytest.raises(RuntimeError, match=REFUSED):
        write_bashrc("PS1=X")
    _assert_bashrc(outside, before)


@pytest.mark.parametrize("before", [b"original\n", None], ids=["existing", "missing"])
def test_bashrc_is_not_written_into_a_recreated_home(write_bashrc, before):
    home = Path(os.environ["HOME"])
    shutil.rmtree(home)
    home.mkdir()  # ext4 gives it the old inode number, unless the suite still holds that
    if before is not None:
        (home / ".bashrc").write_bytes(before)
    with pytest.raises(RuntimeError, match=REFUSED):
        write_bashrc("PS1=X")
    _assert_bashrc(home, before)


def test_bashrc_hard_linked_to_an_outside_file_is_not_written(tmp_path, write_bashrc):
    (tmp_path / ".bashrc").write_bytes(b"original\n")
    os.link(tmp_path / ".bashrc", Path(os.environ["HOME"]) / ".bashrc")
    with pytest.raises(RuntimeError, match=REFUSED):
        write_bashrc("PS1=X")
    _assert_bashrc(tmp_path, b"original\n")


def test_bashrc_is_written_into_the_fixture_home(tmp_path_factory, write_bashrc):
    home = Path(os.environ["HOME"])
    write_bashrc("PS1='a longer first version'\n")
    write_bashrc("PS1=é\n")
    assert home.resolve(strict=True).is_relative_to(tmp_path_factory.getbasetemp().resolve())
    assert not (home / ".bashrc").is_symlink()
    _assert_bashrc(home, "PS1=é\n".encode())


def test_bashrc_permission_ends_with_the_fixture(tmp_path, monkeypatch, write_bashrc):
    import suite_home

    outer = os.environ["HOME"]
    deactivate = suite_home.activate(tmp_path)  # as a nested in-process pytest run does
    monkeypatch.setenv("HOME", str(tmp_path))
    write_bashrc("PS1=inner")
    deactivate()
    with pytest.raises(RuntimeError, match=REFUSED):
        write_bashrc("PS1=late")
    _assert_bashrc(tmp_path, b"PS1=inner")
    monkeypatch.setenv("HOME", outer)
    write_bashrc("PS1=outer")
    _assert_bashrc(Path(outer), b"PS1=outer")


def _assert_bashrc(directory, content):
    """``directory`` holds a .bashrc with exactly these bytes, or none for None."""
    bashrc = directory / ".bashrc"
    assert (bashrc.read_bytes() if os.path.lexists(bashrc) else None) == content
