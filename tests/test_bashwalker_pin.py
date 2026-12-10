"""The policy gate must run with the parser versions declared by the project."""

from importlib.metadata import requires, version
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


def test_bashwalker_and_tree_sitter_pins_match_installed_requirements():
    import tomllib

    project_file = Path(__file__).resolve().parents[1] / "pyproject.toml"
    with project_file.open("rb") as stream:
        dependencies = [
            Requirement(spec) for spec in tomllib.load(stream)["project"]["dependencies"]
        ]

    def pin(requirements, name):
        matches = [req for req in requirements if canonicalize_name(req.name) == name]
        assert len(matches) == 1, (name, matches)
        (requirement,) = matches
        assert requirement.marker is None
        assert not requirement.extras
        assert requirement.url is None
        return str(requirement.specifier)

    walker_requirements = list(map(Requirement, requires("bashwalker") or []))
    grammar_packages = ("tree-sitter", "tree-sitter-bash")
    for name in ("bashwalker", *grammar_packages):
        assert pin(dependencies, name) == f"=={version(name)}", name
    for name in grammar_packages:
        assert pin(dependencies, name) == pin(walker_requirements, name), name
    assert pin(dependencies, "bashwalker") == "==0.2.0"
