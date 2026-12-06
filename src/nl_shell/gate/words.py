"""Mixed-script checks on the literal word evidence exposed by the shell layer."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from operator import itemgetter

from nl_shell import _unicode_tables as tables
from nl_shell.gate.parse import ShellLayer, Word
from nl_shell.gate.rules import Verdict

# Each entry adds the permitted Latin/CJK groups to the individual script candidate.
# Intersecting the augmented sets tests for a shared script or one shared group.
_GROUPS = {
    "Latn": ("Jpan", "Hanb", "Kore"),
    "Hani": ("Jpan", "Hanb", "Kore"),
    "Hira": ("Jpan",),
    "Kana": ("Jpan",),
    "Bopo": ("Hanb",),
    "Hang": ("Kore",),
}
_RANGE_START = itemgetter(0)
_SEPARATOR = re.compile(r"[./]")


def _scripts(char: str) -> tuple[str, ...]:
    code = ord(char)
    ranges = tables.SCRIPT_EXTENSIONS
    index = bisect_right(ranges, code, key=_RANGE_START) - 1
    if index >= 0:
        _, end, scripts = ranges[index]
        if code <= end:
            return scripts
    return ("Zzzz",)  # Script=Unknown, the UCD default


def _incompatible(component: str) -> bool:
    possible: set[str] | None = None
    for char in component:
        scripts = _scripts(char)
        if "Zyyy" in scripts or "Zinh" in scripts:
            continue  # Uninformative Common/Inherited
        candidates = set(scripts)
        for script in scripts:
            candidates.update(_GROUPS.get(script, ()))
        possible = candidates if possible is None else possible & candidates
        if not possible:
            return True
    return False


def _word_evidence(layer: ShellLayer) -> Iterator[Word | None]:
    yield from layer.words
    for redirect in layer.redirects:
        yield redirect.target
    for assignment in layer.assignments:
        yield assignment.value


def check(layer: ShellLayer) -> Verdict | None:
    for word in _word_evidence(layer):
        if word is None or not word.literal or word.text.isascii():
            continue
        # These separators bound this policy's comparison, not the shell word.
        if any(_incompatible(part) for part in _SEPARATOR.split(word.text)):
            return Verdict(
                "mutating",
                ("proposal holds a mixed-script literal word component",),
                rejected=True,
            )
    return None
