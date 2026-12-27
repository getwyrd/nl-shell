"""Bash's brace expansion of one word (policy-gate v1 §4.1, inherited feeds).

bashwalker publishes a word with a brace list as one unresolved word. Bash makes several words
of it before it expands anything else, on the text alone, so the words are known from the source.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from math import prod

# How many words of a brace list are followed, and how much work goes into one word of the source:
# half of the allowance for a whole classification. An input of 8 KiB can write billions of words.
MAX_WORDS = 1024
_MAX_WORK = 16384
# Of a longer range of numbers only this many at each end. A name that an inner number completes
# (`run{-10..10}` makes `run0`) is not seen: an open gap in policy-gate v1 §4.1.
_RANGE_ENDS = 4

_INTEGERS = re.compile(r"([+-]?[0-9]+)\.\.([+-]?[0-9]+)(?:\.\.([+-]?[0-9]+))?")
_LETTERS = re.compile(r"([A-Za-z])\.\.([A-Za-z])(?:\.\.([+-]?[0-9]+))?")
# More digits than are read. Bash ignores leading zeros, so such a range can still be a list.
_LONG_NUMBER = re.compile("[0-9]{19}")


class Unfollowed(Exception):
    """A brace list that makes more words than are followed, or that the scan does not read."""


def expand(source: str, spend: Callable[[int], None] = lambda work: None) -> tuple[str, ...] | None:
    """The words, as written, that bash makes of the word ``source``. None when it holds no brace
    list, so that bash passes it on to its other expansions as it stands. ``spend`` gets the work
    this took, also when the list is not followed."""
    if "{" not in source or not ("," in source or ".." in source):
        return None
    scan = _Scan()
    try:
        words = scan.words(source)
    except RecursionError:
        raise Unfollowed from None
    finally:
        spend(scan.work)
    # Bash drops a word that is left without any character, quotes included.
    return None if words == [source] else tuple(map(_closed, filter(None, words)))


def _closed(word: str) -> str:
    """``word`` without a backslash at its end that quotes nothing. A range such as `{Y..a..3}`
    makes one: it quotes the character after the list. Without any, bash reads it as `''`."""
    if (len(word) - len(word.rstrip("\\"))) % 2:
        return word[:-1] + "''"
    return word


class _Scan:
    def __init__(self) -> None:
        # One unit for each character read, and at least one for each word made.
        self.work = 0

    def spend(self, work: int) -> None:
        self.work = min(self.work + work, _MAX_WORK)
        if self.work == _MAX_WORK:
            raise Unfollowed

    def words(self, source: str) -> list[str]:
        if "{" not in source:
            return [source]
        lists: list[tuple[str, list[str]]] = []  # each with the text before it
        start = i = 0
        while i < len(source):
            # A `{` before `}` at the start of a word opens no list: `{},a}` is one word. Bash
            # takes what follows a list for a new word here.
            if source[i] == "{" and not (i == start and source[i + 1 : i + 2] == "}"):
                commas, end = self.list_end(source, i + 1)
                if made := self.listed(source, i, commas, end):
                    lists.append((source[start:i], made))
                    start = i = end + 1
                    continue
            i = self.skip(source, i)
        # Counted before any word is made: each list multiplies the words.
        if prod(len(made) for _, made in lists) > MAX_WORDS:
            raise Unfollowed
        if start < len(source):
            lists.append((source[start:], [""]))
        words = [""]
        for text, made in lists:
            words = [head + text + tail for head in words for tail in made]
            self.spend(sum(1 + len(word) // 16 for word in words))
        return words

    def listed(self, source: str, start: int, commas: list[int], end: int) -> list[str] | None:
        """What the braces from ``start`` to ``end`` stand for. None when they are only text."""
        if commas and end:
            parts = zip([start, *commas], [*commas, end])
            return [word for a, b in parts for word in self.words(source[a + 1 : b])]
        return _range(source[start + 1 : end])

    def list_end(self, source: str, i: int) -> tuple[list[int], int]:
        """The commas of the brace list whose text starts at ``i``, and the index of its ``}``:
        the first one at this depth after a comma or a `..`, which does not count right before a
        `}` (`{x..},y}` makes `x..}` and `y`). 0 when there is none."""
        commas: list[int] = []
        depth, dots = 0, False
        while i < len(source):
            c = source[i]
            if c == "{":
                depth += 1
            elif c == "}" and depth:
                depth -= 1
            elif c == "}" and (commas or dots):
                return commas, i
            elif c == "," and not depth:
                commas.append(i)
            elif source.startswith("..", i) and source[i + 2 : i + 3] != "}" and not depth:
                dots = True
            i = self.skip(source, i)
        return commas, 0

    def skip(self, source: str, i: int) -> int:
        """The index after the character at ``i``, or after the quoted text, expansion or
        substitution that starts there, in which bash looks for no brace list."""
        self.spend(1)
        c, after = source[i], source[i + 1 : i + 2]
        if c == "\\":
            return i + 2
        if c == "'":
            end = source.find("'", i + 1)
            if end < 0:
                raise Unfollowed
            return end + 1
        if c in '"`':
            return self.close(source, i + 1, c)
        if c == "$" and after == "'":
            return self.close(source, i + 2, "'")
        if c == "$" and after == "{":
            return self.close(source, i + 2, "}")
        if c in "$<>" and after == "(":
            return self.close(source, i + 2, ")")
        return i + 1

    def close(self, source: str, i: int, closing: str) -> int:
        """The index after the ``closing`` that ends the construct whose text starts at ``i``."""
        while i < len(source):
            c = source[i]
            if c == closing:
                return i + 1
            if (c, closing) in {("(", ")"), ("{", "}")}:
                i = self.close(source, i + 1, closing)
            elif closing in ")}" or c == "\\" or closing == '"' and source.startswith("$(", i):
                i = self.skip(source, i)
            else:
                self.spend(1)
                i += 1  # between quotes or backticks, only a character
        if closing == "}":
            return i  # `${v:-{a}` is complete, but bash finds no list behind its open brace
        raise Unfollowed


def _range(body: str) -> list[str] | None:
    """The words of a range (`1..3`, `a..e..2`), or None when bash takes it for text."""
    m = _INTEGERS.fullmatch(body) or _LETTERS.fullmatch(body)
    if m is None:
        return None
    if _LONG_NUMBER.search(body):
        raise Unfollowed
    if m.re is _INTEGERS:
        first, last = int(m[1]), int(m[2])
        # Bash looks for the zero only at the start or after a `-`. The width counts every sign.
        padded = any(re.match("-?0[0-9]", n) for n in (m[1], m[2]))
        width = max(len(m[1]), len(m[2])) if padded else 0
    else:
        first, last = ord(m[1]), ord(m[2])
    step = abs(int(m[3] or 1)) or 1
    values = range(first, last + 1, step) if first <= last else range(first, last - 1, -step)
    if m.re is _LETTERS:
        # Between `Z` and `a` these are `[`, `\`, `]`, `^`, `_` and a backtick. Bash leaves them
        # unquoted, so they act on the text around the list like written ones.
        return [chr(n) for n in values]
    ends = [*values[:_RANGE_ENDS], *values[-_RANGE_ENDS:]]
    return [f"{n:0{width}d}" for n in (ends if len(values) > len(ends) else values)]
