"""uutils ``env -S``/``--split-string`` (0.10.0): the split grammar and the argv it gives.

Text only: nothing here runs a command, reads the environment or judges a word. A form that
is not proven gives None, and the caller keeps its floor for code the gate cannot read.
Sources: ``split_iterator.rs`` and ``EnvAppData::process_all_string_arguments`` in
https://github.com/uutils/coreutils/tree/0.10.0/src/uu/env/src.
"""

from __future__ import annotations

from typing import NamedTuple

from nl_shell.gate.parse import Word

_BLANKS = " \t\r\n\v\f"
# After a backslash, outside single quotes. `\_`, `\c`, `\'` and a line break depend on the
# context and are handled in `split`.
_ESCAPES = {
    "r": "\r", "n": "\n", "t": "\t", "f": "\f", "v": "\v",
    "_": " ", "#": "#", "$": "$", '"': '"', "\\": "\\", "'": "'",
}
_LONG = "--split-string"
# Options that take the next argument, in the spellings the split pass knows.
_VALUE_OPTIONS = ("--argv0", "--chdir", "--file", "--unset")
_VALUE_LETTERS = "aCfu"


def split(text: str) -> list[str] | None:
    """The arguments ``env`` makes of one split string, or None when it refuses the text or
    reads a variable (``${NAME}``)."""
    words: list[str] = []
    word: str | None = None  # None between words
    quote = ""
    i = 0
    while i < len(text):
        char = text[i]
        i += 1
        if char == "\\":
            escaped = text[i : i + 1]
            i += 1
            if not escaped:
                return None
            if escaped == "\n":
                continue
            if quote == "'":
                word += escaped if escaped in "'\\" else "\\" + escaped
            elif escaped == "_" and not quote:
                if word is not None:
                    words.append(word)
                word = None
            elif escaped == "c" and not quote:
                return words if word is None else [*words, word]
            elif escaped not in _ESCAPES or quote and escaped == "'":
                return None
            else:
                word = (word or "") + _ESCAPES[escaped]
        elif quote and char == quote:
            quote = ""
        elif char == "$" and quote != "'":
            return None
        elif quote:
            word += char
        elif char in "'\"":
            quote = char
            word = word or ""
        elif char in _BLANKS:
            if word is not None:
                words.append(word)
            word = None
        elif char == "#" and word is None:
            end = text.find("\n", i)
            i = len(text) if end < 0 else end + 1
        else:
            word = (word or "") + char
    if quote:
        return None
    return words if word is None else [*words, word]


class Expansion(NamedTuple):
    """What one pass over the arguments of ``env`` found."""

    unsplit: list[Word]  # the first split string as one word, then every later argument
    argv: list[Word] | None  # the arguments env then parses; None when not proven


def expand(words: list[Word]) -> Expansion | None:
    """Replace each split option among the arguments of ``env``, as its single pass does.
    None when there is no split option. A word that is not literal leaves the argv unproven, a
    tilde word too: with ``HOME=A=1`` or ``HOME=-i``, ``~`` is an assignment or an option.

    The pass ends at ``--`` or at the first argument that is no option, option value or
    assignment. It does not look into the words a split string gave: a split option among
    those stays in ``argv``, where env parses it without splitting its value."""
    argv: list[Word] = []
    unsplit: list[Word] | None = None
    proven = True
    takes_value = False
    i = 0
    while i < len(words):
        word = words[i]
        text = word.text
        if not word.literal:
            proven = False  # its value can be a split option, or none or several arguments
            argv.append(word)
            takes_value = False
            i += 1
            continue
        if not takes_value and (text == "--" or not text.startswith("-") and "=" not in text):
            break
        takes_value = False
        i += 1
        payload = None
        if text in ("-S", _LONG):
            if i == len(words):
                argv.append(word)
                break
            payload = words[i]
            i += 1
        elif text.startswith("-S"):
            payload = Word(text[2:], True, text[2:])
        elif text.startswith(_LONG + "="):
            value = text[len(_LONG) + 1 :]
            payload = Word(value, True, value or "''")
        elif text.startswith((_LONG, "-vS", "-vvS")):
            # Also split by env, but not reviewed.
            proven = False
            payload = word
        if payload is None:
            takes_value = text in _VALUE_OPTIONS or (
                not text.startswith("--") and text.startswith("-") and text[-1] in _VALUE_LETTERS
            )
            argv.append(word)
            continue
        if unsplit is None:
            unsplit = [payload, *words[i:]]
        decoded = split(payload.text) if payload.literal else None
        if decoded is None:
            proven = False
        else:
            argv += [Word(value, True, value or "''") for value in decoded]
    if unsplit is None:
        return None
    return Expansion(unsplit, [*argv, *words[i:]] if proven else None)
