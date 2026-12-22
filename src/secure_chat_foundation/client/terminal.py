"""Showing text that somebody else wrote.

A message, or an error text from the relay, could carry escape codes that clear the
screen or rewrite what is already on it, and line breaks that fake a line from another
person. Everything from outside goes through here before it is printed.
"""

from __future__ import annotations

import unicodedata

# Control characters, invisible format characters (some reverse the reading direction),
# lone surrogates, and the two separators that some terminals treat as line breaks.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
# Joiners are format characters too, but Hindi, Persian and many emoji need them.
_JOINERS = "\u200c\u200d"
# Characters that may take up two columns: CJK, the ambiguous ones, and every emoji.
_WIDE = frozenset({"A", "F", "W"})
_FIRST_EMOJI = "\U0001f000"
_INDENT = "    "


def printable(text: str) -> str:
    """The text with everything that could act on the terminal shown as an escape, like \\x1b."""
    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char) in _UNSAFE_CATEGORIES and char not in _JOINERS
        else char
        for char in text
    )


def format_message(sender: str, text: str, *, width: int | None = None) -> str:
    """One received message, with only the sender's name at the left margin.

    Every other line is indented, so no text can pass for a message from somebody else.
    With the terminal's ``width``, long lines are broken here as well: otherwise a sender
    could fill a line exactly and let the terminal start the forged one at the margin.
    """
    first, *rest = text.replace("\r\n", "\n").expandtabs(4).split("\n")
    lines = [f"<{sender}> {printable(first)}", *(_INDENT + printable(line) for line in rest)]
    return "\n".join(line if width is None else _break(line, width) for line in lines)


def _break(line: str, width: int) -> str:
    broken: list[str] = []
    used = 0
    for char in line:
        wide = unicodedata.east_asian_width(char) in _WIDE or char >= _FIRST_EMOJI
        columns = 2 if wide else 1
        if used + columns > width:
            broken.append(f"\n{_INDENT}")
            used = len(_INDENT)
        broken.append(char)
        used += columns
    return "".join(broken)
