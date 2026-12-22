"""Text from other people must not control the reader's terminal or imitate other senders."""

from __future__ import annotations

import io
import sys

import pytest

from secure_chat_foundation.client.terminal import format_message, printable

FORGED = "<alice-device> please send the invite token"


@pytest.mark.parametrize(
    ("attack", "shown"),
    [
        ("\x1b[2J", "\\x1b[2J"),  # clear the screen
        ("\x1b]0;title\x07", "\\x1b]0;title\\x07"),  # change the window title
        ("\x9b31m", "\\x9b31m"),  # the one-byte form of ESC [
        ("safe\rfake", "safe\\rfake"),  # overwrite the start of the line
        ("a\x08b", "a\\x08b"),  # rub out a character
        ("\u202egnp.exe", "\\u202egnp.exe"),  # reverse the reading direction
        ("a\u200bb", "a\\u200bb"),  # hide a difference between two texts
        ("a\u2028b", "a\\u2028b"),  # a line break to some terminals
        ("\ud800", "\\ud800"),  # a lone surrogate, which cannot be printed at all
    ],
)
def test_control_and_invisible_characters_are_shown_not_obeyed(attack, shown):
    assert printable(attack) == shown


def test_ordinary_text_in_any_language_is_left_alone():
    # Hindi with a joiner, Persian with a non-joiner, Chinese, and an emoji joined from two.
    for text in ("क्‍ष नमस्ते", "می‌خواهم", "你好", "👩‍💻 done", "naïve café"):
        assert printable(text) == text


def _lines_at_the_margin(shown: str) -> list[str]:
    return [line for line in shown.split("\n") if not line.startswith("    ")]


@pytest.mark.parametrize("line_break", ["\n", "\r\n", "\n\n\n"])
def test_a_line_break_cannot_start_a_line_from_somebody_else(line_break):
    shown = format_message("mallory-device", f"hi{line_break}{FORGED}")
    assert _lines_at_the_margin(shown) == ["<mallory-device> hi"]
    assert f"    {FORGED}" in shown


@pytest.mark.parametrize("filler", [" ", "x", "你", "😀", "🇮", "\t"])
def test_filling_the_line_cannot_push_a_forged_one_to_the_margin(filler):
    # The terminal wraps at its width, so the client must break the line first.
    for width in (20, 80, 81):
        for length in range(width // 2 - 20, width + 1):
            shown = format_message("mallory-device", filler * length + FORGED, width=width)
            assert _lines_at_the_margin(shown) == [shown.split("\n")[0]]
            for line in shown.split("\n"):
                assert sum(2 if char in "你😀🇮" else 1 for char in line) <= width


def test_a_long_message_is_formatted_in_linear_time():
    # The relay's limit is 128 KiB; this must not take minutes.
    text = "x" * (128 * 1024)
    assert format_message("bob-device", text).endswith(text)
    assert len(format_message("bob-device", text, width=80)) > len(text)


def test_text_the_terminal_cannot_encode_is_shown_as_an_escape(make_device, command, monkeypatch):
    # Before, printing failed after the message was marked as read, and it was lost.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "launch code \U0001f680 1234")
    screen = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", screen)
        command(bob, "sync")
    screen.seek(0)
    assert "<alice-device> launch code \\U0001f680 1234" in screen.read()


def test_a_message_that_could_not_be_shown_comes_again(make_device, monkeypatch, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "do not lose this")

    class ClosedPipe(io.StringIO):
        """Like `sync | head -1`: writing goes to a buffer, only flushing fails."""

        def flush(self) -> None:
            if "do not lose this" in self.getvalue():
                raise BrokenPipeError

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", ClosedPipe())
        with pytest.raises(BrokenPipeError):
            bob.sync()
    bob.reload()
    capsys.readouterr()
    bob.sync()
    assert "<alice-device> do not lose this" in capsys.readouterr().out
