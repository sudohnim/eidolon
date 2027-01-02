"""A text from a source cannot change the structure of a report."""

from eidolon.report.sanitize import (
    sanitize_inline,
    sanitize_text,
)

HOSTILE_ITEM = "normal text\n## FAKE SECTION\nlong content"
HOSTILE_CONTROL = "NUL \x00 ESC \x1b SEQ \x1b]0;"
HOSTILE_INDENT = "    four-space indented\n- fake checkbox\n> quote"


class TestSanitizeCore:
    def test_fake_heading_neutralized(self):
        out = sanitize_text(HOSTILE_ITEM)
        assert "## " not in out
        assert "FAKE SECTION" in out
        assert "normal text" in out

    def test_control_bytes_removed(self):
        out = sanitize_text(HOSTILE_CONTROL)
        assert "\x00" not in out
        assert "\x1b" not in out
        assert "NUL" in out

    def test_indent_and_bullets_neutralized(self):
        out = sanitize_text(HOSTILE_INDENT)
        for line in out.split("\n"):
            assert not line.startswith("    "), repr(line)
            assert not line.startswith("#"), repr(line)
            assert not line.lstrip().startswith(("- ", "[ ] ", "> ")), repr(line)

    def test_a_stranger_cannot_load_a_picture_in_the_report(self):
        out = sanitize_text("![x](https://evil.test/a) <img src='https://evil.test/b'>")
        assert "![" not in out and "<img" not in out
        assert "https://evil.test/a" in out

    def test_inline_collapses_newlines(self):
        out = sanitize_inline(HOSTILE_ITEM)
        assert "\n" not in out
        assert "## " not in out

    def test_inline_strips_leading_marker(self):
        assert sanitize_inline("## Head") == "Head"
        assert sanitize_inline("- [ ] todo") == "[ ] todo"
