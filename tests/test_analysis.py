"""The usernames of leaked records."""

from eidolon.analysis.normalize import clean_handles


def test_clean_handles_drops_junk():
    out = clean_handles(
        [
            "ramiemilo",
            "1",
            "NTraditional",
            "na",
            "ab",
            "ramiemilo",
            "rmilo12648, 1",  # DeHashed packs multiple values into one string
            "4f58e43bfe5c7268b1238f341",  # hex hash / DB id, not a username
        ]
    )
    assert "ramiemilo" in out
    assert "NTraditional" in out
    assert "rmilo12648" in out  # split out of the comma-packed value
    assert "1" not in out  # all-digits (even when packed with a real handle)
    assert "na" not in out  # noise word
    assert "ab" not in out  # too short
    assert "4f58e43bfe5c7268b1238f341" not in out  # hash-like
    assert out.count("ramiemilo") == 1  # deduped
    assert out.count("rmilo12648") == 1
