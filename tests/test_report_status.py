"""A skipped (unconfigured) source must render 'not checked', never '0 found'."""


def test_skipped_source_shows_not_checked():
    from eidolon.core.state import InputClassification, ScanState, SourceResult
    from eidolon.report import render

    state = ScanState(
        raw_input="a@b.com",
        classifications=[
            InputClassification(type="email", value="a@b.com", raw="a@b.com")
        ],
        results={
            "hibp": SourceResult(
                name="hibp",
                status="skipped",
                findings=[],
                detail="not checked — set HIBP_API_KEY",
            )
        },
    )
    md = render(state)

    assert "not checked" in md
    assert "HIBP_API_KEY" in md
    assert "0 breaches" not in md  # the bug: skipped must NOT read as "found none"
