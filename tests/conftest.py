"""Force fixtures and a scratch output folder before any test module loads.

.env can hold TEST_MODE=false and real keys, and importing eidolon loads it.
"""

import os
import tempfile

import pytest

os.environ["TEST_MODE"] = "true"
os.environ["RESULTS_OUTPUT_PATH"] = tempfile.mkdtemp(prefix="eidolon-tests-")


@pytest.fixture(autouse=True)
def output_folder(tmp_path_factory, monkeypatch):
    """A scan of one test must not be an earlier scan for the next test."""
    folder = tmp_path_factory.mktemp("output")
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(folder))
    return folder
