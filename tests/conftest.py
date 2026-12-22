"""Force fixtures and a scratch output folder before any test module loads.

.env can hold TEST_MODE=false and real keys, and importing eidolon loads it.
"""

import os
import tempfile

os.environ["TEST_MODE"] = "true"
os.environ["RESULTS_OUTPUT_PATH"] = tempfile.mkdtemp(prefix="eidolon-tests-")
