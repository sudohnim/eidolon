import glob
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput


class BlackbirdAccount(BaseModel):
    platform: str
    url: str


class BlackbirdOutput(BaseModel):
    accounts_found: list[BlackbirdAccount] = []


BLACKBIRD_DIR = (
    Path("/opt/blackbird")
    if Path("/opt/blackbird").exists()
    else Path(__file__).parent.parent / "vendor" / "blackbird"
)


class Blackbird(Tool[EmailInput, BlackbirdOutput]):
    name = "blackbird"
    output_schema = BlackbirdOutput
    #: subprocess tool probing 600+ platforms — no single vendor host
    vendor = ""

    def available(self) -> bool:
        return BLACKBIRD_DIR.exists()

    def skip_reason(self) -> str:
        return "not checked - Blackbird is not installed (the Docker image has it)"

    def to_findings(self, out: BlackbirdOutput) -> list[Finding]:
        """One Account per found registration (probed endpoints confirm the
        address is registered, so active=True)."""
        return [
            Account(
                dedup_key=f"account:{a.platform.lower()}",
                title=a.platform,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                platform=a.platform,
                url=a.url,
                active=True,
            )
            for a in out.accounts_found
            if a.platform
        ]

    def run_summary(self, out: BlackbirdOutput) -> str:
        return f"{len(out.accounts_found)} accounts found"

    def _run(
        self, inp: EmailInput, log: structlog.stdlib.BoundLogger
    ) -> BlackbirdOutput:
        from eidolon.core.egress import subprocess_env

        # it cuts its lines at the width of the terminal
        base_env = {"PYTHONPATH": str(BLACKBIRD_DIR / "src"), "COLUMNS": "1000"}
        base_env.update({k: v for k, v in os.environ.items() if k not in base_env})
        env = subprocess_env("blackbird", base_env)

        command = [sys.executable, "blackbird.py", "--json", "--no-update", "--verbose"]
        started = time.time()
        proc = subprocess.run(
            [*command, "-e", inp.email],
            cwd=str(BLACKBIRD_DIR),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.returncode:
            raise RuntimeError(f"blackbird exited with code {proc.returncode}")
        done = re.search(r"Check completed in .*\((\d+) sites\)", proc.stdout)
        sites = int(done[1]) if done else 0
        failed = proc.stdout.count("Error in Async HTTP Request")
        if failed >= sites:
            raise RuntimeError("no site answered")
        if failed:
            self.incomplete = f"{failed} of {sites} sites did not answer"

        # Find the output JSON file in results/
        pattern = str(BLACKBIRD_DIR / "results" / f"*{inp.email}*" / "*.json")
        # it writes no file when it finds nothing, and an old file can be there
        json_files = [
            f for f in glob.glob(pattern) if Path(f).stat().st_mtime >= started - 1
        ]
        if not json_files and "No accounts were found" not in proc.stdout:
            raise RuntimeError("blackbird wrote no results")

        accounts: list[BlackbirdAccount] = []

        if json_files:
            raw_accounts = json.loads(Path(json_files[0]).read_text())
            for item in raw_accounts:
                if item.get("status") == "FOUND":
                    accounts.append(
                        BlackbirdAccount(
                            platform=item.get("name", ""),
                            url=item.get("url", ""),
                        )
                    )

        log.info("ok", found=len(accounts))
        return BlackbirdOutput(accounts_found=accounts)
