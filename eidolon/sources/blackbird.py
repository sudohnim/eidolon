import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

import structlog
from pydantic import BaseModel

from eidolon.core.cancel import run_program
from eidolon.core.egress import get_active_policy, subprocess_env
from eidolon.core.findings import Account, Confidence, Finding, Severity
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput


class BlackbirdAccount(BaseModel):
    platform: str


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
    #: subprocess tool probing 600+ platforms - no single vendor host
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
        command = [sys.executable, "blackbird.py", "--json", "--no-update", "--verbose"]
        command += ["-e", inp.email]
        policy = get_active_policy()
        if policy and policy.proxy:  # it does not read its environment
            command += ["--proxy", policy.proxy]
        # it writes the results and a log next to its code, so it runs from a copy
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "blackbird"
            unused = shutil.ignore_patterns("results", "logs", "assets", ".git")
            shutil.copytree(BLACKBIRD_DIR, folder, ignore=unused)
            proc = run_program(
                command,
                timeout=self.limit_s(),
                cwd=folder,
                # it cuts its lines at the width of the terminal
                env=subprocess_env(PYTHONPATH=str(folder / "src"), COLUMNS="1000"),
            )
            files = sorted(folder.glob("results/*/*.json"))
            found = json.loads(files[0].read_text()) if files else []
        if proc.returncode:
            raise RuntimeError(f"blackbird exited with code {proc.returncode}")
        done = re.search(r"Check completed in .*\((\d+) sites\)", proc.stdout)
        sites = int(done[1]) if done else 0
        failed = proc.stdout.count("Error in Async HTTP Request")
        if failed >= sites:
            raise RuntimeError("no site answered")
        if failed:
            self.incomplete = f"{failed} of {sites} sites did not answer"

        if not files and "No accounts were found" not in proc.stdout:
            raise RuntimeError("blackbird wrote no results")
        accounts = [
            BlackbirdAccount(platform=x.get("name", ""))
            for x in found
            if x.get("status") == "FOUND"
        ]
        log.info("ok", found=len(accounts))
        return BlackbirdOutput(accounts_found=accounts)
