"""Entry point: ``python -m eidolon.mcp`` runs the server over stdio."""

import os

from eidolon.core.logging import configure_logging
from eidolon.mcp.server import mcp


def main() -> None:
    os.umask(0o077)  # reports hold personal data
    configure_logging()
    mcp.run()  # stdio transport by default


if __name__ == "__main__":
    main()
