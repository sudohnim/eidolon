"""Each chat with eidolon loads the texts of all tools."""

import asyncio
import json

from eidolon.mcp import server


def test_the_texts_of_the_tools_are_short():
    tools = asyncio.run(server.mcp.list_tools())
    texts = [json.dumps([x.name, x.description, x.inputSchema]) for x in tools]
    assert len(tools) == 7
    assert sum(map(len, texts)) + len(server.WORKFLOW + server.UNTRUSTED) < 8000
