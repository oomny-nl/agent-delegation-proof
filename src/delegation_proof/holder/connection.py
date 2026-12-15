"""MCP-verbinding van de agent met het inkomensregister: per `tools/call` één presentatie.

Protocolverzoeken (`initialize`, `tools/list`) dragen niets. Een `tools/call` draagt de presentatie
die de agent vlak ervoor voor precies die aanroep heeft gemaakt (`MandaatAuth.volgende`); die wordt
bij gebruik meteen weggegooid.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

SCHEMA = "Delegation"


@dataclass
class DelegationAuth(httpx2.Auth):
    """httpx2-authenticatie: zet `Authorization: Delegation <presentatie>` op een `tools/call`."""

    requires_request_body = True
    next: str | None = field(default=None, init=False)
    last_presentation: str | None = field(default=None, init=False)
    last_denial: str | None = field(default=None, init=False)

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Voeg de presentatie toe aan een `tools/call` en onthoud of juist die werd geweigerd.

        `last_denial` hoort altijd bij de laatste `tools/call`: None als die niet met 401
        of 403 werd geweigerd, anders de WWW-Authenticate-waarde van dat antwoord.
        """
        method = None
        if request.content:
            try:
                method = json.loads(request.content).get("method")
            except (ValueError, AttributeError):
                method = None
        if method != "tools/call":
            yield request
            return
        ready, self.next = self.next, None
        if ready is None:
            raise RuntimeError("tools/call zonder vooraf gemaakte presentatie")
        request.headers["Authorization"] = f"{SCHEMA} {ready}"
        self.last_presentation = ready
        self.last_denial = None
        reply = yield request
        if reply.status_code in (401, 403):
            self.last_denial = reply.headers.get("www-authenticate", "")


def reason(challenge: str | None) -> str:
    """Haal `error` uit een WWW-Authenticate-waarde."""
    found = re.search(r'error="([^"]*)"', challenge or "")
    return found.group(1) if found else "HTTP-weigering zonder toelichting"


@asynccontextmanager
async def connect(verifier: str) -> AsyncGenerator[tuple[Client, DelegationAuth]]:
    """Open een MCP-sessie met het inkomensregister."""
    auth = DelegationAuth()
    async with (
        httpx2.AsyncClient(auth=auth, timeout=30) as http,
        Client(streamable_http_client(f"{verifier}/mcp", http_client=http)) as client,
    ):
        yield client, auth
