"""ASGI gateway for the income registry.

Each tools/call request carries an SD-JWT presentation using the Delegation scheme.
The gateway validates it before dispatch. Only the protocol bootstrap methods on the
allowlist are available without a presentation. Never log headers or request bodies.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from delegation_proof.audit import Auditlog
from delegation_proof.sdjwt import MAX_PRESENTATION
from delegation_proof.verifier.verification import Admission, Denial, Verification

log = logging.getLogger("income_registry")
MAX_BODY = 64 * 1024
SCHEMA = "Delegation"
WITHOUT_PRESENTATION = frozenset(
    {"initialize", "notifications/initialized", "ping", "tools/list", "server/discover"}
)


class TooLarge(Exception):
    """Verzoek groter dan MAX_BODY."""


async def _read_body(receive: Receive) -> bytes:
    parts: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        part = message.get("body", b"")
        size += len(part)
        if size > MAX_BODY:
            raise TooLarge
        parts.append(part)
        if not message.get("more_body"):
            return b"".join(parts)


def parse_rpc(body: bytes) -> tuple[str | None, str | None, str | None]:
    """(methode, tool, dossier) uit een JSON-RPC-verzoek; methode None als het geen object is."""
    try:
        request = json.loads(body)
    except ValueError:
        return None, None, None
    if not isinstance(request, dict) or not isinstance(request.get("method"), str):
        return None, None, None
    method = request["method"]
    if method != "tools/call":
        return method, None, None
    params = request.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        return method, "(invalid)", None
    arguments = params.get("arguments")
    case_id = arguments.get("case_id") if isinstance(arguments, dict) else None
    return method, params["name"], case_id if isinstance(case_id, str) and case_id else None


def challenge(reason: str, nonce_url: str) -> str:
    """`WWW-Authenticate`-waarde met de reden en waar een nonce te halen is."""
    return f'{SCHEMA} error="{reason}", nonce_url="{nonce_url}"'


def _audit_fields(denial: Denial) -> dict[str, Any]:
    """Velden van een weigering; die uit nog niet gevalideerde delen staan in `onbevestigd`."""
    fields = {**denial.confirmed, **denial.unconfirmed}
    if denial.unconfirmed:
        fields["unconfirmed"] = sorted(denial.unconfirmed)
    return fields


def _presentation(headers: list[tuple[bytes, bytes]]) -> str:
    """De presentatie uit precies één `Authorization: Delegation ...`-header (ASGI: ruwe bytes).

    Raises:
        Weigering: Bij geen of een ander schema (`presentation_missing`), meer dan één header
            of bytes buiten US-ASCII (`presentation_invalid`) en een te lange waarde.
    """
    values = [v for k, v in headers if k.lower() == b"authorization"]
    if not values:
        raise Denial("presentation_missing")
    if len(values) > 1:
        raise Denial("presentation_invalid", 401, "meer dan één Authorization-header")
    try:
        value = values[0].decode("ascii")
    except UnicodeDecodeError as error:
        raise Denial("presentation_invalid", 401, "header buiten US-ASCII") from error
    schema, _, rest = value.partition(" ")
    if schema.lower() != SCHEMA.lower() or not rest.strip():
        raise Denial("presentation_missing")
    if len(rest.strip()) > MAX_PRESENTATION:
        raise Denial("presentation_too_large", 401, f"meer dan {MAX_PRESENTATION} tekens")
    return rest.strip()


@dataclass(frozen=True)
class BackgroundJob:
    """Een coroutine die elke `interval_s` seconden draait zolang de app leeft."""

    work: Callable[[], Awaitable[None]]
    interval_s: float

    async def run(self) -> None:
        """Draai tot de taak wordt geannuleerd; een fout stopt de taak niet."""
        while True:
            await asyncio.sleep(self.interval_s)
            try:
                await self.work()
            except Exception:
                log.exception("achtergrondverversing mislukt")


@dataclass(frozen=True)
class GatewaySettings:
    """Wat de poort naast de app nodig heeft."""

    verification: Verification
    audit: Auditlog
    nonce_url: str
    background: BackgroundJob | None = None
    close: Callable[[], Awaitable[None]] | None = None


class DelegationGateway:
    """ASGI-middleware die `/mcp` afschermt en de achtergrondverversing van statuslijsten draait."""

    def __init__(self, app: ASGIApp, cfg: GatewaySettings) -> None:
        self.app = app
        self.cfg = cfg
        self._task: asyncio.Task[None] | None = None

    async def _lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def handle_lifespan() -> Message:
            message = await receive()
            if message["type"] == "lifespan.startup" and self.cfg.background is not None:
                self._task = asyncio.create_task(self.cfg.background.run())
            elif message["type"] == "lifespan.shutdown":
                await self._stop()
            return message

        await self.app(scope, handle_lifespan, send)

    async def _stop(self) -> None:
        """Stop de achtergrondtaak en sluit daarna de verbindingen (`afsluiten`)."""
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if self.cfg.close is not None:
            try:
                await self.cfg.close()
            except Exception:
                log.exception("afsluiten van de poort mislukt")

    async def _reply(self, send: Send, status: int, reason: str, headers: list[Any]) -> None:
        body = json.dumps({"error": reason}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json"), *headers],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _deny(self, send: Send, status: int, reason: str) -> None:
        head = (b"www-authenticate", challenge(reason, self.cfg.nonce_url).encode())
        await self._reply(send, status, reason, [head])

    def _audit(self, decision: str, tool: str | None, case_id: str | None, **fields: Any) -> None:
        self.cfg.audit.write(event=decision, layer="gateway", tool=tool, case_id=case_id, **fields)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Verwerk een ASGI-verzoek."""
        if scope["type"] == "lifespan":
            await self._lifespan(scope, receive, send)
            return
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            await self.app(scope, receive, send)
            return
        try:
            body = await _read_body(receive)
        except TooLarge:
            self._audit("denied", None, None, reason="request_too_large", boundary=MAX_BODY)
            await self._reply(send, 413, "request_too_large", [])
            return
        if scope["method"] == "POST":
            method, tool, case_id = parse_rpc(body)
        else:
            method, tool, case_id = scope["method"], None, None
        if method == "tools/call":
            await self._tool_call(scope, body, receive, send, (tool, case_id))
        elif method is None or method not in WITHOUT_PRESENTATION:
            self._audit("denied", None, None, reason="method_not_allowed", method=method)
            await self._reply(send, 403, "method_not_allowed", [])
        else:
            await self._forward(scope, body, receive, send, None)

    async def _tool_call(
        self,
        scope: Scope,
        body: bytes,
        receive: Receive,
        send: Send,
        call: tuple[str | None, str | None],
    ) -> None:
        tool, case_id = call
        try:
            presentation = _presentation(scope["headers"])
            admission = await self.cfg.verification.verify(presentation, tool or "", case_id)
        except Denial as denial:
            self._audit("denied", tool, case_id, reason=denial.reason, **_audit_fields(denial))
            await self._deny(send, denial.status, denial.reason)
            return
        except Exception:
            # Een fout in de verificatie zelf mag nooit doorlaten: weigeren, loggen, auditen.
            log.exception("verificatie mislukt voor %s", tool)
            self._audit("denied", tool, case_id, reason="verification_failed")
            await self._deny(send, 401, "verification_failed")
            return
        fields = {k: v for k, v in asdict(admission).items() if k not in ("nonce", "case_id")}
        self._audit("allowed", tool, case_id, reason="within_delegation", **fields)
        await self._forward(scope, body, receive, send, admission)

    async def _forward(
        self, scope: Scope, body: bytes, receive: Receive, send: Send, admission: Admission | None
    ) -> None:
        scope.setdefault("state", {})["admission"] = admission
        sent = False

        async def repeat() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, repeat, send)
