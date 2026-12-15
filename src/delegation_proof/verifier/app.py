"""Landelijk Inkomensregister (fictief) als MCP-server achter de Mandaatpoort.

- `/mcp`: MCP-tools `request_income` en `submit_correction`; elke `tools/call` draagt een
  presentatie (ONTWERP §6 en §7).
- `POST /nonces`: nonce voor de key-binding-JWT.
- `GET /health`: gezondheidscontrole.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from delegation_proof.audit import Auditlog
from delegation_proof.verifier.case_data import TOOL_POLICY, VERIFIER_NAME, income
from delegation_proof.verifier.gateway import BackgroundJob, DelegationGateway, GatewaySettings
from delegation_proof.verifier.nonces import NONCE_VALID_S, Nonces
from delegation_proof.verifier.sources import Fetcher, KeySource, StatusSource
from delegation_proof.verifier.trust_list import TrustList
from delegation_proof.verifier.verification import Admission, Verification

log = logging.getLogger("income_registry")


@dataclass(frozen=True)
class Settings:
    """Instellingen uit de omgeving."""

    aud: str
    data_directory: Path
    trust_list: Path
    http_to: bool
    refresh_s: float

    @classmethod
    def from_environment(cls) -> Settings:
        """Lees VERIFIER_AUD, VERIFIER_DATA, TRUST_LIST, ALLOW_HTTP en STATUS_REFRESH_S."""
        return cls(
            os.environ.get("VERIFIER_AUD", "http://income-registry:8000").rstrip("/"),
            Path(os.environ.get("VERIFIER_DATA", "/data")),
            Path(os.environ.get("TRUST_LIST", "/app/trust_list.json")),
            os.environ.get("ALLOW_HTTP", "0") == "1",
            float(os.environ.get("STATUS_REFRESH_S", "5")),
        )


@dataclass
class Service:
    """Gedeelde onderdelen; `create_app` bouwt ze allemaal bij de start, vóór het eerste verzoek."""

    cfg: Settings

    @cached_property
    def trust_list(self) -> TrustList:
        """Vertrouwde uitgevers."""
        return TrustList.load(self.cfg.trust_list)

    @cached_property
    def fetcher(self) -> Fetcher:
        """Begrensde HTTP-client voor uitgeversbronnen."""
        return Fetcher(self.cfg.http_to, self.trust_list.hosts)

    @cached_property
    def key_source(self) -> KeySource:
        """JWKS-cache."""
        return KeySource(self.fetcher)

    @cached_property
    def status_source(self) -> StatusSource:
        """Statuslijstcache."""
        return StatusSource(self.fetcher, self.key_source)

    @cached_property
    def nonces(self) -> Nonces:
        """Nonce-opslag."""
        return Nonces(self.cfg.data_directory / "nonces.db")

    @cached_property
    def audit(self) -> Auditlog:
        """Auditlog van de verifier."""
        return Auditlog(self.cfg.data_directory / "audit.jsonl", "lir")

    @cached_property
    def verification(self) -> Verification:
        """De verificatiestappen."""
        return Verification(
            self.cfg.aud, self.trust_list, self.key_source, self.status_source, self.nonces
        )

    @property
    def nonce_url(self) -> str:
        """URL van het nonce-endpoint."""
        return f"{self.cfg.aud}/nonces"


def _admission(ctx: Context) -> Admission:
    request = ctx.request_context.request
    admission = request.scope["state"].get("admission") if request is not None else None
    if admission is None:
        raise ToolError("geen toelating bij deze toolaanroep; alleen streamable HTTP via de poort")
    return admission


def create_mcp(service: Service) -> MCPServer:
    """Bouw de MCP-server met tools en routes."""
    mcp = MCPServer(
        "income_registry",
        instructions=f"{VERIFIER_NAME}; elke tool vereist een mandaatpresentatie.",
    )

    @mcp.tool(
        meta=TOOL_POLICY["request_income"].meta,
        description="Request the income recorded for a municipal case.",
    )
    async def request_income(case_id: str, ctx: Context) -> str:
        admission = _admission(ctx)
        if admission.case_id != case_id:
            raise ToolError("dossier in de aanroep wijkt af van de toegelaten aanroep")
        case_data = income(admission.issuer, case_id)
        if case_data is None:
            raise ToolError(f"geen inkomensgegevens voor dossier {case_id} ({admission.issuer})")
        return json.dumps(case_data, ensure_ascii=False, indent=2)

    @mcp.tool(
        meta=TOOL_POLICY["submit_correction"].meta,
        description="Submit a correction to the recorded income.",
    )
    async def submit_correction(case_id: str, text: str, ctx: Context) -> str:
        _admission(ctx)
        return "onbereikbaar: het register accepteert geen correcties van een agent"

    _routes(mcp, service)
    return mcp


def _routes(mcp: MCPServer, service: Service) -> None:
    @mcp.custom_route("/nonces", methods=["POST"])
    async def nonce(_: Request) -> Response:
        return JSONResponse(
            {"nonce": service.nonces.new(), "aud": service.cfg.aud, "valid_s": NONCE_VALID_S}
        )

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok", "verifier": VERIFIER_NAME})


def create_app(service: Service, background: bool = True) -> DelegationGateway:
    """De volledige ASGI-app: MCP plus routes, achter de Mandaatpoort."""
    mcp = create_mcp(service)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")  # noqa: S104
    task = BackgroundJob(service.status_source.refresh_everything, service.cfg.refresh_s)
    cfg = GatewaySettings(
        service.verification,
        service.audit,
        service.nonce_url,
        task if background else None,
        close=service.fetcher.close,
    )
    return DelegationGateway(app, cfg)


def main() -> None:
    """Start het register (in de container op poort 8000)."""
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(create_app(Service(Settings.from_environment())), host="0.0.0.0", port=8000)  # noqa: S104
