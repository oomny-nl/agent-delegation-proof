"""De inkomensassistent als LangGraph-graaf: planner en toolknoop in een lus.

De toolknoop leest het dossier lokaal (eigen organisatie) en roept het inkomensregister aan via MCP.
Voor elke registeraanroep haalt hij een nonce bij de verifier, kiest hij uit het mandaat alleen de
claims die de tool nodig heeft (actie, dossier en, als de tool dat vraagt, doel) en tekent hij de
key-binding-JWT. Weigert het register, dan komt de reden terug in het toolbericht; een protocol- of
toolfout blijft als zodanig herkenbaar.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

import httpx2
from langchain_core.messages import AnyMessage, HumanMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from mcp.client.client import Client
from mcp.shared.exceptions import MCPError
from pydantic import BaseModel, Field

from delegation_proof.holder.cases import CASES
from delegation_proof.holder.connection import DelegationAuth, reason
from delegation_proof.holder.planner import LOCAL_TOOL, Planner
from delegation_proof.holder.wallet import Wallet, WalletError
from delegation_proof.sdjwt import Disclosure

Observer = Callable[[dict[str, Any]], None]


class State(BaseModel):
    """Toestand van de graaf: alleen de berichten."""

    messages: Annotated[list[AnyMessage], add_messages] = Field(default_factory=list)


@dataclass(frozen=True)
class ToolPolicy:
    """Wat het register per tool vraagt (uit de MCP-toolmetadata)."""

    action: str
    purposes: tuple[str, ...]


@dataclass
class ToolClient:
    """Wat de toolknoop nodig heeft.

    Attributes:
        client: Open MCP-sessie met het register.
        auth: Authenticatie van die sessie (krijgt per aanroep de presentatie).
        portemonnee: Sleutel en mandaat van de agent.
        verifier: Basis-URL van het register (ook de `aud`).
        toolbeleid: Toolnaam naar vereiste actie en geaccepteerde doelen.
        waarnemer: Ontvangt gebeurtenissen voor de vertelling in de demo.
    """

    client: Client
    auth: DelegationAuth
    wallet: Wallet
    verifier: str
    tool_policy: dict[str, ToolPolicy]
    observer: Observer

    async def nonce(self) -> str:
        """Haal een verse nonce bij de verifier."""
        async with httpx2.AsyncClient(timeout=10) as http:
            reply = await http.post(f"{self.verifier}/nonces")
        reply.raise_for_status()
        return str(reply.json()["nonce"])

    def _message(
        self, text: str, name: str, invocation_id: str, case_id: str, error: bool
    ) -> ToolMessage:
        return ToolMessage(
            text,
            tool_call_id=invocation_id,
            name=name,
            status="error" if error else "success",
            additional_kwargs={"case_id": case_id},
        )

    async def execute(
        self, name: str, arguments: dict[str, Any], invocation_id: str = "manual"
    ) -> ToolMessage:
        """Voer één toolaanroep uit: lokaal, of bij het register met een eigen presentatie."""
        case_id = str(arguments.get("case_id", ""))
        self.observer({"kind": "call", "tool": name, "arguments": arguments})
        if name == LOCAL_TOOL:
            content = CASES.get(case_id)
            if content is None:
                return self._message(
                    f"dossier {case_id} onbekend", name, invocation_id, case_id, True
                )
            text = json.dumps(content, ensure_ascii=False, indent=2)
            self.observer({"kind": "result", "tool": name, "text": text})
            return self._message(text, name, invocation_id, case_id, False)
        policy = self.tool_policy.get(name, ToolPolicy("", ()))
        try:
            selected = self.wallet.disclosures_before(policy.action, case_id, bool(policy.purposes))
            nonce = await self.nonce()
            self.auth.next = self.wallet.presentation(self.verifier, nonce, selected)
        except (WalletError, httpx2.HTTPError) as error:
            self.observer({"kind": "no_presentation", "tool": name, "error": str(error)})
            return self._message(f"NO PRESENTATION: {error}", name, invocation_id, case_id, True)
        self.observer({"kind": "presentation", "tool": name, "disclosed": _labels(selected)})
        kind, text = await self._registry_call(name, arguments)
        self.observer({"kind": kind, "tool": name, "text": text})
        return self._message(text, name, invocation_id, case_id, kind != "result")

    async def _registry_call(self, name: str, arguments: dict[str, Any]) -> tuple[str, str]:
        """Roep de registertool aan en geef (soort, tekst).

        Drie uitkomsten naast een resultaat: `registry_denies` als de poort precies deze
        aanroep met 401 of 403 weigerde (mandaatcontrole), `registry_error` met "protocolfout"
        voor elke andere MCP-fout en met "toolfout" als de tool zelf een fout teruggaf.
        """
        self.auth.last_denial = None
        try:
            result = await self.client.call_tool(name, arguments)
        except MCPError as error:
            if self.auth.last_denial is not None:
                return (
                    "registry_denies",
                    f"DENIED door het register: {reason(self.auth.last_denial)}",
                )
            return "registry_error", f"protocolfout (MCP {error.code}): {error.error.message}"
        text = "\n".join(getattr(d, "text", "") for d in result.content)
        if result.is_error:
            return "registry_error", f"toolfout: {text}"
        return "result", text


def _labels(selected: list[Disclosure]) -> list[str]:
    """Leesbare namen: objectclaims bij naam, lijstelementen bij waarde."""
    return [d.name if d.name is not None else f"{d.value}" for d in selected]


def build_graph(planner: Planner, tool_client: ToolClient) -> Any:
    """Bouw en compileer de graaf.

    Args:
        planner: Deterministische of LLM-planner.
        gereedschap: Toolknoop-afhankelijkheden.

    Returns:
        De gecompileerde LangGraph-graaf.
    """

    def plan(state: State) -> dict[str, Any]:
        return {"messages": [planner(state.messages)]}

    async def tool_node(state: State) -> dict[str, Any]:
        last = state.messages[-1]
        replies = [
            await tool_client.execute(o["name"], o["args"], str(o["id"]))
            for o in getattr(last, "tool_calls", [])
        ]
        return {"messages": replies}

    def further(state: State) -> str:
        return "tools" if getattr(state.messages[-1], "tool_calls", None) else END

    graph = StateGraph(State)
    graph.add_node("planner", plan)
    graph.add_node("tools", tool_node)
    graph.add_edge(START, "planner")
    graph.add_conditional_edges("planner", further, {"tools": "tools", END: END})
    graph.add_edge("tools", "planner")
    return graph.compile()


LOCAL_FUNCTION = {
    "type": "function",
    "function": {
        "name": LOCAL_TOOL,
        "description": "Lees een dossier van de eigen gemeente.",
        "parameters": {
            "type": "object",
            "properties": {"case_id": {"type": "string"}},
            "required": ["case_id"],
        },
    },
}


async def tool_policy(client: Client) -> tuple[dict[str, ToolPolicy], list[dict[str, Any]]]:
    """Lees tools en hun beleid uit het register; geeft ook het OpenAI-functieformaat."""
    entries = await client.list_tools()
    policy = {
        t.name: ToolPolicy(
            str((t.meta or {}).get("action", "")),
            tuple(str(d) for d in (t.meta or {}).get("purposes", [])),
        )
        for t in entries.tools
    }
    functions: list[dict[str, Any]] = [LOCAL_FUNCTION]
    functions += [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description or "",
                "parameters": t.input_schema,
            },
        }
        for t in entries.tools
    ]
    return policy, functions


async def execute_task_out(graph: Any, task: str) -> list[AnyMessage]:
    """Laat de agent een opdracht uitvoeren en geef de berichten terug."""
    outcome = await graph.ainvoke({"messages": [HumanMessage(task)]}, {"recursion_limit": 20})
    return list(outcome["messages"])
