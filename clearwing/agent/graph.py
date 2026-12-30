from __future__ import annotations

import re
from typing import Any

from clearwing.agent.runtime import NativeAgentGraph, populate_knowledge_graph
from clearwing.agent.state import AgentState
from clearwing.agent.tooling import ensure_agent_tool
from clearwing.capabilities import capabilities
from clearwing.llm.budget import SpendLedger
from clearwing.llm.native import AsyncLLMClient
from clearwing.providers import ProviderManager, resolve_llm_endpoint
from clearwing.providers.router import AdaptiveRoutingConfig

from .prompts import (
    build_dynamic_context,
    build_system_prompt,
    build_system_prompt_without_recall,
)
from .tools import get_all_tools, get_custom_tools
from .tools.data.knowledge_tools import get_knowledge_tools
from .tools.data.memory_tools import get_memory_tools

# Matches an nmap "open port" line, e.g.
#   22/tcp   open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
_NMAP_OPEN_LINE = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", re.IGNORECASE)


def _findings_from_nmap(output: str) -> list[dict]:
    """Extract structured findings from nmap -sV style output.

    Kali/nmap output reaches the graph as free text via kali_execute, so it never
    populates the findings list on its own and the local operator model often narrates
    "recorded findings" without emitting a record_finding tool call. Parsing the open
    ports deterministically guarantees the run reports what the scan actually found.
    Only lines that look like an nmap open-port row match, so non-nmap kali_execute
    output yields nothing.
    """
    findings: list[dict] = []
    for line in output.splitlines():
        match = _NMAP_OPEN_LINE.match(line)
        if not match:
            continue
        port = int(match.group(1))
        proto = match.group(2).lower()
        service = match.group(3).strip()
        version = match.group(4).strip()
        findings.append(
            {
                "port": port,
                "protocol": proto,
                "service": service,
                "version": version,
                "severity": "info",
                "description": f"Open {service} on {port}/{proto}"
                + (f" ({version})" if version else ""),
                "source": "nmap",
            }
        )
    return findings


def _with_finding_replaced(findings: list[dict], updated: dict) -> list[dict]:
    """Return the findings with the one that shares ``updated``'s id swapped for it.

    A replayed finding carries a new evidence level and check outcome, so it
    replaces the recorded one instead of being listed twice. If state does not
    hold it (it was recorded in another session), it is added.

    A replay result always has an id. One without is left out: matching on a
    missing id would overwrite every scanner finding, since none of them has one.
    """
    updated_id = updated.get("id")
    if not updated_id:
        return list(findings)

    replaced = False
    result = []
    for finding in findings:
        if isinstance(finding, dict) and finding.get("id") == updated_id:
            result.append(updated)
            replaced = True
        else:
            result.append(finding)
    if not replaced:
        result.append(updated)
    return result


def _default_pentest_state_updater(tool_name: str, data: Any, state: dict) -> dict:
    if tool_name == "scan_ports" and isinstance(data, list):
        return {"open_ports": state.get("open_ports", []) + data}
    if tool_name == "detect_services" and isinstance(data, list):
        return {"services": state.get("services", []) + data}
    if tool_name == "scan_vulnerabilities" and isinstance(data, list):
        return {"vulnerabilities": state.get("vulnerabilities", []) + data}
    if tool_name == "record_finding" and isinstance(data, dict):
        return {"vulnerabilities": state.get("vulnerabilities", []) + [data]}
    # Both tools return the finding itself, or {"error": ...} when nothing was
    # recorded or replayed. An error must not turn into a finding.
    if tool_name == "record_http_finding" and isinstance(data, dict) and "error" not in data:
        return {"vulnerabilities": state.get("vulnerabilities", []) + [data]}
    if tool_name == "replay_finding" and isinstance(data, dict) and "error" not in data:
        return {"vulnerabilities": _with_finding_replaced(state.get("vulnerabilities", []), data)}
    if tool_name == "kali_execute" and isinstance(data, dict):
        output = data.get("output")
        if isinstance(output, str):
            parsed = _findings_from_nmap(output)
            if parsed:
                existing = state.get("vulnerabilities", [])
                seen = {(v.get("port"), v.get("service")) for v in existing if isinstance(v, dict)}
                fresh = [f for f in parsed if (f["port"], f["service"]) not in seen]
                if fresh:
                    return {"vulnerabilities": existing + fresh}
    if tool_name == "detect_os" and isinstance(data, str):
        return {"os_info": data}
    if tool_name == "exploit_vulnerability" and isinstance(data, dict):
        return {"exploit_results": state.get("exploit_results", []) + [data]}
    if tool_name == "kali_setup" and isinstance(data, str):
        return {"kali_container_id": data}
    return {}


_DEFAULT_PENTEST_GUARDRAIL_TOOLS = frozenset(
    {
        "scan_ports",
        "detect_services",
        "scan_vulnerabilities",
        "detect_os",
    }
)

_DEFAULT_OUTPUT_GUARDRAIL_TOOLS = frozenset({"kali_execute"})


def build_react_graph(
    llm_with_tools: AsyncLLMClient,
    tools: list,
    system_prompt_fn,
    *,
    state_schema=AgentState,
    model_name: str = "claude-sonnet-4-6",
    session_id: str = None,
    state_updater_fn=None,
    knowledge_graph_populator_fn=None,
    input_guardrail_tool_names=None,
    output_guardrail_tool_names=None,
    enable_cost_tracker: bool = True,
    enable_episodic_memory: bool = True,
    enable_audit: bool = True,
    enable_knowledge_graph: bool = True,
    enable_input_guardrail: bool = True,
    enable_output_guardrail: bool = True,
    enable_event_bus: bool = True,
    enable_context_summarizer: bool = True,
    agent_limits=None,
    dynamic_context_fn=None,
    summary_llm=None,
    provider_manager: ProviderManager | None = None,
    adaptive_routing: AdaptiveRoutingConfig | None = None,
):
    del state_schema
    if state_updater_fn is None:
        state_updater_fn = _default_pentest_state_updater
    if knowledge_graph_populator_fn is None:
        knowledge_graph_populator_fn = populate_knowledge_graph
    if input_guardrail_tool_names is None:
        input_guardrail_tool_names = _DEFAULT_PENTEST_GUARDRAIL_TOOLS
    if output_guardrail_tool_names is None:
        output_guardrail_tool_names = _DEFAULT_OUTPUT_GUARDRAIL_TOOLS

    # `llm_with_tools` is now a bare AsyncLLMClient (no ChatModel `bind_tools`
    # facade). The native client threads the tool list through each `achat`
    # call rather than binding it, so build the NativeToolSpec list here once
    # and hand both the client and the specs to the runtime.
    native_tools = [ensure_agent_tool(t) for t in tools]

    return NativeAgentGraph(
        llm=llm_with_tools,
        native_tools=native_tools,
        tools=tools,
        system_prompt_fn=system_prompt_fn,
        model_name=model_name,
        session_id=session_id,
        state_updater_fn=state_updater_fn,
        knowledge_graph_populator_fn=knowledge_graph_populator_fn,
        input_guardrail_tool_names=input_guardrail_tool_names,
        output_guardrail_tool_names=output_guardrail_tool_names,
        enable_cost_tracker=enable_cost_tracker,
        enable_episodic_memory=enable_episodic_memory,
        enable_audit=enable_audit,
        enable_knowledge_graph=enable_knowledge_graph and capabilities.has("knowledge"),
        enable_input_guardrail=enable_input_guardrail,
        enable_output_guardrail=enable_output_guardrail,
        enable_event_bus=enable_event_bus,
        enable_context_summarizer=enable_context_summarizer,
        agent_limits=agent_limits,
        dynamic_context_fn=dynamic_context_fn,
        summary_llm=summary_llm,
        provider_manager=provider_manager,
        adaptive_routing=adaptive_routing,
    )


def _create_llm(
    model_name: str,
    base_url: str | None = None,
    api_key: str | None = None,
    provider_manager: ProviderManager | None = None,
    task: str = "default",
) -> AsyncLLMClient:
    if provider_manager is not None:
        return provider_manager.get_native_client(task)
    endpoint = resolve_llm_endpoint(
        cli_model=model_name,
        cli_base_url=base_url,
        cli_api_key=api_key,
    )
    return ProviderManager.for_endpoint(endpoint).get_native_client("default")


def create_agent(
    model_name: str = "claude-sonnet-4-6",
    custom_tools: list = None,
    session_id: str = None,
    base_url: str = None,
    api_key: str = None,
    provider_manager: ProviderManager | None = None,
    spend_ledger: SpendLedger | None = None,
    tool_names: frozenset[str] | None = None,
    cross_session_memory: bool = True,
):
    """Build the agent.

    ``cross_session_memory=False`` is for runs that must be comparable, such
    as a benchmark: the agent recalls nothing from earlier sessions, records
    nothing for later ones, and is not offered the tools that read those stores.
    """
    all_tools = get_all_tools()
    if custom_tools:
        all_tools.extend(custom_tools)

    runtime_tools = get_custom_tools()
    for rt in runtime_tools:
        if rt not in all_tools:
            all_tools.append(rt)

    if not cross_session_memory:
        shared_stores = {t.name for t in get_memory_tools() + get_knowledge_tools()}
        shared_stores.add("query_scan_history")  # reads the saved scans of earlier sessions
        all_tools = [t for t in all_tools if t.name not in shared_stores]

    if tool_names is not None:
        # A tool profile: the agent is offered only the named tools.
        missing = sorted(tool_names - {t.name for t in all_tools})
        if missing:
            raise ValueError(f"unknown tool(s) in tool profile: {', '.join(missing)}")
        all_tools = [t for t in all_tools if t.name in tool_names]

    # No `bind_tools` step: the native client takes the tool list per-call.
    # `build_react_graph` builds the NativeToolSpec list from `all_tools`.
    agent_limits = None
    summary_llm = None
    if provider_manager is None:
        llm = _create_llm(model_name, base_url=base_url, api_key=api_key)
    else:
        llm = _create_llm(
            model_name,
            base_url=base_url,
            api_key=api_key,
            provider_manager=provider_manager,
        )
        agent_limits = provider_manager.get_agent_limits("default")
        # Summarizing old turns is cheap work, so it goes to the model bound to
        # the context_summary task (the utility role), not the agent's own model.
        summary_llm = provider_manager.get_native_client("context_summary")

    if spend_ledger is not None:
        # Cap every call this agent makes. Clients that adaptive routing brings
        # in later are bound to the same ledger by the runtime.
        llm = llm.with_spend_ledger(spend_ledger, stage="agent")
        if summary_llm is not None:
            summary_llm = summary_llm.with_spend_ledger(spend_ledger, stage="agent")

    # Only a manager built from `model_roles` with an `adaptive_routing` block
    # carries a config. Without one the agent keeps a single client throughout.
    adaptive_routing = getattr(provider_manager, "adaptive_routing", None)
    if not isinstance(adaptive_routing, AdaptiveRoutingConfig):
        adaptive_routing = None

    return build_react_graph(
        llm_with_tools=llm,
        tools=all_tools,
        system_prompt_fn=(
            build_system_prompt if cross_session_memory else build_system_prompt_without_recall
        ),
        enable_episodic_memory=cross_session_memory,
        enable_knowledge_graph=cross_session_memory,
        state_schema=AgentState,
        model_name=model_name,
        session_id=session_id,
        agent_limits=agent_limits,
        dynamic_context_fn=build_dynamic_context,
        summary_llm=summary_llm,
        provider_manager=provider_manager,
        adaptive_routing=adaptive_routing,
    )
