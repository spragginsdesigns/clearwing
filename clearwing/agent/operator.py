"""Operator agent — autonomous wrapper around the ReAct pentest loop.

The Operator accepts a set of user-provided goals, drives the inner ReAct
agent to completion, and only escalates to the real user when:
  1. All goals are completed.
  2. The inner agent asks a question the Operator cannot answer from its
     goals, context, or general knowledge.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shlex
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from clearwing.agent.graph import _create_llm, create_agent
from clearwing.agent.runtime import Command
from clearwing.exploitation.exploit_findings import confirmed_exploit_findings
from clearwing.findings.live_checks import finding_without_credentials, with_evidence_level
from clearwing.llm.messages import AIMessage
from clearwing.providers import ProviderManager
from clearwing.safety.guardrails import OutputGuardrail

logger = logging.getLogger(__name__)

# Approval-gated tools that only read from the target. The port, service and
# OS scanners are absent because they never ask for approval.
_AUTO_APPROVABLE_SCAN_TOOLS = frozenset({"enumerate_cipher_suites"})
_SAFE_KALI_SCAN_BINARIES = frozenset(
    {
        "nmap",
        "masscan",
        "whatweb",
        "nikto",
        "dig",
        "whois",
        "host",
        "nslookup",
    }
)
_SHELL_CONTROL_TOKENS = (";", "&", "|", "`", "$", ">", "<", "\n", "\r")
_UNSAFE_NMAP_FLAGS = (
    "-oN",
    "-oX",
    "-oG",
    "-oA",
    "-oS",
    "--script",
    "--interactive",
    "--datadir",
)


def _is_safe_kali_scan_command(command: str) -> bool:
    """Return True only for a single, unchained read-only recon command."""
    if not isinstance(command, str) or not command.strip():
        return False
    if any(token in command for token in _SHELL_CONTROL_TOKENS):
        return False
    if not OutputGuardrail().check_command(command).passed:
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    if not tokens:
        return False

    binary = os.path.basename(tokens[0])
    if binary not in _SAFE_KALI_SCAN_BINARIES:
        return False

    if binary == "nmap":
        for arg in tokens[1:]:
            if any(
                arg == flag
                or arg.startswith(f"{flag}=")
                or (flag.startswith("-o") and arg.startswith(flag))
                for flag in _UNSAFE_NMAP_FLAGS
            ):
                return False

    return True


def _is_auto_approvable_scan_interrupt(intr: Any) -> bool:
    """Decide whether an interrupt represents a safe read-only scan.

    The decision uses the paused tool's name and arguments, never the prompt
    text: the prompt embeds model-chosen strings, so matching words in it lets
    a command like ``rm -rf / # nmap`` pass as a scan. An interrupt that does
    not say which tool raised it is left for a human.
    """
    tool_name = getattr(intr, "tool_name", None)
    if tool_name in _AUTO_APPROVABLE_SCAN_TOOLS:
        return True
    if tool_name == "kali_execute":
        tool_args = getattr(intr, "tool_args", None)
        command = tool_args.get("command", "") if isinstance(tool_args, dict) else ""
        return _is_safe_kali_scan_command(command)
    return False


@dataclass
class OperatorConfig:
    """Configuration for the Operator agent."""

    # Required
    goals: list[str]
    target: str

    # Model settings
    model: str = "claude-sonnet-4-6"
    operator_model: str = ""  # model for the operator LLM; defaults to self.model
    base_url: str | None = None
    api_key: str | None = None
    provider_manager: ProviderManager | None = None

    # Behaviour
    max_turns: int = 100  # max inner-agent turns before force-stop
    timeout_minutes: int = 60
    cost_limit: float = 0.0  # 0 = no limit
    auto_approve_scans: bool = True  # auto-approve non-destructive scan tools
    auto_approve_exploits: bool = False  # require user for exploit approval
    lhost: str = "host.docker.internal"  # callback address reachable from target
    lport: int = 9999  # preferred callback-listener port
    # None offers the agent every tool. A set of names offers only those.
    tool_names: frozenset[str] | None = None
    # False starts the agent with nothing recalled from earlier sessions and
    # leaves nothing behind for later ones. See create_agent.
    cross_session_memory: bool = True

    # Callbacks
    on_message: Callable[[str, str], None] | None = None  # (role, content)
    # One dict per step of the run: model replies, tool results, approvals,
    # operator decisions. See NativeAgentGraph.on_trace for the agent's events.
    on_trace: Callable[[dict[str, Any]], None] | None = None
    on_escalate: Callable[[str], str] | None = None  # question -> user answer
    on_complete: Callable[[OperatorResult], None] | None = None


@dataclass
class OperatorResult:
    """Result of an Operator-driven session."""

    goals: list[str]
    target: str
    status: str  # completed, escalated, timeout, error, cost_limit
    turns: int = 0
    findings: list[dict] = field(default_factory=list)
    flags_found: list[dict] = field(default_factory=list)
    cost_usd: float = 0.0
    tokens_used: int = 0
    duration_seconds: float = 0.0
    escalation_question: str = ""  # non-empty if status == "escalated"
    error: str = ""
    conversation_summary: str = ""


# Categories of questions the operator can answer autonomously
_OPERATOR_SYSTEM_PROMPT = """\
You are the Operator, an autonomous supervisor driving a penetration testing \
agent. You have been given a set of goals by the user and your job is to \
drive the inner agent to accomplish them.

## Your goals
{goals}

## Target
{target}

## Rules
1. When the inner agent produces output, decide what instruction to give it next.
2. If the agent asks a question you can answer from the goals, context, or \
   general pentesting knowledge, answer it directly.
3. If the agent asks something only the real user can answer (credentials, \
   scope clarifications, legal authorization details, custom environment info), \
   respond EXACTLY with: ESCALATE: <the question to ask the user>
4. If all goals appear to be accomplished, respond EXACTLY with: GOALS_COMPLETE
5. Keep your instructions concise and actionable.
6. Do NOT repeat instructions the agent has already completed.
7. Track progress — if the agent gets stuck or loops, try a different approach.
8. When approving exploits, use your judgment based on the goals. If the goals \
   say "exploit" or "gain access", approve exploitation. If the goals only \
   mention scanning/assessment, do not approve exploitation.

## Current progress
{progress}
"""


class OperatorAgent:
    """Autonomous operator that drives the ReAct agent loop.

    Usage::

        config = OperatorConfig(
            goals=["Scan for open ports", "Find vulnerabilities", "Generate report"],
            target="10.0.0.1",
        )
        operator = OperatorAgent(config)
        result = operator.run()
    """

    # How many times to push back on a GOALS_COMPLETE that no real recon backs
    # before giving up and accepting it (avoids an infinite nudge loop against a
    # model that will not emit a scan tool call).
    _SCAN_GATE_MAX_NUDGES = 2

    def __init__(self, config: OperatorConfig):
        self.config = config
        self._turns = 0
        self._progress: list[str] = []
        self._escalated = False
        self._scan_gate_nudges = 0
        self._last_agent_text = ""

    def run(self) -> OperatorResult:
        """Run the operator loop to completion (sync wrapper over :meth:`arun`)."""
        return asyncio.run(self.arun())

    async def arun(self) -> OperatorResult:
        """Run the operator loop to completion."""
        start = time.time()
        session_id = uuid.uuid4().hex[:8]

        # Create inner agent
        graph = create_agent(
            model_name=self.config.model,
            session_id=session_id,
            base_url=self.config.base_url,
            api_key=self.config.api_key,
            provider_manager=self.config.provider_manager,
            tool_names=self.config.tool_names,
            cross_session_memory=self.config.cross_session_memory,
        )
        graph.on_trace = self.config.on_trace
        config = {"configurable": {"thread_id": f"operator-{session_id}"}}

        # Create operator LLM for decision-making
        op_model = self.config.operator_model or self.config.model
        operator_llm = _create_llm(
            op_model,
            base_url=self.config.base_url,
            api_key=self.config.api_key,
            provider_manager=self.config.provider_manager,
            task="operator",
        )

        # Build initial goal message
        goal_text = self._format_goals()
        initial_input = {
            "messages": [{"role": "user", "content": goal_text}],
            "target": self.config.target,
            "open_ports": [],
            "services": [],
            "vulnerabilities": [],
            "exploit_results": [],
            "os_info": None,
            "kali_container_id": None,
            "custom_tool_names": [],
            "session_id": session_id,
            "flags_found": [],
            "loaded_skills": [],
            "paused": False,
            "total_cost_usd": 0.0,
            "total_tokens": 0,
        }

        deadline = start + self.config.timeout_minutes * 60
        # None means an approved tool call was just resumed: the agent has already
        # run to its next stop, so the next turn reads that reply from the state.
        input_msg: dict[str, Any] | None = initial_input

        try:
            while self._turns < self.config.max_turns:
                # Check timeout
                if time.time() > deadline:
                    return self._build_result(
                        graph,
                        config,
                        start,
                        "timeout",
                        error=f"Timed out after {self.config.timeout_minutes} minutes",
                    )

                # Check cost limit
                if self.config.cost_limit > 0:
                    state = graph.get_state(config)
                    sv = state.values if hasattr(state, "values") else {}
                    if sv.get("total_cost_usd", 0) >= self.config.cost_limit:
                        return self._build_result(
                            graph,
                            config,
                            start,
                            "cost_limit",
                            error="Cost limit reached",
                        )

                # Run one turn of the inner agent
                self._turns += 1
                agent_response = await self._arun_inner_turn(graph, config, input_msg)
                self._report_agent_text(agent_response, resumed=input_msg is None)

                # Handle interrupts (approval requests). This comes before the
                # empty-response check because a model often calls a gated tool
                # without saying anything.
                state = graph.get_state(config)
                if state.next:
                    handled = await self._ahandle_interrupt(state, graph, config)
                    if not handled:
                        # Needs user escalation for approval
                        return self._build_result(
                            graph,
                            config,
                            start,
                            "escalated",
                            escalation_question="Exploit approval required — "
                            "please review and re-run with auto_approve_exploits=True "
                            "if authorized.",
                        )
                    # Sending the last input again would restart the goals and,
                    # for initial_input, overwrite every finding with its empty lists.
                    input_msg = None
                    continue

                if not agent_response:
                    # Agent produced no output — might be done
                    break

                # Ask the operator LLM what to do next
                decision = await self._adecide_next(operator_llm, agent_response)

                if decision.startswith("GOALS_COMPLETE"):
                    # Scan gate: a local model sometimes narrates scan results it
                    # never obtained (it describes nmap output without emitting the
                    # kali_execute/scan tool call), then declares completion with an
                    # empty state. Refuse an unbacked GOALS_COMPLETE a bounded number
                    # of times and force a real scan-tool call first.
                    if (
                        not self._has_real_recon(graph, config)
                        and self._scan_gate_nudges < self._SCAN_GATE_MAX_NUDGES
                    ):
                        self._scan_gate_nudges += 1
                        nudge = (
                            "You reported GOALS_COMPLETE, but no scan tool has actually run "
                            "— there are no ports, services, or findings in state. Do NOT "
                            "describe results you did not obtain. Call the real scan tool now "
                            "(e.g. kali_execute with an nmap command, or scan_ports) and wait "
                            "for its actual output before concluding."
                        )
                        self._emit("operator", nudge)
                        self._trace({"type": "scan_gate", "text": nudge})
                        input_msg = {"messages": [{"role": "user", "content": nudge}]}
                        continue
                    return self._build_result(graph, config, start, "completed")

                if decision.startswith("ESCALATE:"):
                    question = decision[len("ESCALATE:") :].strip()
                    # Try the callback first
                    if self.config.on_escalate:
                        answer = self.config.on_escalate(question)
                        self._trace({"type": "escalation", "question": question, "answer": answer})
                        if answer:
                            input_msg = {"messages": [{"role": "user", "content": answer}]}
                            continue

                    return self._build_result(
                        graph,
                        config,
                        start,
                        "escalated",
                        escalation_question=question,
                    )

                # Feed the operator's decision back as a HumanMessage
                self._emit("operator", decision)
                input_msg = {"messages": [{"role": "user", "content": decision}]}

            # Exhausted max turns
            return self._build_result(
                graph,
                config,
                start,
                "max_turns",
                error=f"Reached max turns ({self.config.max_turns})",
            )

        except KeyboardInterrupt:
            return self._build_result(graph, config, start, "error", error="Interrupted by user")
        except Exception as e:
            return self._build_result(graph, config, start, "error", error=str(e))

    def _format_goals(self) -> str:
        """Format goals into the initial instruction for the inner agent."""
        goal_lines = "\n".join(f"  {i + 1}. {g}" for i, g in enumerate(self.config.goals))
        # A tool profile may leave the callback tools out. Naming a tool the
        # model was not given makes it call that tool anyway, and some
        # providers answer such a call with an error instead of a reply.
        tool_names = self.config.tool_names
        callback_guidance = ""
        if tool_names is None or "start_callback_listener" in tool_names:
            callback_guidance = (
                "\n\nOUT-OF-BAND PROOF:\n"
                f"The target can reach callback listeners at {self.config.lhost}, starting at "
                f"port {self.config.lport}. Use start_callback_listener with those values and "
                "check_callback_received with the exact returned token. The returned URL accepts "
                "GET or POST and records the request body. Do not use 127.0.0.1 unless the "
                "listener actually runs inside the target."
            )
        return (
            f"TARGET: {self.config.target}\n\n"
            f"You are being operated autonomously. Complete the following goals:\n"
            f"{goal_lines}\n\n"
            f"Work through these goals systematically. Report your findings as you go. "
            f"If you need information you cannot obtain yourself, ask clearly."
            f"{callback_guidance}"
        )

    async def _arun_inner_turn(self, graph, config: dict, input_msg: dict | None) -> str:
        """Run one turn of the inner ReAct agent and extract its response text.

        With no input, the turn already ran while resuming an approved tool
        call, so only its text is read.
        """
        self._trace({"type": "turn", "turn": self._turns})
        if input_msg is None:
            return self._latest_agent_text(graph, config)

        messages = input_msg.get("messages") or []
        if messages:
            self._trace({"type": "instruction", "text": messages[-1]["content"]})
        last_ai_content = ""
        try:
            async for event in graph.astream(input_msg, config, stream_mode="values"):
                msgs = event.get("messages", [])
                if msgs:
                    last = msgs[-1]
                    if hasattr(last, "content") and last.type == "ai":
                        content = last.content
                        if isinstance(content, list):
                            text_parts = [
                                c["text"]
                                for c in content
                                if isinstance(c, dict) and c.get("type") == "text"
                            ]
                            content = "\n".join(text_parts)
                        if content:
                            last_ai_content = content
        except Exception as e:
            logger.warning("Inner agent error: %s", e)
            self._trace({"type": "agent_error", "error": str(e), "error_type": type(e).__name__})
            last_ai_content = f"[Agent error: {e}]"

        return last_ai_content

    def _latest_agent_text(self, graph, config: dict) -> str:
        """Return the last thing the agent said since its latest instruction."""
        for message in reversed(graph.get_state(config).values.get("messages", [])):
            if isinstance(message, dict):
                break  # instructions are stored as the plain dicts this class sends
            if isinstance(message, AIMessage) and message.text:
                return message.text
        return ""

    def _report_agent_text(self, text: str, *, resumed: bool) -> None:
        """Emit and log what the agent said during this turn, if anything.

        A resumed turn in which the agent stayed silent still ends on the text
        from before the approval, which has been reported already.
        """
        if text and not (resumed and text == self._last_agent_text):
            self._emit("agent", text)
            self._progress.append(f"Turn {self._turns}: {text[:200]}")
        self._last_agent_text = text

    async def _ahandle_interrupt(self, state, graph, config: dict) -> bool:
        """Handle an interrupt (approval request) from the inner agent.

        Returns True if handled, False if needs user escalation.
        """
        tasks = getattr(state, "tasks", None)
        if not tasks:
            return True

        for task in tasks:
            interrupts = getattr(task, "interrupts", None)
            if not interrupts:
                continue
            for intr in interrupts:
                prompt = str(intr.value)
                self._emit("approval", prompt)

                # Decide whether to auto-approve
                is_scan = _is_auto_approvable_scan_interrupt(intr)
                if is_scan and self.config.auto_approve_scans:
                    await graph.ainvoke(Command(resume=True), config)
                    self._progress.append(f"Auto-approved scan: {prompt[:100]}")
                    return True

                if self.config.auto_approve_exploits:
                    await graph.ainvoke(Command(resume=True), config)
                    self._progress.append(f"Auto-approved exploit: {prompt[:100]}")
                    return True

                # Cannot auto-approve — need user
                return False

        return True

    async def _adecide_next(self, operator_llm, agent_response: str) -> str:
        """Ask the operator LLM what instruction to give the inner agent next."""
        progress_text = "\n".join(self._progress[-20:]) if self._progress else "No progress yet."
        goals_text = "\n".join(f"  {i + 1}. {g}" for i, g in enumerate(self.config.goals))

        system = _OPERATOR_SYSTEM_PROMPT.format(
            goals=goals_text,
            target=self.config.target,
            progress=progress_text,
        )

        user = (
            f"The inner agent just responded:\n\n{agent_response[:3000]}\n\n"
            f"What should I tell the agent to do next? "
            f"Reply with GOALS_COMPLETE if all goals are done, "
            f"ESCALATE: <question> if you need to ask the real user, "
            f"or give the next instruction."
        )

        try:
            # Native LLM surface: `aask_text` returns a genai ``ChatResponse``.
            # Works against both today's ``ChatModel`` (delegates to its client)
            # and a bare ``AsyncLLMClient`` once operator wiring is repointed.
            from clearwing.llm.native import last_finish_reason, response_text

            response = await operator_llm.aask_text(system=system, user=user)
            raw = response_text(response)
            decision = self._normalize_decision(raw)
            usage = getattr(response, "usage", None)
            self._trace(
                {
                    "type": "operator",
                    "text": raw,
                    "decision": decision,
                    "finish_reason": last_finish_reason(),
                    "model": getattr(operator_llm, "model_name", ""),
                    "input_tokens": (getattr(usage, "prompt_tokens", 0) or 0) if usage else 0,
                    "output_tokens": (getattr(usage, "completion_tokens", 0) or 0) if usage else 0,
                }
            )
            return decision
        except Exception as e:
            logger.error("Operator LLM error: %s", e)
            self._trace({"type": "operator_error", "error": str(e), "error_type": type(e).__name__})
            return "Continue with the next goal."

    @staticmethod
    def _normalize_decision(text: str) -> str:
        """Reduce a verbose operator-LLM reply to a clean control sentinel.

        The turn loop dispatches on ``decision.startswith("GOALS_COMPLETE")``
        and ``decision.startswith("ESCALATE:")``. Smaller/local models (e.g. the
        qwen operator) frequently wrap the required sentinel in surrounding prose
        instead of emitting it verbatim at the start ("All goals are done.\\n
        GOALS_COMPLETE"). Without normalization those replies miss the
        ``startswith`` checks and the operator loops until max_turns, burning
        cost with no convergence. Collapse such replies back to the bare sentinel;
        leave a genuine next-instruction untouched.
        """
        stripped = (text or "").strip()
        if not stripped:
            return stripped
        # Fast path: already a clean sentinel.
        if stripped.startswith("GOALS_COMPLETE") or stripped.startswith("ESCALATE:"):
            return stripped

        lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        # ESCALATE takes precedence: a real question for the user must not be
        # swallowed by an incidental completion mention. The sentinel carries a
        # colon, so match "ESCALATE:" and keep the trailing question.
        for ln in lines:
            idx = ln.find("ESCALATE:")
            if idx != -1:
                question = ln[idx + len("ESCALATE:") :].strip().lstrip("*-`> ").strip()
                if question:
                    return f"ESCALATE: {question}"
        # GOALS_COMPLETE: accept a line that is the sentinel, optionally led by
        # list/quote markup and trailed by punctuation or prose; prefer the last
        # such line and guard against explicit negations ("not GOALS_COMPLETE").
        for ln in reversed(lines):
            if (
                re.match(r"^[\*\-\s>`]*GOALS_COMPLETE\b", ln)
                and "not goals_complete" not in ln.lower()
            ):
                return "GOALS_COMPLETE"
        return stripped

    def _has_real_recon(self, graph, config: dict) -> bool:
        """True if graph state shows a real scan/recon tool actually produced output.

        These keys are populated only by genuine tool results: open_ports
        (scan_ports), services (detect_services), vulnerabilities
        (scan_vulnerabilities / record_finding / parsed kali nmap output),
        exploit_results, or os_info (detect_os). All empty means nothing real was
        executed and a GOALS_COMPLETE is narration, not a backed conclusion. Fails
        open (returns True) if state can't be read, so the gate never stalls a run
        on an introspection error.
        """
        try:
            state = graph.get_state(config)
            sv = state.values if hasattr(state, "values") else {}
        except Exception:
            return True
        return bool(
            sv.get("open_ports")
            or sv.get("services")
            or sv.get("vulnerabilities")
            or sv.get("exploit_results")
            or sv.get("os_info")
        )

    def _build_result(
        self,
        graph,
        config: dict,
        start: float,
        status: str,
        error: str = "",
        escalation_question: str = "",
    ) -> OperatorResult:
        """Build the final OperatorResult from the current state."""
        state = graph.get_state(config)
        sv = state.values if hasattr(state, "values") else {}

        findings = sv.get("vulnerabilities", []) + confirmed_exploit_findings(
            sv.get("exploit_results", [])
        )

        result = OperatorResult(
            goals=self.config.goals,
            target=self.config.target,
            status=status,
            turns=self._turns,
            # Every finding leaves here saying how strongly it was proven, so a
            # banner match cannot be read as a reproduced issue. The result is
            # printed and served by the web API, so a check's credential
            # headers leave with their values hidden.
            findings=[
                finding_without_credentials(with_evidence_level(f)) if isinstance(f, dict) else f
                for f in findings
            ],
            flags_found=sv.get("flags_found", []),
            cost_usd=sv.get("total_cost_usd", 0.0),
            tokens_used=sv.get("total_tokens", 0),
            duration_seconds=round(time.time() - start, 2),
            escalation_question=escalation_question,
            error=error,
            conversation_summary="\n".join(self._progress[-30:]),
        )

        if self.config.on_complete:
            try:
                self.config.on_complete(result)
            except Exception:
                logger.debug("on_complete callback failed", exc_info=True)

        return result

    def _trace(self, event: dict[str, Any]) -> None:
        """Hand one event to the trace listener, if there is one."""
        if self.config.on_trace:
            try:
                self.config.on_trace(event)
            except Exception:
                logger.debug("on_trace callback failed", exc_info=True)

    def _emit(self, role: str, content: str) -> None:
        """Emit a message via the callback if configured."""
        if self.config.on_message:
            try:
                self.config.on_message(role, content)
            except Exception:
                logger.debug("on_message callback failed", exc_info=True)
