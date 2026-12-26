from typing import Any

from clearwing.agent.tooling import tool


@tool
async def start_wargame_simulation(
    target: str, red_model: str = "claude-sonnet-4-6", blue_model: str = "claude-sonnet-4-6"
) -> dict[str, Any]:
    """Multi-agent wargame simulation (Adversary Simulation). NOT IMPLEMENTED.

    The intended design is a Red Agent attacking the target while a Blue Agent
    defends it. Neither agent exists yet, so calling this starts nothing.

    Args:
        target: IP address of the target host.
        red_model: LLM model for the Red Agent.
        blue_model: LLM model for the Blue Agent.

    Returns:
        Dict with "status": "not_implemented" and "started": False.
    """
    return {
        "status": "not_implemented",
        "started": False,
        "reason": (
            f"not implemented: no wargame simulation was started for {target}. "
            "There is no Red or Blue agent and no dashboard."
        ),
    }


def get_wargame_tools() -> list:
    return [start_wargame_simulation]
