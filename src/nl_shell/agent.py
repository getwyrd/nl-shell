"""The agent-only response contract. A stop can never carry a command."""

import json
from dataclasses import dataclass

from nl_shell import proposal
from nl_shell.backend import ResponseSchema

STEP_LIMIT = 5
SCHEMA = ResponseSchema(
    "agent_loop_v1",
    {
        **proposal.SCHEMA,
        "properties": {
            **proposal.SCHEMA["properties"],
            "kind": {"enum": [*proposal.KINDS, "stop"]},
        },
    },
)
INSTRUCTION = (
    'For this agent loop, propose at most one next command using the command proposal '
    'format. If no further command is needed, reply with only {"kind":"stop"}. '
    'Never include a command, risk or reason with stop.'
)


@dataclass(frozen=True)
class Stop:
    """Untrusted model output that can only terminate the loop."""


def parse(raw: str) -> proposal.Proposal | proposal.Rejected | Stop:
    result = proposal.parse(raw)
    if not isinstance(result, proposal.Rejected) or not isinstance(raw, str):
        return result
    try:
        # Preserve duplicate keys and distinguish the object from a JSON array.
        if json.loads(raw, object_pairs_hook=tuple) == (("kind", "stop"),):
            return Stop()
    except (ValueError, RecursionError):
        pass
    return result
