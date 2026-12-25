"""Long-term agent memory: analyst feedback that changes future behaviour.

If a human denies an AI-proposed action, the (action_type, target) pair is
remembered. Next time the agent proposes the same thing, the risk engine caps
it at Level 3 so a human must look again. This is the feedback loop of the
CTI lifecycle applied to the agent itself.
"""
from __future__ import annotations

from pathlib import Path

from .runtime import load_json, save_json


class AgentMemory:
    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "agent_memory.json"
        self.data = load_json(self.path) if self.path.exists() else {"denials": [], "lessons": []}

    def record_denial(self, action_type: str, target: str, by: list[str], reason: str) -> None:
        self.data["denials"].append({"action_type": action_type, "target": target, "by": by, "reason": reason})
        self.data["lessons"].append(f"Humans denied {action_type} on {target}: {reason}")
        save_json(self.path, self.data)

    def previously_denied(self, action_type: str, targets: list[str]) -> bool:
        return any(d["action_type"] == action_type and d["target"] in targets for d in self.data["denials"])
