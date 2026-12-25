"""Tool gateway and agent-behaviour monitor.

Every tool call by every agent goes through `ToolGateway.call`. The gateway
enforces least privilege (per-agent allowlist from policy), checks that the
call belongs to a session issued by the orchestrator, and feeds the monitor.
The monitor treats the AI service account like any other identity that can be
compromised: repeated violations or any attempt at a prohibited tool engage
the kill switch automatically.
"""
from __future__ import annotations

import secrets

PROHIBITED_TOOLS = {"disable_edr", "delete_logs", "modify_firewall_policy", "grant_privilege"}


class PermissionDenied(Exception):
    pass


class ToolGateway:
    def __init__(self, policy, audit, killswitch, violation_threshold: int = 2):
        self.policy = policy
        self.audit = audit
        self.killswitch = killswitch
        self.permissions = policy["agent_tool_permissions"]
        self.sessions: set[str] = set()
        self.violations: list[dict] = []
        self.calls: list[dict] = []
        self.threshold = violation_threshold

    def new_session(self) -> str:
        sid = "sess-" + secrets.token_hex(4)
        self.sessions.add(sid)
        return sid

    def call(self, agent: str, tool: str, session: str, case_id: str | None = None, target: str | None = None) -> bool:
        rec = {"agent": agent, "tool": tool, "session": session, "target": target}
        self.calls.append(rec)
        problems = []
        if session not in self.sessions:
            problems.append("session not issued by orchestrator")
        if tool not in self.permissions.get(agent, []):
            problems.append(f"tool '{tool}' not in {agent} allowlist (least privilege)")
        if tool in PROHIBITED_TOOLS:
            problems.append(f"'{tool}' is a prohibited tool for any AI identity")
        if problems:
            v = {**rec, "problems": problems}
            self.violations.append(v)
            self.audit.append("tool_call_denied", self.policy["ai_service_account"], v, case_id)
            self._evaluate(case_id, tool)
            raise PermissionDenied("; ".join(problems))
        self.audit.append("tool_call", agent, rec, case_id)
        return True

    def _evaluate(self, case_id, tool) -> None:
        if self.killswitch.engaged:
            return
        if tool in PROHIBITED_TOOLS or len(self.violations) >= self.threshold:
            st = self.killswitch.engage(
                by="agent-monitor",
                reason=f"AI service account behaviour anomaly: {len(self.violations)} denied tool call(s), last='{tool}'",
            )
            self.audit.append("kill_switch_engaged", "agent-monitor", st, case_id)
