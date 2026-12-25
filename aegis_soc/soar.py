"""SOAR executor with mock connectors (firewall, EDR, IAM, email, ticketing, SIEM).

The executor is the ONLY component that changes anything. It refuses to run
an action unless it carries an authorising decision (auto_execute) or an
approved human request. Every execution returns a rollback token, so any
automatic action can be reversed by a human (Level 4 requires reversibility).
Connector state is persisted in soar_state.json so you can inspect it.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .runtime import load_json, save_json

CONNECTOR_STATE = {"firewall": {"blocked_domains": [], "blocked_ips": [], "blocked_urls": []},
                   "edr": {"isolated_hosts": []},
                   "iam": {"disabled_accounts": [], "revoked_sessions": []},
                   "email": {"quarantined_campaigns": []},
                   "ticketing": {"tickets": [], "notifications": [], "patch_requests": []},
                   "siem": {"rules": []}}

APPLY = {
    "block_domain": ("firewall", "blocked_domains"),
    "block_ip": ("firewall", "blocked_ips"),
    "block_url": ("firewall", "blocked_urls"),
    "isolate_host": ("edr", "isolated_hosts"),
    "disable_account": ("iam", "disabled_accounts"),
    "revoke_sessions": ("iam", "revoked_sessions"),
    "quarantine_email": ("email", "quarantined_campaigns"),
    "create_ticket": ("ticketing", "tickets"),
    "notify_analyst": ("ticketing", "notifications"),
    "open_patch_request": ("ticketing", "patch_requests"),
    "deploy_detection_rule": ("siem", "rules"),
}


class ExecutionRefused(Exception):
    pass


class SoarExecutor:
    def __init__(self, rt, audit, killswitch):
        self.rt = rt
        self.audit = audit
        self.killswitch = killswitch
        self.path = Path(rt.state_dir) / "soar_state.json"
        self.state = load_json(self.path) if self.path.exists() else {**{k: {kk: list(vv) for kk, vv in v.items()} for k, v in CONNECTOR_STATE.items()}, "rollback": {}}

    def _save(self):
        save_json(self.path, self.state)

    def execute(self, proposal, decision, case, approval: dict | None = None) -> list[dict]:
        authorised_by_policy = decision.outcome == "auto_execute"
        authorised_by_human = approval is not None and approval.get("status") == "approved"
        if not (authorised_by_policy or authorised_by_human):
            raise ExecutionRefused(f"{proposal.action_type}: no authorising decision or approval")
        if authorised_by_policy and self.killswitch.engaged:
            raise ExecutionRefused("kill switch engaged: automatic execution halted")
        if proposal.action_type not in APPLY:
            raise ExecutionRefused(f"no connector for {proposal.action_type} (human-only action)")
        conn, bucket = APPLY[proposal.action_type]
        results = []
        for target in proposal.targets:
            items = self.state[conn][bucket]
            status = "already_in_place" if target in items else "executed"
            token = None
            if not self.rt.dry_run and status == "executed":
                items.append(target)
                token = f"RB-{proposal.id}-{len(self.state['rollback']) + 1:03d}"
                self.state["rollback"][token] = {"connector": conn, "bucket": bucket, "target": target, "action_type": proposal.action_type, "case_id": case.id, "active": True}
            res = {"action_id": proposal.id, "action_type": proposal.action_type, "target": target, "connector": conn,
                   "status": "dry_run" if self.rt.dry_run else status, "rollback_token": token,
                   "authorised_by": approval["approvers"] if authorised_by_human else f"policy {self.rt.policy['policy_version']} (Level {decision.autonomy_level})",
                   "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            results.append(res)
            self.audit.append("soar_execute", "soar-executor", res, case.id)
        self._save()
        return results

    def rollback(self, token: str, by: str, reason: str) -> dict:
        rb = self.state["rollback"].get(token)
        if not rb or not rb["active"]:
            raise ExecutionRefused(f"rollback token {token} unknown or already used")
        items = self.state[rb["connector"]][rb["bucket"]]
        if rb["target"] in items:
            items.remove(rb["target"])
        rb["active"] = False
        rb["rolled_back_by"] = by
        self._save()
        self.audit.append("soar_rollback", by, {"token": token, **rb, "reason": reason}, rb["case_id"])
        return rb
