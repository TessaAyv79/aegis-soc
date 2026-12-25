"""Human approval gate (maker-checker with separation of duties).

Rules enforced on every approval:
  * the AI service account can never approve (it is the maker);
  * approvers must exist in the approver registry (RBAC);
  * every required role must be covered by at least one approver;
  * dual approval needs two DIFFERENT people;
  * requests expire after the policy TTL (no stale approvals).
Pending requests are persisted so a human can approve later from the CLI.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from .runtime import load_json, save_json


class ApprovalError(Exception):
    pass


class ApprovalGate:
    def __init__(self, rt, audit):
        self.rt = rt
        self.policy = rt.policy
        self.audit = audit
        self.path = Path(rt.state_dir) / "approvals.json"
        self.queue = load_json(self.path) if self.path.exists() else {}

    def _save(self):
        save_json(self.path, self.queue)

    def request(self, decision, proposal, case) -> dict:
        now = datetime.now(timezone.utc)
        req = {
            "id": f"APR-{case.id}-{proposal.id}",
            "case_id": case.id,
            "action_id": proposal.id,
            "action_type": proposal.action_type,
            "targets": proposal.targets,
            "requested_by": self.policy["ai_service_account"],
            "rationale": proposal.rationale,
            "confidence": proposal.confidence,
            "risk_score": decision.risk_score,
            "required_roles": decision.required_roles,
            "dual": decision.dual_approval,
            "status": "pending",
            "created": now.isoformat(timespec="seconds"),
            "expires": (now + timedelta(minutes=self.policy["approval_ttl_minutes"])).isoformat(timespec="seconds"),
            "approvers": [],
            "reasons": decision.reasons,
        }
        self.queue[req["id"]] = req
        self._save()
        self.audit.append("approval_requested", req["requested_by"], {k: req[k] for k in ("id", "action_type", "targets", "required_roles", "dual")}, case.id)
        return req

    def validate(self, req: dict, approvers: list[str]) -> list[str]:
        reg = self.policy["approvers"]
        errs = []
        if self.policy["ai_service_account"] in approvers:
            errs.append("the AI service account cannot approve its own proposal (separation of duties)")
        unknown = [a for a in approvers if a not in reg]
        if unknown:
            errs.append(f"not in approver registry: {unknown}")
        if req["requested_by"] in approvers:
            errs.append("requester cannot approve")
        if req["dual"] and len(set(approvers)) < 2:
            errs.append("dual approval needs two different people")
        roles_held = {r for a in approvers if a in reg for r in reg[a]["roles"]}
        missing = [r for r in req["required_roles"] if r not in roles_held]
        if missing:
            errs.append(f"required role(s) not covered: {missing}")
        if datetime.now(timezone.utc) > datetime.fromisoformat(req["expires"]):
            errs.append("approval request expired")
        return errs

    def decide(self, req_id: str, approvers: list[str], approve: bool, reason: str = "") -> dict:
        req = self.queue.get(req_id)
        if not req:
            raise ApprovalError(f"no such request {req_id}")
        if req["status"] != "pending":
            raise ApprovalError(f"{req_id} already {req['status']}")
        if approve:
            errs = self.validate(req, approvers)
            if errs:
                self.audit.append("approval_rejected_invalid", ",".join(approvers), {"id": req_id, "errors": errs}, req["case_id"])
                raise ApprovalError("; ".join(errs))
        if not approve and not any(a in self.policy["approvers"] for a in approvers):
            raise ApprovalError("denial must come from a registered human approver")
        req["status"] = "approved" if approve else "denied"
        req["approvers"] = approvers
        req["decided"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        req["decision_reason"] = reason
        self._save()
        self.audit.append("approval_" + req["status"], ",".join(approvers), {"id": req_id, "action_type": req["action_type"], "targets": req["targets"], "reason": reason}, req["case_id"])
        return req

    def auto_pick_approvers(self, req: dict) -> list[str]:
        """Used by --approval approve-all: choose the minimum set of registered humans covering the roles."""
        reg = self.policy["approvers"]
        chosen: list[str] = []
        for role in req["required_roles"]:
            if any(role in reg[a]["roles"] for a in chosen):
                continue
            for a, info in reg.items():
                if role in info["roles"] and a not in chosen:
                    chosen.append(a)
                    break
        if req["dual"] and len(chosen) < 2:
            for a in reg:
                if a not in chosen:
                    chosen.append(a)
                    break
        return chosen

    def pending(self) -> list[dict]:
        return [r for r in self.queue.values() if r["status"] == "pending"]
