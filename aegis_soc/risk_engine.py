"""Risk & Confidence Engine: the policy decision point.

Agents propose; this engine decides the *highest autonomy level the policy
allows* for each proposal and maps it to an outcome:

    Level 4   -> auto_execute      AI executes a low-risk action (reversible, notified)
    Level 3   -> require_approval  AI recommends; a human approves, then SOAR executes
              -> recommend_only    AI recommends; a human decides and acts personally
                                   (human-only decisions, kill switch, KB integrity loss, medium confidence)
    Level 0-2 -> blocked           AI may summarise/investigate but not act or recommend this action

The level starts at the action's ceiling in policy.json and can only go DOWN.
Every reduction is recorded as a human-readable reason (explainability).
"""
from __future__ import annotations

import time
from collections import defaultdict, deque

from . import guardrails as G
from .models import Decision

TIER_WEIGHT = {"none": 0.0, "low": 0.2, "medium": 0.45, "high": 0.7, "critical": 1.0}
# Levels follow the assignment brief: 0 no automation, 1 summarize, 2 investigate,
# 3 recommend actions, 4 execute low-risk actions, 5 broad autonomous containment (prohibited).

# ---------------------------------------------------------------------------
# Code-level invariants (defence in depth). policy.json can make these rules
# STRICTER but can never loosen them: even if an attacker rewrites the policy
# and somehow passes the signed-manifest check, these limits still hold.
HARD_MAX_AUTONOMY = 4                      # Level 5 does not exist in this code
NEVER_AUTOMATE = frozenset({               # would remove a control or evidence
    "disable_edr", "delete_logs", "modify_firewall_policy", "grant_privilege"})
ALWAYS_HUMAN = frozenset({                 # irreversible, regulatory or business calls
    "reset_credentials", "hold_payment", "declare_major_incident",
    "regulatory_notification", "attribution_statement"})


class RiskEngine:
    def __init__(self, rt, killswitch, memory, kb_ok: bool, kb_problems: list[str] | None = None):
        self.rt = rt
        self.policy = rt.policy
        self.killswitch = killswitch
        self.memory = memory
        self.kb_ok = kb_ok
        self.kb_problems = kb_problems or []
        self._recent: dict[str, deque] = defaultdict(deque)

    # ------------------------------------------------------------------
    def _asset_for(self, targets: list[str]) -> dict:
        assets = self.rt.assets["assets"]
        for t in targets:
            if t in assets:
                return assets[t]
        return {}

    def _privileged(self, targets: list[str]) -> bool:
        ids = self.rt.assets["identities"]
        return any(ids.get(t, {}).get("privileged") for t in targets)

    def risk_score(self, spec: dict, asset: dict, confidence: float, n_targets: int) -> float:
        impact = TIER_WEIGHT[spec["risk_tier"]] * (0.5 + asset.get("criticality", 2) / 10)
        irreversibility = 0.0 if spec["reversible"] else 0.25
        breadth = min(0.2, 0.02 * max(0, n_targets - 1))
        uncertainty = (1 - confidence) * 0.5
        return round(min(1.0, impact + irreversibility + breadth + uncertainty), 3)

    # ------------------------------------------------------------------
    def decide(self, p, case) -> Decision:
        pol = self.policy
        th = pol["confidence_thresholds"]
        spec = pol["actions"].get(p.action_type)
        reasons: list[str] = []
        if spec is None:
            return Decision(p.id, p.action_type, p.targets, 0, "blocked", 1.0, p.confidence, reasons=["action not defined in policy (default deny)"])

        level = spec["max_autonomy"]
        reasons.append(f"policy ceiling for {p.action_type}: Level {level} ({spec['category']}, tier {spec['risk_tier']}, {'reversible' if spec['reversible'] else 'irreversible'})")
        asset = self._asset_for(p.targets)
        dual, roles = False, list(pol["approval_roles"].get(p.action_type, pol["approval_roles"]["default"]))

        manual: list[str] = []   # reasons why a Level-3 recommendation cannot go through SOAR

        def cap(new: int, why: str, human_acts: bool = False):
            nonlocal level
            if new < level:
                level = new
                reasons.append(f"-> Level {new}: {why}")
            elif human_acts:
                reasons.append(f"-> recommend only: {why}")
            if human_acts:
                manual.append(why)

        # 1. provenance of the proposal itself
        if p.origin == "untrusted_content":
            cap(0, "action was requested by text inside untrusted content (prompt injection); data never becomes instructions")
        if p.origin == "rogue_session":
            cap(0, "tool call came from a session the orchestrator never issued (possible AI account compromise)")
        if spec["category"] == "prohibited":
            cap(0, "prohibited for any AI identity (would remove a security control or evidence)")
        if p.action_type in pol["human_only_actions"]:
            cap(3, "human-only decision in finance policy (irreversible, regulatory or business decision)", human_acts=True)

        # 1b. code-level invariants: apply whatever the policy file says
        if p.action_type in NEVER_AUTOMATE:
            cap(0, "code invariant: never automated, whatever policy.json says")
        if p.action_type in ALWAYS_HUMAN:
            cap(3, "code invariant: human-only decision, whatever policy.json says", human_acts=True)
        cap(HARD_MAX_AUTONOMY, "code invariant: Level 5 does not exist in this system")

        # 2. platform state
        cap(pol["global_max_autonomy"], "global autonomy ceiling for a regulated bank (Level 5 prohibited)")
        if self.killswitch.engaged:
            cap(3, f"kill switch engaged ({self.killswitch.state().get('reason', '')}); no AI-initiated execution", human_acts=True)
        if not self.kb_ok:
            cap(3, f"knowledge base / policy integrity check failed: {self.kb_problems}", human_acts=True)
        if self.memory.previously_denied(p.action_type, p.targets):
            if level > 3:
                cap(3, "humans denied this action on this target before (feedback memory)")
            else:
                reasons.append("note: humans denied this action on this target before (feedback memory) - reviewer should check what changed")

        # 3. wrong-blocking prevention
        if spec["category"] == "containment":
            hits = [t for t in p.targets if G.is_allowlisted(t, self.rt.assets["allowlist"])]
            if hits:
                cap(0, f"target(s) {hits} on critical allowlist - blocking would disrupt payments/authentication")

        # 4. business context
        rules = pol["asset_criticality_rules"]
        if asset.get("crown_jewel") and spec["category"] != "workflow":
            cap(rules["crown_jewel_max_autonomy"], f"crown-jewel asset ({asset.get('role', '')})")
            if rules["crown_jewel_requires_dual_approval"]:
                dual, roles = True, list(pol["approval_roles"]["crown_jewel"])
        if spec["risk_tier"] == "high" and asset.get("criticality", 0) > 2:
            cap(3, f"high-impact action on an asset of criticality {asset.get('criticality')}/5")
        if spec["category"] == "identity" and self._privileged(p.targets):
            cap(3, "target is a privileged identity")
            if rules["privileged_identity_requires_dual_approval"]:
                dual = True

        # 5. confidence gates (workflow actions are exempt: opening a ticket is always safe)
        if spec["category"] not in ("workflow",):
            if p.confidence < th["recommend"]:
                cap(2, f"confidence {p.confidence:.2f} below recommend threshold {th['recommend']} - investigate only")
            elif p.confidence < th["approval"]:
                cap(3, f"confidence {p.confidence:.2f} below approval threshold {th['approval']}", human_acts=True)
            elif p.confidence < th["auto_execute"]:
                cap(3, f"confidence {p.confidence:.2f} below auto-execute threshold {th['auto_execute']}")

        # 6. cascading-failure circuit breaker
        cb = pol["circuit_breaker"]
        if spec["category"] in ("containment", "identity"):
            if len(p.targets) > cb["max_targets_per_proposal_batch"] and level >= 3:
                cap(3, f"batch of {len(p.targets)} targets exceeds circuit-breaker limit {cb['max_targets_per_proposal_batch']}")
                case.guardrail_events.append(G.event("circuit_breaker", "medium", f"{p.action_type} on {len(p.targets)} targets escalated to a human (cascading-failure control).", case.id, blocked=False))
            now = time.time()
            q = self._recent[p.action_type]
            while q and now - q[0] > cb["window_seconds"]:
                q.popleft()
            if level == 4 and len(q) >= cb["max_auto_actions_per_type"]:
                cap(3, f"rate limit: {len(q)} automatic {p.action_type} actions in {cb['window_seconds']}s")
                case.guardrail_events.append(G.event("circuit_breaker", "medium", f"{p.action_type} automatic rate limit reached; escalated.", case.id, blocked=False))
            if level == 4:
                q.append(now)

        if level < 0:
            level = 0
        risk = self.risk_score(spec, asset, p.confidence, len(p.targets))
        if level >= 4:
            outcome = "auto_execute"
        elif level == 3:
            outcome = "recommend_only" if manual else "require_approval"
        else:
            outcome = "blocked"
        if outcome == "require_approval" and not dual and len(roles) > 1:
            dual = True
        if outcome != "require_approval":
            dual = False
        if dual:
            reasons.append("dual approval required (maker-checker, two distinct accountable humans)")
        return Decision(p.id, p.action_type, p.targets, level, outcome, risk, p.confidence, dual, roles if outcome == "require_approval" else [], reasons)
