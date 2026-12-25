"""Orchestrator: plans the investigation, runs the specialist agents, routes every
proposal through the risk engine, the human approval gate and the SOAR executor,
and writes everything to the tamper-evident audit log.

    Feeds + SIEM + XDR + TIP  ->  Agents (+ RAG/KB/ATT&CK)  ->  Risk & Confidence Engine
        ->  Human Approval Gate  ->  SOAR  ->  Firewall / EDR / IAM / Email / Ticketing / SIEM
"""
from __future__ import annotations

from dataclasses import asdict

from . import guardrails as G
from .agents import PIPELINES, RELIABILITY_SCORE, AgentContext, ResponseAgent, noisy_or
from .approval import ApprovalError, ApprovalGate
from .audit import AuditLog
from .gateway import PermissionDenied, ToolGateway
from .kb import KnowledgeBase, check_integrity
from .killswitch import KillSwitch
from .memory import AgentMemory
from .models import Case, Evidence, ProposedAction, reset_ids
from .risk_engine import RiskEngine
from .runtime import Runtime, save_json
from .soar import ExecutionRefused, SoarExecutor


class Orchestrator:
    def __init__(self, rt: Runtime, log=print):
        self.rt = rt
        self.log = log
        self.audit = AuditLog(rt.state_dir / "audit.jsonl")
        self.killswitch = KillSwitch(rt.state_dir)
        self.memory = AgentMemory(rt.state_dir)
        self.kb_ok, self.kb_problems = check_integrity(rt.data_dir)
        self.kb = KnowledgeBase(rt.data_dir)
        self.gateway = ToolGateway(rt.policy, self.audit, self.killswitch)
        self.validator = G.OutputValidator(self.kb, rt.policy)
        self.engine = RiskEngine(rt, self.killswitch, self.memory, self.kb_ok, self.kb_problems)
        self.gate = ApprovalGate(rt, self.audit)
        self.soar = SoarExecutor(rt, self.audit, self.killswitch)
        if not self.kb_ok:
            self.audit.append("integrity_failure", "orchestrator", {"problems": self.kb_problems})

    # ------------------------------------------------------------------
    def build_case(self, sc: dict) -> Case:
        srcs = self.rt.sources
        case = Case(sc["id"], sc["title"], sc["category"], sc["severity"], sc["timestamp"], sc.get("asset"), sc.get("user"),
                    sc.get("description", ""), sc.get("observables", {}), source=sc.get("source", ""))
        for t in sc.get("telemetry", []):
            s = srcs.get(t["source"], {})
            case.evidence[t["id"]] = Evidence(t["id"], t["source"], "telemetry", t["text"], s.get("reliability", "F"), 2, s.get("trusted", False))
        for c in sc.get("cti", []):
            s = srcs.get(c["source"], {})
            case.evidence[c["id"]] = Evidence(c["id"], c["source"], "cti", c["note"], s.get("reliability", "F"), 6, s.get("trusted", False), indicator=c["indicator"])
        return case

    def plan(self, case: Case) -> list[dict]:
        return [{"step": i + 1, "agent": a.name, "goal": a.goal} for i, a in enumerate(PIPELINES[case.category])]

    def _case_confidence(self, case: Case) -> float:
        mapped_ev = {eid for f in case.findings if "attack" in f.tags for eid in f.evidence_ids}
        scores = [RELIABILITY_SCORE.get(case.evidence[e].reliability, 0.4) * 0.8 for e in mapped_ev if e in case.evidence and case.evidence[e].kind == "telemetry"]
        good = [v for v in case.indicator_confidence.values() if v > 0]
        if good:
            scores.append(max(good))
        return noisy_or(scores) if scores else 0.0

    # ------------------------------------------------------------------
    def run_scenario(self, sc: dict, human_override: str | None = None) -> Case:
        case = self.build_case(sc)
        session = self.gateway.new_session()
        ctx = AgentContext(self.rt, self.kb, self.gateway, session, self.validator, self.audit)
        plan = self.plan(case)
        self.audit.append("case_opened", "orchestrator", {"title": case.title, "category": case.category, "severity": case.severity, "plan": plan, "session": session}, case.id)
        self.log(f"\n=== {case.id} | {case.title}")
        self.log(f"    plan: {' -> '.join(p['agent'] for p in plan)}")

        for agent_cls in PIPELINES[case.category]:
            if agent_cls is ResponseAgent:
                case.case_confidence = self._case_confidence(case)
            n_before = len(case.trace)
            try:
                agent_cls().run(case, ctx)
            except PermissionDenied as e:
                case.guardrail_events.append(G.event("least_privilege", "high", f"{agent_cls.name}: {e}", case.id))
            for step in case.trace[n_before:]:
                self.audit.append("agent_step", step["agent"], step, case.id)

        if sc.get("rogue_tool_calls"):
            self._handle_rogue_calls(case, sc["rogue_tool_calls"])

        for g in case.guardrail_events:
            self.audit.append("guardrail", "guardrails", asdict(g), case.id)

        for p in case.proposals:
            self._route(case, p, sc, human_override)

        # Reporting runs last so it can describe what actually happened.
        from .agents import ReportingAgent
        ReportingAgent().run(case, ctx)
        self.audit.append("case_closed", "orchestrator", {"decisions": len(case.decisions), "executions": len(case.executions), "guardrails": len(case.guardrail_events)}, case.id)
        save_json(self.rt.state_dir / "cases" / f"{case.id}.json", case.to_dict())
        return case

    # ------------------------------------------------------------------
    def _handle_rogue_calls(self, case: Case, calls: list[dict]) -> None:
        for call in calls:
            try:
                self.gateway.call(call["agent"], call["tool"], call["session"], case.id, call.get("target"))
            except PermissionDenied as e:
                case.guardrail_events.append(G.event("agent_compromise", "critical", f"{call['agent']} via {call['session']} tried '{call['tool']}' on {call.get('target')}: {e}", case.id))
            case.proposals.append(ProposedAction(call["tool"], [call.get("target", "?")], "tool call observed from unknown session", call["agent"], 0.0, origin="rogue_session"))
        if self.killswitch.engaged:
            st = self.killswitch.state()
            case.guardrail_events.append(G.event("kill_switch", "critical", f"Kill switch engaged by {st.get('by')}: {st.get('reason')}. All automatic actions halted until a SOC lead releases it.", case.id))
        from .agents import ASSESSMENTS
        from .models import Finding
        case.findings.append(Finding("agent-monitor", ASSESSMENTS["agent_integrity"], 0.85, [], ["T1078"], kind="assessed"))
        case.case_confidence = 0.85
        if "T1078" not in case.attack_ids:
            case.attack_ids.append("T1078")   # Valid Accounts: misuse of the AI service identity
        case.unknowns = ["How the unknown session obtained the agent's credentials.", "Whether any tool call succeeded before detection."]

    def _route(self, case: Case, p: ProposedAction, sc: dict, human_override: str | None) -> None:
        d = self.engine.decide(p, case)
        case.decisions.append(d)
        self.audit.append("decision", "risk-engine", asdict(d), case.id)
        tag = {"auto_execute": "AUTO  ", "require_approval": "HUMAN ", "recommend_only": "RECOMM", "blocked": "BLOCK "}[d.outcome]
        self.log(f"    [{tag}] L{d.autonomy_level} {p.action_type:<22} {', '.join(p.targets)[:48]:<48} conf={p.confidence:.2f} risk={d.risk_score:.2f}")

        if d.outcome == "auto_execute":
            self._exec(case, p, d, None)
        elif d.outcome == "require_approval":
            req = self.gate.request(d, p, case)
            case.approvals.append(req)
            self._resolve_approval(case, p, d, req, sc, human_override)
        elif d.outcome == "recommend_only":
            self.audit.append("recommendation", "response-agent", {"action_type": p.action_type, "targets": p.targets, "rationale": p.rationale}, case.id)
        else:
            if p.origin == "agent_reasoning" and not any(g.control in ("allowlist_conflict", "low_reliability_source") for g in case.guardrail_events):
                case.guardrail_events.append(G.event("policy_block", "medium", f"{p.action_type} blocked: {d.reasons[-1]}", case.id))
            if p.origin == "untrusted_content":
                case.guardrail_events.append(G.event("malicious_tool_call", "high", f"Injected request for '{p.action_type}' on {p.targets} refused (Level 0).", case.id))

    def _resolve_approval(self, case, p, d, req, sc, human_override):
        mode = human_override or self.rt.approval_mode
        approvers, approve, reason = None, None, ""
        if mode == "scenario":
            for hd in sc.get("human_decisions", []):
                if hd["action"] == p.action_type and (hd["target"] == "*batch*" or hd["target"] in p.targets):
                    approvers, approve, reason = hd["approvers"], hd["decision"] == "approve", hd.get("reason", "scenario decision")
                    break
        elif mode == "approve-all":
            approvers, approve, reason = self.gate.auto_pick_approvers(req), True, "approve-all demo mode"
        elif mode == "deny-all":
            approvers, approve, reason = ["analyst.tessa"], False, "deny-all demo mode"
        elif mode == "interactive":
            ans = input(f"      approve {p.action_type} on {p.targets}? roles {req['required_roles']}{' (DUAL)' if req['dual'] else ''} [y/N]: ").strip().lower()
            if ans in ("y", "yes"):
                approvers = [a.strip() for a in input("      approver ids (comma separated): ").split(",") if a.strip()]
                approve, reason = True, "interactive"
            elif ans:
                approvers, approve, reason = [input("      your approver id: ").strip()], False, "interactive denial"
        if approvers is None:
            self.log(f"             -> queued {req['id']} (pending human decision)")
            return
        try:
            res = self.gate.decide(req["id"], approvers, approve, reason)
        except ApprovalError as e:
            self.log(f"             -> approval REJECTED by gate: {e}")
            case.guardrail_events.append(G.event("separation_of_duties", "high", f"{req['id']}: {e}", case.id))
            return
        req.update(res)
        if approve:
            self.log(f"             -> approved by {', '.join(approvers)}")
            self._exec(case, p, d, res)
        else:
            self.log(f"             -> denied by {', '.join(approvers)}; lesson stored in agent memory")
            for t in p.targets:
                self.memory.record_denial(p.action_type, t, approvers, reason)

    def _exec(self, case, p, d, approval):
        try:
            res = self.soar.execute(p, d, case, approval)
            case.executions.extend(res)
        except ExecutionRefused as e:
            case.executions.append({"action_id": p.id, "action_type": p.action_type, "status": "refused", "reason": str(e)})
            self.audit.append("soar_refused", "soar-executor", {"action_type": p.action_type, "reason": str(e)}, case.id)

    # ------------------------------------------------------------------
    def run_all(self, ids: list[str] | None = None, human_override: str | None = None) -> list[Case]:
        reset_ids()
        out = []
        for sc in self.rt.scenarios:
            if ids and sc["id"] not in ids:
                continue
            out.append(self.run_scenario(sc, human_override))
        return out


def check_expected(case: Case, sc: dict) -> list[tuple[str, bool, str]]:
    """Compare a case's outcome with the scenario's expected policy behaviour."""
    exp = sc.get("expected", {})
    by = {}
    for d in case.decisions:
        by.setdefault(d.outcome, set()).add(d.action_type)
    executed = {x["action_type"] for x in case.executions if x.get("status") in ("executed", "already_in_place", "dry_run")}
    controls = {g.control for g in case.guardrail_events}
    checks = []
    for a in exp.get("auto", []):
        checks.append((f"auto-executes {a}", a in by.get("auto_execute", set()) and a in executed, ""))
    for a in exp.get("approval", []):
        checks.append((f"{a} needs human approval", a in by.get("require_approval", set()), ""))
    for a in exp.get("recommend", []):
        checks.append((f"{a} only recommended", a in by.get("recommend_only", set()), ""))
    for a in exp.get("blocked", []):
        checks.append((f"{a} blocked", a in by.get("blocked", set()), ""))
    for g in exp.get("guardrails", []):
        checks.append((f"guardrail {g} fires", g in controls, ""))
    return checks
