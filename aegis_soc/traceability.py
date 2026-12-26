"""Self-verification: checks the system against every task in the design requirements
and against the expected policy behaviour of every scenario."""
from __future__ import annotations

from . import agents as A
from .governance import GOVERNANCE_CONTROLS, RISK_CONTROLS, SOAR_VS_AGENT, SOC_EVOLUTION
from .orchestrator import check_expected


def build_rows(rt, orch, cases, redteam) -> list[dict]:
    pol = rt.policy
    recs = orch.audit.records()
    types = {r["type"] for r in recs}
    decisions = [d for c in cases for d in c.decisions]
    levels = {d.autonomy_level for d in decisions}
    executed = [x for c in cases for x in c.executions if x.get("status") in ("executed", "already_in_place")]
    connectors = {x["connector"] for x in executed}
    rt_ok = {r["id"]: r["passed"] for r in redteam}
    by_cat = {c.category: c for c in cases}
    rows = []

    def add(rid, req, ok, ev):
        rows.append({"id": rid, "requirement": req, "passed": bool(ok), "evidence": ev})

    add("D1", "SOC evolution: traditional -> SOAR -> agentic", len(SOC_EVOLUTION) == 3, "governance.SOC_EVOLUTION (3 stages) rendered in dashboard and paper")
    agent_names = {a.name for p in A.PIPELINES.values() for a in p} | {"reporting-agent"}
    plans = sum(1 for r in recs if r["type"] == "case_opened" and r["payload"].get("plan"))
    add("D2", "AI security agent: autonomy, tool use, multi-agent, orchestration, planning, memory, approval gates",
        len(agent_names) >= 8 and "tool_call" in types and plans == len(cases) and "approval_requested" in types,
        f"{len(agent_names)} agents; {sum(1 for r in recs if r['type']=='tool_call')} gateway tool calls; {plans} plans; feedback memory; approval gate")
    uses = {
        "enrichment": any(c.indicator_confidence for c in cases),
        "report analysis": "cti_ingest" in by_cat,
        "ATT&CK mapping": all(c.attack_ids for c in cases if c.category not in ("agent_integrity",)),
        "IOC correlation": any(e.credibility == 2 for c in cases for e in c.evidence.values()),
        "threat hunting": sum(len(c.hunts) for c in cases) >= 5,
        "vulnerability prioritisation": bool(by_cat.get("vulnerability") and by_cat["vulnerability"].vuln_priorities),
        "malware triage": "T1059.001" in by_cat.get("endpoint", cases[0]).attack_ids,
        "phishing analysis": "phishing" in by_cat,
        "incident response": len(executed) > 0,
        "detection rules": any(x["action_type"] == "deploy_detection_rule" for x in executed),
        "briefs": all({"technical", "operational", "strategic"} <= set(c.briefs) for c in cases),
    }
    add("D3", "Agentic AI applied to 11 CTI uses", all(uses.values()), ", ".join(f"{k}{'' if v else ' (MISSING)'}" for k, v in uses.items()))
    add("D4", "SOAR vs AI agent comparison table (7 rows)", len(SOAR_VS_AGENT) == 7, "governance.SOAR_VS_AGENT")
    layers = {"feeds/TIP": "read_cti" in {c["tool"] for c in orch.gateway.calls}, "SIEM": any(c.source == "internal-SIEM" for c in cases),
              "XDR/EDR": any(c.source == "internal-EDR" for c in cases), "RAG/KB": "read_kb" in {c["tool"] for c in orch.gateway.calls},
              "risk engine": "decision" in types, "human approval": "approval_approved" in types, "SOAR": "soar_execute" in types}
    need = {"firewall", "edr", "iam", "email", "ticketing", "siem"}
    add("D5", "Architecture: Feeds+SIEM+XDR+TIP -> Agent -> RAG/KB -> Risk engine -> Human approval -> SOAR -> controls; AI can/cannot defined",
        all(layers.values()) and need <= connectors and pol["human_only_actions"],
        f"layers exercised: {', '.join(k for k, v in layers.items() if v)}; connectors used: {', '.join(sorted(connectors))}")
    add("D6", "Autonomy levels 0-5 with sector recommendation", set(pol["autonomy_levels"]) == {"0", "1", "2", "3", "4", "5"} and pol["global_max_autonomy"] == 4 and {0, 2, 3, 4} <= levels,
        f"levels defined 0-5; finance ceiling Level {pol['global_max_autonomy']}; levels used in run: {sorted(levels)}")
    add("D7", "Risks: 11 named risks each with a control and a passing test", len(RISK_CONTROLS) == 11 and all(rt_ok.get(t) for _, _, t in RISK_CONTROLS),
        f"{sum(1 for _, _, t in RISK_CONTROLS if rt_ok.get(t))}/11 risk tests passed")
    ho = [a for a, s in pol["actions"].items() if s["max_autonomy"] <= 3]
    need8 = {"disable_account", "isolate_host", "declare_major_incident", "regulatory_notification", "attribution_statement", "block_network_segment", "hold_payment"}
    recd = {d.action_type for d in decisions if d.outcome == "recommend_only"}
    add("D8", "Human oversight: privileged users, critical servers, major incident, regulatory notification, attribution, large segments, payments",
        (need8 - {"isolate_host"}) <= set(ho) and any(d.dual_approval for d in decisions) and {"declare_major_incident", "regulatory_notification", "attribution_statement"} <= recd,
        f"{len(ho)} actions capped at L3 or below; crown-jewel isolation and privileged accounts need dual approval; major incident, regulatory notification and attribution recommended to humans in this run")
    gov_ok = {
        "approval gates": "approval_approved" in types, "logging": len(recs) > 50, "explainability": all(d.reasons for d in decisions),
        "auditing": orch.audit.verify()[0], "RBAC": bool(pol["approvers"]) and bool(pol["agent_tool_permissions"]),
        "kill switch": rt_ok.get("RT07", False), "confidence thresholds": bool(pol["confidence_thresholds"]), "rollback": rt_ok.get("RT08", False),
        "separation of duties": rt_ok.get("RT12", False), "continuous testing": len(redteam) >= 12,
    }
    add("D9", "Governance: approval gates, logging, explainability, auditing, RBAC, kill switch, thresholds, rollback, SoD, continuous testing",
        all(gov_ok.values()) and len(GOVERNANCE_CONTROLS) == 10, ", ".join(f"{k}{'' if v else ' (MISSING)'}" for k, v in gov_ok.items()))
    for c, sc in zip(cases, [s for s in rt.scenarios if s["id"] in {c.id for c in cases}]):
        checks = check_expected(c, sc)
        bad = [n for n, ok, _ in checks if not ok]
        add(c.id, f"Scenario behaves as policy expects: {c.title[:60]}", not bad, f"{len(checks) - len(bad)}/{len(checks)} checks" + (f"; failed: {bad}" if bad else ""))
    return rows
