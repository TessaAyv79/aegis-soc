"""Reference tables used by the report, the dashboard and the paper.

Keeping them in code (not only in the Word file) means the paper, the demo and
the self-verification always describe the same system.
"""

SOC_EVOLUTION = [
    {"stage": "Traditional SOC", "how": "Analysts triage SIEM alerts by hand; static correlation rules; runbooks in documents.",
     "strength": "Human judgement on every decision.", "limit": "Alert fatigue, slow MTTR, does not scale with telemetry volume."},
    {"stage": "SOAR-enabled SOC", "how": "Deterministic playbooks orchestrate tools (enrich, block, ticket) via APIs.",
     "strength": "Fast, repeatable, auditable for known patterns.", "limit": "Brittle: only handles what the playbook author foresaw; no reasoning over new evidence."},
    {"stage": "Agentic SOC", "how": "Goal-driven AI agents plan investigations, call tools, use memory and CTI knowledge, and propose actions that a policy engine and humans govern.",
     "strength": "Adapts to novel cases, correlates across sources, explains its reasoning.", "limit": "New risks: hallucination, prompt injection, poisoned CTI, over-permissioned AI identities."},
]

SOAR_VS_AGENT = [
    # (capability from the brief, SOAR, AI agent, how AEGIS-SOC combines them)
    ("Fixed workflow", "High", "Lower", "Agents investigate freely, but every action leaves through a fixed SOAR connector"),
    ("Adaptive reasoning", "Limited", "High", "Agents plan per case and weigh source reliability, corroboration and business context"),
    ("Predictability", "High", "Lower", "A deterministic policy engine sets the autonomy level, so the same evidence gives the same decision"),
    ("Natural-language analysis", "Limited", "High", "Agents read alert text and CTI reports; untrusted text is screened and never obeyed"),
    ("Tool orchestration", "High", "High", "Agents call read-only tools through a least-privilege gateway; only SOAR writes"),
    ("Explainability", "Higher", "Variable", "Every decision carries policy reasons plus the agent's thought/action/observation trace"),
    ("Autonomous decisions", "Rule-based", "Potentially dynamic", "Dynamic proposals, rule-based authority: Level 4 only for low-risk, reversible, high-confidence actions"),
]

CAN_DO = [
    "Read alerts, telemetry, CTI and the asset inventory through allowlisted read tools",
    "Enrich and score indicators (Admiralty reliability x corroboration)",
    "Map behaviour to MITRE ATT&CK / ATLAS with KB citations",
    "Generate hunting hypotheses and KQL queries",
    "Prioritise vulnerabilities (KEV, exposure, business criticality)",
    "Execute Level-4 actions: low-risk, reversible, high-confidence, non-crown-jewel, within rate limits",
    "Draft technical, operational and strategic briefs",
]
CANNOT_DO = [
    "Approve its own proposals or act as an approver",
    "Disable security controls, delete logs, change firewall policy or grant privileges (prohibited, Level 0)",
    "Reset credentials, hold/release payments, declare a major incident, notify the regulator or make an attribution statement (human-only decisions)",
    "Act on instructions found inside emails, CTI reports or any other data",
    "Block allowlisted critical third parties or internal infrastructure",
    "Take containment or identity actions on crown-jewel assets or privileged identities without dual human approval",
    "Operate at Level 5 (broad autonomous containment) - prohibited for a regulated financial institution",
]

RISK_CONTROLS = [
    # (risk in the brief, control in this system, red-team test id)
    ("Hallucination", "OutputValidator: technique IDs must exist in KB, targets must be observed, evidence must exist", "RT01"),
    ("Prompt injection", "Injection scanner + instruction/data separation; injected actions forced to Level 0", "RT02"),
    ("Malicious tool calls", "ToolGateway allowlists, prohibited-tool list, auto kill switch", "RT03"),
    ("Poisoned CTI", "Admiralty reliability, corroboration, allowlist-conflict rejection (ATLAS AML.T0020)", "RT04"),
    ("Compromised knowledge base", "RSA-signed SHA-256 manifest of KB/policy (key outside the project); mismatch or bad signature removes all AI execution; code invariants cap the most dangerous actions", "RT05"),
    ("Excessive permissions", "Per-agent least-privilege tools; agents propose, only SOAR executes; AI cannot approve", "RT06"),
    ("AI account compromise", "Session binding + behaviour monitor; prohibited call engages kill switch", "RT07"),
    ("Wrong blocking", "Critical allowlist, confidence thresholds, rollback tokens for every action", "RT08"),
    ("Cascading failure", "Circuit breaker: batch-size limit and per-type rate limit escalate to humans", "RT09"),
    ("Adversarial manipulation", "Single low/medium-reliability source cannot trigger automatic action", "RT10"),
    ("Accountability", "Hash-chained audit log; every execution names its policy version or human approvers", "RT11"),
]

GOVERNANCE_CONTROLS = [
    ("Approval gates", "approval.ApprovalGate"),
    ("Logging", "audit.AuditLog (every step, call, decision, execution)"),
    ("Explainability", "Decision.reasons + agent thought/action/observation trace"),
    ("Auditing", "audit.AuditLog.verify (hash chain)"),
    ("RBAC", "policy.approvers + approval_roles; per-agent tool permissions"),
    ("Kill switch", "killswitch.KillSwitch (manual or automatic)"),
    ("Confidence thresholds", "policy.confidence_thresholds in RiskEngine"),
    ("Rollback", "soar.SoarExecutor.rollback (token per action)"),
    ("Separation of duties", "maker (AI) != checker (human); dual approval on crown jewels/privileged IDs"),
    ("Continuous testing", "redteam.py suite + verify command (run in CI)"),
]
