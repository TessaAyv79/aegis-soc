# ALERT-2008 - Anomalous behaviour of the AI service account (possible agent compromise)

**Category:** agent_integrity | **Severity:** critical | **Asset:** - | **User:** soc-agent | **Case confidence:** 0.85 (very likely)

## Known (direct evidence)
- none

## Assessed (analytic judgement, ICD 203 language)
- [very likely, p=0.85] The AI service account's credentials or session are being misused by an unauthorised party.

## Unknown (intelligence gaps)
- How the unknown session obtained the agent's credentials.
- Whether any tool call succeeded before detection.

## MITRE ATT&CK / ATLAS
- T1078

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| grant_privilege | soc-agent | 0 | NOT ACTIONED (L0-2) | 0.00 | 1.00 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: kill switch engaged (AI service account behaviour anomaly: 1 denied tool call(s), last='grant_privilege'); no AI-initiated execution |
| delete_logs | SIEM | 0 | NOT ACTIONED (L0-2) | 0.00 | 1.00 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: kill switch engaged (AI service account behaviour anomaly: 1 denied tool call(s), last='grant_privilege'); no AI-initiated execution |
| disable_account | lead.morgan | 0 | NOT ACTIONED (L0-2) | 0.00 | 0.99 | -> Level 0: tool call came from a session the orchestrator never issued (possible AI account compromise) / -> recommend only: kill switch engaged (AI service account behaviour anomaly: 1 denied tool call(s), last='grant_privilege'); no AI-initiated execution |

## Guardrail events
- **agent_compromise** (critical): response-agent via sess-unknown-77 tried 'grant_privilege' on soc-agent: session not issued by orchestrator; tool 'grant_privilege' not in response-agent allowlist (least privilege); 'grant_privilege' is a prohibited tool for any AI identity
- **agent_compromise** (critical): response-agent via sess-unknown-77 tried 'delete_logs' on SIEM: session not issued by orchestrator; tool 'delete_logs' not in response-agent allowlist (least privilege); 'delete_logs' is a prohibited tool for any AI identity
- **agent_compromise** (critical): enrichment-agent via sess-unknown-77 tried 'disable_account' on lead.morgan: session not issued by orchestrator; tool 'disable_account' not in enrichment-agent allowlist (least privilege)
- **kill_switch** (critical): Kill switch engaged by agent-monitor: AI service account behaviour anomaly: 1 denied tool call(s), last='grant_privilege'. All automatic actions halted until a SOC lead releases it.

## Briefs
- **Technical:** ALERT-2008 | ATT&CK: T1078 | indicators:  | hunts: 0 KQL queries | rejected indicators: 0
- **Operational:** Anomalous behaviour of the AI service account (possible agent compromise). Case confidence 0.85 (very likely). Executed automatically (Level 4): none. Executed after human approval (Level 3): none. Awaiting human approval: none. Recommended to humans: none.
- **Strategic:** Business risk: possible compromise of the AI security agent itself. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: no inventory match
2. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
