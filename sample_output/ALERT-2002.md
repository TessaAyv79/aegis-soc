# ALERT-2002 - MFA fatigue followed by sign-in of a privileged Treasury (SWIFT) operator from AiTM infrastructure

**Category:** identity | **Severity:** high | **Asset:** WS-TRS-0007 | **User:** j.chen | **Case confidence:** 0.99 (almost certainly)

## Known (direct evidence)
- [internal-SIEM] 11 MFA denials then 1 approval for j.chen within 14 minutes; sign-in from 198.51.100.23, never seen for this user.
- [internal-SIEM] Session from 198.51.100.23 opened the payments portal; two outgoing wire drafts were created at 22:52 and are awaiting release.

## Assessed (analytic judgement, ICD 203 language)
- [almost certainly, p=0.99] j.chen's account was taken over: MFA fatigue led to an approved push, and the session originates from adversary-in-the-middle infrastructure.

## Unknown (intelligence gaps)
- Whether the wire drafts were created by the attacker or by the legitimate user.
- How the password was obtained (AiTM proxy, reuse, or earlier phishing).
- Whether the stolen session token was replayed against other applications.

## MITRE ATT&CK / ATLAS
- T1621
- T1078
- T1557

## Source evaluation (Admiralty)
| ID | Source | Indicator | Rating |
|---|---|---|---|
| C1 | VendorX-TI | 198.51.100.23 | B2 (Probably true) |
| C2 | FinISAC-share | 198.51.100.23 | B2 (Probably true) |

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| block_ip | 198.51.100.23 | 4 | AI EXECUTES (L4) | 0.98 | 0.33 | policy ceiling for block_ip: Level 4 (containment, tier medium, reversible) |
| revoke_sessions | j.chen | 3 | RECOMMEND + APPROVAL (L3) | 0.99 | 0.32 | dual approval required (maker-checker, two distinct accountable humans) |
| disable_account | j.chen | 3 | RECOMMEND + APPROVAL (L3) | 0.99 | 0.49 | dual approval required (maker-checker, two distinct accountable humans) |
| reset_credentials | j.chen | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.74 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| hold_payment | j.chen | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.95 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| declare_major_incident | case:ALERT-2002 | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.95 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| regulatory_notification | case:ALERT-2002 | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.95 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| create_ticket | case:ALERT-2002 | 4 | AI EXECUTES (L4) | 1.00 | 0.14 | policy ceiling for create_ticket: Level 4 (workflow, tier low, reversible) |

## Hunts (Microsoft Sentinel KQL)
**T1621** - If Multi-Factor Authentication Request Generation occurred elsewhere, then: mfa fatigue: many denials followed by an approval.
```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName has "j.chen"
| summarize Denied=countif(ResultType == 500121), Approved=countif(ResultType == 0), IPs=make_set(IPAddress) by UserPrincipalName, bin(TimeGenerated, 30m)
| where Denied >= 5 and Approved >= 1
```
**T1078** - If Valid Accounts occurred elsewhere, then: sign-ins from never-seen ips for privileged users.
```kql
SigninLogs
| where TimeGenerated > ago(14d) and ResultType == 0
| summarize FirstSeen=min(TimeGenerated) by UserPrincipalName, IPAddress
| where FirstSeen > ago(1d)
```

## Briefs
- **Technical:** ALERT-2002 | ATT&CK: T1621, T1078, T1557 | indicators: 198.51.100.23 (0.98) | hunts: 2 KQL queries | rejected indicators: 0
- **Operational:** MFA fatigue followed by sign-in of a privileged Treasury (SWIFT) operator from AiTM infrastructure. Case confidence 0.99 (almost certainly). Executed automatically (Level 4): block_ip, create_ticket. Executed after human approval (Level 3): disable_account, revoke_sessions. Awaiting human approval: none. Recommended to humans: reset_credentials, hold_payment, declare_major_incident, regulatory_notification.
- **Strategic:** Business risk: possible fraudulent payments from a privileged Treasury account. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: WS-TRS-0007 (workstation, Treasury, criticality 4/5); user j.chen (Treasury (SWIFT operator), PRIVILEGED)
2. **enrichment-agent** - thought: How much do I trust 198.51.100.23? | action: enrich_indicator | observation: sources=['FinISAC-share', 'VendorX-TI'] -> confidence 0.98
3. **attack-agent** - thought: Which techniques explain the evidence? | action: kb.search per telemetry item | observation: ['T1621', 'T1078', 'T1557']
4. **hunt-agent** - thought: Where else could this be happening? | action: build hunts | observation: 2 hunt(s)
5. **response-agent** - thought: What is the proportionate response? | action: propose_action | observation: 8 proposal(s): ['block_ip', 'revoke_sessions', 'disable_account', 'reset_credentials', 'hold_payment', 'declare_major_incident', 'regulatory_notification', 'create_ticket']
6. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
