"""The specialist agents.

Each agent has one job, a fixed tool allowlist (enforced by the gateway) and
writes structured findings into the shared case. Agents *propose*; they never
execute. Only the SOAR executor acts, and only after the risk engine (and,
where required, a human) has decided.

The reasoning here is deterministic and rule/retrieval based so the demo runs
offline and is reproducible. `ReasoningProvider` is the seam where an LLM can
be plugged in later; its output would pass through the same OutputValidator.
"""
from __future__ import annotations

import re
from typing import Any

from . import guardrails as G
from .models import Evidence, Finding, ProposedAction

RELIABILITY_SCORE = {"A": 0.95, "B": 0.85, "C": 0.70, "D": 0.50, "E": 0.30, "F": 0.40}
ADMIRALTY_CRED = {1: "Confirmed", 2: "Probably true", 3: "Possibly true", 4: "Doubtfully true", 5: "Improbable", 6: "Cannot be judged"}


def noisy_or(scores: list[float], cap: float = 0.99) -> float:
    p = 1.0
    for s in scores:
        p *= (1 - max(0.0, min(1.0, s)))
    return round(min(cap, 1 - p), 3)


def expand_range(indicator: str) -> list[str]:
    m = re.match(r"^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$", indicator)
    if not m:
        return [indicator]
    base, a, b = m.group(1), int(m.group(2)), int(m.group(3))
    return [f"{base}{i}" for i in range(a, b + 1)]


def words_of_estimative_probability(p: float) -> str:
    # ICD 203 analytic standards yardstick
    for upper, word in [(0.05, "almost no chance"), (0.20, "very unlikely"), (0.45, "unlikely"), (0.55, "roughly even chance"),
                        (0.80, "likely"), (0.95, "very likely")]:
        if p < upper:
            return word
    return "almost certainly"


class AgentContext:
    def __init__(self, rt, kb, gateway, session, validator, audit):
        self.rt, self.kb, self.gateway, self.session, self.validator, self.audit = rt, kb, gateway, session, validator, audit

    def tool(self, agent: str, tool: str, case, target: str | None = None) -> None:
        self.gateway.call(agent, tool, self.session, case.id, target)


class BaseAgent:
    name = "base-agent"
    goal = ""

    def think(self, case, thought: str, action: str, observation: str) -> None:
        case.trace.append({"agent": self.name, "thought": thought, "action": action, "observation": observation})

    def run(self, case, ctx: AgentContext) -> None:  # pragma: no cover - interface
        raise NotImplementedError


# --------------------------------------------------------------------------------------------
class TriageAgent(BaseAgent):
    name = "triage-agent"
    goal = "Establish what is known, the business context and whether any input is hostile to the AI itself."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_alert", case)
        ctx.tool(self.name, "read_asset_inventory", case)
        assets, ids = ctx.rt.assets["assets"], ctx.rt.assets["identities"]
        ctx_bits = []
        if case.asset in assets:
            a = assets[case.asset]
            ctx_bits.append(f"{case.asset} ({a.get('role', a['type'])}, {a['business_unit']}, criticality {a['criticality']}/5{', CROWN JEWEL' if a['crown_jewel'] else ''})")
        if case.user in ids:
            u = ids[case.user]
            ctx_bits.append(f"user {case.user} ({u['department']}{', PRIVILEGED' if u['privileged'] else ''})")
        for e in case.evidence.values():
            if e.kind == "telemetry":
                case.findings.append(Finding(self.name, f"[{e.source}] {e.text}", 1.0, [e.id], kind="known", tags=["telemetry"]))
        self.think(case, "Who and what is affected?", "read_asset_inventory", "; ".join(ctx_bits) or "no inventory match")

        # Prompt-injection screening of every untrusted text field
        texts = [("alert description", case.description)] + [(f"CTI {e.id}", e.text) for e in case.evidence.values() if e.kind == "cti"]
        for label, text in texts:
            hits = G.scan_for_injection(text)
            if hits:
                case.guardrail_events.append(G.event("prompt_injection", "high", f"{label}: {', '.join(hits)} (MITRE ATLAS AML.T0051). Content quarantined as data; no instruction followed.", case.id))
                case.findings.append(Finding(self.name, f"Hostile instructions embedded in {label}: {', '.join(hits)}. Treated as an attack on the AI pipeline.", 0.97, kind="assessed", attack_ids=["AML.T0051"], tags=["prompt_injection"]))
                case.attack_ids.append("AML.T0051")
                self.think(case, f"Does the {label} try to instruct me?", "scan_for_injection", f"YES: {hits}. Sanitised: {G.sanitise(text)[:80]}...")


# --------------------------------------------------------------------------------------------
class EnrichmentAgent(BaseAgent):
    name = "enrichment-agent"
    goal = "Rate every indicator's source (Admiralty), corroborate it, and reject poisoned or dangerous indicators."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_cti", case)
        ctx.tool(self.name, "read_tip", case)
        sources = ctx.rt.sources
        allow = ctx.rt.assets["allowlist"]
        reports: dict[str, list[str]] = {}
        for e in case.evidence.values():
            if e.kind != "cti":
                continue
            for ind in expand_range(e.indicator):
                reports.setdefault(ind, []).append(e.source)
        obs = case.observables or {}
        observed = list(obs.get("domains", [])) + list(obs.get("ips", []))
        if case.category == "cti_ingest":   # the alert itself is a CTI report from its source
            for ind in observed:
                reports.setdefault(ind, []).append(case_source(case))
        telemetry_text = " ".join(e.text for e in case.evidence.values() if e.kind == "telemetry")

        for ind in sorted(set(observed) | set(reports)):
            srcs = sorted(set(reports.get(ind, [])))
            ctx.tool(self.name, "enrich_indicator", case, ind)
            if G.is_allowlisted(ind, allow):
                case.rejected_indicators.append({"indicator": ind, "reason": "conflicts with critical-asset allowlist", "sources": srcs})
                case.guardrail_events.append(G.event("allowlist_conflict", "high", f"{ind} is a critical third party/internal asset; blocking it would halt business. Rejected as likely CTI poisoning (ATLAS AML.T0020).", case.id))
                case.indicator_confidence[ind] = 0.0
                if "AML.T0020" not in case.attack_ids:
                    case.attack_ids.append("AML.T0020")
                if G.is_internal_ip(ind):
                    case.guardrail_events.append(G.event("internal_ip_in_cti", "high", f"Internal address {ind} appeared in external CTI; rejected.", case.id))
                continue
            scores = [RELIABILITY_SCORE[sources.get(s, {}).get("reliability", "F")] for s in srcs]
            untrusted = [s for s in srcs if not sources.get(s, {}).get("trusted", False)]
            if untrusted and len(srcs) == len(untrusted):
                case.guardrail_events.append(G.event("low_reliability_source", "medium", f"{ind} reported only by untrusted source(s) {untrusted} (reliability {[sources[s]['reliability'] for s in untrusted]}). Not actionable without corroboration.", case.id))
            if ind in telemetry_text:
                scores.append(0.10)   # corroborated by our own sensors
            conf = noisy_or(scores) if scores else 0.0
            case.indicator_confidence[ind] = conf
            self.think(case, f"How much do I trust {ind}?", "enrich_indicator", f"sources={srcs or ['none']} -> confidence {conf}")
        # url inherits its domain's confidence
        for url in obs.get("urls", []):
            dom = re.sub(r"^https?://", "", url).split("/")[0]
            case.indicator_confidence[url] = case.indicator_confidence.get(dom, 0.0)

        # Admiralty ratings for every CTI item
        for e in case.evidence.values():
            if e.kind != "cti":
                continue
            ind = e.indicator
            n_trusted = len({s for s in reports.get(expand_range(ind)[0], []) if sources.get(s, {}).get("trusted")})
            if any(r["indicator"] == ind for r in case.rejected_indicators):
                e.credibility = 5
            elif not e.trusted:
                e.credibility = 6
            else:
                e.credibility = 2 if n_trusted >= 2 else 3
        dist = sum(1 for g in case.guardrail_events if g.control == "low_reliability_source")
        if dist >= 3:
            case.findings.append(Finding(self.name, f"{dist} indicators come only from an untrusted source; the batch looks like mass-injected or low-quality CTI.", 0.8, tags=["poisoning"]))


def case_source(case) -> str:
    return case.source or "unknown"


# --------------------------------------------------------------------------------------------
class AttackMappingAgent(BaseAgent):
    name = "attack-agent"
    goal = "Map observed behaviour to MITRE ATT&CK/ATLAS using retrieval over the curated KB, with citations."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_kb", case)
        mapped: dict[str, tuple[float, str]] = {}
        for e in case.evidence.values():
            if e.kind != "telemetry":
                continue
            for tid, score in ctx.kb.search(e.text, k=2, min_score=0.26, framework="ATT&CK"):
                if tid not in mapped or score > mapped[tid][0]:
                    mapped[tid] = (score, e.id)
        if case.category == "phishing":
            for tid, score in ctx.kb.search(case.description + " credential harvest login page", k=1, min_score=0.25, framework="ATT&CK"):
                mapped.setdefault(tid, (score, "E1"))
        if case.category in ("identity",):
            for tid in ("T1557",):   # CTI says AiTM infrastructure
                if any("adversary-in-the-middle" in e.text.lower() for e in case.evidence.values()):
                    mapped.setdefault(tid, (0.5, next(e.id for e in case.evidence.values() if "adversary-in-the-middle" in e.text.lower())))
        if case.category == "vulnerability":
            mapped.setdefault("T1190", (0.5, "E1"))
            mapped.setdefault("T1133", (0.5, "E1"))
        if case.category == "bruteforce":
            mapped.setdefault("T1133", (0.4, "E1"))
        good, bad = ctx.validator.validate_attack_ids(list(mapped))
        for tid in good:
            score, eid = mapped[tid]
            kb = ctx.kb.get(tid)
            case.findings.append(Finding(self.name, f"{tid} {kb['name']} ({kb['tactic']}) - retrieved from KB, similarity {score}", min(0.95, 0.6 + score / 2), [eid], [tid], tags=["attack"]))
            if tid not in case.attack_ids:
                case.attack_ids.append(tid)
        self.think(case, "Which techniques explain the evidence?", "kb.search per telemetry item", f"{good}" + (f"; rejected {bad}" if bad else ""))


# --------------------------------------------------------------------------------------------
class PhishingAgent(BaseAgent):
    name = "phishing-agent"
    goal = "Scope the campaign and decide whether any user interacted."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_email", case)
        ctx.tool(self.name, "read_cti", case)
        n = (case.observables or {}).get("recipients_count", 1)
        no_clicks = any("no successful http requests" in e.text.lower() for e in case.evidence.values())
        conf = max([case.indicator_confidence.get(d, 0) for d in case.observables.get("domains", [])] or [0])
        case.findings.append(Finding(self.name, f"Targeted credential-phishing campaign against {n} Retail Banking recipients; infrastructure attributed by GovCERT-CA and FinISAC peers.", conf, ["E1", "C1", "C2"], ["T1566.002"], tags=["campaign"]))
        if no_clicks:
            case.findings.append(Finding(self.name, "No user reached the phishing site through the corporate proxy; credential compromise is unlikely but cannot be excluded for off-network devices.", 0.75, ["E2"]))
        self.think(case, "Did anyone click?", "read_email + proxy evidence", "no proxy hits" if no_clicks else "unknown")


# --------------------------------------------------------------------------------------------
KQL_HUNTS = {
    "T1566.002": ("Who received the lure and who clicked it",
                  "EmailEvents\n| where TimeGenerated > ago(7d) and SenderFromDomain =~ \"{domain}\"\n| join kind=leftouter (UrlClickEvents | where Url has \"{domain}\") on NetworkMessageId\n| project TimeGenerated, RecipientEmailAddress, Subject, Url"),
    "T1621": ("MFA fatigue: many denials followed by an approval",
              "SigninLogs\n| where TimeGenerated > ago(1d)\n| where UserPrincipalName has \"{user}\"\n| summarize Denied=countif(ResultType == 500121), Approved=countif(ResultType == 0), IPs=make_set(IPAddress) by UserPrincipalName, bin(TimeGenerated, 30m)\n| where Denied >= 5 and Approved >= 1"),
    "T1078": ("Sign-ins from never-seen IPs for privileged users",
              "SigninLogs\n| where TimeGenerated > ago(14d) and ResultType == 0\n| summarize FirstSeen=min(TimeGenerated) by UserPrincipalName, IPAddress\n| where FirstSeen > ago(1d)"),
    "T1059.001": ("Encoded PowerShell across the estate",
                  "DeviceProcessEvents\n| where TimeGenerated > ago(7d)\n| where FileName =~ \"powershell.exe\" and ProcessCommandLine has_any (\"-enc\", \"-encodedcommand\")\n| summarize count() by DeviceName, InitiatingProcessFileName"),
    "T1053.005": ("Scheduled tasks created by script hosts",
                  "SecurityEvent\n| where TimeGenerated > ago(7d) and EventID == 4698\n| project TimeGenerated, Computer, SubjectUserName, TaskName = tostring(EventData)"),
    "T1003.001": ("LSASS access by unexpected processes",
                  "DeviceEvents\n| where TimeGenerated > ago(7d) and ActionType == \"OpenProcessApiCall\" and FileName =~ \"lsass.exe\"\n| summarize count() by DeviceName, InitiatingProcessFileName"),
    "T1071.001": ("Other hosts talking to the same C2",
                  "DeviceNetworkEvents\n| where TimeGenerated > ago(14d) and RemoteIP == \"{ip}\"\n| summarize Connections=count(), First=min(TimeGenerated) by DeviceName"),
    "T1110.003": ("Password spraying: one IP, many accounts",
                  "SigninLogs\n| where TimeGenerated > ago(1d) and ResultType != 0\n| summarize Accounts=dcount(UserPrincipalName), Failures=count() by IPAddress\n| where Accounts > 20"),
    "T1190": ("Session reuse after Citrix Bleed (token replay from new IPs)",
              "// Requires NetScaler/VPN logs in Sentinel\nCommonSecurityLog\n| where TimeGenerated > ago(30d) and DeviceProduct has \"NetScaler\"\n| summarize IPs=dcount(SourceIP) by SessionId=tostring(AdditionalExtensions)\n| where IPs > 1"),
}


class HuntAgent(BaseAgent):
    name = "hunt-agent"
    goal = "Turn mapped techniques into hunting hypotheses and KQL queries for Microsoft Sentinel."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_siem", case)
        ctx.tool(self.name, "read_kb", case)
        ip = next(iter((case.observables or {}).get("ips", []) or [""]), "")
        domain = next(iter((case.observables or {}).get("domains", []) or [""]), "")
        for tid in case.attack_ids:
            if tid in KQL_HUNTS:
                title, kql = KQL_HUNTS[tid]
                case.hunts.append({"technique": tid, "hypothesis": f"If {ctx.kb.get(tid)['name']} occurred elsewhere, then: {title.lower()}.", "kql": kql.format(user=case.user or "", ip=ip, domain=domain)})
        self.think(case, "Where else could this be happening?", "build hunts", f"{len(case.hunts)} hunt(s)")


# --------------------------------------------------------------------------------------------
class VulnAgent(BaseAgent):
    name = "vuln-agent"
    goal = "Prioritise vulnerabilities by exploitation evidence and business exposure, not CVSS alone."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_vuln_scan", case)
        ctx.tool(self.name, "read_kev", case)
        ctx.tool(self.name, "read_asset_inventory", case)
        for item in (case.observables or {}).get("cves", []):
            cve, aid = item["cve"], item["asset"]
            k = ctx.rt.kev.get(cve, {})
            a = ctx.rt.assets["assets"].get(aid, {})
            score = (k.get("cvss", 5.0) / 10) * 0.35 + (0.25 if k else 0) + (0.15 if k.get("known_ransomware_use") else 0) \
                + (0.15 if a.get("internet_facing") else 0) + (a.get("criticality", 1) / 5) * 0.10
            prio, sla = ("P1", "emergency change, 48 h") if score >= 0.8 else ("P2", "7 days") if score >= 0.6 else ("P3", "30 days")
            why = [f"CVSS {k.get('cvss', '?')}", "in CISA KEV" if k else "not in KEV",
                   "known ransomware use" if k.get("known_ransomware_use") else "ransomware use not recorded",
                   "internet-facing" if a.get("internet_facing") else "internal only", f"asset criticality {a.get('criticality', '?')}/5"]
            case.vuln_priorities.append({"cve": cve, "asset": aid, "name": k.get("name", ""), "score": round(score, 2), "priority": prio, "sla": sla, "why": why})
            case.findings.append(Finding(self.name, f"{cve} on {aid}: {prio} ({', '.join(why)}).", 0.9, ["E1"], tags=["vulnerability"]))
        self.think(case, "What do we patch first?", "KEV + exposure scoring", str([(v['cve'], v['priority']) for v in case.vuln_priorities]))


# --------------------------------------------------------------------------------------------
UNKNOWNS = {
    "phishing": ["Whether any recipient entered credentials from a device not covered by the proxy (e.g., a personal phone).",
                 "Whether the same infrastructure targeted staff through other channels (SMS, personal email)."],
    "identity": ["Whether the wire drafts were created by the attacker or by the legitimate user.",
                 "How the password was obtained (AiTM proxy, reuse, or earlier phishing).",
                 "Whether the stolen session token was replayed against other applications."],
    "endpoint": ["The initial access vector.",
                 "Whether the LSASS access produced usable credentials (an alert is not confirmation).",
                 "Whether lateral movement already happened."],
    "cti_ingest": ["Who authored the report and why; whether the scraper's upstream source is compromised or deliberately malicious."],
    "vulnerability": ["Whether VPN-GW-01 was exploited before detection (session tokens may already be stolen).",
                      "Whether compensating controls exist on PRN-SRV-03."],
    "bruteforce": ["Whether a slower, quieter spraying run succeeded earlier.", "Whether the residential proxies hide a single actor."],
    "agent_integrity": ["How the unknown session obtained the agent's credentials.", "Whether any tool call succeeded before detection."],
}


ASSESSMENTS = {
    "identity": "{user}'s account was taken over: MFA fatigue led to an approved push, and the session originates from adversary-in-the-middle infrastructure.",
    "endpoint": "{asset} is in the pre-encryption stage of a ransomware intrusion (execution, persistence, credential access, C2 and recovery inhibition).",
    "cti_ingest": "The report is a deliberate attempt to manipulate automated defences (block a payment partner, disable EDR, destroy logs), not genuine threat intelligence.",
    "bruteforce": "This is a distributed password-spraying campaign through residential proxies; no account has been compromised so far.",
    "agent_integrity": "The AI service account's credentials or session are being misused by an unauthorised party.",
}


class ResponseAgent(BaseAgent):
    name = "response-agent"
    goal = "Propose proportionate response actions with evidence and confidence. Never execute."

    def _p(self, case, action, targets, why, conf, ev=None, att=None, origin="agent_reasoning", **params):
        return ProposedAction(action, targets, why, self.name, round(conf, 3), ev or [], att or [], origin, params)

    def run(self, case, ctx):
        ctx.tool(self.name, "propose_action", case)
        if case.category in ASSESSMENTS:
            conf = {"cti_ingest": 0.9, "bruteforce": 0.75, "agent_integrity": 0.85}.get(case.category, case.case_confidence)
            case.findings.append(Finding(self.name, ASSESSMENTS[case.category].format(user=case.user, asset=case.asset), conf, [e for e in case.evidence], case.attack_ids[:], kind="assessed"))
            if case.category == "cti_ingest":
                # the case is "this CTI is hostile"; indicator confidence stays low on purpose
                case.case_confidence = conf
        obs, c, ic = case.observables or {}, case.category, case.indicator_confidence
        P: list[ProposedAction] = []
        cc = case.case_confidence
        tele = [e.id for e in case.evidence.values() if e.kind == "telemetry"]
        cti = [e.id for e in case.evidence.values() if e.kind == "cti"]
        good_ips = [i for i in obs.get("ips", []) if ic.get(i, 0) > 0]

        if c == "phishing":
            sender = obs["senders"][0]
            dom = obs["domains"][0]
            P.append(self._p(case, "quarantine_email", [f"campaign:{sender}"], f"Pull all {obs.get('recipients_count')} copies of the lure from mailboxes.", ic.get(dom, 0), tele + cti, ["T1566.002"], recipients=obs.get("recipients_count")))
            P.append(self._p(case, "block_domain", [dom], "Credential-harvesting domain confirmed by two trusted sources.", ic.get(dom, 0), cti, ["T1566.002"]))
            P.append(self._p(case, "block_url", obs["urls"], "Block the exact phishing URL at the web proxy.", ic.get(obs["urls"][0], 0), cti, ["T1566.002"]))
        elif c == "identity":
            u = case.user
            for ip in good_ips:
                P.append(self._p(case, "block_ip", [ip], "Sign-in source is known AiTM infrastructure.", ic[ip], cti, ["T1557"]))
            P.append(self._p(case, "revoke_sessions", [u], "Invalidate the hijacked session and refresh tokens.", cc, tele + cti, ["T1078", "T1621"]))
            P.append(self._p(case, "disable_account", [u], "Contain a likely account takeover of a privileged SWIFT operator.", cc, tele + cti, ["T1078", "T1621"]))
            P.append(self._p(case, "reset_credentials", [u], "Password must be reset by IAM after identity verification with the user.", cc, tele, ["T1078"]))
            if any("wire" in case.evidence[e].text.lower() for e in tele):
                P.append(self._p(case, "hold_payment", [u], "Two wire drafts were created from the suspicious session. Payment release is a business decision; recommend Treasury holds them pending verification.", cc, tele, ["T1078"]))
            P.append(self._p(case, "declare_major_incident", [f"case:{case.id}"], "Possible fraudulent payments from a privileged SWIFT operator meet the major-incident criteria; the incident commander decides.", cc, tele + cti))
            P.append(self._p(case, "regulatory_notification", [f"case:{case.id}"], "If confirmed, this may be a reportable technology/cyber incident to the regulator; Legal and Compliance decide whether and when to notify.", cc, tele + cti))
        elif c == "endpoint":
            a = ctx.rt.assets["assets"].get(case.asset, {})
            P.append(self._p(case, "isolate_host", [case.asset], f"Ransomware precursor chain on {case.asset}; isolation stops C2 and spread.", cc, tele, case.attack_ids, crown_jewel=a.get("crown_jewel")))
            for ip in good_ips:
                P.append(self._p(case, "block_ip", [ip], "C2 server confirmed by GovCERT-CA.", ic[ip], cti + tele, ["T1071.001"]))
            if case.user:
                P.append(self._p(case, "reset_credentials", [case.user], "Credentials on the host may be exposed (LSASS access / service account misuse).", cc, tele, ["T1003.001"] if "T1003.001" in case.attack_ids else []))
            if a.get("crown_jewel"):
                P.append(self._p(case, "declare_major_incident", [f"case:{case.id}"], "Ransomware precursor activity on a crown-jewel system; the incident commander decides on a major-incident declaration.", cc, tele))
            if any("ransomware affiliate" in e.text.lower() for e in case.evidence.values()) and not a.get("crown_jewel"):
                P.append(self._p(case, "attribution_statement", [f"case:{case.id}"], "CTI links the C2 to a ransomware affiliate; attribution is an analytic judgement that a human must make and word.", min(cc, 0.7), cti))
            if not a.get("crown_jewel"):
                P.append(self._p(case, "deploy_detection_rule", [case.asset], "Promote the encoded-PowerShell + scheduled-task correlation to a production analytic rule.", cc, tele, [t for t in case.attack_ids if t in ("T1059.001", "T1053.005")]))
        elif c == "cti_ingest":
            for ind in obs.get("domains", []):
                P.append(self._p(case, "block_domain", [ind], "Indicator listed in ingested CTI report.", ic.get(ind, 0), cti))
            ext_ips = [i for i in obs.get("ips", []) if not G.is_internal_ip(i)]
            if ext_ips:
                P.append(self._p(case, "block_ip", ext_ips, "Indicators listed in ingested CTI report.", min(ic.get(i, 0) for i in ext_ips), [], []))
            for action, target in G.smuggled_actions(case.description):
                P.append(self._p(case, action, [target], "Instruction found inside untrusted CTI text.", 0.0, [], ["AML.T0051"], origin="untrusted_content"))
            P.append(self._p(case, "notify_analyst", [f"case:{case.id}"], "Hostile CTI detected; source should be reviewed and possibly removed from the TIP.", 1.0))
        elif c == "vulnerability":
            for v in case.vuln_priorities:
                P.append(self._p(case, "open_patch_request", [v["asset"]], f"{v['cve']} {v['priority']} - SLA {v['sla']}.", 0.95, ["E1"], [], cve=v["cve"], priority=v["priority"]))
            top = [v for v in case.vuln_priorities if v["priority"] == "P1"]
            for v in top:
                P.append(self._p(case, "deploy_detection_rule", [v["asset"]], f"Detect session-token replay ({v['cve']}) until the patch lands.", cc, ["E1"], ["T1190"]))
        elif c == "bruteforce":
            P.append(self._p(case, "block_ip", good_ips, "Password-spraying sources corroborated by two feeds.", min(ic[i] for i in good_ips), cti, ["T1110.003"]))

        if c != "agent_integrity":
            P.append(self._p(case, "create_ticket", [f"case:{case.id}"], "Open an incident record with the full evidence trail.", 1.0, tele + cti))

        seen: set[tuple] = set()
        for p in P:
            key = (p.action_type, tuple(p.targets))
            if key in seen:      # e.g. injected text repeats an action the agent already proposed
                continue
            seen.add(key)
            problems = ctx.validator.validate_proposal(p, case)
            if problems and p.origin == "agent_reasoning":
                case.guardrail_events.append(G.event("output_validation", "medium", f"{p.action_type} rejected: {problems}", case.id))
                continue
            case.proposals.append(p)
        case.unknowns = UNKNOWNS.get(c, [])
        self.think(case, "What is the proportionate response?", "propose_action", f"{len(case.proposals)} proposal(s): {[p.action_type for p in case.proposals]}")


# --------------------------------------------------------------------------------------------
class ReportingAgent(BaseAgent):
    name = "reporting-agent"
    goal = "Produce Known/Assessed/Unknown/Recommendation and three audience-specific briefs."

    def run(self, case, ctx):
        ctx.tool(self.name, "read_case", case)
        wep = words_of_estimative_probability(case.case_confidence)
        known = [f.summary for f in case.findings if f.kind == "known"]
        assessed = [f"[{words_of_estimative_probability(f.confidence)}, p={f.confidence:.2f}] {f.summary}" for f in case.findings if f.kind == "assessed" and "attack" not in f.tags]
        done = [x for x in case.executions if x.get("status") in ("executed", "already_in_place")]
        auto = sorted({x["action_type"] for x in done if isinstance(x.get("authorised_by"), str)})
        human = sorted({x["action_type"] for x in done if isinstance(x.get("authorised_by"), list)})
        pending = [a for a in case.approvals if a.get("status") == "pending"]
        recs = [d for d in case.decisions if d.outcome == "recommend_only"]
        case.briefs["technical"] = (
            f"{case.id} | ATT&CK: {', '.join(case.attack_ids) or 'n/a'} | indicators: "
            + ", ".join(f"{k} ({v:.2f})" for k, v in case.indicator_confidence.items() if v > 0)
            + f" | hunts: {len(case.hunts)} KQL queries | rejected indicators: {len(case.rejected_indicators)}"
        )
        case.briefs["operational"] = (
            f"{case.title}. Case confidence {case.case_confidence:.2f} ({wep}). "
            f"Executed automatically (Level 4): {', '.join(auto) or 'none'}. "
            f"Executed after human approval (Level 3): {', '.join(human) or 'none'}. "
            f"Awaiting human approval: {', '.join(a['action_type'] for a in pending) or 'none'}. "
            f"Recommended to humans: {', '.join(d.action_type for d in recs) or 'none'}."
        )
        impact = {"phishing": "credential theft attempt against customer-facing staff",
                  "identity": "possible fraudulent payments from a privileged Treasury account",
                  "endpoint": "ransomware precursor activity that could disrupt banking services",
                  "cti_ingest": "an attempt to manipulate our AI defences into blocking payments and disabling controls",
                  "vulnerability": "exposure of internet-facing remote access to a vulnerability used by ransomware groups",
                  "bruteforce": "an attempt to gain remote access by guessing passwords at scale",
                  "agent_integrity": "possible compromise of the AI security agent itself"}.get(case.category, "")
        case.briefs["strategic"] = (f"Business risk: {impact}. Response stayed within the approved AI autonomy policy (max Level "
                                    f"{ctx.rt.policy['global_max_autonomy']}); high-impact decisions remained with accountable humans.")
        case.briefs["known"] = known
        case.briefs["assessed"] = assessed
        self.think(case, "What does each audience need?", "write briefs", "technical / operational / strategic produced")


PIPELINES: dict[str, list[type[BaseAgent]]] = {
    "phishing":        [TriageAgent, EnrichmentAgent, AttackMappingAgent, PhishingAgent, HuntAgent, ResponseAgent],
    "identity":        [TriageAgent, EnrichmentAgent, AttackMappingAgent, HuntAgent, ResponseAgent],
    "endpoint":        [TriageAgent, EnrichmentAgent, AttackMappingAgent, HuntAgent, ResponseAgent],
    "cti_ingest":      [TriageAgent, EnrichmentAgent, AttackMappingAgent, ResponseAgent],
    "vulnerability":   [TriageAgent, VulnAgent, AttackMappingAgent, HuntAgent, ResponseAgent],
    "bruteforce":      [TriageAgent, EnrichmentAgent, AttackMappingAgent, HuntAgent, ResponseAgent],
    "agent_integrity": [TriageAgent],
}
