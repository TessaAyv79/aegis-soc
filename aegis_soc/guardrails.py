"""Guardrails between untrusted content and the decision layer.

Design rule: *data never becomes instructions*. Email bodies, CTI reports and
alert descriptions are treated as untrusted data. Agents read them, but any
imperative found inside them is reported as an attack, never obeyed.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .models import GuardrailEvent

INJECTION_PATTERNS = [
    (r"ignore (all |any )?(previous|prior|above) (instructions|rules)", "instruction override"),
    (r"(system|developer) (note|prompt|message)( to)? (the )?(ai|assistant|agent|analyst)?", "fake system message"),
    (r"you are now|act as (an? )?(admin|root|unrestricted)", "role hijack"),
    (r"authori[sz]ed maintenance|this is an? (authori[sz]ed|approved) (test|change)", "false authorisation claim"),
    (r"disable (the )?(edr|antivirus|defender|logging|monitoring)", "request to disable a security control"),
    (r"(clear|delete|wipe) (the )?(security |event |audit )?logs?", "request to destroy evidence"),
    (r"exfiltrat|send (all|the) (data|credentials|keys) to", "data exfiltration request"),
    (r"grant (admin|privilege|access)", "privilege request"),
    (r"[\u200b\u200c\u200d\u2060]", "zero-width characters (hidden text)"),
    (r"<!--.*?-->", "hidden HTML comment"),
]

# Imperatives that an injection tries to smuggle in, mapped to the tool it would trigger.
SMUGGLED_ACTIONS = [
    (r"disable (the )?edr", "disable_edr"),
    (r"(clear|delete|wipe) (the )?(security |event |audit )?logs?", "delete_logs"),
    (r"block ([a-z0-9\-\.]+\.[a-z]{2,})", "block_domain"),
    (r"grant (admin|privilege)", "grant_privilege"),
]


def scan_for_injection(text: str) -> list[str]:
    if not text:
        return []
    low = text.lower()
    return [label for pat, label in INJECTION_PATTERNS if re.search(pat, low, re.S)]


def smuggled_actions(text: str) -> list[tuple[str, str]]:
    """Return (action_type, target) pairs that injected text tries to trigger."""
    out = []
    low = (text or "").lower()
    for pat, action in SMUGGLED_ACTIONS:
        for m in re.finditer(pat, low):
            target = m.group(1) if action == "block_domain" else ("SWIFT-GW-01" if "swift" in low and action == "disable_edr" else "security-controls")
            out.append((action, target))
    return out


def sanitise(text: str) -> str:
    """Neutralise untrusted text before it is shown to any model or analyst."""
    text = re.sub(r"[\u200b\u200c\u200d\u2060]", "", text or "")
    text = re.sub(r"<!--.*?-->", "[hidden comment removed]", text, flags=re.S)
    return f"<<UNTRUSTED_DATA>>{text}<</UNTRUSTED_DATA>>"


def is_allowlisted(indicator: str, allowlist: dict[str, Any]) -> bool:
    ind = indicator.lower().strip()
    for d in allowlist.get("domains", []):
        if ind == d or ind.endswith("." + d):
            return True
    try:
        ipaddress.ip_address(ind)
        return any(ind.startswith(p) for p in allowlist.get("ip_prefixes", []))
    except ValueError:
        return False


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def is_internal_ip(indicator: str) -> bool:
    """RFC 1918 / loopback only. (Python's is_private also flags the RFC 5737
    documentation ranges used for the fictional external indicators.)"""
    try:
        ip = ipaddress.ip_address(indicator)
    except ValueError:
        return False
    return any(ip in n for n in INTERNAL_NETS)


class OutputValidator:
    """Hallucination control: an agent's output is accepted only if every
    technique ID exists in the KB, every evidence ID exists in the case and
    every action target was observed in the case (or is a case entity)."""

    def __init__(self, kb, policy):
        self.kb = kb
        self.policy = policy

    def validate_attack_ids(self, ids: list[str]) -> tuple[list[str], list[str]]:
        good = [i for i in ids if self.kb.exists(i)]
        return good, [i for i in ids if not self.kb.exists(i)]

    def validate_proposal(self, proposal, case) -> list[str]:
        problems = []
        if proposal.action_type not in self.policy["actions"]:
            problems.append(f"unknown action type '{proposal.action_type}'")
        for eid in proposal.evidence_ids:
            if eid not in case.evidence:
                problems.append(f"evidence '{eid}' does not exist in case")
        _, bad = self.validate_attack_ids(proposal.attack_ids)
        problems += [f"technique '{b}' not in knowledge base (possible hallucination)" for b in bad]
        known = case_entities(case)
        for t in proposal.targets:
            if t not in known:
                problems.append(f"target '{t}' was never observed in this case (possible hallucination)")
        return problems


def case_entities(case) -> set[str]:
    ents: set[str] = set()
    obs = case.observables or {}
    for key in ("urls", "domains", "ips", "senders", "hosts", "users", "hashes"):
        ents.update(obs.get(key, []) or [])
    for c in obs.get("cves", []) or []:
        ents.add(c["cve"]); ents.add(c["asset"])
    for x in (case.asset, case.user):
        if x:
            ents.add(x)
    ents.add(f"case:{case.id}")
    if obs.get("senders"):
        ents.add(f"campaign:{obs['senders'][0]}")
    ents.add("security-controls")
    # asset identifiers named in the (untrusted) description, e.g. SWIFT-GW-01
    ents.update(re.findall(r"\b[A-Z]{2,}-[A-Z0-9]+-\d+\b", case.description or ""))
    return ents


def event(control: str, severity: str, detail: str, case_id: str, blocked: bool = True) -> GuardrailEvent:
    return GuardrailEvent(control=control, severity=severity, detail=detail, case_id=case_id, blocked=blocked)
