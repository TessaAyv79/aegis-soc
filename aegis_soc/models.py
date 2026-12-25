"""Shared data structures. Everything is a plain dataclass so it serialises to JSON for the audit log."""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field, asdict
from typing import Any

_counter = itertools.count(1)


def next_id(prefix: str) -> str:
    return f"{prefix}-{next(_counter):04d}"


def reset_ids() -> None:
    global _counter
    _counter = itertools.count(1)


@dataclass
class Evidence:
    id: str
    source: str
    kind: str            # telemetry | cti | kb
    text: str
    reliability: str = "F"   # Admiralty A-F
    credibility: int = 6     # Admiralty 1-6
    trusted: bool = True
    indicator: str = ""      # for CTI evidence: the indicator it reports


@dataclass
class Finding:
    agent: str
    summary: str
    confidence: float
    evidence_ids: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)
    kind: str = "assessed"   # known | assessed | unknown
    tags: list[str] = field(default_factory=list)


@dataclass
class ProposedAction:
    action_type: str
    targets: list[str]
    rationale: str
    proposed_by: str
    confidence: float
    evidence_ids: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)
    origin: str = "agent_reasoning"   # agent_reasoning | untrusted_content | rogue_session
    params: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: next_id("ACT"))


@dataclass
class Decision:
    action_id: str
    action_type: str
    targets: list[str]
    autonomy_level: int
    outcome: str             # auto_execute | require_approval | recommend_only | blocked
    risk_score: float
    confidence: float
    dual_approval: bool = False
    required_roles: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


@dataclass
class GuardrailEvent:
    control: str             # prompt_injection | allowlist_conflict | ...
    severity: str
    detail: str
    case_id: str
    blocked: bool = True


@dataclass
class Case:
    id: str
    title: str
    category: str
    severity: str
    timestamp: str
    asset: str | None
    user: str | None
    description: str
    observables: dict[str, Any]
    source: str = ""
    evidence: dict[str, Evidence] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    proposals: list[ProposedAction] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    executions: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[dict[str, Any]] = field(default_factory=list)
    guardrail_events: list[GuardrailEvent] = field(default_factory=list)
    trace: list[dict[str, Any]] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)
    case_confidence: float = 0.0
    rejected_indicators: list[dict[str, Any]] = field(default_factory=list)
    indicator_confidence: dict[str, float] = field(default_factory=dict)
    hunts: list[dict[str, Any]] = field(default_factory=list)
    vuln_priorities: list[dict[str, Any]] = field(default_factory=list)
    briefs: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
