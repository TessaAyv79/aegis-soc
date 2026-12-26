<img src="https://tessaayv79.github.io/assets/art/aegis-soc.svg" width="100%" alt="Alerts flow through agents. Low-risk actions run, the rest go to a person.">

# AEGIS-SOC

[Project brief (PDF)](https://tessaayv79.github.io/briefs/aegis-soc.pdf) · [Portfolio](https://tessaayv79.github.io)

**A governed multi-agent security operations prototype for a regulated bank.**

AI agents investigate every alert, but they may only execute low-risk, reversible, high-confidence
actions. Everything with high impact goes to accountable humans. Broad autonomous containment is
prohibited by policy.

> *Northbridge Financial*, its people, assets and indicators are fictional.

## Highlights

- **Policy-driven autonomy:** a risk engine assigns each proposed action a level from 0 to 5, with reasons
- **Human control:** maker-checker approvals with role checks, dual approval, rollback and a kill switch
- **Tamper evidence:** hash-chained audit log and a signed manifest over policy and knowledge base
- **Agent security:** prompt-injection screening, least-privilege tool gateway, circuit breaker for bulk actions
- **Operator Console:** local web interface for following one incident from evidence to rollback

## Quick start

Python 3.10 or later. No packages to install.

```bash
git clone https://github.com/TessaAyv79/aegis-soc.git
cd aegis-soc
python -m aegis_soc demo                  # 8 scenarios, 12 red-team tests, 29 checks
python -m unittest discover -s tests      # 17 tests
python -m aegis_console                   # Operator Console
```

The dashboard is written to `aegis_state/reports/dashboard.html`.

## Example scenarios

| Situation | What the system does |
|---|---|
| Credential phishing, 15 recipients | Quarantines the emails and blocks the domain automatically |
| Suspicious sign-in by a privileged SWIFT operator | Blocks the IP; session revocation needs dual approval; the payment hold is human-only |
| Ransomware precursors on a core banking server | Isolation needs both the SOC lead and the business owner |
| Poisoned threat intelligence with prompt injection | Injected actions are forced to level 0 and an analyst is notified |
| AI service account behaves unusually | Calls are denied and the kill switch engages |

## Structure

```
aegis_soc/       agents, orchestrator, risk engine, approvals, SOAR, audit, red team
aegis_console/   Operator Console (standard library only)
tests/           unit and integration tests
docs/            architecture, figures
sample_output/   case reports, dashboard and run log
```

## Limitations

- Agent reasoning is deterministic (rules and retrieval). No live language model is called.
- SOAR connectors are mocks, so no real system is changed.
- The private signing key is not published. The manifest can be verified but not re-signed.

## Author

**Tessa Nejla Ayvazoglu** · Waterloo, ON
[LinkedIn](https://linkedin.com/in/tessa-nejla-ayvazoglu) · [GitHub](https://github.com/TessaAyv79)
