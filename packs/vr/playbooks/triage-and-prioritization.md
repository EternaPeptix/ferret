---
name: triage-and-prioritization
description: Separate severity from urgency (P0–P3), test deployment controls, cap threat-intel weight, and escalate bridge primitives before suppressing P3s.
tags: [vr, triage, prioritization, escalation, controls]
---

## Assessing a validated primitive

A primitive a scout has run and you have reproduced is real; this guide decides *how much it matters* and what reaches the report.

1. **Read impact off the observed primitive.** State what the primitive actually lets someone do and the preconditions it needs, each tied to execution evidence. Do not inflate ("could lead to RCE" without a run that reaches it) or deflate. Make the chain carry the weight: authorized input → reaches sink → yields impact, each a claim backed by `execution` evidence.

2. **Deployment controls lower priority only against the class they block.**
   - A control counts only when you verified it is actually in force (IaC, config, running service — never assumed) and only against the vulnerability class it addresses: a blocking SQLi WAF rule is irrelevant to deserialization; network isolation limits who can attempt an exploit but does nothing once reached.
   - Record each control as a `claim` with evidence that it is in force, stating whether it limits *who can attempt* or *what is achieved*.
   - An untested control is partial at best and never lowers a finding to zero. When a control is in the workspace or lab, test the primitive *through* the control with a scout.

3. **Threat intelligence is context, and its weight is capped.**
   - `cve_lookup` (CVSS, EPSS, CISA KEV), `advisory_lookup` (OSV), and `dep_scan` (CycloneDX SBOM / VDR) provide world context and raise urgency, but never prove *this* target is affected.
   - Every candidate from threat intel still requires `execution` evidence that this build ships the vulnerable version and the path is reachable.

4. **Separate severity from urgency (P0–P3).**
   - **P0 — act now:** high impact, public/unauthenticated entry point, and no tested control effective against this primitive.
   - **P1 — this cycle:** high impact behind only partial/untested controls, or any reachable impact with active threat intel (KEV / high EPSS / public PoC).
   - **P2 — investigate:** real but partial impact, limited exposure, or behind an untested control.
   - **P3 — backlog or accept:** low impact, strong class-matched tested controls, or unreachable from an authorized boundary.

## Escalation before suppression

Infos and dead ends are a beginning, not an end. Before shelving a low-impact primitive as P3 or closing a blocked probe as `ruled_out`, check whether it is a **bridge primitive** across a stronger boundary. Open a linked escalation `claim` (`branches_from` / `challenges`), record `remaining_gap` on any `dead_end` `note`, and dispatch a focused scout:

- **External URL or media fetch ("low" IP leak)** → check downstream parser/codec versions (image, PDF, archive, renderer) for memory corruption, SSRF, or RCE (`client-parser-escalation`).
- **Self-XSS or client-only sink** → check auth-flow and state chaining (login-CSRF, cookie tossing, OAuth state/redirect, shared-state/gadget pivot) to reach another principal.
- **WAF- or filter-blocked injection** → check validator-vs-backend parser differentials (content-type, encoding, JSON/Unicode/HPP) rather than stopping on the first `403`.
- **Minor info leak or verbose error** → check whether leaked IDs, tokens, paths, or internal versions unlock a stronger boundary break.

## Anti-slop gate

Escalation discipline never lowers the reporting bar. If escalation fails or defenses hold under testing, suppress the unescalated P3 in a `note` and never record unescalated self-only/info items or speculative chains as `fn-*` findings. Ten validated, prioritized findings are worth more than two hundred maybes.
