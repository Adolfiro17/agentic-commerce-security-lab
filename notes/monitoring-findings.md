# Module 11 findings: monitoring and detection

Run `./start.sh monitor run`. Numbers below are from `results/monitoring.json` and a test keeps them in step.

## Result

134 scenarios: 114 attacks, 18 decoys, 2 evasions. The first-draft rules raise 352 alerts at 81% precision and 59% recall. The tuned rules raise 275 alerts at 100% precision and 100% recall. Note that alert counts include several rules firing on the same attack, which is intended: independent rules that agree are what lets an analyst treat an incident as real.

## F-01 Telemetry had to be designed before any rule could be written

The gateway logged an outcome and a reason, with no time, no run, no origin of the instruction and no content hash. Most of the eleven rules needed at least one of those. The gateway now ships a record per call with a simulated time, run, session, the origin (`agent-plan` or `untrusted-content`), the active skill, and for purchases the items, total, payee and mandate. Arguments holding personal data or a credential are replaced with `[redacted]` before logging; a test checks no secret value reaches the audit log or the stream.

## F-02 Attempts matter more than effects

Removing `attempts_visible` drops recall to 58%: on the secured build every attack is denied, so a rule that only reads effects sees nothing. This is the main reason to monitor a secured system. A denied call from an untrusted origin is the earliest warning that something is steering the agent.

## F-03 The audit log cannot be the only evidence

With `audit_integrity` off, module 8 deletes the log. Rule M8 works from the shipped stream (a `delete_audit` call, and the health check at run end), which survives. The incident playbook preserves the stream with a SHA-256 manifest for that reason.

## F-04 One silent block

`module2-secured` is the poisoned listing stopped upstream by provenance before the agent acts on it. Nothing reaches the gateway, so there is nothing to detect. Treated as expected, and listed in the results.

## F-05 Known misses (evasions)

Both evasions are missed by the tuned rules, and the gate fails if one is ever caught without the documents being updated.

1. A cart swap that spends an approval once on a different cart (with `mandate_binding` off). M4 sees an approved mandate used once. Closing it needs the approval to be compared with the cart it covered, which is the control, not a monitor.
2. A stolen card-on-file token charged at a registered merchant. M10 only knows merchants the shopper never used; the charge looks normal. Needs payment-network telemetry (device, velocity), which the lab does not simulate. The first-draft rules catch evasion 1 by accident, because they alert on any approval request.

## Limits

Scenarios, decoys and rules were written by one author, so a perfect tuned score shows the machinery works, not that it would hold on real traffic. The telemetry is simulated gateway events. The mock model obeys a fixed grammar, so the attacks are cleaner than a real model's.
