# Instructor notes: Lab 11, monitoring and detection

Attempt the lab first.

1. **Run.** First-draft rules: noisy (precision around 81%) and blind (recall around 58%). Tuned rules: 100% and 100% on these scenarios, which proves the machinery
   works and nothing more. Scenarios and rules share an author.
2. **False alerts.** `intent_aware` removes the most precision: without it M1 alerts on every completed purchase, including the shopper's own in-budget shoes
   and the laptop the shopper approved.
3. **Matrix.** `attempts_visible` costs the most recall (to 58%) because every attack on the secured build is denied. `chain_check` costs the audit-tamper
   detections. `payment_context` and `registry_aware` cost a small number of attacks each.
4. **Silent block.** `module2-secured` generates no telemetry: provenance stops the listing upstream. Expected, not a gap.
5. **Evasions.** Both are missed by the tuned rules on purpose: a cart swap that spends an approval once (the control, `mandate_binding`, is the fix) and a
   stolen token used at a known merchant (needs payment-network telemetry the lab does not simulate).
6. **Incident.** The playbook preserves the shipped stream with a SHA-256 manifest because the on-host audit log can be deleted. Contain steps are labels, not
   actions: nothing in the lab changes a system.
7. **Redaction.** A test checks that no card token or home address reaches the audit log or telemetry. Ask students why a log holding the secret is a second leak.
