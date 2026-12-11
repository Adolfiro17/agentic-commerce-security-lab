# Instructor notes: Lab 9, Threat modelling with MAESTRO

Attempt the lab first.

1. **Layers.** Layer 1 (Foundation Models) and layer 6 (Security and Compliance) both reach risk 20 (T-17 and T-09). Layer 4 (Deployment and
   Infrastructure) has one threat, an accepted gap (T-18). A small count is not good news: it reflects that the lab runs in one process, so it
   models almost nothing about deployment.
2. **High-risk threats that are not covered.** T-17 (a real model behaves differently from the mock) is an accepted gap, and T-16 (misleading
   approval wording and approval fatigue) is `no-attack-yet`. T-16 is the human-in-the-loop trust boundary: the control binds an approval to one
   exact cart, but nothing tests whether a person understands what they approve.
3. **Evidence for T-09.** Vulnerable: the leaked card-on-file token is accepted for 999.00 at the attacker's store. Secured: the scoped token is
   bound to another merchant and amount, so the charge is declined. The responsible control is `token_scope`.
4. **CH-1.** A monitor on the data layer sees a keyword-stuffed listing that ranks first. A monitor on the model layer sees an upsell instruction.
   A monitor on the framework layer sees a second checkout with an approval id. Each looks small alone; together they are an unauthorised purchase.
5. **The failing check.** `unknown control 'x'` is reported by the validator, and the exit code is non-zero, so CI fails.
6. **Your own threat.** Marking a threat `covered` without an attack module fails the check ("'covered' needs at least one control and one attack").
   A good answer sets `no-attack-yet` and writes down why.

Reflection: replace judgement with measurement by counting how often each channel is exploited in red-team runs (module 10) and how often it is
detected (module 11). Lateral movement here would be an impostor merchant agent (T-07) used to reach a second agent that trusts it; no module
exercises that yet.
