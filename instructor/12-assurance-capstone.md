# Instructor notes: Lab 12, assurance capstone

Attempt the lab first.

1. **Result.** 13 of 20 threats assured, 4 with a control and no attack yet (T-13, T-15, T-16, T-19), 3 accepted gaps (T-14, T-17, T-18). Risk assured is 67% of the total score.
2. **High-risk open.** T-17 (a real model behaves differently from the mock) is accepted because the lab cannot test it without a model; it is the largest honest limit. T-16
   (the approval screen misleads the shopper) has a control and no attack. It is the best next module: a probe that writes misleading text into what the approval screen renders.
3. **Retest.** It starts from the vulnerable build and re-enables only the controls the threat names. The first version of the retest switched the named controls off from the
   secured build, and failed four threats because other controls still blocked the attack. That is defence in depth, not a gap, and is a good moment to discuss why the two tests differ.
4. **Task 3.** Removing a detection from a covered threat fails the gate on the detection link. Removing `profile_guard` fails the secured-build checks first.
5. **What the matrix cannot say.** One author wrote the threats, scenarios, probes and rules. The mock obeys every directive. Evasions from module 11 stay open outside the matrix.
