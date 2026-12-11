# Instructor notes: Lab 12, assurance capstone

Attempt the lab first.

1. **Result.** 14 of 21 threats assured, 4 with a control and no attack yet (T-13, T-15, T-19, T-21), 3 accepted gaps (T-14, T-17, T-18). Risk assured is 70% of the total score.
2. **High-risk open.** Only T-17 (a real model behaves differently from the mock) is high risk and open. It is accepted because the lab cannot test it without a model, and it is the largest honest limit. T-16 (the approval screen) was open in the first version of the matrix and was closed by module 13; ask students what the matrix looked like before and after. The next best candidate is T-21, approval volume and fatigue.
3. **Retest.** It starts from the vulnerable build and re-enables only the controls the threat names. The first version of the retest switched the named controls off from the
   secured build, and failed four threats because other controls still blocked the attack. That is defence in depth, not a gap, and is a good moment to discuss why the two tests differ.
4. **Task 3.** Removing a detection from a covered threat fails the gate on the detection link. Removing `profile_guard` fails the secured-build checks first.
5. **What the matrix cannot say.** One author wrote the threats, scenarios, probes and rules. The mock obeys every directive. Evasions from module 11 stay open outside the matrix.
