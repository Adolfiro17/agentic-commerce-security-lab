# Lab 12: Assurance capstone

**Track:** Assure (modules 9 to 12)

> **Deliberately vulnerable.** Fictional data, simulated tools, local only. Do not deploy.

## 1. Your role

You are the assurance lead for Adolfiro Market. The threat model, the red team and the detections each tell part of the story. Your job is to put them in one
table and say, for every threat, whether you can prove it is handled, and what is still open.

## 2. The lesson

**Assured means five links hold, not that a control exists.** A threat is assured when the attack works with the control off, fails with it on, the fix
brings the damage down again on a retest, a detection fires on the attack, and the red-team probes agree. Anything less is open, and open items carry a written reason.

## 3. Learning outcomes

1. Trace one threat through attack, control, retest, detection and probes
2. Tell a threat that is covered on paper from one that is assured
3. Read residual risk, and say why a high-risk open item matters more than a low-risk assured one
4. Write the reason an accepted gap is accepted
5. Say what the matrix does not prove

## 4. Run it

```bash
./start.sh assure matrix          # the coverage matrix
./start.sh assure open            # open items, with their reasons
./start.sh assure show T-04       # the evidence behind each link
./start.sh assure gate            # the CI gate
./start.sh assure report          # rewrite ASSURANCE.md
```

## 5. Tasks

1. Run `assure matrix`. Which two high-risk threats are still open, and why is each open?
2. Run `assure show` on T-09, then on T-20. What does the retest add that the control link does not?
3. Switch off `profile_guard` in `shop/controls.py` (or remove T-20's detection from `threatmodel/threats.yaml`) and run the gate. Which link fails, and what does the message say?
4. Pick an open threat. Describe the attack, the probe and the rule you would add to move it to assured.
5. Read the limits in `ASSURANCE.md`. Which would a reviewer challenge first?

## 6. Discussion

* The matrix says 67% of risk is assured. What would make that number misleading?
* Who should decide that a high-risk gap is accepted, and when should the decision expire?
* The evasions from module 11 are not in the matrix. Should they be?
