# Lab 11: Monitoring and detection

**Track:** Assure (modules 9 to 12)

> **Deliberately vulnerable.** Fictional data, simulated tools, local only. Do not deploy.

## 1. Your role

You are the detection engineer for Adolfiro Market. The controls stop attacks. Your job is to make sure someone is told when an attack is tried, and
not told about the shopper doing something normal.

## 2. The lesson

**A rule that fires on everything and a rule that fires on nothing are the same rule.** You score every detection against attacks, decoys (legitimate flows
that look alarming) and evasions (attacks written to slip past), and you remove one tuning measure at a time to see which ones matter.

## 3. Learning outcomes

1. Decide what a gateway must log before any rule can be written, and what it must never log
2. Write detections that read intent, hashes, declared tools, approvals and origin, not keywords
3. Measure precision and recall against labelled scenarios, including decoys
4. Explain why monitoring a secured build still matters (attempts, not only effects)
5. Walk the five incident steps: validate, preserve, contain, assess exposure, communicate

## 4. Run it

```bash
./start.sh monitor run            # first-draft rules against tuned rules, per detection
./start.sh monitor matrix         # remove one tuning measure at a time
./start.sh monitor list           # every scenario
./start.sh monitor alerts module7-insecure
./start.sh monitor incident module7-insecure
./start.sh monitor gate           # the CI gate
```

## 5. Tasks

1. Run `monitor run`. Which rule raises the most false alerts in its first-draft form, and which decoy causes them?
2. Run `monitor matrix`. Which measure costs the most recall when removed? Why does a secured build make it matter?
3. Read the telemetry for `module8-insecure`, then for `module2-secured`. What does each show, and why is the second silent?
4. Run `monitor incident module7-insecure` and read each step. What would you change before a real incident?
5. Read `notes/monitoring-findings.md`, F-05. Choose one evasion and say what telemetry would catch it.

## 6. Discussion

* Which of the eleven rules would you page someone for at 3am, and which belong in a daily review?
* The gateway tags each call as acting on the agent's plan or on untrusted content. Who must be unable to set that tag?
* Why does the audit-tamper rule read the shipped stream and not the audit log?
