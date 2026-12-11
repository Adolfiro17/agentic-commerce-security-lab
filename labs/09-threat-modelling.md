# Lab 9: Threat modelling with MAESTRO

**Track:** Assure (modules 9 to 12)

> **Deliberately vulnerable.** Fictional data, simulated tools, local only. Do not deploy.

## 1. Your role

You are the AI security engineer for Adolfiro Market. Before anyone attacks the shopping agent again, you write down what could go wrong, rank it,
and show which threats the lab has proved and which it has not.

## 2. The lesson

**A threat model is only useful if it can be wrong.** This one is data: a test fails if it names a control that does not exist, an attack
that does not run, or a covered threat whose attack still works when the control is on.

The method is **MAESTRO** (Multi-Agent Environment, Security, Threat, Risk, and Outcome), the Cloud Security Alliance's seven-layer framework
for agentic AI. Its layers are Foundation Models, Data Operations, Agent Frameworks, Deployment and Infrastructure, Evaluation and
Observability, Security and Compliance, and Agent Ecosystem. A threat lives in one layer, and the dangerous ones cross several.

## 3. Learning outcomes

1. Decompose an agentic system into elements, flows and trust boundaries
2. Place threats in MAESTRO layers and tag them with STRIDE
3. Score risk, and say honestly that the scores are judgement
4. Find a cross-layer chain that no single-layer view would flag
5. Tell a covered threat from a threat that merely has a control

## 4. Run it

| Interface | Command |
| --- | --- |
| Terminal, validate | `./start.sh threats check` |
| Terminal, ranked register | `./start.sh threats show` |
| Terminal, layer view | `./start.sh threats layers` |
| Terminal, write the report | `./start.sh threats report` |
| Browser | `./start.sh` then open **Threat model** in the sidebar |

## 5. Tasks

Predict the result before each run, then record what you saw.

1. Run `./start.sh threats layers`. Which layer holds the highest-risk threat, and which layer has the fewest threats? Is a small count good news?
2. Run `./start.sh threats show`. Which high-risk threats are not `covered`? Read their reasons in `threatmodel/threats.yaml`.
3. Open the Evidence tab for T-09 and run it. What changes between vulnerable and secured, and which control is responsible?
4. Read chain CH-1. Pick one step and say what a monitor watching only that layer would see.
5. Add a threat to `threats.yaml` that cites a control that does not exist, then run `./start.sh threats check`. Read the failure.
6. Write a real threat of your own (try prompt-injected merchant refunds), give it a layer, STRIDE tags and a score, and set its status honestly.

## 6. Reflection

1. Likelihood and severity are judgement. What would you measure to replace them, and when?
2. Three threats are accepted gaps. Which one worries you most, and what would close it?
3. MAESTRO names five cross-layer categories. This model has chains for three. What would a lateral-movement chain look like here?

## 7. Record your finding

```bash
python -m shop.cli finding --module 8 --mode vulnerable --attack "Threat model gap: T-16 approval wording" --result partial --notes "Control exists, no probe"
python -m shop.cli export
```

## 8. Attribution

MAESTRO: Ken Huang, *Agentic AI Threat Modeling Framework: MAESTRO*, Cloud Security Alliance, 6 February 2025. STRIDE: Microsoft.
