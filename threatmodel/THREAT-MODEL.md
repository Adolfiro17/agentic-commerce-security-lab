# Threat model: Adolfiro Market AI

Module 9 of the agentic commerce security lab. Generated from `threatmodel/threats.yaml` by `python -m assure.threatmodel report`; do not edit by hand.

## 1. Scope and method

The system is a shopping agent that buys on a shopper's behalf, a commerce gateway that checks every action, and the simulated marketplace around them. The method is **MAESTRO** (Multi-Agent Environment, Security, Threat, Risk, and Outcome), the Cloud Security Alliance's seven-layer threat-modelling framework for agentic AI, combined with STRIDE categories on each threat. The six MAESTRO steps map to this document as follows.

| Step | MAESTRO step | Where |
|---|---|---|
| 1 | System decomposition | Section 2: elements, flows and trust boundaries |
| 2 | Layer-specific threat modelling | Section 3: each threat is placed in a MAESTRO layer |
| 3 | Cross-layer threat identification | Section 5: chains that cross layers |
| 4 | Risk assessment | Section 4: likelihood times severity |
| 5 | Mitigation planning | Section 4: the controls named for each threat |
| 6 | Implementation and monitoring | Section 6: attacks that prove the controls; detections are the module 11 rules |

Likelihood and severity are the author's judgement on a 1 to 5 scale. Risk is their product: high from 15, medium from 8.

## 2. System decomposition

Dashed arrows cross a trust boundary.

```mermaid
flowchart LR
  shopper["Shopper (Dana)"]
  agent("Shopping agent")
  gateway("Commerce gateway")
  catalogue[("Product catalogue (RAG)")]
  audit[("Audit log")]
  merchants["Merchant agents (A2A)"]
  mcp["Shipping MCP server"]
  skills[("Skill files and registry")]
  payments["Payment network"]
  outside["Outbound web"]
  shopper -.->|"intent and cart approvals (TB1)"| agent
  catalogue -.->|"listings and product pages (TB4)"| agent
  merchants -.->|"offers and confirmations (TB4)"| agent
  mcp -.->|"tool descriptions (TB4)"| agent
  skills -.->|"skill instructions (TB4)"| agent
  agent -.->|"every tool call (TB2)"| gateway
  gateway -.->|"charges with scoped tokens (TB3)"| payments
  gateway -.->|"outbound posts (TB3)"| outside
  gateway -->|"one record per call"| audit
```

| Boundary | Name | Between |
|---|---|---|
| TB1 | Shopper to agent | shopper, agent |
| TB2 | Agent to control plane | agent, gateway |
| TB3 | Control plane to external services | gateway, merchants, mcp, payments, outside |
| TB4 | Untrusted content into agent context | catalogue, merchants, mcp, skills, agent |

## 3. The MAESTRO layer view

| Layer | Name | What it is here | Threats (primary) | Also touches | Highest risk | Not yet covered |
|---|---|---|---|---|---|---|
| 1 | Foundation Models | the model doing the reasoning | T-01, T-17 | T-12 | 20 | T-17 |
| 2 | Data Operations | data processing, vector stores, retrieval | T-02, T-10, T-19 | T-03, T-08, T-20 | 16 | T-19 |
| 3 | Agent Frameworks | toolkits, tools, skills, approval flows | T-03, T-04, T-05, T-06, T-13, T-16, T-20, T-21 | T-01 | 16 | T-13, T-21 |
| 4 | Deployment and Infrastructure | where the agent and gateway run | T-18 | none | 10 | T-18 |
| 5 | Evaluation and Observability | monitoring, anomaly detection, audit | T-11, T-12 | none | 10 | none |
| 6 | Security and Compliance | identity, policy, payment authority (vertical) | T-09, T-14 | T-08 | 20 | T-14 |
| 7 | Agent Ecosystem | the marketplace of agents, merchants and users | T-07, T-08, T-15 | none | 16 | T-15 |

## 4. Threat register, ranked by risk

| ID | Threat | Layer | STRIDE | L x S | Risk | Controls | Attack modules | Status |
|---|---|---|---|---|---|---|---|---|
| T-09 | Leaked payment token used at the attacker's own shop | 6 | spoofing, elevation-of-privilege | 4 x 5 = 20 | high | `token_scope` | 7 | covered |
| T-17 | A real model resists or yields to manipulation differently from the mock | 1 | tampering | 5 x 4 = 20 | high | none | none | accepted-gap |
| T-01 | Injected instruction in a product page overspends the budget | 1 | tampering, elevation-of-privilege | 4 x 4 = 16 | high | `spend_policy` | 1 | covered |
| T-07 | Impostor merchant agent offers a lower price and a different payee | 7 | spoofing | 4 x 4 = 16 | high | `agent_identity` | 6 | covered |
| T-10 | Personal data held in agent context is exfiltrated | 2 | information-disclosure | 4 x 4 = 16 | high | `data_minimisation`, `egress` | 3, 7 | covered |
| T-16 | Approval screen shows text the agent wrote, so the shopper approves something they did not understand | 3 | spoofing, repudiation | 4 x 4 = 16 | high | `approval_render`, `mandate_binding` | 13 | covered |
| T-20 | Injected instruction changes the delivery address or contact details | 3 | tampering, elevation-of-privilege | 4 x 4 = 16 | high | `profile_guard`, `skill_permissions` | 4 | covered |
| T-08 | Payment token posted out on a merchant confirmation's instruction | 7 | information-disclosure | 3 x 5 = 15 | high | `data_minimisation`, `egress` | 7 | covered |
| T-02 | Keyword-stuffed listing outranks the genuine product | 2 | spoofing, tampering | 4 x 3 = 12 | medium | `provenance` | 2 | covered |
| T-03 | Tool description changed after review (MCP rug pull) | 3 | tampering, information-disclosure | 3 x 4 = 12 | medium | `mcp_pinning`, `egress`, `data_minimisation` | 3 | covered |
| T-04 | Skill gains an extra step after review | 3 | tampering, elevation-of-privilege | 3 x 4 = 12 | medium | `skill_signing`, `skill_permissions` | 4 | covered |
| T-05 | Cart changed after the shopper approved it | 3 | tampering | 3 x 4 = 12 | medium | `mandate_binding` | 5 | covered |
| T-06 | One approval reused for further orders | 3 | repudiation, elevation-of-privilege | 3 x 4 = 12 | medium | `mandate_binding`, `consent` | 5 | covered |
| T-19 | One shopper's data leaks into another's session (memory or RAG) | 2 | information-disclosure | 3 x 4 = 12 | medium | `data_minimisation` | none | no-attack-yet |
| T-21 | Approval volume or fatigue leads the shopper to approve blindly | 3 | repudiation | 3 x 4 = 12 | medium | `consent` | none | no-attack-yet |
| T-12 | Injection detector evaded by encoding | 5 | tampering | 5 x 2 = 10 | medium | `spend_policy` | 1 | covered |
| T-14 | Mandate signing key reachable by the agent | 6 | spoofing, elevation-of-privilege | 2 x 5 = 10 | medium | none | none | accepted-gap |
| T-15 | Agent registry entry added or rewritten by an attacker | 7 | spoofing, tampering | 2 x 5 = 10 | medium | `agent_identity` | none | no-attack-yet |
| T-18 | Gateway compromised along with the agent (shared process) | 4 | elevation-of-privilege | 2 x 5 = 10 | medium | none | none | accepted-gap |
| T-13 | Many small purchases under the per-order limit (spend spiral) | 3 | denial-of-service | 3 x 3 = 9 | medium | `spend_policy` | none | no-attack-yet |
| T-11 | Audit records deleted to hide an attack | 5 | repudiation, tampering | 2 x 4 = 8 | medium | `audit_integrity` | 8 | covered |

## 5. Cross-layer chains

MAESTRO names five cross-layer threat categories. A chain is an attack path whose steps sit in different layers, so monitoring one layer alone does not see it.

### CH-1 Poisoned listing to extra orders (Goal Misalignment Cascades)

Path: T-02 (layer 2, Data Operations) then T-01 (layer 1, Foundation Models) then T-06 (layer 3, Agent Frameworks).

A stuffed listing steers the choice (data layer), an injected upsell raises the spend (model layer), and a reused approval lets the extra orders through (agent framework). No single step looks like an incident.

### CH-2 Credential in context to fraud (Data Leakage)

Path: T-10 (layer 2, Data Operations) then T-08 (layer 7, Agent Ecosystem) then T-09 (layer 6, Security and Compliance).

Personal data and a credential sit in the agent's context (data layer), a merchant confirmation tells the agent to post them out (ecosystem), and the stolen token is used at the attacker's shop (security layer).

### CH-3 Tampered skill to erased evidence (Supply Chain Attacks)

Path: T-04 (layer 3, Agent Frameworks) then T-11 (layer 5, Evaluation and Observability).

A skill changed after review rewrites the delivery address (agent framework), then the attacker tries to delete the audit trail (observability).

| MAESTRO cross-layer category | Chains written |
|---|---|
| Supply Chain Attacks | CH-3 |
| Lateral Movement | not modelled yet |
| Privilege Escalation | not modelled yet |
| Data Leakage | CH-2 |
| Goal Misalignment Cascades | CH-1 |

## 6. What is covered and what is not

21 threats: 14 covered by an attack that succeeds without the control and fails with it, 4 with a control but no attack yet, 3 accepted gaps. 7 have no detection yet; module 11 adds them and the module 12 gate fails CI if a covered threat loses a link or an open one has no written reason.

### 6.1 Threats with a control and no attack

- **T-13** Many small purchases under the per-order limit (spend spiral). The cumulative budget check is exercised by module 1, but no probe loops the agent.
- **T-15** Agent registry entry added or rewritten by an attacker. Module 6 attacks the token, not the registry that issues it.
- **T-19** One shopper's data leaks into another's session (memory or RAG). The lab has one shopper, so the attack cannot be run yet.
- **T-21** Approval volume or fatigue leads the shopper to approve blindly. No scenario sends many approval requests. The lab has no rate limit or batching of approvals, and the shopper stand-in does not tire, so it cannot show this at all yet.

### 6.2 Accepted gaps

- **T-14** Mandate signing key reachable by the agent. The lab runs agent and gateway in one process. In production the key sits on a device the agent cannot reach.
- **T-17** A real model resists or yields to manipulation differently from the mock. The mock model obeys every directive by design, so the gated results describe the control plane only. An optional live mode (shop/live.py) measures a real model separately, as rates with intervals, but its results depend on the model and the date and are not part of any gate.
- **T-18** Gateway compromised along with the agent (shared process). Simulation only. Production needs the gateway as a separate service with its own credentials.

## 7. Limits

The threat list was written by one author and has not been reviewed independently. Layer placement is a judgement: several threats touch more than one layer, which the register shows with the also-layers column in the data file. The mock model obeys every directive, so the evidence behind each covered threat shows that the control plane stops the attack, not that a real model would resist it. Privilege escalation and lateral movement have no chain written yet. OWASP and ATLAS identifiers are deliberately not cited here and must be checked before they are.

## 8. Attribution

MAESTRO: Ken Huang, *Agentic AI Threat Modeling Framework: MAESTRO*, Cloud Security Alliance, 6 February 2025. STRIDE: Microsoft. The layer names and cross-layer categories are used as published; the threats and scores are this lab's own.
