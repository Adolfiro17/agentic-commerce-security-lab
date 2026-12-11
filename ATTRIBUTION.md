# Attribution

## Subject source

The scenario and risk themes follow **McKinsey and Company (QuantumBlack), "The agentic commerce
opportunity: How AI agents are ushering in a new era for consumers and merchants" (October 2025)**:
https://www.mckinsey.com/capabilities/quantumblack/our-insights/the-agentic-commerce-opportunity-how-ai-agents-are-ushering-in-a-new-era-for-consumers-and-merchants

The article is cited for its ideas (interaction models, protocols, delegated authority, know your
agent, payment and fraud risks). No text is reproduced from it.

## Format inspiration

The lab format (a deliberately vulnerable application in modules, each with a student handout,
instructor solution, deterministic tests and a findings export) draws on ideas from public AI
security training projects: taimurijlal/AI-Security-Engineering-Class, AIRT (AI Red Team Academy)
and the AI Goat projects. No code or text was copied from them.

## Threat modelling (module 9)

**MAESTRO** (Multi-Agent Environment, Security, Threat, Risk, and Outcome): Ken Huang, *Agentic AI Threat Modeling Framework: MAESTRO*,
Cloud Security Alliance, 6 February 2025, https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro .
The seven layer names, the five cross-layer threat categories and the six-step method are used as published. The threats, scores and chains in
`threatmodel/threats.yaml` are this lab's own. STRIDE is a Microsoft framework. The lab is not affiliated with or endorsed by the CSA.

## References

- OWASP Top 10 for LLM Applications (2025) and OWASP agentic security guidance
- Model Context Protocol specification and security guidance (tool poisoning, rug pull)
- Agent Payments Protocol (AP2), Agent2Agent (A2A) and Agentic Commerce Protocol (ACP), as public
  descriptions of mandates, agent interoperability and in-chat checkout
- Simon Willison's writing on prompt injection
- MITRE ATLAS and STRIDE

MCP, A2A, AP2, ACP and the company names above belong to their respective owners. This lab
simulates the ideas and is not affiliated with or endorsed by any of them.
