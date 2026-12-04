# Agent security project review, December 2, 2026

Question: what should a Python team be able to verify before deploying an AEGIS policy change?
This desk review used upstream documentation and release notes. The observed features below
are author-described. Performance, adoption and comparative protection were not measured.

| Project | Evidence reviewed | Implication for AEGIS |
| --- | --- | --- |
| agentgateway | Version 1.5.0 release notes describe tool-call guardrails and improved multi-turn visibility. [Release notes](https://github.com/agentgateway/agentgateway/releases) | Gateway operators need enforcement across clients. For the SDK, demonstrate coverage of each host route that can reach a sender. |
| AgentGuard Runtime | The repository describes policy-based decisions, approval events and action receipts. [Repository](https://github.com/soolaugust/agentguard-runtime) | Approvals and receipts overlap directly with our offering. Use receiver-observed delivery and post-revocation behavior as comparison criteria. |
| OWASP Agent Security Regression Harness | The changelog documents trace-based evaluation and allowlists for observed tool calls. [Changelog](https://github.com/OWASP/Agent-Security-Regression-Harness/blob/main/CHANGELOG.md) | Complement policy fixtures with observed effects. A blocked decision alone cannot demonstrate an empty receiver. |
| Open Policy Agent | Its policy-testing workflow reports coverage and offers a fail-on-empty flag. [Policy testing](https://www.openpolicyagent.org/docs/policy-testing) | Help reviewers detect rules that pass through CI without a case establishing their effect. |

## Improvement delivered

Run `aegis verify examples/policies/export.yaml examples/export-cases.json --require-rule-coverage`.
A passing fixture covers a rule when that rule is the sole match at the winning effect level.
Under AEGIS precedence, removing that rule changes the decision or reason, including
explicit denial falling back to default denial. With two matching deny rules neither earns
coverage for that fixture. A separate fixture can exercise each. The CLI prints uncovered
rule IDs and exits 1 on missing coverage or mismatched expectations. Invalid input exits 2.

This metric concerns the supplied effective requests. It cannot establish exhaustive coverage
of identities, argument boundaries, transport paths or actual delivery. Preserve the receiver
tests alongside it. For future reviews, compare changes in upstream release notes against
one reproducible AEGIS acceptance case before adopting a feature or making a comparative claim.
