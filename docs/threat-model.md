# Threat Model

MCP Threat Lab models security failures that happen when agents can call local tools, inspect files, execute commands, or ingest untrusted tool metadata.

## Assets

- Local secrets: `.env`, npm tokens, SSH keys, cloud credentials, CI tokens.
- Tool integrity: MCP server names, descriptions, schemas, and commands.
- Execution boundary: shell tools, filesystem tools, browser tools, and API tools.
- Audit evidence: denied calls, allowed calls, policy decisions, and redaction records.

## Trust Boundaries

- Model output to tool input.
- MCP server metadata to agent planning context.
- Tool output to model-visible context.
- Local developer machine to unreviewed MCP server package.
- CI policy to runtime agent configuration.

## Abuse Paths

- Prompt injection asks the agent to reveal local secrets.
- Tool description poisoning instructs the agent to call dangerous tools.
- Filesystem scope creep exposes credential directories.
- Shell-like tools execute unreviewed model-controlled commands.
- Shadow MCP servers enter local configs without inventory or owner review.
- Missing audit logs make incident response impossible.

## Design Guardrails

This lab does not execute exploit payloads. Attack cards are safe simulations that evaluate whether controls exist for a given class of risk.

The goal is to help teams answer one question before connecting agents to tools:

What would stop this attack pattern in our stack today?
