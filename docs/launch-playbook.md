# Launch Playbook

## Positioning

MCP Threat Lab is the companion project to MCP Guardian.

- MCP Guardian: scanner, firewall, and CI guardrail.
- MCP Threat Lab: safe attack-card lab that teaches and tests MCP security controls.

## Launch Hooks

- "I built a safe OWASP-style red-team lab for MCP servers."
- "Before you connect an agent to local tools, run the attack cards."
- "MCP security is not only scanning configs; teams need a repeatable way to test controls."

## Demo Flow

```bash
npm install
npm run build
node dist/cli.js list
node dist/cli.js run --profile starter --fail-on high
node dist/cli.js run --profile hardened --format markdown --output report.md
```

## LinkedIn Post

I started MCP Threat Lab, a safe local red-team lab for Model Context Protocol security.

The idea is simple: teams need a repeatable way to ask "what would stop this attack?" before they connect agents to local files, shell tools, APIs, and secrets.

The first version includes attack cards for:

- prompt-borne secret exfiltration
- tool description poisoning
- over-broad filesystem scope
- command execution escalation
- shadow MCP server adoption
- silent audit failure

It pairs naturally with MCP Guardian: one repo tests the threat patterns, the other gives teams enforcement controls.

Repo: https://github.com/cyberranger93/mcp-threat-lab
