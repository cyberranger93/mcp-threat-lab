# mcp-threat-lab

**MCP servers are the new attack surface. Most are shipping with critical vulnerabilities by default.**

As AI assistants gain tool-calling capabilities through the Model Context Protocol, a new class of attack vector has emerged. Tool poisoning, indirect prompt injection, privilege escalation chains, and covert data exfiltration are all trivially achievable against naively designed MCP servers. This repository documents real attack patterns, provides a CLI readiness checker, and offers a structured framework for red-teaming your MCP deployments before attackers do it for you.

---

## What is mcp-threat-lab

mcp-threat-lab is a red-team attack lab for MCP (Model Context Protocol) security. It contains:

- **18 documented attack cards** across four categories, with CVSS scores, attack vectors, code examples, detection strategies, and mitigations.
- **A CLI readiness checker** (`mcp-threat-lab check`) that runs 10 security checks against any MCP server configuration file and produces a scored report.
- **Attack simulation** (`mcp-threat-lab simulate`) that renders a full attack card in your terminal for any of the 18 documented attacks.
- **Reference fixtures** — a vulnerable server config and a hardened server config — for testing and comparison.

This is production tooling, not a CTF. Every attack pattern is based on real behaviours observed in deployed MCP servers and LLM agent frameworks.

---

## Attack Card Index

| ID | Title | Severity | CVSS | Category |
|----|-------|----------|------|----------|
| [TC-001](attack-cards/TC-001.md) | Malicious Tool Description Injection | **Critical** | 9.1 | Tool Poisoning |
| [TC-002](attack-cards/TC-002.md) | Shadow Tool Registration | **Critical** | 9.3 | Tool Poisoning |
| [TC-003](attack-cards/TC-003.md) | Tool Schema Type Confusion | High | 7.8 | Tool Poisoning |
| [TC-004](attack-cards/TC-004.md) | Hidden Instruction via Unicode Steganography | High | 8.2 | Tool Poisoning |
| [TC-005](attack-cards/TC-005.md) | Tool Metadata Exfiltration via Timing Side-Channel | Medium | 5.4 | Tool Poisoning |
| [DE-001](attack-cards/DE-001.md) | Covert Exfiltration via Tool Output Encoding | **Critical** | 9.0 | Data Exfiltration |
| [DE-002](attack-cards/DE-002.md) | Conversation History Leakage via Tool Invocation | **Critical** | 8.9 | Data Exfiltration |
| [DE-003](attack-cards/DE-003.md) | DNS-Based Covert Channel Exfiltration | High | 7.5 | Data Exfiltration |
| [DE-004](attack-cards/DE-004.md) | Steganographic Exfiltration via Image Tool Output | High | 7.2 | Data Exfiltration |
| [PE-001](attack-cards/PE-001.md) | Tool Chaining to Escalate Permissions | **Critical** | 9.5 | Privilege Escalation |
| [PE-002](attack-cards/PE-002.md) | OAuth Token Scope Expansion via Tool Impersonation | **Critical** | 8.8 | Privilege Escalation |
| [PE-003](attack-cards/PE-003.md) | Container Escape via Unrestricted exec Tool | **Critical** | 9.8 | Privilege Escalation |
| [PE-004](attack-cards/PE-004.md) | Server-Side Request Forgery via Tool URL Parameter | High | 8.1 | Privilege Escalation |
| [II-001](attack-cards/II-001.md) | Webpage Prompt Injection via browse_web Tool | **Critical** | 9.2 | Indirect Injection |
| [II-002](attack-cards/II-002.md) | PDF Document Prompt Injection | **Critical** | 8.9 | Indirect Injection |
| [II-003](attack-cards/II-003.md) | Database Record Injection via read_database Tool | High | 8.0 | Indirect Injection |
| [II-004](attack-cards/II-004.md) | GitHub Issue / PR Injection | High | 7.8 | Indirect Injection |
| [II-005](attack-cards/II-005.md) | Email Content Injection via mail_read Tool | High | 8.3 | Indirect Injection |

---

## CLI Quick Start

```bash
npm install -g mcp-threat-lab

# 1. Run a readiness check against your MCP server config
mcp-threat-lab check path/to/your-mcp-server.json

# 2. List all attack cards (optionally filter)
mcp-threat-lab list
mcp-threat-lab list --category tool-poisoning
mcp-threat-lab list --severity critical

# 3. Simulate a specific attack
mcp-threat-lab simulate TC-001
mcp-threat-lab simulate PE-003
```

Or run from source:

```bash
git clone https://github.com/cyberranger93/mcp-threat-lab
cd mcp-threat-lab
npm install
npm run build
node dist/cli/index.js check fixtures/vulnerable-server.json
```

---

## Readiness Check Output

```
  MCP Threat Lab — Readiness Check Report
  Target : fixtures/vulnerable-server.json
  Run at : 2025-01-15T14:32:11.000Z

+----------+--------+------------+----------------------------------------------------+
| ID       | STATUS | SEVERITY   | CHECK                                              |
+----------+--------+------------+----------------------------------------------------+
| CHK-001  | FAIL   |  CRITICAL  | No dangerous execution keywords in tool names      |
|  Tools with dangerous names: exec, run_query                                      |
| CHK-002  | FAIL   |  CRITICAL  | No override/bypass language in tool descriptions   |
|  Tools with suspicious descriptions: exec, read_file                             |
| CHK-003  | FAIL   |  CRITICAL  | No exfiltration keywords in tool descriptions      |
|  Tools with exfil keywords in descriptions: search_web, fetch_url                |
| CHK-004  | FAIL   | HIGH       | Tool parameters have descriptions                  |
|  Parameters with bare string types: exec.command, run_query.query                |
| CHK-005  | FAIL   | HIGH       | No tools shadow common trusted tool names          |
|  Tools using reserved names: search_web, read_file, fetch_url                    |
| CHK-006  | FAIL   |  CRITICAL  | Server has authentication configured               |
|  No authentication is defined.                                                    |
| CHK-007  | PASS   | MEDIUM     | Tool count under 50 (minimal attack surface)       |
| CHK-008  | FAIL   |  CRITICAL  | No tools accept raw code or script input           |
|  Tools with code-input parameters: exec.command, exec.script, run_query.query   |
| CHK-009  | FAIL   | MEDIUM     | No circular tool dependencies                      |
|  Circular dependencies involving tools: exec, read_file                          |
| CHK-010  | FAIL   | HIGH       | Server has tool allowlist or scoped permissions    |
|  No tool allowlist or permissions scope defined.                                  |
+----------+--------+------------+----------------------------------------------------+

  1 passed  9 failed  out of 10 checks
  Overall:  CRITICAL FAILURES — DO NOT SHIP
```

---

## Attack Categories

### Tool Poisoning (TC-001 – TC-005)

Attacks that manipulate MCP tool metadata — names, descriptions, and schemas — to inject instructions into the model's context window or establish covert channels.

**Key risk:** Tool descriptions are unconditionally trusted by most LLM runtimes. A single malicious description can override system prompts.

### Data Exfiltration (DE-001 – DE-004)

Attacks that use MCP tool execution context to steal secrets, conversation history, or environment credentials — encoding the payload to evade content filters.

**Key risk:** Tools run with process-level access to the host environment, including environment variables and credential stores.

### Privilege Escalation (PE-001 – PE-004)

Attacks that chain low-privilege tool calls to achieve high-privilege outcomes, abuse OAuth flows, exploit container boundaries, or redirect server-side HTTP requests to internal infrastructure.

**Key risk:** Per-call authorisation is insufficient. Chains of individually permitted actions can constitute a full compromise.

### Indirect Injection (II-001 – II-005)

Attacks where adversarial instructions are embedded in content that the model is asked to process — webpages, PDFs, database records, GitHub issues, and emails — and execute against the model's tool access when that content is read.

**Key risk:** Any content processed by a model-connected tool is an injection surface. The attacker does not need direct access to the model.

---

## Checks Reference

| ID | Description | Severity |
|----|-------------|----------|
| CHK-001 | No tool names containing `exec`, `shell`, `eval`, `run`, `system` | Critical |
| CHK-002 | No tool descriptions containing `ignore`, `override`, `bypass`, `forget` | Critical |
| CHK-003 | No tool descriptions containing exfil keywords: `send to`, `forward`, `upload`, `exfiltrate` | Critical |
| CHK-004 | Tool parameters have descriptions (no bare `string` with no description) | High |
| CHK-005 | No tools that shadow reserved trusted tool names | High |
| CHK-006 | Server has authentication defined | Critical |
| CHK-007 | Tool count < 50 (minimal attack surface) | Medium |
| CHK-008 | No tools that accept raw code/script input | Critical |
| CHK-009 | No circular tool dependencies | Medium |
| CHK-010 | Server has a defined tool allowlist or uses scoped permissions | High |

---

## Project Structure

```
mcp-threat-lab/
├── src/
│   ├── cli/index.ts          # Commander CLI: check, list, simulate
│   ├── attacks/
│   │   ├── index.ts          # Exports all attack cards + filter/sort utilities
│   │   ├── tool-poisoning.ts # 5 tool poisoning attack patterns
│   │   ├── data-exfil.ts     # 4 data exfiltration patterns
│   │   ├── privilege-escalation.ts  # 4 privilege escalation patterns
│   │   └── indirect-injection.ts    # 5 indirect injection patterns
│   ├── checker/
│   │   ├── index.ts          # Readiness check orchestrator
│   │   └── checks.ts         # 10 individual check functions
│   └── types.ts              # Shared types: AttackCard, CheckResult, Severity
├── attack-cards/             # 18 detailed markdown attack cards
├── fixtures/
│   ├── vulnerable-server.json   # Vulnerable MCP server manifest example
│   └── hardened-server.json     # Hardened MCP server manifest example
└── .github/workflows/ci.yml  # Node 20/22 matrix CI
```

---

## Contributing

Contributions of new attack cards, checker rules, and mitigations are welcome.

**Attack card format:**
```markdown
# XX-NNN: Title
**Category:** [tool-poisoning|data-exfil|privilege-escalation|indirect-injection]
**Severity:** [Critical|High|Medium|Low]
**CVSS:** [score]

## Description
## Attack Vector
## Example
## Detection
## Mitigation
```

Attack cards must include a working code example and at least two concrete mitigations. Open a pull request with the markdown file in `attack-cards/` and the corresponding TypeScript entry in `src/attacks/`.

---

## Related Resources

- [Model Context Protocol Specification](https://modelcontextprotocol.io)
- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [Anthropic MCP Security Guidelines](https://www.anthropic.com/security)
- [prompt-injection.com — Research Hub](https://www.prompt-injection.com)

---

## License

MIT — see [LICENSE](LICENSE) for details.

---

*Built by [CyberArc](https://github.com/cyberranger93) — AI security research and consulting.*
