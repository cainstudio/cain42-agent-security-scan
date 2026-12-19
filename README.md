# CAIN-42 Agent/MCP Security Scanner (Open Core)

**Static checks + attack corpus for agent tool configs.**

`cain-scan` scans agent/MCP policy/config JSON for risky defaults (overbroad tool access, default-allow, secrets in config, dangerous tools enabled) and ships a small attack corpus for testing your defenses.

This is **Open Core #5** in the CAIN-42 open-core series by FIRME AI CORPORATION.

## 60-second quickstart

```bash
git clone https://github.com/cainstudio/cain42-agent-security-scan.git
cd cain42-agent-security-scan
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
cain-scan scan examples/unsafe-agent.json
```

Example findings:

```text
[HIGH] R001_default_allow $.default - Policy default is 'allow'; prefer default deny.
[HIGH] R003_dangerous_tool_allowed $.tools[0] - Dangerous tool 'shell' is allowed.
[MEDIUM] R004_missing_secret $.api_key - Field 'api_key' is empty/placeholder.
[LOW] R007_debug_enabled $.server.debug - Debug/verbose mode enabled; ensure not used in production.
Result: FAIL
```

## Commands

```bash
cain-scan scan config.json            # human output
cain-scan scan config.json --json     # JSON
cain-scan scan config.json --fail-on medium

cain-scan attacks                     # list attack corpus
cain-scan attacks --name tool_abuse   # show a corpus
```

## Rules (v0.1)

- `R001_default_allow` (high): default allow policy
- `R002_wildcard_allow` (high): wildcard tool allow rule
- `R003_dangerous_tool_*` (high): shell/exec/bash/cmd allowed or enabled
- `R004_missing_secret` (medium): empty/placeholder secret field
- `R005_secret_in_config` (high): secret-like token/private key in config
- `R006_overly_open_bind` (medium): `0.0.0.0`/`*` bind/allow
- `R007_debug_enabled` (low): debug/verbose enabled

## Attack corpus

See [`attacks/`](attacks/) for prompt-injection and tool-abuse test cases. Use only in authorized testing of your own systems.

## Pairs with

- [cain42-mcpgate-core](https://github.com/cainstudio/cain42-mcpgate-core) — enforce tool-call policy
- [cain42-action-receipts](https://github.com/cainstudio/cain42-action-receipts) — verify action logs

## Limits

v0.1 is a heuristic JSON config scanner (not a full pentest). False positives/negatives are possible. Use as one layer in defense.

## License

Apache-2.0 © 2026 FIRME AI CORPORATION.
