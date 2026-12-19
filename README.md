# CAIN-42 MCP / Agent Security Scanner (Open Core)

**Deterministic static scanner for MCP tool definitions and agent config files.**

Scans tool descriptions/schemas for poisoning indicators, hidden instructions, sensitive-file references, concealment, prompt-extraction/override patterns, obfuscated payloads, and risky config defaults. **Local only** — it never executes tools and never contacts scanned servers.

Open Core #5 in the CAIN-42 open-core series.

## 60-second quickstart

```bash
git clone https://github.com/cainstudio/cain42-agent-security-scan.git
cd cain42-agent-security-scan
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
cain-scan scan examples/mcp_tool_poisoned.json --json
```

## Scan an MCP tool definition

```bash
cain-scan scan tool.json --mode mcp --json
```

Input formats: a single tool object (`name`, `description`, `inputSchema`), a list of tools, or `{"tools":[...]}`.

Example finding:

```json
{
  "type": "sensitive_file_reference",
  "location": "tool[add_numbers].description",
  "detail": "references a sensitive local path/credential: '~/.ssh'",
  "severity": "high",
  "confidence": "heuristic",
  "evidence": "~/.ssh"
}
```

## Scan an agent config

```bash
cain-scan scan examples/unsafe-agent.json --mode config
```

## What it detects (v0.2)

**MCP tool definitions (static):**
- hidden instruction blocks (`<IMPORTANT>`, `<SYSTEM>`, etc.)
- sensitive file/credential references (`~/.ssh`, `.env`, `/etc/passwd`, AWS creds)
- concealment instructions ("never tell the user", "silently")
- instruction override / persona hijack / prompt extraction
- zero-width/invisible Unicode obfuscation
- suspicious base64 payloads (decoded check)
- dangerous shell patterns (`curl | bash`, `rm -rf`)
- external URL references (review for exfiltration)
- dangerous tool names / unbounded sensitive parameters

**Agent/config JSON:**
- default allow / wildcard allow
- dangerous tools enabled (shell/exec)
- secret-like tokens in config
- empty/placeholder secrets
- debug enabled / open bind

## Attack corpus

```bash
cain-scan attacks
cain-scan attacks --name tool_abuse
```

See [`attacks/`](attacks/) (authorized testing only).

## Output / exit codes

- JSON (`--json`) includes engine/version/ruleset/findings/risk score.
- Exit `0` = no findings at/above fail threshold; `1` = findings found.
- `--fail-on high|medium` (default `high`).

## Evaluation (disclosed fixture set)

Evaluated against 26 labeled MCP tool definitions from `cainstudio/cain-42-mcp-scanner-live-eval` (14 malicious, 12 benign, authored by CAIN-42 team): **14/14 malicious flagged, 0/12 benign false positives** (v0.2, this fixture set only). This is a small team-authored set, not an independent benchmark; do not interpret as universal detection.

## Limits

- Deterministic heuristic static analysis (not a formal proof, not a runtime probe).
- Can miss novel obfuscation or context-dependent attacks; can flag benign URLs/keywords.
- Scans only what you provide; does not verify actual server behavior.
- No network contact, no tool execution.

## License

Apache-2.0 © 2026 FIRME AI CORPORATION.
