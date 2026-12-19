# Contributing

Thanks for contributing to CAIN-42 MCPGate Core.

## Quick dev setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
pip install pytest
pytest -q
```

## What to contribute
- policy engine bug fixes
- new condition operators (with tests)
- MCP/agent adapter examples
- policy packs for common tools
- docs and threat-model improvements

## Guidelines
- Keep the core small and dependency-light (stdlib preferred).
- Default to deny/fail-closed behavior.
- Add tests for behavior changes.
- Do not include secrets or private keys.

## Pull requests
- Describe the problem and the change.
- Include tests.
- Note any security impact.
