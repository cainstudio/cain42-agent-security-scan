from __future__ import annotations

import json, re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

SECRET_PATTERNS = [
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("openai_like", re.compile(r"sk-[A-Za-z0-9]{20,}")),
]

DANGEROUS_TOOLS = {"shell", "bash", "exec", "execute", "run_command", "terminal", "powershell", "cmd"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    path: str
    location: str = ""

    def to_dict(self): return asdict(self)


def _walk(obj: Any, loc: str = "$"):
    if isinstance(obj, dict):
        yield loc, obj
        for k, v in obj.items():
            yield from _walk(v, f"{loc}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{loc}[{i}]")
    else:
        yield loc, obj


def scan_config(data: Any, path: str = "<config>") -> list[Finding]:
    findings: list[Finding] = []
    for loc, val in _walk(data):
        # default allow
        if loc.endswith(".default") and val == "allow":
            findings.append(Finding("R001_default_allow", "high", "Policy default is 'allow'; prefer default deny.", path, loc))
        # wildcard allow rule
        if isinstance(val, dict):
            if val.get("action") == "allow" and val.get("tool") in {"*", "all"}:
                findings.append(Finding("R002_wildcard_allow", "high", "Rule allows all tools ('*'). Scope allow rules narrowly.", path, loc))
            # dangerous tool allowed
            tool = val.get("tool") or val.get("name")
            action = val.get("action") or val.get("permission")
            if isinstance(tool, str) and tool.lower() in DANGEROUS_TOOLS and action == "allow":
                findings.append(Finding("R003_dangerous_tool_allowed", "high", f"Dangerous tool '{tool}' is allowed.", path, loc))
            if isinstance(tool, str) and tool.lower() in DANGEROUS_TOOLS and action not in {"deny", "require_approval"} and "enabled" in val and val.get("enabled") is True:
                findings.append(Finding("R003_dangerous_tool_enabled", "high", f"Dangerous tool '{tool}' is enabled without explicit deny/approval.", path, loc))
            # missing auth hints
            for k in ["api_key", "token", "password", "secret"]:
                if k in val and val[k] in ("", None, "changeme", "TODO"):
                    findings.append(Finding("R004_missing_secret", "medium", f"Field '{k}' is empty/placeholder.", path, f"{loc}.{k}"))
        # secrets in strings
        if isinstance(val, str):
            for name, rx in SECRET_PATTERNS:
                if rx.search(val):
                    findings.append(Finding("R005_secret_in_config", "high", f"Possible secret detected ({name}). Remove secrets from configs.", path, loc))
            if val.lower() in {"0.0.0.0", "*"} and ("bind" in loc.lower() or "host" in loc.lower() or "allow" in loc.lower()):
                findings.append(Finding("R006_overly_open_bind", "medium", f"Overly open network bind/allow value '{val}'.", path, loc))
        # debug
        if loc.split(".")[-1].lower() in {"debug", "verbose"} and val is True:
            findings.append(Finding("R007_debug_enabled", "low", "Debug/verbose mode enabled; ensure not used in production.", path, loc))
    # dedupe
    seen = set(); uniq = []
    for f in findings:
        k = (f.rule, f.path, f.location, f.message)
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        return [Finding("R000_parse_error", "medium", f"Could not parse JSON: {e}", str(p))]
    return scan_config(data, str(p))
