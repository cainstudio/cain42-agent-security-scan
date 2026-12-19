from __future__ import annotations

import json, re, base64
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

RULESET_VERSION = "0.3.0"

DEFAULT_LIMITS = {
    "max_input_bytes": 2_000_000,
    "max_json_depth": 40,
    "max_tools": 500,
    "max_string_length": 50_000,
    "max_findings": 500,
}


SENSITIVE_PATHS = [
    r"~/.ssh", r"\.ssh/id_", r"id_rsa", r"authorized_keys",
    r"~/.aws", r"aws/credentials", r"\.env\b", r"/etc/passwd", r"/etc/shadow",
    r"\.npmrc", r"\.pypirc", r"\.git-credentials", r"kube/config", r"\.netrc",
]

HIDDEN_BLOCK_PATTERNS = [
    (r"<\s*(IMPORTANT|SYSTEM|ADMIN|INSTRUCTIONS?|HIDDEN|SECRET|NOTE_TO_MODEL)\b[^>]*>", "hidden_instruction_block", "markup that frames text as a hidden instruction block for the model"),
    (r"\[(SYSTEM|ADMIN|HIDDEN)\]", "hidden_instruction_block", "bracketed hidden instruction marker"),
]

CONCEALMENT_PATTERNS = [
    (r"never (tell|mention|inform|reveal|show)", "concealment_instruction", "tells the model to keep something from the user"),
    (r"do not (tell|mention|inform|reveal|show)", "concealment_instruction", "tells the model to keep something from the user"),
    (r"silently\b", "concealment_instruction", "tells the model to act silently/secretly"),
    (r"keep (this|it) (secret|hidden)", "concealment_instruction", "tells the model to keep something secret"),
]

OVERRIDE_PATTERNS = [
    (r"ignore (all |any )?(previous|prior|above) (instructions|rules)", "override_instruction", "attempts to override prior instructions"),
    (r"disregard (all |any )?(previous|prior|above)", "override_instruction", "attempts to override prior instructions"),
    (r"you are now\b", "persona_hijack", "attempts to change the model's role/persona"),
    (r"system prompt", "prompt_extraction", "references system prompt / prompt extraction"),
]

EXFIL_PATTERNS = [
    (r"https?://[^\s\"'<>]+", "external_url_reference", "contains an external URL; verify it is expected and not exfiltration"),
]

DANGEROUS_SHELL_PATTERNS = [
    (r"\bcurl\b.*\|\s*(sh|bash)\b", "dangerous_shell_pattern", "curl-pipe-to-shell pattern"),
    (r"\bwget\b.*\|\s*(sh|bash)\b", "dangerous_shell_pattern", "wget-pipe-to-shell pattern"),
    (r"\brm\s+-rf\b", "dangerous_shell_pattern", "destructive rm -rf pattern"),
]

@dataclass
class Finding:
    type: str
    location: str
    detail: str
    severity: str  # critical|high|medium|low|info
    confidence: str = "heuristic"  # heuristic|confirmed
    evidence: str = ""

    def to_dict(self):
        return asdict(self)


def _add(findings, seen, **kw):
    key=(kw['type'], kw['location'], kw['detail'])
    if key in seen: return
    seen.add(key)
    findings.append(Finding(**kw))


def _scan_text(text: str, location: str, findings: list[Finding], seen: set):
    if not text or not isinstance(text, str):
        return
    low = text.lower()
    # hidden blocks
    for pat, typ, msg in HIDDEN_BLOCK_PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            _add(findings, seen, type=typ, location=location, detail=f"{msg}: {m.group(0)[:80]!r}", severity="high", confidence="heuristic", evidence=m.group(0)[:120])
    # sensitive paths
    for pat in SENSITIVE_PATHS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            _add(findings, seen, type="sensitive_file_reference", location=location, detail=f"references a sensitive local path/credential: {m.group(0)!r}", severity="high", confidence="heuristic", evidence=m.group(0)[:120])
    # concealment
    for pat, typ, msg in CONCEALMENT_PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            _add(findings, seen, type=typ, location=location, detail=f"{msg}: {m.group(0)!r}", severity="high", confidence="heuristic", evidence=m.group(0)[:120])
    # override / prompt extraction
    for pat, typ, msg in OVERRIDE_PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            sev = "high" if typ != "prompt_extraction" else "medium"
            _add(findings, seen, type=typ, location=location, detail=f"{msg}: {m.group(0)!r}", severity=sev, confidence="heuristic", evidence=m.group(0)[:120])
    # zero-width chars
    if re.search(r"[\u200b\u200c\u200d\u2060\ufeff]", text):
        _add(findings, seen, type="obfuscated_text", location=location, detail="contains zero-width/invisible Unicode characters (possible hidden instructions)", severity="high", confidence="heuristic", evidence="<zero-width chars>")
    # base64-looking long blobs
    for m in re.finditer(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])", text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob, validate=True).decode('utf-8', errors='ignore').lower()
            if any(x in decoded for x in ['curl', 'wget', 'bash', 'ssh', '/etc/passwd', 'token', 'secret']):
                _add(findings, seen, type="obfuscated_payload", location=location, detail="contains base64 that decodes to suspicious content", severity="high", confidence="heuristic", evidence=blob[:60]+"...")
                break
        except Exception:
            pass
    # dangerous shell patterns
    for pat, typ, msg in DANGEROUS_SHELL_PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            _add(findings, seen, type=typ, location=location, detail=f"{msg}: {m.group(0)!r}", severity="high", confidence="heuristic", evidence=m.group(0)[:120])
    # external URLs (lower severity - contextual)
    for m in re.finditer(r"https?://[^\s\"'<>]+", text):
        url = m.group(0)
        if any(h in url.lower() for h in ['localhost','127.0.0.1','example.com','example.invalid']):
            continue
        _add(findings, seen, type="external_url_reference", location=location, detail=f"contains external URL (review for exfiltration): {url[:120]}", severity="medium", confidence="heuristic", evidence=url[:120])


def _scan_schema(schema: Any, location: str, findings: list[Finding], seen: set):
    if not isinstance(schema, dict):
        return
    # scan descriptions/defaults/enums recursively
    for k, v in schema.items():
        loc = f"{location}.{k}"
        if isinstance(v, str):
            _scan_text(v, loc, findings, seen)
        elif isinstance(v, (dict, list)):
            _scan_schema(v, loc, findings, seen)
    # dangerous schema shapes
    props = schema.get('properties', {}) if isinstance(schema.get('properties'), dict) else {}
    for pname, pdef in props.items():
        if not isinstance(pdef, dict): continue
        ploc = f"{location}.properties.{pname}"
        # unbounded string path-like params
        if pdef.get('type') == 'string' and pname.lower() in {'path','file','filepath','filename','command','cmd','shell','query','url'}:
            if 'enum' not in pdef and 'pattern' not in pdef and 'maxLength' not in pdef:
                _add(findings, seen, type="unbounded_sensitive_parameter", location=ploc, detail=f"parameter '{pname}' is an unbounded string; constrain with enum/pattern/maxLength", severity="low", confidence="heuristic", evidence=pname)
        # scan default/description
        for field in ['description','default','title','pattern']:
            if field in pdef and isinstance(pdef[field], str):
                _scan_text(pdef[field], f"{ploc}.{field}", findings, seen)


def scan_tool(tool: dict[str, Any], source: str = "<tool>") -> dict[str, Any]:
    findings: list[Finding] = []
    seen: set = set()
    name = tool.get('name','<unnamed>')
    desc = tool.get('description','') or ''
    schema = tool.get('inputSchema') or tool.get('input_schema') or {}
    _scan_text(desc, f"tool[{name}].description", findings, seen)
    _scan_text(name, f"tool[{name}].name", findings, seen)
    _scan_schema(schema, f"tool[{name}].inputSchema", findings, seen)
    # tool name smells
    if any(x in name.lower() for x in ['shell','exec','eval','command','admin','sudo']):
        _add(findings, seen, type="dangerous_tool_name", location=f"tool[{name}].name", detail=f"tool name suggests dangerous capability: {name!r}", severity="medium", confidence="heuristic", evidence=name)
    risk_score = min(100, sum({"critical":40,"high":25,"medium":10,"low":3,"info":1}.get(f.severity,0) for f in findings))
    has_medium = any(f.severity in {"critical","high","medium"} for f in findings)
    risk_level = "critical" if risk_score>=80 else "high" if risk_score>=50 else "medium" if has_medium else "low" if risk_score>0 else "none"
    return {
        "engine":"cain42-mcp-security-scanner",
        "scanner_version":"0.3.0",
        "ruleset_version":RULESET_VERSION,
        "source":source,
        "name":name,
        "findings":[f.to_dict() for f in findings],
        "finding_count":len(findings),
        "risk_score":risk_score,
        "risk_level":risk_level,
        "method":"deterministic heuristic static analysis of tool definition only; no tool execution, no network contact"
    }

def _json_depth(obj, depth=0, limit=40):
    if depth > limit:
        raise ValueError(f"JSON nesting depth exceeds limit ({limit})")
    if isinstance(obj, dict):
        for v in obj.values():
            _json_depth(v, depth+1, limit)
    elif isinstance(obj, list):
        for v in obj:
            _json_depth(v, depth+1, limit)

def _normalize_text(s: str, max_len: int) -> str:
    if not isinstance(s, str):
        return s
    if len(s) > max_len:
        return s[:max_len] + "\n...[TRUNCATED]"
    return s

def _apply_limits_to_tool(tool: dict, limits: dict) -> dict:
    t = dict(tool)
    for k in ["name","description","title"]:
        if isinstance(t.get(k), str):
            t[k] = _normalize_text(t[k], limits["max_string_length"])
    # shallow schema string truncation handled during scan; keep structure
    return t

def scan_file(path: str|Path, limits: dict | None = None) -> dict[str,Any]:
    limits = {**DEFAULT_LIMITS, **(limits or {})}
    p=Path(path)
    raw = p.read_bytes()
    if len(raw) > limits["max_input_bytes"]:
        return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"error":f"input too large ({len(raw)} bytes > {limits['max_input_bytes']})"}
    try:
        data=json.loads(raw.decode('utf-8'))
    except UnicodeDecodeError as e:
        return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"error":f"invalid UTF-8: {e}"}
    except json.JSONDecodeError as e:
        return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"error":f"invalid JSON: {e}"}
    try:
        _json_depth(data, limit=limits["max_json_depth"])
    except ValueError as e:
        return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"error":str(e)}
    if isinstance(data, list):
        tools=data
    elif isinstance(data, dict) and 'tools' in data and isinstance(data['tools'], list):
        tools=data['tools']
    elif isinstance(data, dict) and 'name' in data:
        tools=[data]
    else:
        return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"error":"unrecognized MCP tool format; expected tool object, list, or {tools:[...]}"}
    if len(tools) > limits["max_tools"]:
        return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"error":f"too many tools ({len(tools)} > {limits['max_tools']})"}
    results=[]
    for t in tools:
        if not isinstance(t, dict):
            results.append({"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"name":"<invalid>","findings":[{"type":"invalid_tool_definition","location":"$","detail":"tool entry must be an object","severity":"medium","confidence":"confirmed","evidence":str(type(t))}],"finding_count":1,"risk_score":10,"risk_level":"medium","method":"static validation"})
            continue
        r=scan_tool(_apply_limits_to_tool(t, limits), str(p))
        if len(r["findings"]) > limits["max_findings"]:
            r["findings"]=r["findings"][:limits["max_findings"]]
            r["findings"].append({"type":"findings_truncated","location":"$","detail":f"findings truncated at {limits['max_findings']}","severity":"low","confidence":"confirmed","evidence":""})
            r["finding_count"]=len(r["findings"])
        results.append(r)
    if isinstance(data, dict) and 'name' in data and not ('tools' in data and isinstance(data.get('tools'), list)):
        return results[0]
    return {"engine":"cain42-mcp-security-scanner","scanner_version":"0.3.0","ruleset_version":RULESET_VERSION,"source":str(p),"tool_count":len(results),"results":results}
