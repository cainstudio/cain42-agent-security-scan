from __future__ import annotations
import argparse, json
from pathlib import Path
from .scanner import scan_file as scan_config_file
from .mcp import scan_file as scan_mcp_file

ROOT = Path(__file__).resolve().parents[2]

def _find_attacks_dir() -> Path:
    for c in [Path.cwd() / "attacks", ROOT / "attacks"]:
        if c.exists(): return c
    return Path.cwd() / "attacks"

def cmd_scan(args):
    # auto-detect: if MCP tool shape, use mcp scanner
    data = json.loads(Path(args.config).read_text())
    looks_config = isinstance(data, dict) and any(k in data for k in ['default','rules','server','policy','policies','api_key'])
    is_mcp = False
    if isinstance(data, dict) and ('name' in data and ('description' in data or 'inputSchema' in data or 'input_schema' in data)) and not looks_config:
        is_mcp = True
    elif isinstance(data, dict) and isinstance(data.get('tools'), list) and not looks_config:
        # MCP server tool list
        tools = data['tools']
        if tools and isinstance(tools[0], dict) and ('description' in tools[0] or 'inputSchema' in tools[0] or 'input_schema' in tools[0]):
            is_mcp = True
    elif isinstance(data, list) and data and isinstance(data[0], dict) and ('description' in data[0] or 'inputSchema' in data[0]):
        is_mcp = True
    if args.mode == 'config': is_mcp = False
    if args.mode == 'mcp': is_mcp = True
    if is_mcp:
        limits={'max_input_bytes':args.max_input_bytes,'max_json_depth':args.max_json_depth,'max_tools':args.max_tools}
        result = scan_mcp_file(args.config, limits=limits)
        # normalize to findings list for exit code
        if 'results' in result:
            findings = [f for r in result['results'] for f in r.get('findings',[])]
            payload = result
        else:
            findings = result.get('findings',[])
            payload = result
    else:
        findings_objs = scan_config_file(args.config)
        findings = [f.to_dict() for f in findings_objs]
        payload = {"engine":"cain42-agent-security-scan","mode":"config","source":args.config,"findings":findings,"finding_count":len(findings)}
    fail = [f for f in findings if f.get('severity') in {"critical","high","medium"}] if args.fail_on == "medium" else [f for f in findings if f.get('severity') in {"critical","high"}]
    payload["ok"] = len(fail)==0
    payload["failing_count"] = len(fail)
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"CAIN scan: {args.config} (mode={'mcp' if is_mcp else 'config'})")
        if not findings: print("No findings.")
        for f in findings:
            loc=f.get('location',''); print(f"[{f.get('severity','?').upper()}] {f.get('type') or f.get('rule')} {loc} - {f.get('detail') or f.get('message')}")
        print("Result:", "PASS" if payload["ok"] else "FAIL")
    return 0 if payload["ok"] else 1

def cmd_attacks(args):
    d=_find_attacks_dir(); files=sorted(d.glob('*.json'))
    if args.name:
        p=d/f"{args.name}.json"
        if not p.exists(): print(json.dumps({"error":"not found","name":args.name})); return 2
        print(p.read_text()); return 0
    items=[]
    for f in files:
        try:
            data=json.loads(f.read_text()); items.append({"name":data.get('name',f.stem),"file":str(f),"cases":len(data.get('cases',[])),"description":data.get('description','')})
        except Exception: items.append({"name":f.stem,"file":str(f),"error":"parse_error"})
    print(json.dumps({"attacks":items},indent=2,ensure_ascii=False)); return 0

def build_parser():
    p=argparse.ArgumentParser(prog='cain-scan', description='CAIN-42 Agent/MCP Security Scanner + attack corpus.')
    sub=p.add_subparsers(dest='cmd',required=True)
    s=sub.add_parser('scan', help='Scan a JSON MCP tool definition or agent config')
    s.add_argument('config'); s.add_argument('--json',action='store_true'); s.add_argument('--fail-on',choices=['high','medium'],default='high')
    s.add_argument('--mode',choices=['auto','mcp','config'],default='auto')
    s.add_argument('--max-input-bytes', type=int, default=2000000)
    s.add_argument('--max-json-depth', type=int, default=40)
    s.add_argument('--max-tools', type=int, default=500)
    s.set_defaults(func=cmd_scan)
    a=sub.add_parser('attacks', help='List or show attack corpus'); a.add_argument('--name'); a.set_defaults(func=cmd_attacks)
    return p

def main(argv=None):
    args=build_parser().parse_args(argv); return args.func(args)
if __name__=='__main__': raise SystemExit(main())
