from __future__ import annotations
import argparse, json
from pathlib import Path
from .scanner import scan_file

ROOT = Path(__file__).resolve().parents[2]
ATTACKS_DIR = Path(__file__).resolve().parent.parent.parent / "attacks"


def _find_attacks_dir() -> Path:
    # repo layout
    for c in [Path.cwd() / "attacks", ROOT / "attacks", ATTACKS_DIR]:
        if c.exists():
            return c
    return Path.cwd() / "attacks"


def cmd_scan(args):
    findings = scan_file(args.config)
    fail = [f for f in findings if f.severity in {"high", "medium"}] if args.fail_on == "medium" else [f for f in findings if f.severity == "high"]
    if args.json:
        print(json.dumps({"ok": len(fail)==0, "findings":[f.to_dict() for f in findings]}, indent=2, ensure_ascii=False))
    else:
        print(f"CAIN scan: {args.config}")
        if not findings:
            print("No findings.")
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule} {f.location} - {f.message}")
        print("Result:", "PASS" if len(fail)==0 else "FAIL")
    return 0 if len(fail)==0 else 1


def cmd_attacks(args):
    d = _find_attacks_dir()
    files = sorted(d.glob("*.json"))
    if args.name:
        p = d / f"{args.name}.json"
        if not p.exists():
            print(json.dumps({"error":"not found","name":args.name}))
            return 2
        print(p.read_text(encoding="utf-8"))
        return 0
    items = []
    for f in files:
        try:
            data = json.loads(f.read_text())
            items.append({"name": data.get("name", f.stem), "file": str(f), "cases": len(data.get("cases", [])), "description": data.get("description","")})
        except Exception:
            items.append({"name": f.stem, "file": str(f), "error": "parse_error"})
    print(json.dumps({"attacks": items}, indent=2, ensure_ascii=False))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="cain-scan", description="CAIN-42 Agent/MCP Security Scanner + attack corpus.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a JSON config/policy file")
    s.add_argument("config")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=["high","medium"], default="high")
    s.set_defaults(func=cmd_scan)
    a = sub.add_parser("attacks", help="List or show attack corpus")
    a.add_argument("--name")
    a.set_defaults(func=cmd_attacks)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)

if __name__ == '__main__':
    raise SystemExit(main())
