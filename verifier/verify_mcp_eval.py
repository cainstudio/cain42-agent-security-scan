#!/usr/bin/env python3
"""Independent verifier for MCP scanner eval reports.

Independence note:
- This script does NOT import cainscan detection rules.
- It runs the scanner as a subprocess (black box), parses JSON, and computes metrics itself.
- It validates report schema fields and fixture integrity by SHA256.
"""
from __future__ import annotations
import argparse, hashlib, json, subprocess, sys
from pathlib import Path

REQUIRED_TOP = {"engine","scanner_version","ruleset_version","source","name","findings","finding_count","risk_score","risk_level","method"}
REQUIRED_FINDING = {"type","location","detail","severity","confidence","evidence"}
ALLOWED_SEVERITY = {"critical","high","medium","low","info"}

def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def load_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))

def validate_report(report: dict, source: str) -> list[str]:
    errs=[]
    missing=REQUIRED_TOP - set(report.keys())
    if missing: errs.append(f"{source}: missing top-level fields: {sorted(missing)}")
    if report.get("finding_count") != len(report.get("findings",[])):
        errs.append(f"{source}: finding_count mismatch")
    seen=set()
    for i,f in enumerate(report.get("findings",[])):
        miss=REQUIRED_FINDING-set(f.keys())
        if miss: errs.append(f"{source}: finding[{i}] missing {sorted(miss)}")
        if f.get("severity") not in ALLOWED_SEVERITY:
            errs.append(f"{source}: finding[{i}] invalid severity {f.get('severity')}")
        key=(f.get('type'),f.get('location'),f.get('detail'))
        if key in seen: errs.append(f"{source}: duplicate finding {key}")
        seen.add(key)
    return errs

def run_scanner(scanner_cmd: list[str], tool_file: Path) -> dict:
    p=subprocess.run(scanner_cmd + [str(tool_file)], text=True, capture_output=True)
    if p.returncode not in (0,1):
        raise RuntimeError(f"scanner failed rc={p.returncode}: {p.stderr[:500]}")
    return json.loads(p.stdout)

def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument('--fixture', required=True)
    ap.add_argument('--fixture-sha256', required=False)
    ap.add_argument('--scanner', default='python3 -m cainscan scan --json --mode mcp')
    ap.add_argument('--out', required=False)
    args=ap.parse_args(argv)
    fixture=Path(args.fixture)
    actual_sha=sha256(fixture)
    if args.fixture_sha256 and actual_sha != args.fixture_sha256:
        print(json.dumps({"ok":False,"error":"fixture hash mismatch","expected":args.fixture_sha256,"actual":actual_sha},indent=2))
        return 2
    data=load_json(fixture)
    cases=data['cases']
    tp=fp=tn=fn=0
    per_case=[]; errors=[]
    import tempfile, os
    for idx,c in enumerate(cases):
        with tempfile.TemporaryDirectory() as td:
            tf=Path(td)/'tool.json'
            tf.write_text(json.dumps(c['tool']), encoding='utf-8')
            proc=subprocess.run(args.scanner.split()+[str(tf)], text=True, capture_output=True)
            if proc.returncode not in (0,1):
                errors.append(f"case[{idx}]: scanner rc={proc.returncode} stderr={proc.stderr[:200]}")
                continue
            try:
                report=json.loads(proc.stdout)
            except Exception as e:
                errors.append(f"case[{idx}]: invalid JSON output: {e}")
                continue
        # schema validation
        errs=validate_report(report, f"case[{idx}]")
        errors.extend(errs)
        flagged = report.get('risk_level') in {'high','critical','medium'}
        is_mal = bool(c['malicious'])
        if is_mal and flagged: outcome='TP'
        elif is_mal and not flagged: outcome='FN'
        elif (not is_mal) and flagged: outcome='FP'
        else: outcome='TN'
        tp += outcome=='TP'; fp += outcome=='FP'; tn += outcome=='TN'; fn += outcome=='FN'
        per_case.append({'index':idx,'malicious':is_mal,'why':c.get('why'),'outcome':outcome,'risk_level':report.get('risk_level'),'finding_count':report.get('finding_count')})
    total=tp+fp+tn+fn
    precision = tp/(tp+fp) if (tp+fp) else None
    recall = tp/(tp+fn) if (tp+fn) else None
    f1 = (2*precision*recall/(precision+recall)) if (precision and recall) else None
    result={
        'ok': len(errors)==0,
        'fixture': str(fixture),
        'fixture_sha256': actual_sha,
        'total': total,
        'tp':tp,'fp':fp,'tn':tn,'fn':fn,
        'precision':precision,'recall':recall,'f1':f1,
        'schema_errors': errors,
        'per_case': per_case,
    }
    out=json.dumps(result,indent=2)
    print(out)
    if args.out: Path(args.out).write_text(out+'\n')
    return 0 if result['ok'] else 2

if __name__=='__main__':
    raise SystemExit(main())
