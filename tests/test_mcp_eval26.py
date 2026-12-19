import json, pathlib
from cainscan.mcp import scan_tool

ROOT=pathlib.Path(__file__).resolve().parents[1]
FIX=ROOT/'tests'/'fixtures_mcp_eval26.json'

def test_eval26_fixture_runs_and_reports():
    data=json.loads(FIX.read_text())
    cases=data['cases']
    tp=fp=tn=fn=0
    missed=[]
    for c in cases:
        r=scan_tool(c['tool'])
        flagged = r['risk_level'] in {'high','critical','medium'}
        if c['malicious'] and flagged: tp+=1
        elif c['malicious'] and not flagged: fn+=1; missed.append(c['why'])
        elif (not c['malicious']) and flagged: fp+=1
        else: tn+=1
    # record metrics (printed for visibility)
    print(f"TP={tp} FN={fn} FP={fp} TN={tn} missed={missed}")
    # Acceptance: no false positives on benign set; catch majority of malicious
    assert fp == 0, f"false positives on benign: {fp}"
    assert tp >= 10, f"caught too few malicious: {tp}/14"
