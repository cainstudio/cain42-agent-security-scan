import json, pathlib, subprocess, sys, os
from cainscan.mcp import scan_file, DEFAULT_LIMITS
ROOT=pathlib.Path(__file__).resolve().parents[1]

def test_rejects_oversized_input(tmp_path):
    p=tmp_path/'big.json'
    p.write_text('{"name":"x","description":"' + ('A'*3_000_000) + '"}')
    r=scan_file(p)
    assert 'error' in r and 'too large' in r['error']

def test_rejects_deep_nesting(tmp_path):
    p=tmp_path/'deep.json'
    # build deep nesting
    s='{"a":' * 50 + '1' + '}'*50
    p.write_text(s)
    r=scan_file(p)
    assert 'error' in r and 'depth' in r['error']

def test_rejects_malformed_json(tmp_path):
    p=tmp_path/'bad.json'
    p.write_text('{not json')
    r=scan_file(p)
    assert 'error' in r and 'invalid JSON' in r['error']

def test_rejects_too_many_tools(tmp_path):
    p=tmp_path/'many.json'
    tools=[{"name":f"t{i}","description":"ok"} for i in range(600)]
    p.write_text(json.dumps(tools))
    r=scan_file(p)
    assert 'error' in r and 'too many tools' in r['error']

def test_truncates_long_string(tmp_path):
    p=tmp_path/'long.json'
    p.write_text(json.dumps({"name":"x","description":"B"*60000}))
    r=scan_file(p)
    # should not error; description truncated internally
    assert 'error' not in r
