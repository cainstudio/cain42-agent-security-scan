import json, subprocess, sys, os, pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]

def run_verifier(*args):
    env=os.environ.copy(); env['PYTHONPATH']=str(ROOT/'src')
    return subprocess.run([sys.executable, str(ROOT/'verifier/verify_mcp_eval.py'), *args], text=True, capture_output=True, env=env, cwd=ROOT)

def test_verifier_passes_on_fixture():
    p=run_verifier('--fixture','tests/fixtures_mcp_eval26.json','--scanner','python3 -m cainscan scan --json --mode mcp')
    assert p.returncode==0
    data=json.loads(p.stdout)
    assert data['ok'] is True
    assert data['tp']==14 and data['fp']==0 and data['tn']==12 and data['fn']==0

def test_verifier_detects_fixture_hash_mismatch():
    p=run_verifier('--fixture','tests/fixtures_mcp_eval26.json','--fixture-sha256','0'*64,'--scanner','python3 -m cainscan scan --json --mode mcp')
    assert p.returncode!=0
    data=json.loads(p.stdout)
    assert data['ok'] is False
    assert 'hash mismatch' in data['error']
