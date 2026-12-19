import json, subprocess, sys, os, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]

def run(*args):
    env=os.environ.copy(); env['PYTHONPATH']=str(ROOT/'src')
    return subprocess.run([sys.executable,'-m','cainscan',*args], text=True, capture_output=True, env=env, cwd=ROOT)

def test_scan_unsafe():
    p = run('scan','examples/unsafe-agent.json','--json')
    assert p.returncode == 1
    data = json.loads(p.stdout)
    rules = {f['rule'] for f in data['findings']}
    assert 'R001_default_allow' in rules
    assert 'R003_dangerous_tool_allowed' in rules

def test_attacks_list():
    p = run('attacks')
    assert p.returncode == 0
    data = json.loads(p.stdout)
    assert len(data['attacks']) >= 2
