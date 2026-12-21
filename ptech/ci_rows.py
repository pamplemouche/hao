#!/usr/bin/env python3
"""CI macOS: compile recompilable targets, hash outputs, never publish binaries.
Made-on-mac producers are only inventoried/tested where portable; Apple inputs
are never downloaded into artifacts. Exit 0 if doctor ran and report written;
individual target failures are recorded, not hidden."""
import hashlib, json, os, subprocess, sys
from pathlib import Path
TOP=Path(__file__).resolve().parents[1]
def run(cmd):
    p=subprocess.run(cmd,cwd=TOP,text=True,capture_output=True)
    return p.returncode,(p.stdout+p.stderr)[-4000:]
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
def doctor():
    code,out=run([sys.executable,'ptech/intel_doctor.py','--runtime','beta1','--json'])
    try: return code,json.loads(out[out.index('{'):])
    except Exception: return code,{'raw':out}
def main():
    report={'doctor_before':doctor()[1],'targets':[],'made_on_mac_tests':[]}
    table=json.loads((TOP/'release/build/targets.json').read_text())['targets']
    names=[n for n,t in table.items() if 'x86_64' in str(t.get('arch','')) and not t.get('needs')]
    only=os.environ.get('PTECH_TARGETS','').split()
    if only: names=[n for n in names if n in only]
    for n in names:
        code,out=run([sys.executable,'release/build/build',n,'--check'])
        outs=[]
        d=TOP/'build'/n
        if d.exists():
            for p in sorted(d.rglob('*')):
                if p.is_file(): outs.append({'file':str(p.relative_to(d)),'sha256':sha(p),'size':p.stat().st_size})
        report['targets'].append({'name':n,'exit':code,'outputs':outs,'log_tail':out})
        print(n,code,len(outs))
    for test in ['release/tests/test_make_on_mac.py','release/tests/test_qemu_reference.py']:
        code,out=run([sys.executable,'-m','pytest','-q',test])
        report['made_on_mac_tests'].append({'test':test,'exit':code,'log_tail':out})
    report['doctor_after']=doctor()[1]
    Path('ptech-ci-report.json').write_text(json.dumps(report,indent=1))
    print('report ptech-ci-report.json targets',len(report['targets']))
if __name__=='__main__': main()
