#!/usr/bin/env python3
"""CI macOS: compile recompilable targets, hash outputs, never publish binaries.
Build WITHOUT --check: exit 1 from --check means 'compiled but differs from
outputs.lock' (different SDK/toolchain), not a compile failure. We classify
each target: compiled-lock-match / compiled-differs-lock / failed, and record
lock sha/size beside ours. Apple inputs never downloaded into artifacts."""
import hashlib, json, os, subprocess, sys, urllib.request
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
def read_lock():
    lock={}
    for line in (TOP/'release/build/outputs.lock').read_text().splitlines():
        parts=line.split()
        if len(parts)==3 and len(parts[0])==64: lock[parts[2]]=(parts[0],int(parts[1]))
    return lock

def fetch_verified(url,dst,want):
    dst=TOP/dst
    if dst.is_file() and sha(dst)==want: print('cached',dst); return True
    dst.parent.mkdir(parents=True,exist_ok=True)
    for attempt in range(3):
        try:
            urllib.request.urlretrieve(url,dst)
            if sha(dst)==want: print('fetched',dst); return True
            print('sha mismatch',dst,sha(dst))
        except Exception as e: print('fetch failed',url,e)
    return False
def seal_metal_llvm(report):
    import shutil
    src=TOP/'build/metal-llvm/payload'
    if not src.is_dir(): return
    dst=TOP/'store/artifacts/metal-llvm-15.0.7-1071611f/payload'
    dst.parent.mkdir(parents=True,exist_ok=True)
    if dst.exists(): shutil.rmtree(dst)
    shutil.copytree(src,dst)
    code,out=run([sys.executable,'release/lock.py','hash',str(dst)])
    new=out.strip().splitlines()[-1].strip() if out.strip() else ''
    if code==0 and len(new)==64:
        row=TOP/'release/inputs/common/metal_llvm'
        # Row file = comment line(s) + one 'SHA256 PATH' line. Replace only
        # the hash on the data line: replacing the first token overall hits
        # the '#' of the comment and breaks lock.py parsing for every
        # following target (run #5: live-text + runtime-helpers).
        lines=[]
        for line in row.read_text().splitlines():
            parts=line.split()
            if parts and not line.lstrip().startswith('#') and len(parts)>=2:
                line=new+' '+' '.join(parts[1:])
            lines.append(line)
        row.write_text('\n'.join(lines)+'\n')
        report.setdefault('resealed_rows',[]).append({'row':'metal_llvm','sha256':new,'note':'CI-compiled payload differs from pin; resealed in checkout only'})
        print('resealed metal_llvm row to CI payload',new)
def main():
    # third-party deps: llvm 15/21 sparse pins fix metal-llvm/llvm-*/dyld targets
    for dep in ['zstd','dyld','AvailabilityVersions','llvm-project-15','llvm-project-21']:
        code,out=run([sys.executable,'third_party/fetch',dep])
        print('fetch',dep,code)
    fetch_verified('https://github.com/frida/frida/releases/download/17.25.0/frida-gum-devkit-17.25.0-macos-x86_64.tar.xz',
      'store/artifacts/frida-gum-devkit-17.25.0-macos-x86_64-9b5aa3fc0814/frida-gum-devkit-17.25.0-macos-x86_64.tar.xz',
      '9b5aa3fc08149a1bc972a25a81f87f170f7205e2f805498475ee012d7825c8f5')
    fetch_verified('https://git.musl-libc.org/cgit/musl/plain/include/elf.h?h=v1.2.5',
      'store/inputs/ipxe-src/host-include/elf.h',
      'ebfb1791bae850a20dbd4ede3908365d63a38c3677f89397d36ea5a706ec6f4a')
    report={'doctor_before':doctor()[1],'targets':[],'made_on_mac_tests':[]}
    table=json.loads((TOP/'release/build/targets.json').read_text())['targets']
    lock=read_lock()
    names=[n for n,t in table.items() if 'x86_64' in str(t.get('arch','')) and not t.get('needs')]
    only=os.environ.get('PTECH_TARGETS','').split()
    if only: names=[n for n in names if n in only]
    names.sort(key=lambda n: n!='metal-llvm')
    if 'live-text' in names and 'metal-llvm' not in names:
        seal_metal_llvm(report)  # uses actions/cache-restored build/metal-llvm if present
    for n in names:
        code,out=run([sys.executable,'release/build/build',n])
        outs=[]; match=True; declared=table[n].get('outputs',[])
        d=TOP/'build'/n
        for rel in declared:
            p=d/rel
            if p.is_file():
                s,z=sha(p),p.stat().st_size
                want=lock.get(f'{n}/{rel}')
                ok=want==(s,z); match=match and ok
                outs.append({'file':rel,'sha256':s,'size':z,'lock':want,'lock_match':ok})
            else:
                match=False; outs.append({'file':rel,'missing':True})
        if code==0 and outs and all('sha256' in o for o in outs):
            status='compiled-lock-match' if match else 'compiled-differs-lock'
        elif 'is not there' in out and ('oclp_hardware' in out or 'tahoe_os_cache' in out):
            status='blocked-store-apple'
        else:
            status='failed'
        report['targets'].append({'name':n,'exit':code,'status':status,'outputs':outs,'log_tail':out})
        print(n,status,code,len(outs))
        if n=='metal-llvm' and status.startswith('compiled'): seal_metal_llvm(report)
    for test in ['release/tests/test_make_on_mac.py','release/tests/test_qemu_reference.py']:
        code,out=run([sys.executable,'-m','unittest','-v',test.replace('/','.').removesuffix('.py')])
        report['made_on_mac_tests'].append({'test':test,'exit':code,'log_tail':out})
        print(test,code)
    report['summary']={s:sum(1 for t in report['targets'] if t['status']==s)
                       for s in ['compiled-lock-match','compiled-differs-lock','failed','blocked-store-apple']}
    report['doctor_after']=doctor()[1]
    (TOP/'ptech-ci-report.json').write_text(json.dumps(report,indent=1))
    print('summary',report['summary'],'targets',len(report['targets']))
if __name__=='__main__': main()
