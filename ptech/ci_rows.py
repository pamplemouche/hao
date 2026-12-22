#!/usr/bin/env python3
"""CI macOS: compile recompilable targets, hash outputs, never publish binaries.
Build WITHOUT --check: exit 1 from --check means 'compiled but differs from
outputs.lock' (different SDK/toolchain), not a compile failure. We classify
each target: compiled-lock-match / compiled-differs-lock / failed, and record
lock sha/size beside ours. Apple inputs never downloaded into artifacts."""
import hashlib, json, os, subprocess, sys, time, urllib.request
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

# musl elf.h (netboot-booter only: iPXE's host elf2efi; live-text and
# runtime-helpers resolve no iPXE/musl input). Primary + GitHub mirror;
# the sha pin makes the mirror trustless. Verified 2026-12-22: both serve
# the pinned 85,553 bytes.
ELFH_URLS=['https://git.musl-libc.org/cgit/musl/plain/include/elf.h?h=v1.2.5',
           'https://raw.githubusercontent.com/kraj/musl/v1.2.5/include/elf.h']
ELFH_SHA='ebfb1791bae850a20dbd4ede3908365d63a38c3677f89397d36ea5a706ec6f4a'
def fetch_verified(urls,dst,want,rounds=3,timeout=30,delay=5):
    """Fetch DST from URLS (str or list, tried in order each round) until
    its sha256 is WANT. Per-socket timeout (urlretrieve had none: run #6
    burned 3 long musl timeouts), backoff between rounds, download to a
    sibling temp + atomic rename only after the sha matches, so a timed
    out/partial file never lands at DST and poisons the actions/cache
    copy (build-ipxe.sh used to trust any existing elf.h)."""
    if isinstance(urls,str): urls=[urls]
    dst=TOP/dst
    if dst.is_file() and sha(dst)==want: print('cached',dst); return True
    dst.parent.mkdir(parents=True,exist_ok=True)
    tmp=dst.with_name(dst.name+'.part')
    for rnd in range(rounds):
        for url in urls:
            try:
                req=urllib.request.Request(url,headers={'User-Agent':'ptech-ci-rows'})
                h=hashlib.sha256()
                with urllib.request.urlopen(req,timeout=timeout) as r,open(tmp,'wb') as f:
                    for b in iter(lambda:r.read(1<<20),b''):
                        f.write(b); h.update(b)
                if h.hexdigest()==want:
                    os.replace(tmp,dst); print('fetched',dst,'from',url); return True
                print('sha mismatch',url,h.hexdigest())
            except Exception as e: print('fetch failed',url,repr(e))
            tmp.unlink(missing_ok=True)
        if rnd+1<rounds and delay: time.sleep(delay*(rnd+1))
    return False
def blocked_fetch(name,fetch_ok):
    """Labels of NAME's fetched inputs that failed, [] if it may build.
    A failed download is a fetch block, not a compile 'failed' (run #6
    mislabelled these); callers must not ignore fetch_verified's return."""
    need={'netboot-booter':['elf_h'],
          'runtime-helpers':['frida_x86_devkit','frida_arm64_devkit','frida_gum'],
          'metal-wrapper':['oclp_hardware']}
    return [k for k in need.get(name,[]) if not fetch_ok.get(k,True)]
def reseal_row(row_rel,new,report,name,note):
    """Replace only the hash on the row's single data line, preserving every
    comment (incl. '# hash: without ...'). Replacing the first token overall
    hits the '#' of the first comment and lock.py rows() then rejects the
    whole lock folder for every following target (run #5: live-text +
    runtime-helpers died, netboot-booter survived: it resolves no row).
    Validate with lock.py's own parse rule before writing; fail loud."""
    row=TOP/row_rel; lines=[]; done=0
    for line in row.read_text().splitlines():
        parts=line.split('#',1)[0].split()
        if parts and not line.lstrip().startswith('#'):
            assert len(parts)==2,(row_rel,line)
            line=new+' '+parts[1]; done+=1
        lines.append(line)
    assert done==1,(row_rel,done)
    text='\n'.join(lines)+'\n'
    data=[l.split('#',1)[0].split() for l in text.splitlines()
          if not l.lstrip().startswith('#')]
    data=[d for d in data if d]
    assert len(data)==1 and len(data[0])==2 and data[0][0]==new,(row_rel,data)
    row.write_text(text)
    report.setdefault('resealed_rows',[]).append(
        {'row':name,'sha256':new,'note':note})
    print('resealed',name,'row in checkout only',new)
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
        reseal_row('release/inputs/common/metal_llvm',new,report,'metal_llvm',
                   'CI-compiled payload differs from pin; resealed in checkout only')
def prepare_metal_wrapper(report):
    """metal-wrapper needs row oclp_hardware (25G342): payload/.../MetalOld.dylib.
    Producer is public-input only: PatcherSupportPkg 2.0.5 Universal-Binaries.dmg
    (854 MB, dortania release, sha-pinned in docs/inputs.md) + OCLP source
    payloads/Tools/RSRRepair (third_party/OpenCore-Legacy-Patcher, sparse /*).
    Build the full artifact into its pinned store path, verify with lock.py
    path (hash scope: without build.json); reseal in checkout only if the CI
    remake differs. Apple binaries stay in the runner store, never uploaded:
    the workflow artifact is hashes/logs only."""
    import shutil
    dst=TOP/'store/artifacts/oclp-hardware-20261201'
    if dst.is_dir():
        code,out=run([sys.executable,'release/lock.py','path',
                      'release/inputs/25G342','oclp_hardware'])
        if code==0: print('oclp_hardware cached, lock match'); return True
        shutil.rmtree(dst)
    if not fetch_verified(
        'https://github.com/dortania/PatcherSupportPkg/releases/download/2.0.5/Universal-Binaries.dmg',
        'store/inputs/psp-2.0.5/Universal-Binaries.dmg',
        '1c290781bc726759ff37a110ffcb7182a6c6fd3d8ebce112d134d482c8de52a3'):
        return False
    code,out=run([sys.executable,'third_party/fetch','OpenCore-Legacy-Patcher'])
    print('fetch OpenCore-Legacy-Patcher',code)
    rsr=TOP/'third_party/OpenCore-Legacy-Patcher/payloads/Tools/RSRRepair'
    if code!=0 or not rsr.exists():
        print('RSRRepair absent',rsr); return False
    mount=TOP/'build/psp-root'; mount.mkdir(parents=True,exist_ok=True)
    code,out=run(['hdiutil','attach','-readonly','-nobrowse',
                  '-mountpoint',str(mount),
                  str(TOP/'store/inputs/psp-2.0.5/Universal-Binaries.dmg')])
    if code!=0: print('hdiutil attach failed',out[-1000:]); return False
    try:
        dst.parent.mkdir(parents=True,exist_ok=True)
        code,out=run([sys.executable,'-I',
                      'release/host-tools/oclp-hardware/oclp-hardware','build',
                      '--psp-root',str(mount),
                      '--psp-archive','store/inputs/psp-2.0.5/Universal-Binaries.dmg',
                      '--rsr-repair',str(rsr),'--out',str(dst)])
        print('oclp-hardware build',code,out[-1000:])
        if code!=0: return False
    finally:
        run(['hdiutil','detach',str(mount)])
    code,out=run([sys.executable,'release/lock.py','path',
                  'release/inputs/25G342','oclp_hardware'])
    if code==0:
        report.setdefault('store_prepared',[]).append(
            {'row':'oclp_hardware','lock_match':True})
        print('oclp_hardware lock match'); return True
    print('oclp_hardware differs from pin:',out[-1000:])
    import runpy
    lock=runpy.run_path(str(TOP/'release/lock.py'))
    new=lock['row_hash'](str(TOP/'release/inputs/25G342'),
                         'oclp_hardware',str(dst))
    reseal_row('release/inputs/25G342/oclp_hardware',new,report,'oclp_hardware',
               'CI remake from PSP 2.0.5 + OCLP RSRRepair differs from pin; resealed in checkout only')
    return True
# Rows whose store piece is Apple-derived and cannot be fetched/built in CI
# from public inputs: preflight-classify instead of a misleading 'failed'.
# live_text_inputs: MPSNDArray metallib + TextRecognition detector from the
# 27.2.1 System + OCLP MTLCompilerService (producer needs a System root).
# tahoe_os_cache_x86_64h: ripatch rebuild from the 25G342 InstallAssistant
# (unpack-installer full System tree) - on-Mac store placement, not CI.
APPLE_STORE_ROWS={'live-text':['live_text_inputs'],
                  'tahoe-kc-builder':['tahoe_os_cache_x86_64h']}
def row_store_path(name):
    for lock in ('release/inputs/golden/26B131','release/inputs/25G342',
                 'release/inputs/common'):
        f=TOP/lock/name
        if f.is_file():
            for line in f.read_text().splitlines():
                parts=line.split('#',1)[0].split()
                if parts and not line.lstrip().startswith('#') and len(parts)==2:
                    return parts[1]
    return None
def main():
    # third-party deps: llvm 15/21 sparse pins fix metal-llvm/llvm-*/dyld targets
    # frida-gum: runtime-helpers compiles against gumx86relocator.h from the
    # sparse checkout (third_party.frida_gum()); without this fetch it dies
    # 'third_party/frida-gum is ..., not <pin>' after the reseal fix.
    fetch_ok={}
    for dep in ['zstd','dyld','AvailabilityVersions','llvm-project-15','llvm-project-21','frida-gum']:
        code,out=run([sys.executable,'third_party/fetch',dep])
        print('fetch',dep,code)
        if dep=='frida-gum': fetch_ok['frida_gum']=(code==0)
    fetch_ok['frida_x86_devkit']=fetch_verified('https://github.com/frida/frida/releases/download/17.25.0/frida-gum-devkit-17.25.0-macos-x86_64.tar.xz',
      'store/artifacts/frida-gum-devkit-17.25.0-macos-x86_64-9b5aa3fc0814/frida-gum-devkit-17.25.0-macos-x86_64.tar.xz',
      '9b5aa3fc08149a1bc972a25a81f87f170f7205e2f805498475ee012d7825c8f5')
    # runtime-helpers target() resolves BOTH devkit rows; x86 alone (run #5
    # fetch list) leaves shared_cache_frida_arm64_devkit 'is not there'.
    fetch_ok['frida_arm64_devkit']=fetch_verified('https://github.com/frida/frida/releases/download/17.25.0/frida-gum-devkit-17.25.0-macos-arm64.tar.xz',
      'store/artifacts/frida-gum-devkit-17.25.0-macos-arm64-e086360a6f61/frida-gum-devkit-17.25.0-macos-arm64.tar.xz',
      'e086360a6f611b6e36fb92291611e04e009ed1249b8500c71e4e6eff8ed34a62')
    fetch_ok['elf_h']=fetch_verified(ELFH_URLS,
      'store/inputs/ipxe-src/host-include/elf.h',ELFH_SHA)
    report={'doctor_before':doctor()[1],'targets':[],'made_on_mac_tests':[]}
    table=json.loads((TOP/'release/build/targets.json').read_text())['targets']
    lock=read_lock()
    names=[n for n,t in table.items() if 'x86_64' in str(t.get('arch','')) and not t.get('needs')]
    only=os.environ.get('PTECH_TARGETS','').split()
    if only: names=[n for n in names if n in only]
    names.sort(key=lambda n: n!='metal-llvm')
    if 'live-text' in names and 'metal-llvm' not in names:
        seal_metal_llvm(report)  # uses actions/cache-restored build/metal-llvm if present
    if 'metal-wrapper' in names:
        fetch_ok['oclp_hardware']=prepare_metal_wrapper(report)
    report['fetch_ok']=fetch_ok
    for n in names:
        missing=[r for r in APPLE_STORE_ROWS.get(n,[])
                 if not (TOP/(row_store_path(r) or '')).exists()]
        if missing:
            report['targets'].append({'name':n,'exit':None,
                'status':'blocked-store-apple','outputs':[],
                'missing_rows':missing,
                'log_tail':'preflight: Apple store row(s) absent in CI: '
                           +', '.join(missing)})
            print(n,'blocked-store-apple (preflight)',missing)
            continue
        unfetched=blocked_fetch(n,fetch_ok)
        if unfetched:
            report['targets'].append({'name':n,'exit':None,
                'status':'blocked-fetch','outputs':[],
                'missing_rows':unfetched,
                'log_tail':'preflight: fetched input(s) unavailable: '
                           +', '.join(unfetched)})
            print(n,'blocked-fetch (preflight)',unfetched)
            continue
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
        elif 'is not there' in out:
            # lock.py path(): '<lock>: <path> is not there (<row>)' - any
            # absent store row is a store block, not a compile failure.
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
                       for s in ['compiled-lock-match','compiled-differs-lock','failed','blocked-store-apple','blocked-fetch']}
    report['doctor_after']=doctor()[1]
    (TOP/'ptech-ci-report.json').write_text(json.dumps(report,indent=1))
    print('summary',report['summary'],'targets',len(report['targets']))
if __name__=='__main__': main()
