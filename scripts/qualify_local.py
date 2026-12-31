#!/usr/bin/env python3
"""One-command isolated operator rehearsal. Synthetic fixture only; no production changes."""
from __future__ import annotations
import argparse, contextlib, json, os, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.build import build
from scripts.make_fixture import make
from shared import contract as c
from shared import references as refs

RESERVE=512<<20
CEILING=128<<20

class Rehearsal:
    def __init__(self,parent,floor,require_nonboot=True):
        parent=Path(parent)
        c.require(parent.is_absolute() and parent.resolve(strict=True)==parent and parent.is_dir() and parent!=Path('/'),
                  'select a real, existing, explicit data-volume directory')
        c.require(type(floor) is int and floor>=0,'invalid floor')
        with refs.directory(parent) as fd:
            self.device=os.fstat(fd).st_dev
            self.boot_distinct=self.device!=Path('/').stat().st_dev
            c.require(self.boot_distinct or not require_nonboot,'refusing rehearsal on boot filesystem')
            self.free_start=shutil.disk_usage(parent).free
            c.require(self.free_start>=floor+RESERVE,'insufficient rehearsal reserve above free-space floor')
        self.root=Path(tempfile.mkdtemp(prefix='phoenix-rehearsal-',dir=parent))
        with refs.directory(self.root) as fd:
            c.require(os.fstat(fd).st_dev==self.device,'rehearsal device changed')
            os.fchmod(fd,0o700); os.fsync(fd)
        c.fsync_dir(parent)
        self.floor=floor; self.steps=[]; self.hashes={}
        self.tmp=c.private_dir(self.root/'tmp',True)
        self.env={**os.environ,'TMPDIR':str(self.tmp),'TMP':str(self.tmp),'TEMP':str(self.tmp)}
        self.started=time.monotonic()
        self.evidence=self.root/'qualification.json'
        self.save('running')

    def save(self,state):
        data={'protocol':'phoenix.local-rehearsal/v1','state':state,'scope':'synthetic-test-keys-local-loopback-only',
              'boot_device_distinct':self.boot_distinct,'data_device':self.device,
              'free_start_bytes':self.free_start,'free_current_bytes':shutil.disk_usage(self.root).free,
              'elapsed_seconds':round(time.monotonic()-self.started,3),'build_sha256':self.hashes,'steps':self.steps,
              'production_handoff_qualified':False,'lan_qualified':False,'physical_boot_qualified':False,'uat_ready':False,
              'fixture_only':True,'real_vault_modified':False}
        c.atomic_bytes(self.evidence,c.canonical(data),0o400)
        return data

    def step(self,name,fn):
        t=time.monotonic()
        print('PHOENIX rehearsal: '+name, file=sys.stderr,flush=True)
        try: result=fn()
        except BaseException as exc:
            self.steps.append({'name':name,'state':'failed','seconds':round(time.monotonic()-t,3),
                               'error_type':type(exc).__name__})
            self.save('failed'); raise
        self.steps.append({'name':name,'state':'pass','seconds':round(time.monotonic()-t,3)})
        self.save('running'); return result

    def invoke(self,app,*args,expected=0,reason=None):
        cmd=[sys.executable,'-I','-B',str(app),*map(str,args)]
        proc=subprocess.Popen(cmd,cwd=self.root,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try: out,err=proc.communicate(timeout=60)
        except (subprocess.TimeoutExpired,KeyboardInterrupt):
            # Own a new process group so a timed-out receiver cannot leave its
            # isolated candidate process running. Never stop unrelated services.
            with contextlib.suppress(ProcessLookupError): os.killpg(proc.pid,signal.SIGKILL)
            proc.communicate(timeout=5); raise
        c.require(proc.returncode==expected,'unexpected subprocess status: '+str(app.name)+' '+str(args[0]))
        if reason: c.require(reason.encode() in err,'negative control failed for unexpected reason')
        return c.parse(out) if expected==0 else None

    def probe(self,target,stage):
        ready=self.root/(stage+'-ready.json')
        installed=target/'bootstrap'/'tada-core.pyz'
        # Actual separately owned process; no existing services or fixed port.
        proc=subprocess.Popen([sys.executable,'-I','-B',str(installed),'serve','--target',str(target),
                               '--port','0','--ready-file',str(ready)],cwd=self.root,env=self.env,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+20
            while not ready.exists():
                c.require(proc.poll() is None and time.monotonic()<deadline,'installed service failed to become ready')
                time.sleep(0.05)
            info=c.parse(c.small(ready,1024)); c.require(info['pid']==proc.pid and type(info['port']) is int and
                                                        0<info['port']<=65535,'invalid owned readiness marker')
            base='http://127.0.0.1:'+str(info['port'])
            token=c.small(target/'admin.token',256).decode('ascii').strip()
            active=c.parse(c.small(target/'active.json',2*c.MAX_PLAN))
            opener=build_opener(ProxyHandler({}))
            def request(path,auth=False,limit=4096):
                headers={'Authorization':'Bearer '+token} if auth else {}
                with opener.open(Request(base+path,headers=headers),timeout=3) as response:
                    data=response.read(limit+1); c.require(len(data)<=limit,'probe response exceeds limit')
                    return data
            health=c.parse(request('/health'))
            c.require(health['state']=='ready' and health['instance_id']==active['instance_id'],'service identity mismatch')
            try: request('/catalogue')
            except HTTPError as exc:
                c.require(exc.code==401,'unexpected auth refusal'); exc.close()
            else: raise c.ContractError('anonymous catalogue access')
            catalogue=c.parse(request('/catalogue',True,2*c.MAX_PLAN))['resources']
            c.require(catalogue==active['catalogue'],'catalogue mismatch')
            for n in catalogue:
                data=request('/resource/'+n['id'],True,n['bytes'])
                c.require(len(data)==n['bytes'] and c.digest(data)==n['sha256'],'resource integrity mismatch')
            c.require(proc.poll() is None,'service died during probe')
            return {'id':active['instance_id'],'catalogue_sha256':c.digest(c.canonical(catalogue))}
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait(timeout=5); raise c.ContractError('owned service did not stop normally')

    @contextlib.contextmanager
    def withdraw(self,*paths):
        moved=[]
        try:
            for p in paths:
                dest=p.with_name(p.name+'-withdrawn')
                c.require(not dest.exists() and not dest.is_symlink(),'withdrawal destination collision')
                p.rename(dest); c.fsync_dir(p.parent); moved.append((p,dest))
            yield
        finally:
            for p,dest in reversed(moved):
                c.require(not p.exists() and not p.is_symlink(),'withdrawal restoration collision')
                dest.rename(p); c.fsync_dir(p.parent)

    def run(self):
        dist=self.root/'dist'; fixture=self.root/'fixture'
        def prepare():
            for package,name in [('phoenix','phoenix.pyz'),('tada_core','tada-core.pyz'),('vault','phoenix-vault.pyz')]:
                self.hashes[name]=build(package,dist/name)
            old=tempfile.tempdir
            try:
                tempfile.tempdir=str(self.tmp)
                return make(fixture)
            finally: tempfile.tempdir=old
        plan=self.step('build and create isolated signed test fixture',prepare)
        seed=fixture/'seed'; trust=fixture/'trust'; phoenix=dist/'phoenix.pyz'; vaultapp=dist/'phoenix-vault.pyz'; receiver=dist/'tada-core.pyz'
        def reconstruct(store,*extra,signature=None,expected=0,reason=None):
            return self.invoke(phoenix,'reconstruct','--store',store,'--seed',seed,'--plan',fixture/'plan.json','--plan-signature',signature or fixture/'plan.sig',
                               '--release-pub',trust/'release.pub','--handoff-pub',trust/'handoff.pub','--handoff-key',trust/'handoff.key',
                               '--passphrase-file',trust/'handoff.pass','--max-store-bytes',CEILING,'--free-floor-bytes',self.floor,
                               '--network-budget-bytes','0',*extra,expected=expected,reason=reason)
        def install(store,handoff,target,*extra,expected=0,reason=None):
            return self.invoke(receiver,'install','--target',target,'--store',store,'--handoff',handoff,'--release-pub',trust/'release.pub',
                               '--handoff-pub',trust/'handoff.pub','--free-floor-bytes',self.floor,*extra,expected=expected,reason=reason)
        bad_sig=self.root/'invalid.sig'
        c.atomic_bytes(bad_sig,b'\x00'*64,0o400)
        def bad_signature():
            rejected=self.root/'rejected-store'
            reconstruct(rejected,signature=bad_sig,expected=2,reason='signature verification failed')
            c.require(not rejected.exists(),'rejected plan created a store')
        self.step('refuse invalid release signature before store creation',bad_signature)
        store1=self.root/'portable-store'; target1=self.root/'portable-target'
        first=self.step('cold portable v1 reconstruction',lambda:reconstruct(store1))
        h1=Path(first['handoff'])
        self.step('independent portable receiver install',lambda:install(store1,h1,target1))
        def portable_independent():
            with self.withdraw(store1,fixture):
                self.invoke(target1/'bootstrap'/'tada-core.pyz','verify','--target',target1)
                one=self.probe(target1,'portable-first'); two=self.probe(target1,'portable-restart')
                c.require(one==two,'restart changed installed identity or catalogue')
                return one
        portable=self.step('withdraw all original inputs; verify, start and restart portable target',portable_independent)
        vault=self.root/'fixture-vault'; store2=self.root/'reference-store'; target2=self.root/'reference-target'
        def register():
            scan=self.invoke(vaultapp,'reference','--vault',vault,'--root',seed,'--max-store-bytes',CEILING,'--free-floor-bytes',self.floor)
            c.require(scan['state']=='complete' and scan['new_bytes']==0 and not list((vault/'objects').iterdir()),'reference inventory copied payloads')
            return scan['run']
        run=self.step('register fixture source references without copying',register)
        r2=self.step('cold external-reference v2 reconstruction',lambda:reconstruct(store2,'--vault',vault,'--reference-run',run))
        h2=Path(r2['handoff'])
        pins=[n['sha256'] for n in plan['nodes'] if n['kind']=='source' and n['role']!='bootstrap']
        def no_implicit_reference():
            c.require(r2['external_references']==len(pins),'fixture reference selection incomplete')
            rejected=self.root/'rejected-target'
            install(store2,h2,rejected,expected=2,reason='explicit --reference-resources')
            c.require(not rejected.exists(),'reference opt-out created target')
        self.step('reject reference handoff without explicit receiver opt-in',no_implicit_reference)
        self.step('independent in-place receiver install',lambda:install(store2,h2,target2,'--reference-resources'))
        def referenced_independent():
            c.require(all(not (store2/'objects'/p).exists() and not (target2/'objects'/p).exists() for p in pins),'referenced payload was duplicated')
            with self.withdraw(store2,vault):
                self.invoke(target2/'bootstrap'/'tada-core.pyz','verify','--target',target2)
                one=self.probe(target2,'reference-first'); two=self.probe(target2,'reference-restart')
                c.require(one==two and one['id']!=portable['id'] and one['catalogue_sha256']==portable['catalogue_sha256'],
                          'reference target not independent or differs in resource identity')
                with self.withdraw(seed):
                    self.invoke(target2/'bootstrap'/'tada-core.pyz','verify','--target',target2,expected=2,
                                reason='TADA bootstrap stopped')
                self.invoke(target2/'bootstrap'/'tada-core.pyz','verify','--target',target2)
        self.step('prove no payload copies, independent restart and refusal when reference disappears',referenced_independent)
        return self.save('passed')

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--work-parent',type=Path,required=True,help='existing explicit directory on non-boot data filesystem')
    p.add_argument('--free-floor-bytes',type=int,default=64<<30)
    a=p.parse_args(argv)
    try:
        r=Rehearsal(a.work_parent,a.free_floor_bytes)
        result=r.run()
        print(json.dumps({'evidence':str(r.evidence),**result},indent=2))
        return 0
    except (OSError,ValueError,subprocess.SubprocessError,KeyboardInterrupt) as exc:
        print('PHOENIX local rehearsal stopped: '+str(exc),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
