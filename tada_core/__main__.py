"""Minimal independent handoff consumer and offline readiness probe.
Not a production TADA server, module manager, installer service, or LAN deployment.
"""
from __future__ import annotations
import argparse, contextlib, fcntl, hashlib, hmac, json, os, secrets, shutil, stat, sys, tempfile, subprocess, time, resource
from urllib.request import build_opener, ProxyHandler, Request
from urllib.error import HTTPError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from shared import contract as c
from shared import references as refs
from tada_core import ranges

@contextlib.contextmanager
def install_lease(root):
    fd=os.open(root/'install.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd); c.require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600,'unsafe installer lock')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc: raise c.ContractError('another installer owns this target') from exc
        yield
    finally: os.close(fd)

def mkdir(root,name):
    p=c.private_dir(root/name,create=True); c.fsync_dir(root); return p

def copy_pinned(src,dst,sha,size):
    if dst.exists() or dst.is_symlink():
        c.verify_file(dst,sha,size)
        with c.regular_open(dst) as f: os.fsync(f.fileno())
        c.fsync_dir(dst.parent); return
    fd,tmp=tempfile.mkstemp(prefix='.install-',dir=dst.parent)
    try:
        h=hashlib.sha256(); count=0
        with os.fdopen(fd,'wb') as fo,c.regular_open(src) as fi:
            while chunk:=fi.read(1024*1024):
                count+=len(chunk); c.require(count<=size,'source grew during install'); h.update(chunk); fo.write(chunk)
            c.require(count==size and h.hexdigest()==sha,'source changed during install')
            fo.flush(); os.fchmod(fo.fileno(),0o400); os.fsync(fo.fileno())
        c.require(not dst.exists() and not dst.is_symlink(),'unexpected install destination'); os.rename(tmp,dst); c.fsync_dir(dst.parent)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass

def _active(root,selector='active.json'):
    raw=c.small(root/selector,2*c.MAX_PLAN); a=c.parse(raw)
    c.exact_keys(a,('protocol','plan_sha256','profile','instance_id','core_sha256','core_bytes','receipt_sha256','journal_sha256','catalogue'))
    c.require(a['protocol']=='tada.bootstrap/v1' and c.SHA.fullmatch(a['plan_sha256']) and c.SHA.fullmatch(a['core_sha256']) and c.SHA.fullmatch(a['receipt_sha256']) and c.SHA.fullmatch(a['journal_sha256']),'invalid active selector')
    c.require(type(a['core_bytes']) is int and a['core_bytes']>0,'invalid core size')
    c.require(isinstance(a['instance_id'],str) and len(a['instance_id'])==32,'invalid instance identity')
    c.require(isinstance(a['catalogue'],list) and bool(a['catalogue']),'invalid catalogue')
    return a

def verify_installed(root,selector='active.json',include_references=False,include_nodes=False):
    c.private_dir(root); a=_active(root,selector); objects=c.private_dir(root/'objects'); base=c.private_dir(root/'bootstrap'); evidence=c.private_dir(root/'evidence')
    c.verify_file(base/'tada-core.pyz',a['core_sha256'],a['core_bytes'])
    rec=c.small(evidence/'handoff.json'); c.require(c.digest(rec)==a['receipt_sha256'],'installed handoff receipt changed')
    journal=c.small(evidence/'journal.jsonl'); c.require(c.digest(journal)==a['journal_sha256'],'installed handoff journal changed')
    # Validate against retained trusted keys as well as original signed exact object closure.
    receipt,plan,nodes=c.validate_handoff(evidence,objects,evidence/'release.pub',evidence/'handoff.pub')
    c.require(a['plan_sha256']==receipt['plan_sha256'] and a['profile']==receipt['profile'],'selector/receipt mismatch')
    boot=next(n for n in nodes.values() if n['role']=='bootstrap')
    c.require(a['core_sha256']==boot['sha256'] and a['core_bytes']==boot['bytes'],'selector/bootstrap mismatch')
    c.require(a['catalogue']==[n for n in sorted(nodes.values(),key=lambda n:n['id']) if n['role']=='resource'],'selector/catalogue mismatch')
    if selector=='active.json':
        qualification=c.parse(c.small(root/'candidate-qualification.json',4096))
        expected={'protocol':'tada.bootstrap-qualification/v1','plan_sha256':a['plan_sha256'],'instance_id':a['instance_id'],'health':True,'authentication':True,'catalogue':True,'resource_integrity':True,'scope':'local-bootstrap-only'}
        c.require(qualification==expected,'missing or mismatched candidate qualification receipt')
    token=read_token(root)
    result=(a,token)
    if include_references: result+=(refs.load_manifest(evidence,receipt,nodes),)
    if include_nodes: result+=(nodes,)
    return result

def read_token(root):
    p=root/'admin.token'; s=p.lstat(); c.require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600,'unsafe admin credential file')
    token=c.small(p,256).decode('ascii').strip(); c.require(len(token)==43 and all(x in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-' for x in token),'invalid admin token')
    return token

def install(root,store,handoff,release_pub,handoff_pub,free_floor,reference_resources=False,expected_plan_sha256=None):
    # Trust is supplied externally. Never execute a program found in an unverified handoff.
    c.require(type(free_floor) is int and free_floor>=0,'invalid free floor')
    store=Path(store); handoff=Path(handoff); root=Path(root)
    c.require(root.resolve()!=store.resolve() and store.resolve() not in root.resolve().parents and root.resolve() not in store.resolve().parents,'target and resource store must be independent siblings')
    # Verify plan, signatures, journal and every object before any target write.
    receipt,plan,nodes=c.validate_handoff(handoff,store/'objects',release_pub,handoff_pub)
    c.require(expected_plan_sha256 is None or receipt['plan_sha256']==expected_plan_sha256,'handoff differs from requested plan')
    references=refs.load_manifest(handoff,receipt,nodes)
    c.require(not references or reference_resources,'external resource handoff requires explicit --reference-resources')
    if references:
        target_device=(root if root.exists() else root.parent).stat().st_dev
        for ref in references.values():
            source=Path(ref['root']); target=root.resolve()
            c.require(ref['stamp']['dev']==target_device and source!=target and source not in target.parents and target not in source.parents,'reference source must share target filesystem and be disjoint')
    # Reject unsupported or inconsistent large maps before creating the target.
    ranges.maps_for(nodes,store/'objects',references)
    c.private_dir(root,create=True); c.fsync_dir(root.parent)
    with install_lease(root):
        active=root/'active.json'
        if active.exists() or active.is_symlink():
            a,_,installed_refs=verify_installed(root,include_references=True); c.require(installed_refs==references,'installed reference policy differs'); c.require(a['plan_sha256']==receipt['plan_sha256'],'active target differs; updates not in bootstrap scope')
            c.require(c.small(root/'evidence'/'release.pub',65536)==c.small(release_pub,65536) and c.small(root/'evidence'/'handoff.pub',65536)==c.small(handoff_pub,65536),'installed trust roots differ')
            with c.regular_open(active) as f: os.fsync(f.fileno())
            c.fsync_dir(root)
            return a
        objects=mkdir(root,'objects'); boot_dir=mkdir(root,'bootstrap'); evidence=mkdir(root,'evidence')
        boot=next(n for n in nodes.values() if n['role']=='bootstrap')
        unique={n['sha256']:n['bytes'] for n in nodes.values()}
        demand=sum(size for sha,size in unique.items() if sha not in references and not (objects/sha).exists())+boot['bytes']+2*c.MAX_JSON+2*c.MAX_PLAN
        c.require(shutil.disk_usage(root).free>=free_floor+demand,'target free-space floor would be crossed')
        for sha,size in unique.items():
            if sha in references: continue
            c.require(shutil.disk_usage(root).free>=free_floor+(0 if (objects/sha).exists() else size),'target free-space floor reached')
            copy_pinned(store/'objects'/sha,objects/sha,sha,size)
        copy_pinned(objects/boot['sha256'],boot_dir/'tada-core.pyz',boot['sha256'],boot['bytes'])
        # Retain handoff evidence and trust roots independently of PHOENIX.
        for name in ('handoff.json','handoff.sig','plan.json','plan.sig','journal.jsonl')+(('references.json',) if references else ()):
            raw=c.small(handoff/name)
            dst=evidence/name
            if dst.exists() or dst.is_symlink(): c.require(c.small(dst)==raw,'existing staged evidence differs')
            else: c.atomic_bytes(dst,raw,0o400)
        for name,src in [('release.pub',release_pub),('handoff.pub',handoff_pub)]:
            raw=c.small(src,65536); dst=evidence/name
            if dst.exists() or dst.is_symlink(): c.require(c.small(dst,65536)==raw,'existing staged trust differs')
            else: c.atomic_bytes(dst,raw,0o400)
        # Revalidate the actual installed copy. No active selector before closure succeeds.
        check,_,_=c.validate_handoff(evidence,objects,evidence/'release.pub',evidence/'handoff.pub')
        c.require(check==receipt,'installed handoff differs')
        if not (root/'admin.token').exists(): c.atomic_bytes(root/'admin.token',(secrets.token_urlsafe(32)+'\n').encode(),0o600)
        read_token(root)
        identity=root/'instance-id'
        if not identity.exists(): c.atomic_bytes(identity,(secrets.token_hex(16)+'\n').encode(),0o600)
        instance_id=c.small(identity,64).decode().strip(); c.require(len(instance_id)==32 and all(x in '0123456789abcdef' for x in instance_id),'invalid staged identity')
        a={'protocol':'tada.bootstrap/v1','plan_sha256':receipt['plan_sha256'],'profile':receipt['profile'],'instance_id':instance_id,'core_sha256':boot['sha256'],'core_bytes':boot['bytes'],'receipt_sha256':c.digest(c.small(evidence/'handoff.json')),'journal_sha256':receipt['journal_sha256'],'catalogue':[n for n in sorted(nodes.values(),key=lambda n:n['id']) if n['role']=='resource']}
        c.verify_file(boot_dir/'tada-core.pyz',boot['sha256'],boot['bytes'])
        c.require(shutil.disk_usage(root).free>=free_floor,'target free-space floor reached before activation')
        c.atomic_bytes(root/'candidate.json',c.canonical(a),0o400)
        qualify_candidate(root,a)
        c.atomic_bytes(active,c.canonical(a),0o400); return a

def qualify_candidate(root,a):
    # Probe the *installed* executable in an independent process before activation.
    # Only an owned child is terminated. No service manager or live selector is touched.
    attempts=mkdir(root,'qualification-attempts')
    # Retain bounded child diagnostics for failed as well as successful attempts.
    tmp=Path(tempfile.mkdtemp(prefix='probe-',dir=attempts))
    c.fsync_dir(attempts)
    with contextlib.nullcontext():
        ready=tmp/'ready.json'; log=tmp/'probe.log'
        with log.open('wb') as output:
            def limit_child_files(): resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20))
            proc=subprocess.Popen([sys.executable,str(root/'bootstrap'/'tada-core.pyz'),'serve','--target',str(root),'--port','0','--ready-file',str(ready),'--candidate'],stdout=output,stderr=subprocess.STDOUT,preexec_fn=limit_child_files)
            try:
                end=time.monotonic()+15
                while not ready.exists():
                    if proc.poll() is not None: raise c.ContractError('candidate executable exited before readiness')
                    c.require(time.monotonic()<end,'candidate readiness deadline exceeded'); time.sleep(0.05)
                info=c.parse(c.small(ready,1024)); c.require(info['pid']==proc.pid and type(info['port']) is int and 0<info['port']<=65535,'invalid candidate readiness marker')
                base='http://127.0.0.1:'+str(info['port']); opener=build_opener(ProxyHandler({})); token=read_token(root)
                def request(path,authenticated=False,limit=c.MAX_JSON):
                    headers={'Authorization':'Bearer '+token} if authenticated else {}
                    with opener.open(Request(base+path,headers=headers),timeout=3) as response:
                        raw=response.read(limit+1); c.require(len(raw)<=limit,'candidate response exceeded limit'); return raw
                health=c.parse(request('/health',limit=4096)); c.require(health['state']=='ready' and health['instance_id']==a['instance_id'],'candidate health identity mismatch')
                try: request('/catalogue',limit=4096)
                except HTTPError as exc: c.require(exc.code==401,'candidate authentication gate failed'); exc.close()
                else: raise c.ContractError('candidate exposes unauthenticated catalogue')
                catalogue=c.parse(request('/catalogue',True,2*c.MAX_PLAN)); c.require(catalogue['resources']==a['catalogue'],'candidate catalogue mismatch')
                for n in a['catalogue']:
                    c.require(time.monotonic()<end,'candidate qualification deadline exceeded')
                    if n['bytes']<=c.MAX_JSON:
                        data=request('/resource/'+n['id'],True,n['bytes']); c.require(len(data)==n['bytes'] and c.digest(data)==n['sha256'],'candidate resource probe failed')
                    else:
                        digest=hashlib.sha256()
                        for start in range(0,n['bytes'],ranges.MAX_RANGE):
                            c.require(time.monotonic()<end,'candidate range qualification deadline exceeded')
                            stop=min(start+ranges.MAX_RANGE,n['bytes'])
                            headers={'Authorization':'Bearer '+token,'Range':f'bytes={start}-{stop-1}'}
                            with opener.open(Request(base+'/resource/'+n['id'],headers=headers),timeout=3) as response:
                                c.require(response.status==206 and response.headers.get('Content-Range')==f"bytes {start}-{stop-1}/{n['bytes']}",'candidate range metadata mismatch')
                                data=response.read(stop-start+1); c.require(len(data)==stop-start,'candidate range length mismatch')
                                digest.update(data)
                        c.require(digest.hexdigest()==n['sha256'],'candidate ranged resource differs from pin')
                c.require(proc.poll() is None,'candidate stopped during qualification')
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=5)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5); raise c.ContractError('candidate did not quiesce normally')
                output.flush(); os.fsync(output.fileno()); c.fsync_dir(tmp)
        with c.regular_open(log) as diagnostics: os.fsync(diagnostics.fileno())
        c.fsync_dir(tmp)
        c.atomic_bytes(root/'candidate-qualification.json',c.canonical({'protocol':'tada.bootstrap-qualification/v1','plan_sha256':a['plan_sha256'],'instance_id':a['instance_id'],'health':True,'authentication':True,'catalogue':True,'resource_integrity':True,'scope':'local-bootstrap-only'}),0o400)

def serve(root,port,ready_file,selector='active.json'):
    a,token,references,nodes=verify_installed(root,selector,include_references=True,include_nodes=True)
    block_maps=ranges.maps_for(nodes,root/'objects',references)
    catalogue={n['id']:n for n in a['catalogue']}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,fmt,*args): pass  # No credential-bearing request logs.
        def send(self,status,value,content_type='application/json',headers=()):
            raw=value if isinstance(value,bytes) else c.canonical(value)
            self.send_response(status); self.send_header('Content-Type',content_type); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff');
            for key,val in headers: self.send_header(key,val)
            self.end_headers(); self.wfile.write(raw)
        def do_GET(self):
            if self.path=='/health': return self.send(200,{'state':'ready','profile':a['profile'],'instance_id':a['instance_id'],'scope':'bootstrap-only'})
            if self.path=='/':
                return self.send(200,b'<!doctype html><meta charset="utf-8"><title>TADA bootstrap</title><h1>TADA Core bootstrap</h1><p>Local recovery foundation ready.</p><p>Authenticated catalogue and resource endpoints are available.</p>','text/html; charset=utf-8')
            auth=self.headers.get('Authorization','')
            if not hmac.compare_digest(auth.encode('utf-8'),('Bearer '+token).encode()): return self.send(401,{'error':'authentication required'})
            if self.path=='/catalogue': return self.send(200,{'resources':list(catalogue.values())})
            if self.path.startswith('/resource/'):
                ident=self.path.removeprefix('/resource/'); n=catalogue.get(ident)
                if not n: return self.send(404,{'error':'resource not found'})
                if ident in block_maps:
                    size=n['bytes']
                    try:
                        values=self.headers.get_all('Range',[])
                        c.require(len(values)==1,'exactly one Range header required')
                        start,stop=ranges.parse_range(values[0],size)
                    except ValueError:
                        return self.send(416,{'error':'explicit single range up to 4 MiB required'},headers=(('Content-Range',f'bytes */{size}'),('Accept-Ranges','bytes')))
                    try: raw=block_maps[ident].read(start,stop)
                    except (OSError,ValueError): return self.send(503,{'error':'resource integrity failure'})
                    return self.send(206,raw,'application/octet-stream',(('Content-Range',f'bytes {start}-{stop-1}/{size}'),('Accept-Ranges','bytes')))
                try:
                    # The bootstrap probe is intentionally bounded; big resources will require a qualified serving module.
                    c.require(n['bytes']<=c.MAX_JSON,'resource exceeds bootstrap probe limit')
                    raw=refs.small_object(root/'objects',references,n['sha256'],n['bytes']); c.require(len(raw)==n['bytes'] and c.digest(raw)==n['sha256'],'resource integrity failure')
                except (OSError,ValueError): return self.send(503,{'error':'resource integrity or size failure'})
                return self.send(200,raw,'application/octet-stream')
            return self.send(404,{'error':'not found'})
    # Intentionally loopback only. No claim of secure LAN authentication without TLS qualification.
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler); server.daemon_threads=True
    try:
        if ready_file: c.atomic_bytes(ready_file,c.canonical({'port':server.server_address[1],'pid':os.getpid()}))
        print('TADA bootstrap listening on 127.0.0.1:'+str(server.server_address[1]),flush=True); server.serve_forever()
    finally: server.server_close()

def main(argv=None):
    p=argparse.ArgumentParser(prog='tada-core',description='Independent minimal TADA handoff receiver')
    sub=p.add_subparsers(dest='command',required=True); i=sub.add_parser('install'); i.add_argument('--target',required=True,type=Path); i.add_argument('--store',required=True,type=Path); i.add_argument('--handoff',required=True,type=Path); i.add_argument('--release-pub',required=True,type=Path); i.add_argument('--handoff-pub',required=True,type=Path); i.add_argument('--reference-resources',action='store_true',help='retain external pinned references; not an independent copy'); i.add_argument('--free-floor-bytes',type=int,default=64<<30)
    i.add_argument('--expected-plan-sha256')
    s=sub.add_parser('serve'); s.add_argument('--target',required=True,type=Path); s.add_argument('--port',type=int,default=8080); s.add_argument('--ready-file',type=Path); s.add_argument('--candidate',action='store_true',help=argparse.SUPPRESS)
    v=sub.add_parser('verify'); v.add_argument('--target',required=True,type=Path)
    a=p.parse_args(argv)
    try:
        if a.command=='install': result=install(a.target,a.store,a.handoff,a.release_pub,a.handoff_pub,a.free_floor_bytes,a.reference_resources,a.expected_plan_sha256); print(json.dumps({'state':'bootstrap-closure-installed','instance_id':result['instance_id'],'plan_sha256':result['plan_sha256'],'uat_ready':False}))
        elif a.command=='verify': result,_=verify_installed(a.target); print(json.dumps({'state':'bootstrap-closure-verified','instance_id':result['instance_id'],'plan_sha256':result['plan_sha256']}))
        else: serve(a.target,a.port,a.ready_file,'candidate.json' if a.candidate else 'active.json')
        return 0
    except (Exception,KeyboardInterrupt) as e: print('TADA bootstrap stopped: '+str(e),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
