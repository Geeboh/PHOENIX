"""Deterministic resource-only engine. No TADA installation, Git, agent, or service control."""
from __future__ import annotations
import concurrent.futures as cf, contextlib, fcntl, hashlib, os, shutil, stat, tempfile, threading, time, uuid
from pathlib import Path
from collections import defaultdict, deque
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request
from shared import contract as c
from shared import references as refs
from shared import representations as rep
from phoenix.range_sources import RangeSources

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise c.ContractError('redirects denied')

@contextlib.contextmanager
def lease(root):
    fd=os.open(root/'owner.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd); c.require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600,'unsafe owner lock')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as e: raise c.ContractError('another PHOENIX writer owns this store') from e
        yield
    finally: os.close(fd)

def ensure_directory(root,name):
    p=c.private_dir(root/name,create=True); c.fsync_dir(root); return p

def persist_status(path,obj):
    # Advisory snapshot, not an acceptance or durability receipt.
    fd,tmp=tempfile.mkstemp(prefix='.status-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(c.canonical(obj))
        os.replace(tmp,path)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass

class RunJournal:
    def __init__(self,root,plan_id):
        self.id=uuid.uuid4().hex; self.root=ensure_directory(root,self.id)
        self.path=self.root/'events.jsonl'; self.seq=0; self.plan_id=plan_id
        self.fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
        c.fsync_dir(self.root)
    def event(self,event,**fields):
        self.seq+=1; raw=c.canonical({'sequence':self.seq,'time_ns':time.time_ns(),'run_id':self.id,'plan_sha256':self.plan_id,'event':event,**fields})
        c.require(os.fstat(self.fd).st_size+len(raw)<=c.MAX_JSON,'journal limit exceeded; no handoff')
        view=memoryview(raw)
        while view: view=view[os.write(self.fd,view):]
        os.fsync(self.fd)
    def close(self): os.close(self.fd)

class Engine:
    def __init__(self,root,seed,plan_raw,plan_sig,release_pub,handoff_pub,signing_key,passphrase=None,
                 workers=4,max_store_bytes=1<<40,free_floor_bytes=64<<30,approved_hosts=(),network_budget=0,vault=None,reference_run=None,encoded_seed=None,progressive=False,range_sources=()):
        c.require(bool(vault)==bool(reference_run),'Vault and reference run must be supplied together')
        self.vault=Path(vault) if vault else None; self.reference_run=reference_run; self.references={}; self.checked_references=set()
        self.root=Path(root); self.seed=Path(seed) if seed else None
        self.encoded_seed=Path(encoded_seed) if encoded_seed else None; self.progressive=progressive
        self.plan_raw=plan_raw; self.plan_sig=plan_sig; self.release_pub=Path(release_pub)
        self.handoff_pub=Path(handoff_pub); self.signing_key=Path(signing_key); self.passphrase=passphrase
        c.require(c.small(release_pub,65536)!=c.small(handoff_pub,65536),'release and recovery trust roles must use distinct configured public keys')
        self.plan,self.nodes=c.load_plan(plan_raw,plan_sig,release_pub); self.plan_id=c.digest(plan_raw)
        self.range_sources=RangeSources(range_sources,self.nodes,self.root)
        c.require(type(workers) is int and 1<=workers<=128,'invalid worker budget')
        affinity=len(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else (os.cpu_count() or 1)
        # CPU quota is an independent upper bound where cgroup v2 exposes it.
        try:
            q,p=Path('/sys/fs/cgroup/cpu.max').read_text().split()
            if q!='max': affinity=min(affinity,max(1,int(q)//int(p)))
        except (OSError,ValueError): pass
        self.workers=min(workers,max(1,affinity),16)
        c.require(type(max_store_bytes) is int and max_store_bytes>0 and type(free_floor_bytes) is int and free_floor_bytes>=0,'invalid capacity budget')
        c.require(type(network_budget) is int and network_budget>=0,'invalid network budget')
        self.max_store=max_store_bytes; self.floor=free_floor_bytes; self.network_budget=network_budget
        self.hosts={h.lower() for h in approved_hosts}; self.network_used=0
        self.guard=threading.Lock(); self.hash_locks={n['sha256']:threading.Lock() for n in self.nodes.values()}
        self.status={i:'queued' for i in self.nodes}; self.details={}; self.committed_bytes=0; self.new_bytes=0; self.run_state='running'; self.last_error=None
    def check_seed(self):
        if self.encoded_seed is not None: c.private_dir(self.encoded_seed)
        if self.seed is not None:
            c.require(self.seed.is_dir() and not self.seed.is_symlink(),'seed must be a real directory')
    def capacity(self):
        # Conservative logical bytes and a real filesystem free-space floor. Private stale stages count too.
        used=0
        for base,dirs,files in os.walk(self.root,followlinks=False):
            for name in dirs:
                c.require(not (Path(base)/name).is_symlink(),'symlink in private store')
            for name in files:
                s=(Path(base)/name).lstat(); c.require(stat.S_ISREG(s.st_mode),'non-regular object in private store'); used+=s.st_size
        unique={n['sha256']:n['bytes'] for n in self.nodes.values()}
        missing=sum(size for sha,size in unique.items() if sha not in self.references and not (self.objects/sha).exists())
        # Reserve headroom for the bounded plan, handoff journal and telemetry. No implicit reclamation.
        reserve=2*c.MAX_JSON+2*c.MAX_PLAN+1024*1024
        admission=0 if self.progressive else missing
        c.require(used+admission+reserve<=self.max_store,'store ceiling would be exceeded')
        c.require(shutil.disk_usage(self.root).free>=self.floor+admission+reserve,'free-space floor would be crossed')
        return {'used_logical_bytes':used,'missing_pinned_bytes':missing,'preflight_required_bytes':admission,'reserved_metadata_bytes':reserve,'ceiling_bytes':self.max_store,'free_floor_bytes':self.floor}
    def snapshot(self):
        counts={key:sum(s==key for s in self.status.values()) for key in ('queued','active','verified','failed','blocked')}
        persist_status(self.root/'status.json',{'protocol':'phoenix.status/v1','plan_sha256':self.plan_id,'run_id':self.journal.id,'state':self.run_state,'last_error':self.last_error,'heartbeat_ns':time.time_ns(),'workers':self.workers,'counts':counts,'nodes':self.status,'details':self.details,'committed_new_bytes':self.new_bytes,'verified_logical_node_bytes':self.committed_bytes,'network_reserved_bytes':self.network_used})
    def _network(self,n):
        urls=[url for url in n.get('urls',[]) if urlsplit(url).hostname.lower() in self.hosts]
        c.require(bool(urls),'no approved local or HTTPS source for '+n['id'])
        with self.guard:
            c.require(self.network_used+n['bytes']+1<=self.network_budget,'network transfer budget exhausted')
            self.network_used+=n['bytes']+1
        # Reserve the exact size even if the request fails. No proxies, redirects, implicit retries, or credentials.
        opener=build_opener(ProxyHandler({}),NoRedirect())
        response=opener.open(Request(urls[0],headers={'Accept-Encoding':'identity'}),timeout=30)
        try:
            c.require(response.status==200,'unexpected source status')
            enc=response.headers.get('Content-Encoding','identity'); c.require(enc.lower()=='identity','unexpected content encoding')
            length=response.headers.get('Content-Length'); c.require(length is None or int(length)==n['bytes'],'unexpected source length')
            remaining=n['bytes']; deadline=time.monotonic()+3600
            while remaining>=0:
                c.require(time.monotonic()<deadline,'source wall-clock budget exceeded')
                chunk=response.read(min(1024*1024,remaining+1))
                if not chunk: break
                remaining-=len(chunk); yield chunk
                c.require(remaining>=0,'source exceeded pinned size')
        finally: response.close()
    def _chunks(self,n):
        if n['kind']=='source':
            p=self.seed/n['sha256'] if self.seed else None
            if n['sha256'] in self.range_sources.locators:
                try: data=rep.read_block(n['sha256'],n['bytes'],raw=self.seed,encoded=self.encoded_seed)
                except c.ContractError:
                    try: data=self.range_sources.read(n)
                    except c.ContractError:
                        if not n.get('urls'): raise
                        yield from self._network(n); return
                yield data
            elif self.encoded_seed is not None and n['bytes']<=rep.MAX_BLOCK:
                try: data=rep.read_block(n['sha256'],n['bytes'],raw=self.seed,encoded=self.encoded_seed)
                except c.ContractError:
                    if not n.get('urls'): raise
                    yield from self._network(n)
                else: yield data
            elif p is not None and (p.exists() or p.is_symlink()):
                with c.regular_open(p) as f: yield from iter(lambda:f.read(1024*1024),b'')
            else: yield from self._network(n)
        elif n['kind']=='canonical-json':
            d=self.nodes[n['deps'][0]]; raw=refs.small_object(self.objects,self.references,d['sha256'],d['bytes'])
            c.require(len(raw)==d['bytes'] and c.digest(raw)==d['sha256'],'recipe input changed')
            yield c.canonical(c.parse(raw))
        elif n['kind']=='concat':
            for dep in n['deps']:
                d=self.nodes[dep]; h=hashlib.sha256(); count=0
                with refs.open_object(self.objects,self.references,d['sha256']) as f:
                    while chunk:=f.read(1024*1024):
                        count+=len(chunk); c.require(count<=d['bytes'],'recipe input size changed'); h.update(chunk); yield chunk
                c.require(count==d['bytes'] and h.hexdigest()==d['sha256'],'recipe input changed')
        else: raise c.ContractError('unimplemented recipe')
    def _recover(self,n):
        sha=n['sha256']; dst=self.objects/sha
        with self.hash_locks[sha]:
            if sha in self.references:
                if sha not in self.checked_references:
                    refs.verify_object(self.objects,self.references,sha,n['bytes']); self.checked_references.add(sha)
                return 'referenced',0
            if dst.exists() or dst.is_symlink():
                c.verify_file(dst,sha,n['bytes'])
                # A prior process may have died between rename and parent sync.
                with c.regular_open(dst) as f: os.fsync(f.fileno())
                c.fsync_dir(self.objects)
                return 'reused',0
            h=hashlib.sha256(); written=0
            fd,temp=tempfile.mkstemp(prefix='.stage-',dir=self.objects)
            try:
                with os.fdopen(fd,'wb') as f:
                    for chunk in self._chunks(n):
                        written+=len(chunk); c.require(written<=n['bytes'],'producer exceeded pinned size')
                        c.require(shutil.disk_usage(self.root).free>=self.floor+len(chunk),'free-space floor reached during write')
                        h.update(chunk); f.write(chunk)
                    c.require(written==n['bytes'] and h.hexdigest()==sha,'producer output differs from pin')
                    f.flush(); os.fchmod(f.fileno(),0o400); os.fsync(f.fileno())
                c.require(not dst.exists() and not dst.is_symlink(),'unexpected destination appeared')
                os.replace(temp,dst); c.fsync_dir(self.objects)
                # No credit before the barrier returns. Retain renamed data on a failed barrier.
                return 'created',written
            finally:
                try: os.unlink(temp)
                except FileNotFoundError: pass
    def _handoff(self):
        destination=self.handoffs/self.plan_id
        if destination.exists() or destination.is_symlink():
            existing,_,nodes=c.validate_handoff(destination,self.objects,self.release_pub,self.handoff_pub)
            c.require(existing['plan_sha256']==self.plan_id,'existing handoff differs from requested plan')
            c.require(refs.load_manifest(destination,existing,nodes)==self.references,'existing handoff has different reference policy; use an independent store')
            # Establish durability after an interrupted publication.
            for name in ('plan.json','plan.sig','journal.jsonl','handoff.json','handoff.sig')+(('references.json',) if self.references else ()):
                with c.regular_open(destination/name) as f: os.fsync(f.fileno())
            c.fsync_dir(destination); c.fsync_dir(self.handoffs); return destination
        # Every node has a durable proof from this lease; validate the staged envelope and
        # exact object closure once before publication, rather than hashing it twice here.
        self.journal.event('resource_closure_verified',nodes=len(self.nodes))
        journal=c.small(self.journal.path,c.MAX_JSON)
        receipt={'protocol':c.HANDOFF,'state':'complete','plan_sha256':self.plan_id,'profile':self.plan['profile'],'closure':c.closure(self.nodes),'journal_sha256':c.digest(journal),'limitations':['resource-closure-only','not-installed-qualification']}
        extra=[]
        if self.references:
            manifest=c.canonical({'protocol':'phoenix.references/v1','objects':self.references})
            c.require(len(manifest)<=c.MAX_JSON,'reference manifest exceeds limit')
            receipt['protocol']=c.REFERENCE_HANDOFF; receipt['references_sha256']=c.digest(manifest)
            receipt['limitations']+=['external-resources-required','not-independent-backup']
            extra.append(('references.json',manifest))
        raw=c.canonical(receipt); sig=c.sign(raw,self.signing_key,self.passphrase); c.verify(raw,sig,self.handoff_pub)
        stage=Path(tempfile.mkdtemp(prefix='.handoff-',dir=self.handoffs))
        for name,data in [('plan.json',self.plan_raw),('plan.sig',self.plan_sig),('journal.jsonl',journal),('handoff.json',raw),('handoff.sig',sig)]+extra: c.atomic_bytes(stage/name,data,0o400)
        c.validate_handoff(stage,self.objects,self.release_pub,self.handoff_pub)
        c.fsync_dir(stage); c.require(not destination.exists(),'unexpected handoff destination'); os.rename(stage,destination); c.fsync_dir(self.handoffs)
        return destination
    def run(self):
        c.private_dir(self.root,create=True); c.fsync_dir(self.root.parent); self.check_seed()
        with lease(self.root):
            self.objects=ensure_directory(self.root,'objects'); self.handoffs=ensure_directory(self.root,'handoffs'); runs=ensure_directory(self.root,'runs')
            self.journal=RunJournal(runs,self.plan_id)
            try:
                if self.vault:
                    self.references=refs.select(self.vault,self.reference_run,self.nodes,self.objects)
                    # A referenced resource must be outside the private mutable reconstruction store.
                    for record in self.references.values():
                        source=Path(record['root']); store=self.root.resolve()
                        c.require(source!=store and source not in store.parents and store not in source.parents,'reference root overlaps reconstruction store')
                cap=self.capacity(); self.journal.event('run_started',budget=cap,workers=self.workers); self.snapshot()
                # Incremental adjacency graph: a completion unlocks only its direct dependants.
                # Recursively composed, signed block nodes use the same path as ordinary resources.
                children=defaultdict(list); remaining={i:len(n['deps']) for i,n in self.nodes.items()}
                for i,n in self.nodes.items():
                    for dep in n['deps']: children[dep].append(i)
                ready=deque(i for i,n in self.nodes.items() if not remaining[i])
                def completed(i):
                    for child in children[i]:
                        remaining[child]-=1
                        if not remaining[child]: ready.append(child)
                reserved=0; used=cap['used_logical_bytes']; metadata=cap['reserved_metadata_bytes']
                with cf.ThreadPoolExecutor(max_workers=self.workers,thread_name_prefix='phoenix-resource') as pool:
                    active={}; active_hashes=set()
                    while ready or active:
                        # One pass over ready tasks; skip temporarily inadmissible work without
                        # taking a worker slot or blocking smaller independent tasks.
                        for _ in range(len(ready)):
                            if len(active)>=self.workers: break
                            i=ready.popleft(); n=self.nodes[i]; sha=n['sha256']
                            if any(self.status[d]!='verified' for d in n['deps']):
                                self.status[i]='blocked'; self.details[i]='dependency unavailable'; self.journal.event('node_blocked',node=i); completed(i); continue
                            if sha in active_hashes: ready.append(i); continue
                            demand=0 if sha in self.references or (self.objects/sha).exists() else n['bytes']
                            if self.progressive and (used+reserved+demand+metadata>self.max_store or shutil.disk_usage(self.root).free<self.floor+reserved+demand+metadata):
                                if active: ready.append(i); continue
                                self.status[i]='blocked'; self.details[i]='capacity unavailable'; self.journal.event('node_blocked',node=i,reason='capacity unavailable'); completed(i); continue
                            self.status[i]='active'; self.journal.event('node_started',node=i)
                            active[pool.submit(self._recover,n)]=(i,demand); active_hashes.add(sha); reserved+=demand
                        self.snapshot()
                        if not active: continue
                        done,_=cf.wait(active,timeout=1,return_when=cf.FIRST_COMPLETED)
                        for future in done:
                            i,demand=active.pop(future); reserved-=demand; active_hashes.remove(self.nodes[i]['sha256'])
                            try: action,new=future.result()
                            except Exception as exc:
                                # A failed barrier may leave published bytes; charge conservatively.
                                if demand and (self.objects/self.nodes[i]['sha256']).exists(): used+=demand
                                self.status[i]='failed'; self.details[i]=type(exc).__name__+': '+str(exc)[:300]; self.journal.event('node_failed',node=i,reason=self.details[i])
                            else:
                                used+=new
                                self.status[i]='verified'; self.details[i]=action; self.committed_bytes+=self.nodes[i]['bytes']; self.new_bytes+=new
                                self.journal.event('node_reference_verified' if action=='referenced' else 'node_durable',node=i,action=action,sha256=self.nodes[i]['sha256'],bytes=self.nodes[i]['bytes'])
                            completed(i)
                self.snapshot()
                if any(s!='verified' for s in self.status.values()):
                    self.journal.event('run_incomplete',states=self.status); raise c.ContractError('resource closure incomplete; no handoff')
                handoff=self._handoff(); self.journal.event('handoff_published',plan_sha256=self.plan_id); self.run_state='handoff-published'; self.snapshot(); return handoff
            except BaseException as exc:
                # Never synthesize success on cancellation, durability/signature failure, or capacity failure.
                self.run_state='blocked'; self.last_error=type(exc).__name__+': '+str(exc)[:300]
                try: self.journal.event('run_stopped',reason=type(exc).__name__+': '+str(exc)[:300]); self.snapshot()
                except Exception: pass
                raise
            finally: self.journal.close()
