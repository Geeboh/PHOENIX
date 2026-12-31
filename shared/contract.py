"""PHOENIX/TADA wire contract v1: strict JSON, pinned bytes, and Ed25519 signatures.
Linux/POSIX. Trust keys are explicitly supplied out of band; no TOFU.
"""
from __future__ import annotations
import hashlib, json, os, re, stat, subprocess, tempfile
from pathlib import Path

VERSION = 'phoenix.plan/v1'
HANDOFF = 'phoenix.handoff/v1'
REFERENCE_HANDOFF = 'phoenix.handoff/v2'
MAX_JSON = 16 * 1024 * 1024
MAX_PLAN = 2 * 1024 * 1024
MAX_NODES = 10000
MAX_BYTES = 1 << 50
ID = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')

class ContractError(ValueError): pass

def require(ok, msg):
    if not ok: raise ContractError(msg)

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n').encode('utf-8')

def digest(data): return hashlib.sha256(data).hexdigest()

def parse(data, limit=MAX_JSON):
    require(len(data) <= limit, 'JSON exceeds limit')
    def pairs(items):
        obj = {}
        for k,v in items:
            require(k not in obj, 'duplicate JSON key: '+k)
            obj[k]=v
        return obj
    def bad(v): raise ContractError('non-finite JSON number: '+v)
    try: return json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=bad)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as e: raise ContractError('invalid JSON') from e

def exact_keys(obj, required, optional=()):
    require(isinstance(obj,dict), 'expected object')
    require(set(required)<=set(obj)<=set(required)|set(optional), 'unexpected or missing fields')

def regular_open(path):
    fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'expected regular file')
        return os.fdopen(fd,'rb')
    except BaseException:
        os.close(fd); raise

def small(path, limit=MAX_JSON):
    with regular_open(path) as f: raw=f.read(limit+1)
    require(len(raw)<=limit, 'file exceeds limit')
    return raw

def verify_file(path, sha, size):
    h=hashlib.sha256(); count=0
    with regular_open(path) as f:
        require(os.fstat(f.fileno()).st_size==size,'size mismatch')
        while chunk:=f.read(1024*1024):
            count+=len(chunk); require(count<=size,'size exceeds pin'); h.update(chunk)
    require(count==size and h.hexdigest()==sha,'content hash mismatch')

def private_dir(path, create=False):
    path=Path(path); created=False
    if create:
        try: path.mkdir(mode=0o700, parents=False); created=True
        except FileExistsError: pass
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        require(s.st_uid==os.getuid(),'directory owner mismatch: '+str(path))
        # Linux may inherit setgid from the parent even with mkdir(0700).
        # ONLY normalize a directory we just created; never silently change existing permissions.
        if created: os.fchmod(fd,0o700); s=os.fstat(fd)
        require(stat.S_IMODE(s.st_mode)==0o700 and (s.st_dev,s.st_ino)==(path.lstat().st_dev,path.lstat().st_ino),
                f'directory must be owner-only (0700): {path} (actual {stat.S_IMODE(s.st_mode):04o}, uid {s.st_uid})')
    finally: os.close(fd)
    return path

def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try: os.fsync(fd)
    finally: os.close(fd)

def atomic_bytes(path, raw, mode=0o600):
    path=Path(path); fd,tmp=tempfile.mkstemp(prefix='.pending-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path); fsync_dir(path.parent)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass

def _crypto(operation, raw, key, signature=None, passphrase=None):
    require(operation in ('sign','verify'),'invalid operation')
    # Copy exact inputs to owner-only transient files to avoid path races.
    with tempfile.TemporaryDirectory(prefix='phoenix-crypto-') as tmp:
        p=Path(tmp); (p/'input').write_bytes(raw); key_bytes=small(key,64*1024)
        if operation=='sign':
            st=Path(key).lstat(); require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)&0o077==0,'private key is not owner-only')
        (p/'key').write_bytes(key_bytes); os.chmod(p/'key',0o600)
        cmd=['openssl','pkeyutl','-'+operation,'-rawin','-inkey',str(p/'key'),'-in',str(p/'input')]
        stdin=None
        if operation=='verify':
            require(isinstance(signature,bytes) and len(signature)==64,'expected Ed25519 signature')
            (p/'sig').write_bytes(signature); cmd+=['-pubin','-sigfile',str(p/'sig')]
        else:
            cmd+=['-out',str(p/'sig')]
            if passphrase is not None:
                s=Path(passphrase).lstat(); require(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)&0o077==0,'passphrase file is not owner-only')
                stdin=small(passphrase,4096).rstrip(b'\n')+b'\n'; cmd+=['-passin','stdin']
            else: cmd+=['-passin','pass:']
        result=subprocess.run(cmd,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=False)
        require(result.returncode==0, 'signature verification failed' if operation=='verify' else 'signature creation failed')
        if operation=='sign':
            sig=small(p/'sig',64); require(len(sig)==64,'expected Ed25519 signature'); return sig

def sign(raw,key,passphrase=None): return _crypto('sign',raw,key,passphrase=passphrase)
def verify(raw,sig,key): _crypto('verify',raw,key,signature=sig)

def validate_plan(plan):
    from urllib.parse import urlsplit
    exact_keys(plan,('protocol','profile','nodes'))
    require(plan['protocol']==VERSION,'unsupported plan protocol')
    require(isinstance(plan['profile'],str) and ID.fullmatch(plan['profile']),'invalid profile')
    nodes=plan['nodes']; require(isinstance(nodes,list) and 1<=len(nodes)<=MAX_NODES,'invalid node count')
    by_id={}; hashes={}; core=0
    for n in nodes:
        exact_keys(n,('id','kind','deps','sha256','bytes','role','provenance','licence'),('urls',))
        i=n['id']; require(isinstance(i,str) and ID.fullmatch(i) and i not in by_id,'invalid or duplicate node ID')
        require(isinstance(n['sha256'],str) and SHA.fullmatch(n['sha256']),'invalid digest')
        require(type(n['bytes']) is int and 0<=n['bytes']<=MAX_BYTES,'invalid size')
        require(n['sha256'] not in hashes or hashes[n['sha256']]==n['bytes'],'inconsistent digest size')
        hashes[n['sha256']]=n['bytes']
        require(n['role'] in ('bootstrap','resource','input'),'invalid role')
        if n['role']=='bootstrap':
            core+=1; require(n['kind']=='source' and n['bytes']>0,'bootstrap must be a pinned source')
        for field in ('provenance','licence'):
            require(isinstance(n[field],str) and 0<len(n[field])<=1024,'invalid '+field)
        d=n['deps']; require(isinstance(d,list) and all(isinstance(x,str) and ID.fullmatch(x) for x in d),'invalid dependencies')
        require(len(set(d))==len(d) and i not in d,'duplicate or self dependency')
        require(n['kind'] in ('source','canonical-json','concat'),'unsupported recipe')
        if n['kind']=='source': require(not d,'source cannot have dependencies')
        if n['kind']=='canonical-json': require(len(d)==1 and n['bytes']<=MAX_JSON,'canonical-json needs one bounded input')
        if n['kind']=='concat': require(bool(d),'concat needs dependencies')
        urls=n.get('urls',[]); require(isinstance(urls,list) and len(urls)<=8,'invalid URLs')
        require(n['kind']=='source' or not urls,'derived node cannot have URLs')
        for url in urls:
            require(isinstance(url,str) and len(url)<=2048,'invalid URL')
            u=urlsplit(url); require(u.scheme=='https' and bool(u.hostname) and u.username is None and u.password is None and not u.fragment and not u.query and u.port in (None,443),'only explicit credential-free HTTPS URLs on port 443')
        by_id[i]=n
    require(core==1,'exactly one bootstrap node required')
    require(any(n['role']=='resource' for n in nodes),'at least one usable resource required')
    for n in nodes:
        require(all(d in by_id for d in n['deps']),'unknown dependency')
        if n['kind']=='concat': require(n['bytes']==sum(by_id[d]['bytes'] for d in n['deps']),'concat size mismatch')
        if n['kind']=='canonical-json': require(by_id[n['deps'][0]]['bytes']<=MAX_JSON,'recipe input too large')
    # Kahn traversal, no recursion or global execution phases.
    from collections import deque, defaultdict
    indeg={i:len(n['deps']) for i,n in by_id.items()}; children=defaultdict(list)
    for i,n in by_id.items():
        for d in n['deps']: children[d].append(i)
    ready=deque(i for i,v in indeg.items() if not v); count=0
    while ready:
        i=ready.popleft(); count+=1
        for child in children[i]:
            indeg[child]-=1
            if not indeg[child]: ready.append(child)
    require(count==len(nodes),'dependency cycle')
    return by_id

def load_plan(raw,sig,release_pub):
    verify(raw,sig,release_pub); plan=parse(raw,MAX_PLAN)
    require(canonical(plan)==raw,'plan not canonical'); return plan,validate_plan(plan)

def closure(nodes):
    return [{k:n[k] for k in ('id','sha256','bytes','role')} for n in sorted(nodes.values(),key=lambda n:n['id'])]

def validate_handoff(directory, objects, release_pub, handoff_pub):
    """Return verified manifest and plan only after full signed closure verification."""
    directory=Path(directory); objects=Path(objects)
    require(small(release_pub,65536)!=small(handoff_pub,65536),'release and recovery trust roles must use distinct configured public keys')
    require(directory.is_dir() and not directory.is_symlink() and objects.is_dir() and not objects.is_symlink(),'unsafe handoff or object directory')
    raw=small(directory/'handoff.json'); sig=small(directory/'handoff.sig',64); verify(raw,sig,handoff_pub)
    receipt=parse(raw); require(canonical(receipt)==raw,'handoff not canonical')
    exact_keys(receipt,('protocol','state','plan_sha256','profile','closure','journal_sha256','limitations'),('references_sha256',))
    require(receipt['protocol'] in (HANDOFF,REFERENCE_HANDOFF) and receipt['state']=='complete','incomplete or unsupported handoff')
    expected=['resource-closure-only','not-installed-qualification']
    if receipt['protocol']==REFERENCE_HANDOFF: expected+=['external-resources-required','not-independent-backup']
    require(receipt['limitations']==expected,'unexpected limitations')
    require(('references_sha256' in receipt)==(receipt['protocol']==REFERENCE_HANDOFF),'reference envelope mismatch')
    plan_raw=small(directory/'plan.json',MAX_PLAN); plan_sig=small(directory/'plan.sig',64)
    plan,nodes=load_plan(plan_raw,plan_sig,release_pub)
    require(receipt['plan_sha256']==digest(plan_raw) and receipt['profile']==plan['profile'],'plan identity mismatch')
    require(receipt['closure']==closure(nodes),'handoff closure mismatch')
    from shared import references as refs
    references=refs.load_manifest(directory,receipt,nodes)
    journal=small(directory/'journal.jsonl',MAX_JSON); require(digest(journal)==receipt['journal_sha256'],'journal hash mismatch')
    require(journal.endswith(b'\n'),'incomplete journal snapshot')
    seen=set(); run_id=None; last=None
    for seq,line in enumerate(journal.splitlines(),1):
        event=parse(line); require(isinstance(event,dict),'invalid journal event')
        require(event.get('sequence')==seq and event.get('plan_sha256')==receipt['plan_sha256'],'journal sequence or plan mismatch')
        if seq==1:
            run_id=event.get('run_id'); require(event.get('event')=='run_started' and isinstance(run_id,str) and len(run_id)==32,'invalid run start')
        require(event.get('run_id')==run_id,'journal run identity mismatch')
        if event.get('event') in ('node_durable','node_reference_verified'):
            i=event.get('node'); require(isinstance(i,str) and i in nodes and i not in seen,'invalid node durability receipt')
            external=nodes[i]['sha256'] in references
            require(event.get('sha256')==nodes[i]['sha256'] and event.get('bytes')==nodes[i]['bytes'],'node pin mismatch')
            require((event['event']=='node_reference_verified' and event.get('action')=='referenced') if external else (event['event']=='node_durable' and event.get('action') in ('created','reused')),'node evidence kind mismatch'); seen.add(i)
        last=event
    require(last is not None and last.get('event')=='resource_closure_verified' and last.get('nodes')==len(nodes) and seen==set(nodes),'journal does not establish complete resource closure')
    checked=set()
    for n in nodes.values():
        if n['sha256'] not in checked:
            refs.verify_object(objects,references,n['sha256'],n['bytes']); checked.add(n['sha256'])
    return receipt,plan,nodes
