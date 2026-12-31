"""PHOENIX pre-foundation resource vault: explicit-root inventory, CAS import, guarded data reclamation."""
from __future__ import annotations
import argparse, contextlib, fcntl, hashlib, json, os, shutil, stat, sys, tempfile, time, uuid
from pathlib import Path
from shared import contract as c
from shared import references as refs

DATA_SUFFIXES={'.pbf','.mbtiles','.pmtiles','.tif','.tiff','.gpkg','.geojson','.fgb','.dem','.csv','.json','.jsonl','.zip','.tar','.gz','.xz','.zst','.7z','.parquet','.las','.laz','.nc','.grib','.zim','.img','.bin'}
SKIP_DIRS={'.git','__pycache__','.cache','node_modules','.venv','venv','tmp','temp','scratch','quarantine'}
SKIP_SUFFIXES={'.tmp','.part','.partial','.lock','.log','.key','.pem','.pass','.token','.swp','.sqlite','.sqlite3','.db','.wal','.shm','.bak'}

def safe_path(p):
    p=Path(os.path.abspath(p)); c.require(p.resolve(strict=True)==p,'symlinked or noncanonical path: '+str(p)); return p

def stamp(s): return {'dev':s.st_dev,'ino':s.st_ino,'bytes':s.st_size,'mtime_ns':s.st_mtime_ns,'ctime_ns':s.st_ctime_ns,'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid,'nlink':s.st_nlink}

def category(path):
    name=path.name.lower()
    if name.startswith(('.stage-','.pending-','.install-','.tmp','~')) or path.suffix.lower() in SKIP_SUFFIXES or any(x in name for x in ('password','credential','private-key','secret','admin.token')): return 'excluded-temporary-sensitive-or-mutable'
    if c.SHA.fullmatch(name) or path.suffix.lower() in DATA_SUFFIXES: return 'data-candidate'
    return 'unknown-not-imported'

def prospective_path(path):
    path=Path(os.path.abspath(path)); safe_path(path.parent)
    if path.exists() or path.is_symlink(): safe_path(path)
    return path

def init_vault(path):
    path=prospective_path(path); c.private_dir(path,True); c.fsync_dir(path.parent); safe_path(path)
    for name in ('objects','staging','runs','plans','reclaims'): c.private_dir(path/name,True)
    c.fsync_dir(path); return path

@contextlib.contextmanager
def lease(root):
    fd=os.open(root/'vault.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd); c.require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600,'unsafe vault lease')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc: raise c.ContractError('vault already has a writer') from exc
        yield
    finally: os.close(fd)

def check_roots(vault,roots):
    roots=[safe_path(x) for x in roots]
    for r in roots:
        c.require(r.is_dir() and r!=Path('/') and r!=vault and r not in vault.parents and vault not in r.parents,'source and vault must be disjoint, explicit directories')
    c.require(len(set(roots))==len(roots),'duplicate source root')
    identities=[(r.stat().st_dev,r.stat().st_ino) for r in roots]
    c.require(len(set(identities))==len(identities),'source roots alias the same directory (possibly a bind mount)')
    if vault.exists():
        vi=(vault.stat().st_dev,vault.stat().st_ino)
        c.require(vi not in identities,'source root aliases the vault')
    c.require(not any(a in b.parents for a in roots for b in roots if a!=b),'overlapping source roots')
    return roots

def traversal_error(exc): raise exc

def walk(root):
    dev=root.stat().st_dev
    for base,dirs,files in os.walk(root,topdown=True,followlinks=False,onerror=traversal_error):
        base=safe_path(base); c.require(base.stat().st_dev==dev,'source directory mount changed during scan')
        for d in list(dirs):
            p=base/d; s=p.lstat()
            if p.is_symlink() or s.st_dev!=dev or d in SKIP_DIRS or d.startswith(('.pending-','.stage-','.incoming-','.install-','.tmp-','fault-')):
                dirs.remove(d); yield p,'excluded-directory'
        for f in files:
            p=base/f; s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_dev!=dev: yield p,'excluded-nonregular-or-mount'
            else: yield p,category(p)

def append(fd,record,durable=True):
    raw=c.canonical(record); view=memoryview(raw)
    while view:
        written=os.write(fd,view); c.require(written>0,'journal write made no progress'); view=view[written:]
    if durable: os.fsync(fd)

def used_bytes(root):
    total=0
    for base,dirs,files in os.walk(root,followlinks=False,onerror=traversal_error):
        for d in dirs: c.require(not (Path(base)/d).is_symlink(),'unexpected symlink in vault')
        for f in files:
            s=(Path(base)/f).lstat(); c.require(stat.S_ISREG(s.st_mode),'unexpected non-regular file in vault'); total+=s.st_size
    return total

def hash_source(path,before,progress=lambda stage,done:None):
    h=hashlib.sha256(); count=0
    with c.regular_open(path) as src:
        c.require(stamp(os.fstat(src.fileno()))==before,'source changed before hashing')
        while chunk:=src.read(1024*1024):
            count+=len(chunk); c.require(count<=before['bytes'],'source grew during hashing'); h.update(chunk); progress('hashing-source',count)
        c.require(count==before['bytes'] and stamp(os.fstat(src.fileno()))==before and stamp(path.lstat())==before,'source changed during hashing')
    return h.hexdigest()

def verify_destination(dest,sha,size,proof):
    observed=stamp(dest.lstat())
    if proof.get(sha)!=observed:
        c.verify_file(dest,sha,size)
        with c.regular_open(dest) as f: os.fsync(f.fileno())
        c.fsync_dir(dest.parent); c.require(stamp(dest.lstat())==observed,'vault object changed while verifying'); proof[sha]=observed

def ingest(path,objects,before,floor,ceiling,used,known_sizes,proof,progress=lambda stage,done:None):
    size=before['bytes']
    # Hash first only when a duplicate is plausible; avoid a full temporary copy of duplicate data.
    if size in known_sizes:
        existing_sha=hash_source(path,before,progress); c.require(not c.SHA.fullmatch(path.name) or path.name==existing_sha,'hash-named source contents disagree')
        existing=objects/existing_sha
        if existing.exists() or existing.is_symlink():
            verify_destination(existing,existing_sha,size,proof); return existing_sha,'duplicate',0
    c.require(used+size+1024*1024<=ceiling,'vault ceiling would be crossed by staging')
    c.require(shutil.disk_usage(objects).free>=floor+size+1024*1024,'vault free-space floor would be crossed')
    staging=objects.parent/'staging'; c.require(staging.stat().st_dev==objects.stat().st_dev,'staging must share vault filesystem')
    fd,temp=tempfile.mkstemp(prefix='.stage-',dir=staging); h=hashlib.sha256(); count=0
    try:
        with os.fdopen(fd,'wb') as out,c.regular_open(path) as src:
            c.require(stamp(os.fstat(src.fileno()))==before,'source changed before read')
            while chunk:=src.read(1024*1024):
                count+=len(chunk); c.require(count<=size,'source grew during ingestion'); c.require(shutil.disk_usage(objects).free>=floor+len(chunk),'free-space floor reached during import'); h.update(chunk); out.write(chunk); progress('staging-source',count)
            c.require(count==size and stamp(os.fstat(src.fileno()))==before and stamp(path.lstat())==before,'source changed during read')
            out.flush(); os.fchmod(out.fileno(),0o400); os.fsync(out.fileno())
        sha=h.hexdigest(); dest=objects/sha
        # A hash-named source is a claim, not evidence. Never adopt mismatched bytes from a purported CAS object.
        c.require(not c.SHA.fullmatch(path.name) or path.name==sha,'hash-named source contents disagree')
        if dest.exists() or dest.is_symlink():
            verify_destination(dest,sha,size,proof); return sha,'duplicate',0
        os.rename(temp,dest); c.fsync_dir(objects); c.fsync_dir(staging); proof[sha]=stamp(dest.lstat()); known_sizes.add(size); return sha,'imported',size
    finally:
        try: os.unlink(temp)
        except FileNotFoundError: pass

def index(vault,roots,consolidate,floor,ceiling,include=(),verify_index=False,reference=False):
    c.require(floor>=0 and ceiling>0,'invalid storage policy'); roots=check_roots(vault,roots)
    if reference: c.require(not consolidate and all(r.stat().st_dev==vault.stat().st_dev for r in roots),'references require sources on the Vault filesystem')
    with lease(vault):
        used=used_bytes(vault); c.require(used+1024*1024<=ceiling and shutil.disk_usage(vault).free>=floor+1024*1024,'insufficient space for index journal');
        run=uuid.uuid4().hex; journal=vault/'runs'/(run+'.jsonl'); fd=os.open(journal,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600); c.fsync_dir(journal.parent)
        counts={}; total=0; durable_entries=0; copied=0; logical_duplicates=0; known_sizes={p.stat().st_size for p in (vault/'objects').iterdir() if c.SHA.fullmatch(p.name) and not p.is_symlink() and p.is_file()}; proof={}
        rootstats={str(r):{'device':r.stat().st_dev,'same_device_as_vault':r.stat().st_dev==vault.stat().st_dev,'entries':0,'regular_logical_bytes':0,'candidate_logical_bytes':0,'excluded_regular_logical_bytes':0,'unknown_logical_bytes':0,'skipped_directories':0,'new_bytes':0,'duplicate_logical_bytes':0} for r in roots}
        free_start=shutil.disk_usage(vault).free; started=time.monotonic(); last_sync=started; last_status=0.0; last_terminal=None; active_root=None
        def progress_snapshot(active=None,force=False):
            nonlocal last_status,last_terminal
            now=time.monotonic()
            if not force and now-last_status<2: return
            last_status=now
            elapsed=max(0.0,now-started)
            rate=total/elapsed if elapsed else 0.0
            payload={'run':run,'state':'running','entries':total,'durable_entries':durable_entries,'counts':counts,'new_bytes':copied,'roots':rootstats,'active_root':active_root,'active_file':active,'elapsed_seconds':round(elapsed,1),'entries_per_second':round(rate,1),'heartbeat_ns':time.time_ns()}
            # stderr is for human progress; stdout stays one machine-readable terminal JSON.
            # Report only measured work; never infer an ETA before a total is known.
            if last_terminal is None or now-last_terminal>=5:
                last_terminal=now
                try:
                    print(f"PHOENIX Vault [{run[:8]}] {total:,} entries ({durable_entries:,} durable) | {rate:,.1f} entries/s | {elapsed:.1f}s | root {active_root or 'starting'}",file=sys.stderr,flush=True)
                except OSError:
                    pass
            # Advisory status only. The durable append-only journal is acceptance evidence.
            tempfd,tmp=tempfile.mkstemp(prefix='.status-',dir=vault)
            try:
                with os.fdopen(tempfd,'wb') as out: out.write(c.canonical(payload))
                os.replace(tmp,vault/'latest.json')
            finally:
                try: os.unlink(tmp)
                except FileNotFoundError: pass
        try:
            append(fd,{'event':'start','run':run,'roots':[str(r) for r in roots],'consolidate':consolidate,'verify_index':verify_index,'reference':reference,'root_identities':{str(r):refs.identity(r.stat()) for r in roots},'time_ns':time.time_ns()}); progress_snapshot(force=True)
            for root in roots:
                active_root=str(root); progress_snapshot(force=True)
                stats=rootstats[str(root)]
                for path,kind in walk(root):
                    row={'event':'file','root':str(root),'relative':str(path.relative_to(root)),'classification':kind}
                    try:
                        # Metadata accounting includes excluded regular files, not skipped directory descendants.
                        observed=path.lstat(); stats['entries']+=1
                        if kind=='excluded-directory': stats['skipped_directories']+=1
                        if stat.S_ISREG(observed.st_mode):
                            stats['regular_logical_bytes']+=observed.st_size
                        if kind in ('data-candidate','unknown-not-imported'):
                            safe_path(path); before=stamp(observed); row['stamp']=before
                            if kind=='unknown-not-imported' and path.suffix.lower() in include: row['classification']=kind='data-candidate'
                            if kind=='data-candidate': stats['candidate_logical_bytes']+=before['bytes']
                            else: stats['unknown_logical_bytes']+=before['bytes']
                            def active(stage,done): progress_snapshot({'root':str(root),'relative':row['relative'],'stage':stage,'bytes_done':done,'bytes_total':before['bytes']})
                            if consolidate and kind=='data-candidate':
                                sha,state,new=ingest(path,vault/'objects',before,floor,ceiling,used,known_sizes,proof,active); row.update({'sha256':sha,'state':state}); copied+=new; used+=new; stats['new_bytes']+=new
                                if state=='duplicate': logical_duplicates+=before['bytes']; stats['duplicate_logical_bytes']+=before['bytes']
                            elif verify_index and kind=='data-candidate':
                                sha=hash_source(path,before,active); c.require(not c.SHA.fullmatch(path.name) or path.name==sha,'hash-named source contents disagree'); row.update({'sha256':sha,'state':'verified-source-not-imported'})
                            elif reference and kind=='data-candidate':
                                row['state']='reference-candidate'
                                if c.SHA.fullmatch(path.name): row['sha256_hint']=path.name
                            else: row['state']='indexed-not-imported'
                        else:
                            row['state']='excluded'
                            if stat.S_ISREG(observed.st_mode): stats['excluded_regular_logical_bytes']+=observed.st_size; row['bytes']=observed.st_size
                    except (OSError,ValueError) as exc:
                        row['state']='failed'; row['reason']=type(exc).__name__+': '+str(exc)[:300]
                    row_bytes=len(c.canonical(row)); c.require(used+row_bytes+1024*1024<=ceiling and shutil.disk_usage(vault).free>=floor+row_bytes+1024*1024,'index capacity reserve reached')
                    # A cleanup plan requires a terminal durable end record. Object publication remains independently durable.
                    # Metadata rows can be batched; a crash may require re-indexing but cannot lose adopted objects or authorise cleanup.
                    append(fd,row,durable=False); used+=row_bytes; counts[row['state']]=counts.get(row['state'],0)+1; total+=1
                    if total-durable_entries>=128 or time.monotonic()-last_sync>=1:
                        os.fsync(fd); durable_entries=total; last_sync=time.monotonic(); progress_snapshot(force=True)
                    else: progress_snapshot()
            elapsed=max(0.0,time.monotonic()-started); summary={'event':'end','reference':reference,'run':run,'elapsed_seconds':round(elapsed,1),'entries_per_second':round(total/elapsed,1) if elapsed else 0.0,'counts':counts,'entries':total,'durable_entries':total,'new_bytes':copied,'duplicate_logical_bytes':logical_duplicates,'roots':rootstats,'vault_free_start_bytes':free_start,'vault_free_end_bytes':shutil.disk_usage(vault).free,'state':'complete' if not counts.get('failed') else 'incomplete','size_note':'logical file sizes only; excluded directories not traversed; physical reclamation not inferred'}
            append(fd,summary); c.atomic_bytes(vault/'latest.json',c.canonical({**summary,'heartbeat_ns':time.time_ns()})); print(json.dumps(summary)); return summary
        except BaseException as exc:
            try: c.atomic_bytes(vault/'latest.json',c.canonical({'run':run,'state':'stopped','entries':total,'durable_entries':durable_entries,'counts':counts,'reason':str(exc)[:300],'heartbeat_ns':time.time_ns()}))
            except Exception: pass
            raise
        finally: os.close(fd)

def retirement_root(path):
    path=safe_path(path); c.private_dir(path); c.require(path.name.startswith('phoenix-retired-'),'retirement root must be an explicitly retired, owner-only phoenix-retired-* directory'); return path

def plan_cleanup(vault,run,retired,limit):
    c.require(isinstance(run,str) and len(run)==32 and all(x in '0123456789abcdef' for x in run),'invalid run ID'); c.require(1<=limit<=1000,'plan limit must be 1–1000 files')
    root=retirement_root(retired); check_roots(vault,[root]); entries=[]; finished=False; started=False; seen=set()
    with c.regular_open(vault/'runs'/(run+'.jsonl')) as f:
        for line in f:
            row=c.parse(line,65536); c.require(not finished,'unexpected journal records after completion')
            if row.get('event')=='start':
                c.require(not started and row.get('run')==run and row.get('consolidate') is True,'cleanup requires a consolidation run'); started=True
            if row.get('event')=='end': finished=started and row.get('run')==run and row.get('state')=='complete'
            if len(entries)>=limit or row.get('event')!='file' or row.get('root')!=str(root) or row.get('state') not in ('imported','duplicate'): continue
            p=root/row['relative']; c.require(p.is_relative_to(root) and '..' not in Path(row['relative']).parts and not Path(row['relative']).is_absolute(),'unsafe indexed path')
            c.require(row['relative'] not in seen,'duplicate cleanup source path'); seen.add(row['relative'])
            if not p.exists(): continue
            safe_path(p); s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or stamp(s)!=row['stamp'] or s.st_nlink!=1 or s.st_uid!=os.getuid() or s.st_gid!=os.getgid() or s.st_mode&0o7000 or os.listxattr(p,follow_symlinks=False): continue
            entries.append({'relative':row['relative'],'sha256':row['sha256'],'stamp':row['stamp']})
    c.require(finished,'inventory run did not complete; no cleanup plan'); c.require(bool(entries),'no eligible verified data files')
    plan={'protocol':'phoenix.vault-cleanup/v1','vault':str(vault),'retired_root':str(root),'root_dev':root.stat().st_dev,'root_ino':root.stat().st_ino,'inventory_run':run,'entries':entries,'logical_bytes':sum(e['stamp']['bytes'] for e in entries),'limitations':['inactive-ordinary-data-only','no-directory-deletion','no-source-tree-or-live-release-cleanup']}
    raw=c.canonical(plan); identity=c.digest(raw); out=vault/'plans'/(identity+'.json'); c.atomic_bytes(out,raw,0o400); print(json.dumps({'plan':str(out),'confirm_sha256':identity,'entries':len(entries),'logical_bytes':plan['logical_bytes']})); return out

def load_cleanup(vault,path,confirmation):
    raw=c.small(path,c.MAX_JSON); c.require(c.digest(raw)==confirmation and c.SHA.fullmatch(confirmation),'cleanup confirmation does not match exact plan bytes'); c.require(c.small(vault/'plans'/(confirmation+'.json'),c.MAX_JSON)==raw,'cleanup plan not recorded in this vault'); plan=c.parse(raw); c.require(plan['protocol']=='phoenix.vault-cleanup/v1' and plan['vault']==str(vault),'wrong cleanup protocol or vault'); return plan

def reclaim(vault,path,confirmation,allow_same_device=False):
    plan=load_cleanup(vault,path,confirmation); root=retirement_root(plan['retired_root']); check_roots(vault,[root]); rs=root.stat(); c.require((rs.st_dev,rs.st_ino)==(plan['root_dev'],plan['root_ino']),'retirement root changed')
    c.require(allow_same_device or rs.st_dev!=vault.stat().st_dev,'boot reclamation requires a different destination filesystem (explicit same-device override for data dedup only)')
    # Reverify BOTH copies and mapping before touching any source. The owner explicitly attests this root is inactive.
    with lease(vault):
        verified={}; seen=set()
        for e in plan['entries']:
            relative=Path(e['relative']); c.require(str(relative) not in seen,'duplicate cleanup entry'); seen.add(str(relative)); c.require(not relative.is_absolute() and '..' not in relative.parts,'unsafe cleanup path'); src=safe_path(root/relative); c.require(src.is_relative_to(root),'cleanup escapes retirement root')
            st=src.lstat(); c.require(stat.S_ISREG(st.st_mode) and stamp(st)==e['stamp'] and st.st_nlink==1 and st.st_uid==os.getuid() and st.st_gid==os.getgid() and not st.st_mode&0o7000 and not os.listxattr(src,follow_symlinks=False),'source changed or is not ordinary inactive data')
            c.require(c.SHA.fullmatch(e['sha256']),'invalid cleanup digest'); dest=vault/'objects'/e['sha256']; c.verify_file(src,e['sha256'],e['stamp']['bytes']); c.require(stamp(src.lstat())==e['stamp'],'source changed during cleanup verification'); verify_destination(dest,e['sha256'],e['stamp']['bytes'],verified)
        c.fsync_dir(vault/'objects'); c.atomic_bytes(vault/'plans'/(confirmation+'.json'),c.canonical(plan),0o400)
        run=uuid.uuid4().hex; receipt=vault/'reclaims'/(run+'.jsonl'); fd=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600); c.fsync_dir(receipt.parent); count=0
        try:
            append(fd,{'event':'start','plan_sha256':confirmation,'retired_root':str(root)})
            for e in plan['entries']:
                src=safe_path(root/e['relative']); c.require(stamp(src.lstat())==e['stamp'],'source changed before unlink'); c.require(stamp((vault/'objects'/e['sha256']).lstat())==verified[e['sha256']],'verified vault copy changed before unlink')
                append(fd,{'event':'authorised','entry':e}); src.unlink(); c.fsync_dir(src.parent); append(fd,{'event':'reclaimed','relative':e['relative'],'logical_bytes':e['stamp']['bytes']}); count+=1
            append(fd,{'event':'end','reclaimed_entries':count}); print(json.dumps({'state':'reclaimed','entries':count,'logical_bytes':plan['logical_bytes'],'receipt':str(receipt),'physical_space_not_guaranteed':True}))
        finally: os.close(fd)

def restore(vault,path,confirmation,target):
    plan=load_cleanup(vault,path,confirmation); target=Path(os.path.abspath(target)); c.require(not target.exists() and not target.is_symlink(),'restore target must be new'); c.require(vault not in target.parents and target not in vault.parents,'restore target and vault must be separate')
    target.mkdir(mode=0o700); c.fsync_dir(target.parent)
    for e in plan['entries']:
        r=Path(e['relative']); c.require(not r.is_absolute() and '..' not in r.parts and c.SHA.fullmatch(e['sha256']),'unsafe restore record'); src=vault/'objects'/e['sha256']; c.verify_file(src,e['sha256'],e['stamp']['bytes']); dest=target/r; dest.parent.mkdir(parents=True,exist_ok=True); fd,tmp=tempfile.mkstemp(prefix='.restore-',dir=dest.parent)
        try:
            with os.fdopen(fd,'wb') as out,c.regular_open(src) as inp:
                shutil.copyfileobj(inp,out,1024*1024); out.flush(); os.fchmod(out.fileno(),e['stamp']['mode']); os.fsync(out.fileno())
            c.verify_file(tmp,e['sha256'],e['stamp']['bytes']); os.utime(tmp,ns=(e['stamp']['mtime_ns'],e['stamp']['mtime_ns']));
            with c.regular_open(tmp) as data: os.fsync(data.fileno())
            os.rename(tmp,dest); c.fsync_dir(dest.parent)
        finally:
            try: os.unlink(tmp)
            except FileNotFoundError: pass
    for base,dirs,files in os.walk(target,topdown=False): c.fsync_dir(base)
    c.fsync_dir(target.parent); print(json.dumps({'state':'data-restored','target':str(target),'entries':len(plan['entries'])}))

def main(argv=None):
    p=argparse.ArgumentParser(prog='phoenix-vault',description='Explicit-root resource inventory, consolidation, and guarded retired-data reclamation'); sub=p.add_subparsers(dest='command',required=True)
    for name in ('index','consolidate','reference'):
        a=sub.add_parser(name); a.add_argument('--vault',required=True,type=Path); a.add_argument('--root',required=True,type=Path,action='append'); a.add_argument('--free-floor-bytes',type=int,default=64<<30); a.add_argument('--max-store-bytes',type=int,default=1<<40); a.add_argument('--include-suffix',action='append',default=[])
        if name in ('index','reference'): a.add_argument('--verify',action='store_true',help='hash candidate sources without copying them; never grants cleanup authority')
    a=sub.add_parser('encode-block'); a.add_argument('--vault',required=True,type=Path); a.add_argument('--source',required=True,type=Path); a.add_argument('--sha256',required=True); a.add_argument('--bytes',required=True,type=int); a.add_argument('--codec',choices=('raw','zlib'),required=True); a.add_argument('--free-floor-bytes',type=int,default=64<<30); a.add_argument('--max-store-bytes',type=int,required=True)
    a=sub.add_parser('repair-private-dir'); a.add_argument('--vault',required=True,type=Path)
    a=sub.add_parser('status'); a.add_argument('--vault',required=True,type=Path)
    a=sub.add_parser('plan-cleanup'); a.add_argument('--vault',required=True,type=Path); a.add_argument('--run',required=True); a.add_argument('--inactive-retired-root',required=True,type=Path); a.add_argument('--limit',type=int,default=1000)
    for name in ('reclaim','restore'):
        a=sub.add_parser(name); a.add_argument('--vault',required=True,type=Path); a.add_argument('--plan',required=True,type=Path); a.add_argument('--confirm-sha256',required=True)
        if name=='reclaim': a.add_argument('--attest-inactive-data-only',required=True,action='store_true'); a.add_argument('--allow-same-device',action='store_true')
        else: a.add_argument('--target',required=True,type=Path)
    args=p.parse_args(argv)
    try:
        if args.command=='encode-block':
            from shared.representations import encode_block
            vault=safe_path(args.vault); c.private_dir(vault)
            with lease(vault):
                directory=c.private_dir(vault/'representations',create=True); c.fsync_dir(vault)
                # Count the whole Vault under the same writer lease, not just encodings.
                total=used_bytes(vault); encoded=used_bytes(directory)
                c.require(total<=args.max_store_bytes,'Vault already exceeds ceiling')
                path=encode_block(safe_path(args.source),directory,args.sha256,args.bytes,args.codec,args.free_floor_bytes,args.max_store_bytes-total+encoded)
            print(json.dumps({'representation':str(path),'logical_sha256':args.sha256,'source_retained':True})); return 0
        if args.command=='repair-private-dir':
            vault=safe_path(args.vault)
            with refs.directory(vault) as fd:
                st=os.fstat(fd)
                c.require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode) in (0o700,0o2700),'repair only supports owner-only 0700 or inherited 2700')
                c.require(not os.listdir(fd),'repair only supports an empty directory; inspect existing contents manually')
                os.fchmod(fd,0o700); os.fsync(fd)
            c.fsync_dir(vault.parent); print(json.dumps({'vault':str(vault),'mode':'0700'})); return 0
        if args.command=='status':
            vault=safe_path(args.vault); c.private_dir(vault); last=vault/'latest.json'; last_run=c.parse(c.small(last)) if last.exists() else None; disk=shutil.disk_usage(vault); print(json.dumps({'vault':str(vault),'seed':str(vault/'objects'),'free_bytes':disk.free,'total_bytes':disk.total,'latest_index_run':last_run,'note':'advisory inventory; values are not physical-reclamation or admission proof'},indent=2)); return 0
        if args.command in ('index','consolidate','reference'):
            candidate=prospective_path(args.vault); check_roots(candidate,args.root)
            vault=init_vault(candidate)
            s=index(vault,args.root,args.command=='consolidate',args.free_floor_bytes,args.max_store_bytes,args.include_suffix,getattr(args,'verify',False),args.command=='reference'); return 0 if s['state']=='complete' else 2
        vault=safe_path(args.vault); c.private_dir(vault)
        for name in ('objects','staging','runs','plans','reclaims'): c.private_dir(vault/name)
        if args.command=='plan-cleanup':
            with lease(vault): plan_cleanup(vault,args.run,args.inactive_retired_root,args.limit)
        elif args.command=='reclaim': reclaim(vault,args.plan,args.confirm_sha256,args.allow_same_device)
        else: restore(vault,args.plan,args.confirm_sha256,args.target)
        return 0
    except (Exception,KeyboardInterrupt) as e: print('PHOENIX vault stopped: '+str(e),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
