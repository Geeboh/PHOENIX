"""Read-only resource locators. A locator is never a durability or admissibility claim."""
from __future__ import annotations
import contextlib, hashlib, os, re, stat
from pathlib import Path
from shared import contract as c

RUN=re.compile(r'[0-9a-f]{32}\Z')
DIR=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC

def stamp(s):
    return {'dev':s.st_dev,'ino':s.st_ino,'bytes':s.st_size,'mtime_ns':s.st_mtime_ns,
            'ctime_ns':s.st_ctime_ns,'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,
            'gid':s.st_gid,'nlink':s.st_nlink}

def identity(s):
    return {'dev':s.st_dev,'ino':s.st_ino}

def parts(value,absolute=False):
    c.require(isinstance(value,str) and 0<len(value)<=4096,'invalid reference path')
    p=Path(value)
    c.require(p.is_absolute()==absolute and str(p)==value and '..' not in p.parts and
              bool(p.parts[1:] if absolute else p.parts),'unsafe reference path')
    return p.parts[1:] if absolute else p.parts

@contextlib.contextmanager
def directory(path):
    fd=os.open('/',DIR)
    try:
        for part in parts(str(path),True):
            new=os.open(part,DIR,dir_fd=fd); os.close(fd); fd=new
        yield fd
    finally: os.close(fd)

def validate_record(record):
    c.exact_keys(record,('root','root_identity','relative','stamp'))
    parts(record['root'],True); parts(record['relative'])
    ident=record['root_identity']; c.exact_keys(ident,('dev','ino'))
    s=record['stamp']; c.exact_keys(s,('dev','ino','bytes','mtime_ns','ctime_ns','mode','uid','gid','nlink'))
    c.require(all(type(x) is int and x>=0 for x in ident.values()) and
              all(type(x) is int for x in s.values()) and s['bytes']>=0 and
              s['dev']==ident['dev'],'invalid reference metadata')
    return record

@contextlib.contextmanager
def open_reference(record):
    validate_record(record)
    with directory(record['root']) as root:
        c.require(identity(os.fstat(root))==record['root_identity'],'reference root replaced')
        fd=os.dup(root)
        try:
            path=parts(record['relative'])
            for part in path[:-1]:
                new=os.open(part,DIR,dir_fd=fd); os.close(fd); fd=new
                c.require(os.fstat(fd).st_dev==record['stamp']['dev'],'reference crosses filesystem')
            child=os.open(path[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            with os.fdopen(child,'rb') as f:
                s=os.fstat(f.fileno())
                c.require(stat.S_ISREG(s.st_mode) and stamp(s)==record['stamp'],'reference file changed')
                yield f
                c.require(stamp(os.fstat(f.fileno()))==record['stamp'] and
                          stamp(os.stat(path[-1],dir_fd=fd,follow_symlinks=False))==record['stamp'],
                          'reference changed during read')
                # Confirm the path still names this inode, not merely an open descriptor
                # retained after an ancestor rename.
                with directory(Path(record['root'])/Path(record['relative']).parent) as current:
                    c.require(stamp(os.stat(path[-1],dir_fd=current,follow_symlinks=False))==record['stamp'],'reference path replaced during read')
                with directory(record['root']) as current_root:
                    c.require(identity(os.fstat(current_root))==record['root_identity'],'reference root replaced during read')
        finally: os.close(fd)

def open_object(objects,references,sha):
    # A signed external locator is authoritative; no silent fallback or copy.
    return open_reference(references[sha]) if sha in references else c.regular_open(objects/sha)

def verify_object(objects,references,sha,size):
    if sha not in references: return c.verify_file(objects/sha,sha,size)
    h=hashlib.sha256(); count=0
    with open_reference(references[sha]) as f:
        while chunk:=f.read(1024*1024):
            count+=len(chunk); c.require(count<=size,'reference exceeds pinned size'); h.update(chunk)
        c.require(count==size and h.hexdigest()==sha,'reference content differs from pin')

def small_object(objects,references,sha,size,limit=c.MAX_JSON):
    c.require(size<=limit,'object exceeds limit')
    with open_object(objects,references,sha) as f: raw=f.read(limit+1)
    c.require(len(raw)==size and c.digest(raw)==sha,'object differs from pin')
    return raw

def load_manifest(directory,receipt,nodes):
    if receipt['protocol']==c.HANDOFF: return {}
    raw=c.small(directory/'references.json',c.MAX_JSON)
    c.require(c.digest(raw)==receipt['references_sha256'],'reference manifest digest mismatch')
    ref=c.parse(raw); c.require(c.canonical(ref)==raw,'noncanonical reference manifest')
    c.exact_keys(ref,('protocol','objects')); c.require(ref['protocol']=='phoenix.references/v1','invalid reference protocol')
    result=ref['objects']; c.require(isinstance(result,dict) and bool(result),'invalid reference map')
    eligible={n['sha256']:n['bytes'] for n in nodes.values() if n['kind']=='source'}
    bootstrap={n['sha256'] for n in nodes.values() if n['role']=='bootstrap'}
    for sha,record in result.items():
        validate_record(record)
        c.require(sha in eligible and sha not in bootstrap and record['stamp']['bytes']==eligible[sha],'reference pin not eligible')
    return result

def select(vault,run,nodes,objects):
    """Stream one completed inventory; choose only pinned SHA candidates, never hash the archive."""
    c.require(isinstance(run,str) and RUN.fullmatch(run),'invalid reference run ID')
    vault=c.private_dir(vault); c.private_dir(vault/'runs')
    wanted={n['sha256']:n['bytes'] for n in nodes.values() if n['kind']=='source'}
    for n in nodes.values():
        if n['role']=='bootstrap' or (objects/n['sha256']).exists(): wanted.pop(n['sha256'],None)
    chosen={}; roots={}; count=0; started=False; finished=False
    with c.regular_open(vault/'runs'/(run+'.jsonl')) as f:
        while line:=f.readline(65537):
            c.require(len(line)<=65536 and line.endswith(b'\n') and not finished,'invalid reference journal line')
            row=c.parse(line,65536)
            if not started:
                c.require(row.get('event')=='start' and row.get('run')==run and row.get('reference') is True and
                          row.get('consolidate') is False,'not a reference inventory')
                roots=row['root_identities']
                c.require(isinstance(roots,dict) and roots,'missing reference roots')
                for path,ident in roots.items():
                    with directory(path) as fd:
                        c.require(identity(os.fstat(fd))==ident and ident['dev']==vault.stat().st_dev,'reference root moved or not on Vault filesystem')
                started=True; continue
            if row.get('event')=='end':
                c.require(row.get('run')==run and row.get('state')=='complete' and row.get('entries')==count and row.get('durable_entries')==count,'incomplete reference inventory')
                finished=True; continue
            c.require(row.get('event')=='file','unexpected reference journal record'); count+=1
            if row.get('classification')!='data-candidate' or row.get('state') not in ('reference-candidate','verified-source-not-imported'): continue
            sha=row.get('sha256',row.get('sha256_hint'))
            if sha not in wanted or sha in chosen or row['stamp']['bytes']!=wanted[sha]: continue
            record={'root':row['root'],'root_identity':roots[row['root']],'relative':row['relative'],'stamp':row['stamp']}
            validate_record(record); chosen[sha]=record
    c.require(started and finished,'reference inventory missing durable completion')
    return chosen
