#!/usr/bin/env python3
"""Proxmox-only comparison and explicitly offline reclamation of redundant release trees."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, re, shutil, stat, subprocess, sys, uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from shared import contract as c
from shared import references as refs

NAME=re.compile(r'(?:pilot|software)-[0-9a-f]{12}-[0-9a-f]{16}|tada-v[0-9]+\.[0-9]+\.[0-9]+\Z')
PROTOCOL='phoenix.boot-release-comparison/v1'

def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=30).stdout.strip()

def mountpoint(dataset):
    p=Path(run('zfs','get','-H','-o','value','mountpoint',dataset))
    c.require(p.is_absolute() and p.resolve(strict=True)==p and p.is_mount(),'dataset is not mounted at a canonical mountpoint')
    c.require(run('findmnt','-n','-o','SOURCE','--mountpoint',str(p))==dataset,'dataset mount identity mismatch')
    return p

def validate_roots(source,destination):
    s=Path(source); d=Path(destination)
    for p in (s,d):
        c.require(p.is_absolute() and p.resolve(strict=True)==p and p.is_dir(),'root must be a real canonical absolute directory')
        # Reject subordinate bind mounts too, even if they report the same st_dev.
        with open('/proc/self/mountinfo',encoding='utf-8') as f:
            for line in f:
                m=Path(re.sub(r'\\([0-7]{3})',lambda x:chr(int(x[1],8)),line.split()[4]))
                c.require(p not in m.parents,'nested mount under release root: '+str(m))
    c.require(s.stat().st_dev!=d.stat().st_dev,'boot and counterpart must use distinct filesystems')
    return s,d

def xattrs(path,follow=True):
    return {name:os.getxattr(path,name,follow_symlinks=follow).hex() for name in sorted(os.listxattr(path,follow_symlinks=follow))}

def tree(path):
    """Fingerprint names, data, symlink text, owner/mode/mtime, xattrs and internal hardlink topology.
    Fail closed on special files, external hardlinks, changed metadata and mount crossings."""
    hash=hashlib.sha256(); total=0; count=0; hardlinks={}; links={}
    def record(row):
        nonlocal count
        hash.update(c.canonical(row)); count+=1
    def metadata(s):
        return {'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid,'mtime_ns':s.st_mtime_ns}
    def visit(fd,rel,dev):
        nonlocal total
        before=os.fstat(fd)
        c.require(before.st_dev==dev,'directory mount crossing')
        record({'path':rel,'type':'directory',**metadata(before),'xattrs':xattrs(fd)})
        for name in sorted(os.listdir(fd)):
            child=rel+'/'+name if rel else name
            s=os.stat(name,dir_fd=fd,follow_symlinks=False); c.require(s.st_dev==dev,'file mount crossing')
            if stat.S_ISDIR(s.st_mode):
                sub=os.open(name,refs.DIR,dir_fd=fd)
                try:
                    c.require(refs.stamp(os.fstat(sub))==refs.stamp(s),'directory changed before read')
                    visit(sub,child,dev)
                finally: os.close(sub)
            elif stat.S_ISREG(s.st_mode):
                key=(s.st_dev,s.st_ino)
                if key not in hardlinks:
                    if s.st_nlink>1: hardlinks[key]=child; links[key]=[0,s.st_nlink]
                    with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd),'rb') as f:
                        c.require(refs.stamp(os.fstat(f.fileno()))==refs.stamp(s),'file changed before read')
                        h=hashlib.sha256(); size=0
                        while chunk:=f.read(1024*1024):
                            size+=len(chunk); c.require(size<=s.st_size,'file grew during read'); h.update(chunk)
                        attrs=xattrs(f.fileno())
                        c.require(size==s.st_size and refs.stamp(os.fstat(f.fileno()))==refs.stamp(s),'file changed during read')
                    record({'path':child,'type':'file','size':size,'sha256':h.hexdigest(),**metadata(s),'xattrs':attrs})
                    total+=size
                else:
                    record({'path':child,'type':'hardlink','target':hardlinks[key]})
                if key in links: links[key][0]+=1
            elif stat.S_ISLNK(s.st_mode):
                c.require(s.st_nlink==1,'hardlinked symlink unsupported')
                record({'path':child,'type':'symlink','target':os.readlink(name,dir_fd=fd),**metadata(s),
                        'xattrs':xattrs(f'/proc/self/fd/{fd}/{name}',False)})
            else: raise c.ContractError('unsupported special entry: '+child)
            c.require(refs.stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))==refs.stamp(s),'entry changed during scan: '+child)
        c.require(refs.stamp(os.fstat(fd))==refs.stamp(before),'directory changed during scan')
    with refs.directory(path) as fd:
        identity=refs.identity(os.fstat(fd)); visit(fd,'',identity['dev'])
    c.require(identity==refs.identity(path.lstat()),'release tree replaced')
    c.require(all(a==b for a,b in links.values()),'hardlink extends beyond release tree')
    return {'sha256':hash.hexdigest(),'entries':count,'logical_unique_regular_bytes':total}

def compare(source,destination):
    source,destination=validate_roots(source,destination)
    entries=[]; retained=[]
    for candidate in sorted(source.iterdir()):
        name=candidate.name; other=destination/name
        if not NAME.fullmatch(name) or candidate.is_symlink() or not candidate.is_dir() or other.is_symlink() or not other.is_dir():
            retained.append({'name':name,'reason':'not an eligible named release pair'}); continue
        try:
            a=tree(candidate); b=tree(other)
            if a==b: entries.append({'name':name,'fingerprint':a})
            else: retained.append({'name':name,'reason':'tree fingerprint differs'})
        except (OSError,ValueError) as exc:
            retained.append({'name':name,'reason':str(exc)})
        print(f'{name}: '+('verified identical' if entries and entries[-1]['name']==name else 'retained'),file=sys.stderr,flush=True)
    return {'protocol':PROTOCOL,'source':str(source),'destination':str(destination),
            'source_identity':refs.identity(source.stat()),'destination_identity':refs.identity(destination.stat()),
            'verified':entries,'retained':retained,'logical_bytes':sum(x['fingerprint']['logical_unique_regular_bytes'] for x in entries)}

def synced(path):
    # Linux syncfs is one filesystem barrier, with failure propagation.
    with refs.directory(path) as fd:
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.syncfs(fd)!=0: raise OSError(ctypes.get_errno(),'destination filesystem syncfs failed')

def check_offline(ct):
    c.require(os.geteuid()==0,'reclaim requires Proxmox host root')
    c.require(run('pct','status',str(ct))=='status: stopped','container must be stopped before each reclamation')
    # Other host/guest writers cannot be ruled out by the CT status alone.
    # Caller must independently quiesce all counterpart users and any host mount namespace access.

def reclaim(plan,selected,receipt_dir,offline,archive,archive_check):
    source,dest=validate_roots(plan['source'],plan['destination'])
    c.require(plan['protocol']==PROTOCOL and refs.identity(source.stat())==plan['source_identity'] and
              refs.identity(dest.stat())==plan['destination_identity'],'release roots differ from comparison')
    entries={e['name']:e['fingerprint'] for e in plan['verified']}
    c.require(bool(selected) and len(set(selected))==len(selected) and
              all(NAME.fullmatch(n) and n in entries for n in selected),'select only exact verified names')
    c.require(shutil.rmtree.avoids_symlink_attacks,'safe directory removal unavailable')
    offline()
    receipt=c.private_dir(receipt_dir,True)
    c.require(receipt.stat().st_dev==dest.stat().st_dev and receipt!=dest and dest not in receipt.parents and receipt not in dest.parents,'receipt must be separate on data filesystem')
    for name in selected:
        a=source/name; b=dest/name; saved=archive/name
        offline(); archive_check()
        source_stamp=refs.stamp(a.lstat()); destination_stamp=refs.stamp(b.lstat())
        c.require(tree(a)==entries[name] and tree(b)==entries[name] and tree(saved)==entries[name],'release changed since comparison: '+name)
        offline(); archive_check(); synced(dest)
        validate_roots(source,dest)
        c.require(refs.stamp(a.lstat())==source_stamp and refs.stamp(b.lstat())==destination_stamp,'release root changed before removal')
        # Exact confirmed evidence and destination barrier BEFORE any source unlink.
        path=receipt/(uuid.uuid4().hex+'.json')
        base={'protocol':'phoenix.boot-release-reclaim/v1','source':str(a),'retained':str(b),'protected_archive':str(saved),'fingerprint':entries[name],'comparison_sha256':c.digest(c.canonical(plan))}
        c.atomic_bytes(path,c.canonical({**base,'state':'authorized-before-removal'}),0o400)
        # Only under an exclusive offline maintenance window. Never delete destination.
        with refs.directory(source) as fd:
            c.require(refs.identity(os.fstat(fd))==plan['source_identity'],'source root changed')
            c.require(refs.stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))==source_stamp,'source replaced before removal')
            shutil.rmtree(name,dir_fd=fd); os.fsync(fd)
        c.atomic_bytes(path,c.canonical({**base,'state':'source-removed'}),0o400)
        print(json.dumps({'reclaimed':name,'receipt':str(path),'logical_bytes':entries[name]['logical_unique_regular_bytes']}),flush=True)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=['compare','reclaim']); p.add_argument('--boot-dataset',required=True); p.add_argument('--data-dataset',required=True)
    p.add_argument('--container-id',type=int,required=True); p.add_argument('--data-relative',required=True,help='release path relative to data dataset mountpoint')
    p.add_argument('--report-dir',type=Path,required=True); p.add_argument('--plan',type=Path); p.add_argument('--confirm-sha256')
    p.add_argument('--retention-snapshot',help='existing held snapshot of the data dataset (short snapshot name)'); p.add_argument('--release',action='append',default=[]); p.add_argument('--attest-exclusive-offline',action='store_true')
    a=p.parse_args(argv)
    try:
        c.require(a.container_id>0 and a.boot_dataset.endswith(f'/subvol-{a.container_id}-disk-0'),'boot dataset does not match container ID')
        boot=mountpoint(a.boot_dataset); data=mountpoint(a.data_dataset)
        relative=Path(a.data_relative); c.require(not relative.is_absolute() and '..' not in relative.parts and relative.name=='releases','invalid data release relative path')
        s,d=validate_roots(boot/'opt/tada/releases',data/relative)
        c.require(s.stat().st_dev==boot.stat().st_dev and d.stat().st_dev==data.stat().st_dev and
                  run('findmnt','-n','-o','SOURCE','--target',str(s))==a.boot_dataset and
                  run('findmnt','-n','-o','SOURCE','--target',str(d))==a.data_dataset,
                  'release root is overmounted or belongs to the wrong dataset')
        report=a.report_dir
        c.require(report.is_absolute() and report.parent.resolve(strict=True)==report.parent and report.parent.stat().st_dev==data.stat().st_dev and report!=d and d not in report.parents and report not in d.parents,'report directory must be separate on data filesystem')
        c.private_dir(report,True); c.fsync_dir(report.parent)
        if a.mode=='compare':
            plan=compare(s,d); raw=c.canonical(plan); sha=c.digest(raw); path=report/(sha+'.json'); c.atomic_bytes(path,raw,0o400)
            print(json.dumps({'plan':str(path),'confirm_sha256':sha,'verified':plan['verified'],'retained':plan['retained'],'logical_bytes':plan['logical_bytes'],'deletion_performed':False},indent=2))
        else:
            c.require(a.attest_exclusive_offline and a.plan and a.confirm_sha256,'exact plan confirmation and offline attestation required')
            raw=c.small(a.plan); c.require(c.digest(raw)==a.confirm_sha256 and a.plan==report/(a.confirm_sha256+'.json'),'wrong comparison confirmation')
            plan=c.parse(raw); c.require(c.canonical(plan)==raw and plan['source']==str(s) and plan['destination']==str(d),'comparison root mismatch')
            c.require(a.retention_snapshot and re.fullmatch(r'[A-Za-z0-9_.:-]+',a.retention_snapshot) and a.retention_snapshot not in ('.','..'),'existing retention snapshot required')
            snap=a.data_dataset+'@'+a.retention_snapshot
            def archive_check():
                c.require(any(fields[:2]==[snap,'phoenix-boot-reclaim'] for fields in (line.split() for line in run('zfs','holds','-H',snap).splitlines())),
                          'required ZFS retention hold phoenix-boot-reclaim missing')
            archive_check()
            archive=data/'.zfs'/'snapshot'/a.retention_snapshot/relative
            reclaim(plan,a.release,report/'receipts',lambda:check_offline(a.container_id),archive,archive_check)
        return 0
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        print('Boot release operation stopped: '+str(e),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
