#!/usr/bin/env python3
"""Official-path prototype: same signed reconstruction and independent admission for either scenario."""
from __future__ import annotations
import argparse, hashlib, os, pathlib, shutil, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from shared import contract as c


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('phoenix','store','target','plan','plan-signature','release-pub','handoff-pub','handoff-key'):
        p.add_argument('--'+name,type=pathlib.Path,required=True)
    for name in ('seed','encoded-seed','vault','passphrase-file'):
        p.add_argument('--'+name,type=pathlib.Path)
    p.add_argument('--range-source',action='append',default=[])
    p.add_argument('--reference-run'); p.add_argument('--reference-resources',action='store_true')
    p.add_argument('--workers',type=int,default=4); p.add_argument('--max-store-bytes',type=int,default=1<<40)
    p.add_argument('--free-floor-bytes',type=int,default=64<<30)
    a=p.parse_args(argv)
    try:
        # Freeze the requested signed plan and public keys before either subprocess.
        store=a.store.resolve(); target=a.target.resolve()
        c.require(store!=target and store not in target.parents and target not in store.parents,'target and store must be independent')
        raw=c.small(a.plan,c.MAX_PLAN); sig=c.small(a.plan_signature,64); plan_id=c.digest(raw)
        release=c.small(a.release_pub,65536); recovery=c.small(a.handoff_pub,65536)
        c.require(shutil.disk_usage(target.parent).free>=a.free_floor_bytes+2*c.MAX_PLAN,'insufficient installer staging capacity')
        with tempfile.TemporaryDirectory(prefix='.phoenix-install-',dir=target.parent) as temp:
            private=pathlib.Path(temp)
            for name,data in (('plan',raw),('plan-signature',sig),('release-pub',release),('handoff-pub',recovery)):
                c.atomic_bytes(private/name,data,0o400)
                setattr(a,name.replace('-','_'),private/name)
            _,nodes=c.load_plan(raw,sig,a.release_pub)
            boot=next(n for n in nodes.values() if n['role']=='bootstrap')
            cmd=[sys.executable,'-I','-B',str(a.phoenix),'reconstruct','--progressive']
            for name in ('store','plan','plan-signature','release-pub','handoff-pub','handoff-key','seed','encoded-seed','vault','reference-run','passphrase-file','workers','max-store-bytes','free-floor-bytes'):
                value=getattr(a,name.replace('-','_'))
                if value is not None: cmd.extend(('--'+name,str(value)))
            for spec in a.range_source: cmd.extend(('--range-source',spec))
            subprocess.run(cmd,check=True)
            handoff=a.store/'handoffs'/plan_id
            receipt,_,_=c.validate_handoff(handoff,a.store/'objects',a.release_pub,a.handoff_pub)
            c.require(receipt['plan_sha256']==plan_id,'handoff differs from requested plan')
            # Launch a private verified copy; admission independently rechecks plan identity.
            c.require(shutil.disk_usage(private).free>=a.free_floor_bytes+boot['bytes']+65536,'insufficient receiver staging capacity')
            receiver=private/'receiver.pyz'; h=hashlib.sha256(); total=0
            with c.regular_open(a.store/'objects'/boot['sha256']) as src, receiver.open('xb') as dst:
                while chunk:=src.read(1024*1024):
                    total+=len(chunk); c.require(total<=boot['bytes'],'receiver grew beyond pin')
                    c.require(shutil.disk_usage(private).free>=a.free_floor_bytes+len(chunk),'receiver staging floor reached')
                    h.update(chunk); dst.write(chunk)
                c.require(total==boot['bytes'] and h.hexdigest()==boot['sha256'],'receiver differs from pin')
                dst.flush(); os.fchmod(dst.fileno(),0o400); os.fsync(dst.fileno())
            c.fsync_dir(private)
            cmd=[sys.executable,'-I','-B',str(receiver),'install','--target',str(a.target),'--store',str(a.store),'--handoff',str(handoff),'--release-pub',str(a.release_pub),'--handoff-pub',str(a.handoff_pub),'--expected-plan-sha256',plan_id,'--free-floor-bytes',str(a.free_floor_bytes)]
            if a.reference_resources: cmd.append('--reference-resources')
            subprocess.run(cmd,check=True)
        return 0
    except (OSError,ValueError,subprocess.CalledProcessError,KeyboardInterrupt) as exc:
        print('Installation/recovery stopped: '+str(exc),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
