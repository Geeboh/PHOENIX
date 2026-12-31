#!/usr/bin/env python3
"""Safe boot-pressure first pass. No cleanup, copy, mount or service changes."""
from __future__ import annotations
import argparse, json, os, shutil, subprocess, sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from vault.__main__ import check_roots, prospective_path, safe_path
from shared.contract import require

def prepare(boot_root,vault,roots):
    boot=safe_path(boot_root); require(boot.is_dir(),'boot root must be a directory')
    v=prospective_path(vault); roots=check_roots(v,roots)
    parent=v if v.exists() else v.parent
    require(parent.is_dir(),'vault parent must exist')
    bd=boot.stat().st_dev; vd=parent.stat().st_dev
    require(bd!=vd,'refusing to put PHOENIX Vault on the boot filesystem (same device)')
    def volume(path):
        d=shutil.disk_usage(path); return {'path':str(path),'device':path.stat().st_dev,'total_bytes':d.total,'free_bytes':d.free}
    return v,roots,{'boot_volume':volume(boot),'vault_volume':volume(parent),'source_roots':[{'path':str(r),'device':r.stat().st_dev,'on_boot_device':r.stat().st_dev==bd,'on_vault_device':r.stat().st_dev==vd} for r in roots],'mode':'inventory-only','deletion_authorized':False,'warning':'filesystem device identity is not proof of distinct physical media; snapshots and open references affect space reclamation'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--vault',type=Path,required=True); p.add_argument('--root',type=Path,action='append',required=True); p.add_argument('--boot-root',type=Path,default=Path('/')); p.add_argument('--free-floor-bytes',type=int,default=64<<30); p.add_argument('--max-store-bytes',type=int,default=1<<40); p.add_argument('--verify',action='store_true',help='explicitly hash source candidates, without importing'); p.add_argument('--reference',action='store_true',help='register existing data on the Vault device without copying'); p.add_argument('--preflight-only',action='store_true'); a=p.parse_args(argv)
    try:
        v,roots,report=prepare(a.boot_root,a.vault,a.root); report['mode']='reference-only' if a.reference else 'inventory-only'; print(json.dumps(report,indent=2),flush=True)
        if a.preflight_only: return 0
        executable=ROOT/'dist'/'phoenix-vault.pyz'; require(executable.is_file(),'build the local zipapps first: python3 scripts/build.py')
        command=[sys.executable,str(executable),'reference' if a.reference else 'index','--vault',str(v),'--free-floor-bytes',str(a.free_floor_bytes),'--max-store-bytes',str(a.max_store_bytes)]
        for r in roots: command.extend(['--root',str(r)])
        if a.verify: command.append('--verify')
        return subprocess.run(command,check=False).returncode
    except (ValueError,OSError) as exc: print('PHOENIX boot preflight stopped: '+str(exc),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
