#!/usr/bin/env python3
"""Deterministically build three separate Python zipapps; no network or install."""
import argparse, hashlib, pathlib, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]

def build(package,out):
    out.parent.mkdir(parents=True,exist_ok=True)
    entries={'__main__.py':f'from {package}.__main__ import main\nraise SystemExit(main())\n'.encode()}
    for module in (package,'shared'):
        for p in sorted((ROOT/module).glob('*.py')): entries[f'{module}/{p.name}']=p.read_bytes()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,raw in sorted(entries.items()):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0)); info.compress_type=zipfile.ZIP_DEFLATED; info.external_attr=0o644<<16; z.writestr(info,raw)
    return hashlib.sha256(out.read_bytes()).hexdigest()

def main():
    p=argparse.ArgumentParser(); p.add_argument('--output',type=pathlib.Path,default=ROOT/'dist'); args=p.parse_args()
    for package,name in [('phoenix','phoenix.pyz'),('tada_core','tada-core.pyz'),('vault','phoenix-vault.pyz')]: print(build(package,args.output/name),name)
if __name__=='__main__': main()
