#!/usr/bin/env python3
"""Create a disposable, signed seed that lacks all derived outputs.
Generates TEST trust keys only; never ship or reuse them as production keys.
"""
import argparse, os, pathlib, secrets, subprocess, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
from shared import contract as c
from scripts.build import build

def keys(root,name):
    key=root/(name+'.key'); pub=root/(name+'.pub'); password=root/(name+'.pass')
    c.atomic_bytes(password,(secrets.token_urlsafe(32)+'\n').encode())
    secret=password.read_bytes()
    subprocess.run(['openssl','genpkey','-algorithm','ED25519','-aes-256-cbc','-pass','stdin','-out',str(key)],input=secret,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE); os.chmod(key,0o600)
    subprocess.run(['openssl','pkey','-in',str(key),'-passin','stdin','-pubout','-out',str(pub)],input=secret,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE); os.chmod(pub,0o600)
    return key,pub,password

def make(root,broken_core=False):
    root=pathlib.Path(root); root.mkdir(mode=0o700,exist_ok=False); seed=root/'seed'; seed.mkdir(mode=0o700); trust=root/'trust'; trust.mkdir(mode=0o700)
    release_key,release_pub,release_pass=keys(trust,'release'); handoff_key,handoff_pub,handoff_pass=keys(trust,'handoff')
    core=root/'trusted-tada-core.pyz'; build('tada_core',core)
    boot=b'not a valid application' if broken_core else core.read_bytes()
    guide={'title':'TADA local recovery checklist','steps':['Confirm the machine and target are authorised.','Preserve originals and verify recovery manifests.','Start from a verified offline seed.','Verify the handoff and test the independent appliance.']}
    raw=(__import__('json').dumps(guide,indent=2,ensure_ascii=False)+'\n').encode(); canonical=c.canonical(guide)
    notice=b'PHOENIX bootstrap resource. This small offline fixture does not establish geographic coverage.\n'
    nodes=[]
    def node(id,kind,data,role,deps=()):
        n={'id':id,'kind':kind,'deps':list(deps),'sha256':c.digest(data),'bytes':len(data),'role':role,'provenance':'PHOENIX clean foundation qualification fixture','licence':'Original project-authored qualification material'}; nodes.append(n)
        if kind=='source': c.atomic_bytes(seed/n['sha256'],data,0o400)
        return n
    node('tada-core','source',boot,'bootstrap'); node('raw-guide','source',raw,'input'); node('recovery-guide','canonical-json',canonical,'resource',['raw-guide']); node('notice','source',notice,'resource')
    plan={'protocol':c.VERSION,'profile':'minimum-bootstrap-fixture','nodes':nodes}; write_plan(root,plan)
    return plan

def write_plan(root,plan):
    root=pathlib.Path(root); raw=c.canonical(plan); c.atomic_bytes(root/'plan.json',raw,0o400); c.atomic_bytes(root/'plan.sig',c.sign(raw,root/'trust'/'release.key',root/'trust'/'release.pass'),0o400)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--output',required=True,type=pathlib.Path); args=p.parse_args(); make(args.output); print('Created disposable signed qualification seed at',args.output)
if __name__=='__main__': main()
