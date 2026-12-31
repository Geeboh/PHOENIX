from __future__ import annotations
import argparse, sys, json
from pathlib import Path
from shared import contract as c
from phoenix.engine import Engine

def main(argv=None):
    p=argparse.ArgumentParser(prog='phoenix',description='Resource-only reconstruction and signed handoff')
    sub=p.add_subparsers(dest='command',required=True)
    run=sub.add_parser('reconstruct'); run.add_argument('--store',required=True,type=Path); run.add_argument('--seed',type=Path); run.add_argument('--vault',type=Path); run.add_argument('--reference-run')
    for opt in ('plan','plan-signature','release-pub','handoff-pub','handoff-key'): run.add_argument('--'+opt,required=True,type=Path)
    run.add_argument('--range-source',action='append',default=[],help='explicit signed resource-id=local-file candidate; read only')
    run.add_argument('--encoded-seed',type=Path); run.add_argument('--progressive',action='store_true',help='admit ready nodes against available capacity without relaxing signed closure')
    run.add_argument('--passphrase-file',type=Path); run.add_argument('--workers',type=int,default=4)
    run.add_argument('--max-store-bytes',type=int,default=1<<40); run.add_argument('--free-floor-bytes',type=int,default=64<<30)
    run.add_argument('--approve-https-host',action='append',default=[]); run.add_argument('--network-budget-bytes',type=int,default=0)
    status=sub.add_parser('status'); status.add_argument('--store',required=True,type=Path)
    library=sub.add_parser('library'); library.add_argument('--manifest',required=True,type=Path); library.add_argument('--vault',type=Path); library.add_argument('--reference-run'); library.add_argument('--verification-budget-bytes',type=int,default=0)
    args=p.parse_args(argv)
    try:
        if args.command=='library':
            from phoenix.library import inspect,locate
            raw=c.small(args.manifest,c.MAX_PLAN)
            c.require(bool(args.vault)==bool(args.reference_run),'library lookup requires both --vault and --reference-run')
            c.require(args.vault is not None or args.verification_budget_bytes==0,'verification budget requires a completed reference run')
            report=locate(raw,args.vault,args.reference_run,args.verification_budget_bytes) if args.vault else inspect(raw)
            print(json.dumps(report,indent=2)); return 0
        if args.command=='status': print(json.dumps(c.parse(c.small(args.store/'status.json')),indent=2)); return 0
        engine=Engine(args.store,args.seed,c.small(args.plan,c.MAX_PLAN),c.small(args.plan_signature,64),args.release_pub,args.handoff_pub,args.handoff_key,args.passphrase_file,args.workers,args.max_store_bytes,args.free_floor_bytes,args.approve_https_host,args.network_budget_bytes,args.vault,args.reference_run,args.encoded_seed,args.progressive,args.range_source)
        path=engine.run(); print(json.dumps({'state':'resource-closure-complete','handoff':str(path),'external_references':len(engine.references),'installed':False,'uat_ready':False})); return 0
    except (Exception,KeyboardInterrupt) as exc:
        print('PHOENIX stopped: '+str(exc),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
