#!/usr/bin/env python3
"""Read an explicitly selected file once and emit an UNSIGNED candidate plan; no payload writes."""
import argparse
import hashlib
import os
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from shared import contract as c, references as refs, block_layout, representations as rep


def describe(plan, source, resource_id, profile, provenance, licence):
    nodes=c.validate_plan(plan)
    c.require(isinstance(resource_id,str) and c.ID.fullmatch(resource_id) and resource_id not in nodes,
              'invalid or duplicate resource id')
    output=dict(plan,profile=profile,nodes=list(plan['nodes']))
    digest=hashlib.sha256(); dependencies=[]; total=0
    namespace=c.digest(resource_id.encode('ascii'))[:16]
    with c.regular_open(source) as file:
        before=refs.stamp(os.fstat(file.fileno()))
        c.require(c.MAX_JSON<before['bytes']<=block_layout.MAX_RESOURCE_BYTES,'source outside large-resource scope')
        while data:=file.read(rep.MAX_BLOCK):
            total+=len(data); c.require(total<=before['bytes'],'source grew during inspection')
            ident=f'block-{namespace}-{len(dependencies):05d}-{c.digest(data)[:20]}'
            c.require(ident not in nodes,'block id collides with base plan')
            digest.update(data); dependencies.append(ident)
            output['nodes'].append({'id':ident,'kind':'source','deps':[],'sha256':c.digest(data),'bytes':len(data),
                                    'role':'input','provenance':provenance,'licence':licence})
        c.require(total==before['bytes'] and refs.stamp(os.fstat(file.fileno()))==before,
                  'source changed during inspection')
    output['nodes'].append({'id':resource_id,'kind':'concat','deps':dependencies,'sha256':digest.hexdigest(),
                            'bytes':total,'role':'resource','provenance':provenance,'licence':licence})
    c.validate_plan(output)
    raw=c.canonical(output); c.require(len(raw)<=c.MAX_PLAN,'candidate plan exceeds limit')
    return raw


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('base-plan','base-signature','release-pub','source'): p.add_argument('--'+name,type=Path,required=True)
    for name in ('resource-id','profile','provenance','licence'): p.add_argument('--'+name,required=True)
    a=p.parse_args(argv)
    try:
        plan,_=c.load_plan(c.small(a.base_plan,c.MAX_PLAN),c.small(a.base_signature,64),a.release_pub)
        raw=describe(plan,a.source,a.resource_id,a.profile,a.provenance,a.licence)
        sys.stdout.buffer.write(raw); return 0
    except (OSError,ValueError) as exc:
        print('Description refused: '+str(exc),file=sys.stderr); return 2
if __name__=='__main__': raise SystemExit(main())
