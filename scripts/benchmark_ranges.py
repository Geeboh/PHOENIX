#!/usr/bin/env python3
"""Synthetic bounded range benchmark; warm-cache local timings, no ZFS/field claim."""
import hashlib
import json
import pathlib
import statistics
import sys
import tempfile
import time
import tracemalloc
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from shared import contract as c, representations as rep
from tada_core.ranges import BlockMap


def main():
    with tempfile.TemporaryDirectory(prefix='phoenix-ranges-') as tmp:
        root=pathlib.Path(tmp); nodes={}; digest=hashlib.sha256()
        for i in range(5):
            data=bytes([65+i])*rep.MAX_BLOCK; sha=c.digest(data); digest.update(data)
            (root/sha).write_bytes(data)
            nodes[str(i)]={'id':str(i),'kind':'source','bytes':len(data),'sha256':sha,'deps':[]}
        node={'id':'resource','kind':'concat','bytes':5*rep.MAX_BLOCK,'sha256':digest.hexdigest(),'deps':list(nodes)}
        nodes[node['id']]=node
        started=time.perf_counter(); mapping=BlockMap(node,nodes,root,{})
        build_ms=(time.perf_counter()-started)*1000
        jobs=[('64 KiB aligned',0,65536),('64 KiB cross-block',rep.MAX_BLOCK-32768,rep.MAX_BLOCK+32768),
              ('4 MiB aligned',0,rep.MAX_BLOCK),('4 MiB cross-block',rep.MAX_BLOCK//2,rep.MAX_BLOCK*3//2)]
        results=[]
        for label,start,stop in jobs:
            samples=[]; peaks=[]
            for _ in range(10):
                tracemalloc.start(); t=time.perf_counter(); data=mapping.read(start,stop)
                samples.append((time.perf_counter()-t)*1000); peaks.append(tracemalloc.get_traced_memory()[1]); tracemalloc.stop()
                assert len(data)==stop-start
            results.append({'case':label,'returned_bytes':stop-start,'median_ms':round(statistics.median(samples),3),'peak_traced_bytes':max(peaks)})
        print(json.dumps({'scope':'synthetic warm-cache local reads; ten trials each; not field evidence','resource_bytes':node['bytes'],'map_validation_ms':round(build_ms,3),'results':results},indent=2))
if __name__=='__main__': main()
