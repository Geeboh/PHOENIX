#!/usr/bin/env python3
"""Bounded local adapter comparison; warm-cache synthetic data, not a device throughput claim."""
import json, pathlib, random, statistics, sys, tempfile, time, tracemalloc
ROOT=pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
from shared import contract as c, representations as rep

def main():
    with tempfile.TemporaryDirectory(prefix='phoenix-benchmark-') as temp:
        root=pathlib.Path(temp); raw=root/'raw'; raw.mkdir(mode=0o700); enc=root/'enc'; enc.mkdir(mode=0o700)
        report=[]
        for label,data in [('repeated',b'PHOENIX!'*(rep.MAX_BLOCK//8)),('pseudorandom',random.Random(42).randbytes(rep.MAX_BLOCK))]:
            sha=c.digest(data); source=raw/sha; source.write_bytes(data)
            encoded=rep.encode_block(source,enc,sha,len(data),'zlib',0,32<<20)
            for kind,kwargs in [('raw',{'raw':raw}),('zlib',{'encoded':enc})]:
                samples=[]; memory=[]
                for _ in range(10):
                    tracemalloc.start(); t=time.perf_counter()
                    actual=rep.read_block(sha,len(data),**kwargs)
                    samples.append(time.perf_counter()-t); memory.append(tracemalloc.get_traced_memory()[1]); tracemalloc.stop()
                    assert actual==data
                report.append({'corpus':label,'codec':kind,'logical_bytes':len(data),'stored_file_bytes':source.stat().st_size if kind=='raw' else encoded.stat().st_size,'median_ms':round(statistics.median(samples)*1000,3),'peak_traced_bytes':max(memory)})
        print(json.dumps({'scope':'synthetic warm-cache bounded block reads; ten trials each; not ZFS or power-loss evidence','results':report},indent=2))
if __name__=='__main__': main()
