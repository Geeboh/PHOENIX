import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.request import build_opener, ProxyHandler, Request
from urllib.error import HTTPError
from shared import contract as c, representations as rep
from phoenix.engine import Engine
from scripts.make_fixture import make, write_plan
from scripts.build import build
from tada_core import ranges
from tada_core.__main__ import install

ROOT=pathlib.Path(__file__).resolve().parents[1]


class LargeResource(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.base=pathlib.Path(temp.name); self.fixture=self.base/'fixture'; self.plan=make(self.fixture)
        self.trust=self.fixture/'trust'; self.seed=self.fixture/'seed'; self.store=self.base/'store'
        self.encoded=self.base/'encoded'; self.encoded.mkdir(mode=0o700)
        self.target=self.base/'target'
        self.opener=build_opener(ProxyHandler({}))

    def node(self, name, data, kind='source', deps=(), role='input', present=True):
        n={'id':name,'kind':kind,'deps':list(deps),'sha256':c.digest(data),'bytes':len(data),'role':role,
           'provenance':'project-authored qualification payload','licence':'project test data'}
        self.plan['nodes'].append(n)
        if kind=='source' and present: c.atomic_bytes(self.seed/n['sha256'],data,0o400)
        return n

    def engine(self,**kw):
        return Engine(self.store,self.seed,c.small(self.fixture/'plan.json'),c.small(self.fixture/'plan.sig'),
                      self.trust/'release.pub',self.trust/'handoff.pub',self.trust/'handoff.key',self.trust/'handoff.pass',
                      free_floor_bytes=0,max_store_bytes=256<<20,encoded_seed=self.encoded,progressive=True,**kw)

    def assemble(self):
        # Uneven boundaries exercise cross-block ranges; 20 MiB + 137 bytes.
        parts=[bytes([65+i])*(4<<20) for i in range(4)]
        parts.extend([b'E'*(3<<20),b'F'*((1<<20)+137)])
        leaves=[self.node(f'leaf-{i}',data) for i,data in enumerate(parts)]
        pair=self.node('nested',parts[0]+parts[1],'concat',['leaf-0','leaf-1'])
        combined=b''.join(parts)
        resource=self.node('large-resource',combined,'concat',['nested','leaf-2','leaf-3','leaf-4','leaf-5'],'resource')
        write_plan(self.fixture,self.plan)
        return leaves,resource,combined

    def install(self,handoff):
        return install(self.target,self.store,handoff,self.trust/'release.pub',self.trust/'handoff.pub',0)

    def start(self):
        ready=self.base/'ready'; ready.unlink(missing_ok=True)
        proc=subprocess.Popen([sys.executable,str(self.target/'bootstrap'/'tada-core.pyz'),'serve','--target',str(self.target),'--port','0','--ready-file',str(ready)],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def stop():
            if proc.poll() is None: proc.terminate()
            proc.wait(timeout=5)
        self.addCleanup(stop)
        deadline=time.monotonic()+15
        while not ready.exists():
            self.assertIsNone(proc.poll()); self.assertLess(time.monotonic(),deadline); time.sleep(.02)
        info=json.loads(ready.read_bytes())
        return 'http://127.0.0.1:'+str(info['port']),stop

    def request(self,url,range_value=None,auth=True):
        headers={}
        if auth: headers['Authorization']='Bearer '+(self.target/'admin.token').read_text().strip()
        if range_value is not None: headers['Range']=range_value
        return self.opener.open(Request(url,headers=headers),timeout=5)

    def test_interrupted_resource_recovers_installs_serves_and_restarts(self):
        leaves,resource,combined=self.assemble()
        # Abrupt process termination after durable leaf; the recovered inode survives.
        code="""import os,sys
from pathlib import Path
from shared import contract as c
from phoenix.engine import Engine,RunJournal
f,s,e=map(Path,sys.argv[1:]); t=f/'trust'; original=RunJournal.event
def event(self,name,**fields):
    original(self,name,**fields)
    if name=='node_durable' and fields.get('node')=='leaf-0': os._exit(92)
RunJournal.event=event
Engine(s,f/'seed',c.small(f/'plan.json'),c.small(f/'plan.sig'),t/'release.pub',t/'handoff.pub',t/'handoff.key',t/'handoff.pass',workers=1,free_floor_bytes=0,max_store_bytes=256<<20,encoded_seed=e,progressive=True).run()
"""
        proc=subprocess.run([sys.executable,'-c',code,str(self.fixture),str(self.store),str(self.encoded)],cwd=ROOT,timeout=30)
        self.assertEqual(proc.returncode,92)
        completed=self.store/'objects'/leaves[0]['sha256']; inode=completed.stat().st_ino
        (self.seed/leaves[0]['sha256']).unlink()
        # Absent raw block and corrupt raw block are recovered from encoded alternatives.
        for i in (1,2):
            n=leaves[i]; source=self.seed/n['sha256']
            rep.encode_block(source,self.encoded,n['sha256'],n['bytes'],'zlib',0,32<<20)
            source.unlink()
            if i==2: source.write_bytes(b'bad')
        engine=self.engine(); handoff=engine.run()
        self.assertEqual(completed.stat().st_ino,inode); self.assertEqual(engine.details['leaf-0'],'reused')
        identity=self.install(handoff)['instance_id']
        url,stop=self.start(); endpoint=url+'/resource/large-resource'
        for r,status in [(None,416),('bytes=0-4194304',416),('bytes=-5',416),('bytes=0-1,4-5',416),('bytes=10-3',416),('bytes=999999999-999999999',416)]:
            with self.assertRaises(HTTPError) as exc: self.request(endpoint,r)
            self.assertEqual(exc.exception.code,status); exc.exception.close()
        with self.assertRaises(HTTPError) as exc: self.request(endpoint,'bytes=0-1',auth=False)
        self.assertEqual(exc.exception.code,401); exc.exception.close()
        # Range spanning an uneven leaf boundary.
        start=(19<<20)-11; end=start+41
        with self.request(endpoint,f'bytes={start}-{end-1}') as response:
            self.assertEqual(response.status,206)
            self.assertEqual(response.headers['Content-Range'],f"bytes {start}-{end-1}/{len(combined)}")
            self.assertEqual(response.read(),combined[start:end])
        stop(); url,stop=self.start()
        h=hashlib.sha256()
        for i in range(0,len(combined),ranges.MAX_RANGE):
            with self.request(url+'/resource/large-resource',f'bytes={i}-{min(i+ranges.MAX_RANGE,len(combined))-1}') as response:
                h.update(response.read())
        self.assertEqual(h.hexdigest(),resource['sha256'])
        with self.request(url+'/health',auth=False) as response: self.assertEqual(json.load(response)['instance_id'],identity)
        # Mutation *after* service qualification must not leak an unverified range.
        leaf=self.target/'objects'/leaves[1]['sha256']; leaf.chmod(0o600); leaf.write_bytes(b'bad')
        with self.assertRaises(HTTPError) as exc: self.request(url+'/resource/large-resource',f'bytes={(4<<20)-1}-{4<<20}')
        self.assertEqual(exc.exception.code,503); self.assertNotIn(b'A',exc.exception.read()); exc.exception.close()
        with self.request(url+'/resource/large-resource','bytes=0-9') as response: self.assertEqual(response.read(),b'A'*10)
        stop()
        with self.assertRaises(c.ContractError): self.install(handoff)

    def test_independent_map_refuses_inconsistent_signed_leaf_stream(self):
        leaves,resource,combined=self.assemble()
        nodes=c.validate_plan(self.plan)
        # All leaf pins still valid; the asserted root digest is incompatible.
        forged=dict(resource,sha256=c.digest(b'wrong stream'))
        with self.assertRaisesRegex(c.ContractError,'block map differs'):
            ranges.BlockMap(forged,{**nodes,resource['id']:forged},self.seed,{})
        # Monolithic large source is not implicitly mapped.
        with self.assertRaises(c.ContractError):
            ranges.BlockMap(dict(resource,kind='source'),nodes,self.seed,{})

    def test_map_expansion_and_bounded_ranges(self):
        self.assertEqual(ranges.parse_range('bytes=7-11',12),(7,12))
        for value in ['bytes=0-12','bytes=0-1,3-4','bytes=0-','bytes=-1','bytes=1-0','bytes=00000000000000000-1']:
            with self.assertRaises(c.ContractError): ranges.parse_range(value,12)
        from shared import block_layout
        leaves,resource,_=self.assemble()
        for budget,message in [(2,'stack limit'),(6,'expansion limit')]:
            with self.assertRaisesRegex(c.ContractError,message):
                list(block_layout.leaves(resource,c.validate_plan(self.plan),max_visits=budget))

    def test_existing_file_ranges_reuse_two_complementary_sources(self):
        leaves,resource,combined=self.assemble()
        first=self.base/'existing-a'; second=self.base/'existing-b'
        first.write_bytes(b'X'*(4<<20)+combined[4<<20:])
        second.write_bytes(combined[:4<<20]+b'Y'*(len(combined)-(4<<20)))
        before=(c.digest(first.read_bytes()),c.digest(second.read_bytes()))
        for n in leaves: (self.seed/n['sha256']).unlink()
        engine=self.engine(range_sources=[f"large-resource={first}",f"large-resource={second}"])
        handoff=engine.run(); c.validate_handoff(handoff,self.store/'objects',self.trust/'release.pub',self.trust/'handoff.pub')
        self.assertEqual(c.digest((self.store/'objects'/resource['sha256']).read_bytes()),resource['sha256'])
        self.assertEqual(before,(c.digest(first.read_bytes()),c.digest(second.read_bytes())))

    def test_unsupported_monolith_refused_before_target_write(self):
        self.node('monolith',b'Z'*(c.MAX_JSON+1),role='resource')
        write_plan(self.fixture,self.plan); handoff=self.engine().run()
        with self.assertRaisesRegex(c.ContractError,'signed concat map'): self.install(handoff)
        self.assertFalse(self.target.exists())

    def test_read_only_description_and_unified_cli_range_source(self):
        from scripts.describe_resource import describe
        source=self.base/'real-local-file'
        data=(b'project authored data'*1000000)[:(17<<20)+17]; source.write_bytes(data)
        digest=c.digest(data); stamp=source.stat()
        raw=describe(self.plan,source,'new-resource','large-fixture','project-generated test file','test-only')
        c.atomic_bytes(self.fixture/'plan.json',raw,0o400)
        c.atomic_bytes(self.fixture/'plan.sig',c.sign(raw,self.trust/'release.key',self.trust/'release.pass'),0o400)
        app=self.base/'phoenix.pyz'; build('phoenix',app)
        cmd=[sys.executable,str(ROOT/'scripts/install_recover.py'),'--phoenix',str(app),'--target',str(self.target),
             '--store',str(self.store),'--seed',str(self.seed),'--range-source',f'new-resource={source}',
             '--plan',str(self.fixture/'plan.json'),'--plan-signature',str(self.fixture/'plan.sig'),
             '--release-pub',str(self.trust/'release.pub'),'--handoff-pub',str(self.trust/'handoff.pub'),
             '--handoff-key',str(self.trust/'handoff.key'),'--passphrase-file',str(self.trust/'handoff.pass'),
             '--free-floor-bytes','0','--max-store-bytes',str(256<<20)]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stderr); self.assertTrue((self.target/'active.json').exists())
        self.assertEqual(c.digest(source.read_bytes()),digest); self.assertEqual(source.stat().st_mtime_ns,stamp.st_mtime_ns)
        self.assertEqual(c.digest((self.target/'objects'/digest).read_bytes()),digest)

    def test_repeated_blocks_do_not_exhaust_alternative_file_quota(self):
        from phoenix.range_sources import RangeSources
        data=b'A'*(512<<10); leaves=[]
        for i in range(33): leaves.append(self.node(f'repeat-{i}',data))
        resource=self.node('repeated',data*33,'concat',[n['id'] for n in leaves],'resource')
        bad=self.base/'bad'; good=self.base/'good'
        bad.write_bytes(b'X'*(len(data)*33)); good.write_bytes(data*33)
        sources=RangeSources([f'repeated={bad}',f'repeated={good}'],c.validate_plan(self.plan),self.store)
        self.assertLessEqual(len(sources.locators[leaves[0]['sha256']]),32)
        self.assertEqual(sources.read(leaves[0]),data)

    def test_describing_two_resources_with_shared_blocks(self):
        from scripts.describe_resource import describe
        source=self.base/'data'; source.write_bytes(b'Z'*(17<<20))
        first=c.parse(describe(self.plan,source,'one','first','test','test'))
        second=c.parse(describe(first,source,'two','second','test','test'))
        nodes=c.validate_plan(second)
        self.assertEqual(nodes['one']['sha256'],nodes['two']['sha256'])
        self.assertNotEqual(nodes['one']['deps'],nodes['two']['deps'])

    def test_v2_large_ranges_without_source_leaf_copies(self):
        import contextlib, io
        from vault import __main__ as v
        leaves,resource,combined=self.assemble()
        vault=v.init_vault(self.base/'vault')
        with contextlib.redirect_stdout(io.StringIO()):
            run=v.index(vault,[self.seed],False,0,256<<20,reference=True)['run']
        engine=self.engine(vault=vault,reference_run=run); handoff=engine.run()
        self.assertEqual(c.parse(c.small(handoff/'handoff.json'))['protocol'],c.REFERENCE_HANDOFF)
        install(self.target,self.store,handoff,self.trust/'release.pub',self.trust/'handoff.pub',0,True)
        for n in leaves:
            self.assertFalse((self.target/'objects'/n['sha256']).exists())
        self.store.rename(self.base/'withdrawn-store'); vault.rename(self.base/'withdrawn-vault')
        base,stop=self.start()
        start=(4<<20)-10; end=start+20
        with self.request(base+'/resource/large-resource',f'bytes={start}-{end-1}') as response:
            self.assertEqual(response.read(),combined[start:end])
        source=self.seed/leaves[1]['sha256']; source.chmod(0o600); source.write_bytes(b'Z'*leaves[1]['bytes'])
        with self.assertRaises(HTTPError) as exc: self.request(base+'/resource/large-resource',f'bytes={start}-{end-1}')
        self.assertEqual(exc.exception.code,503); exc.exception.close(); stop()
