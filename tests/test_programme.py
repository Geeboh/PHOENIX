import pathlib, subprocess, sys, tempfile, unittest, zlib
from shared import contract as c, representations as rep
from phoenix.engine import Engine
from scripts.make_fixture import make, write_plan
from scripts.build import build

ROOT=pathlib.Path(__file__).resolve().parents[1]

class Programme(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base=pathlib.Path(self.tmp.name); self.fixture=self.base/'fixture'; self.plan=make(self.fixture)
        self.seed=self.fixture/'seed'; self.trust=self.fixture/'trust'; self.store=self.base/'store'
        self.encoded=self.base/'enc'; self.encoded.mkdir(mode=0o700)
    def engine(self,**kw):
        return Engine(self.store,self.seed,c.small(self.fixture/'plan.json'),c.small(self.fixture/'plan.sig'),self.trust/'release.pub',self.trust/'handoff.pub',self.trust/'handoff.key',self.trust/'handoff.pass',free_floor_bytes=0,max_store_bytes=kw.pop('max_store_bytes',128<<20),**kw)
    def add(self,ident,data,kind='source',deps=(),role='input',present=True):
        n={'id':ident,'kind':kind,'deps':list(deps),'sha256':c.digest(data),'bytes':len(data),'role':role,'provenance':'synthetic block fixture','licence':'project test data'}
        self.plan['nodes'].append(n)
        if kind=='source' and present: c.atomic_bytes(self.seed/n['sha256'],data,0o400)
        return n
    def test_range_encoding_and_alternate(self):
        data=b'0123456789'*10000; sha=c.digest(data); src=self.seed/sha; src.write_bytes(data)
        dst=rep.encode_block(src,self.encoded,sha,len(data),'zlib',0,1<<20)
        self.assertEqual(rep.read_block(sha,len(data),raw=self.seed,offset=3,length=9),data[3:12])
        src.write_bytes(b'bad'); self.assertEqual(rep.read_block(sha,len(data),raw=self.seed,encoded=self.encoded,offset=3,length=9),data[3:12])
        dst.chmod(0o600); dst.write_bytes(zlib.compress(data)+b'x')
        with self.assertRaises(c.ContractError): rep.read_block(sha,len(data),raw=self.seed,encoded=self.encoded)
        dst.write_bytes(zlib.compress(b'x'*(len(data)+1)))
        with self.assertRaises(c.ContractError): rep.read_block(sha,len(data),encoded=self.encoded)
    def test_recursive_block_dag_resume_and_independent_minimum(self):
        minimum_raw=c.small(self.fixture/'plan.json'); minimum_sig=c.small(self.fixture/'plan.sig')
        a=b'A'*65536; b=b'B'*65536; d=b'C'*65536
        left=self.add('first-block',a); missing=self.add('missing-block',b,present=False)
        third=self.add('third-block',d); pair=self.add('inner',a+d,'concat',['first-block','third-block'])
        self.add('big-resource',a+d+b,'concat',['inner','missing-block'],'resource')
        # Only the alternate representation of the first block is surviving.
        rep.encode_block(self.seed/left['sha256'],self.encoded,left['sha256'],len(a),'zlib',0,1<<20)
        (self.seed/left['sha256']).unlink()
        self.plan['profile']='larger-fixture'; write_plan(self.fixture,self.plan)
        engine=self.engine(encoded_seed=self.encoded,progressive=True)
        with self.assertRaises(c.ContractError): engine.run()
        self.assertEqual(engine.status['inner'],'verified'); self.assertEqual(engine.status['big-resource'],'blocked')
        inode=(self.store/'objects'/pair['sha256']).stat().st_ino
        # Minimum is separately release-signed; no subset of a signed full closure is fabricated.
        mini=Engine(self.store,self.seed,minimum_raw,minimum_sig,self.trust/'release.pub',self.trust/'handoff.pub',self.trust/'handoff.key',self.trust/'handoff.pass',free_floor_bytes=0,max_store_bytes=128<<20,progressive=True)
        handoff=mini.run(); c.validate_handoff(handoff,self.store/'objects',self.trust/'release.pub',self.trust/'handoff.pub')
        (self.seed/missing['sha256']).write_bytes(b)
        restored=self.engine(encoded_seed=self.encoded,progressive=True); handoff=restored.run()
        self.assertEqual(restored.details['inner'],'reused'); self.assertEqual((self.store/'objects'/pair['sha256']).stat().st_ino,inode)
        c.validate_handoff(handoff,self.store/'objects',self.trust/'release.pub',self.trust/'handoff.pub')
    def test_progressive_capacity_blocks_large_without_stopping_small(self):
        n=self.add('large',b'x'*(8<<20),role='resource'); write_plan(self.fixture,self.plan)
        reserve=2*c.MAX_JSON+2*c.MAX_PLAN+(1<<20)
        eng=self.engine(progressive=True,max_store_bytes=reserve+(2<<20))
        with self.assertRaises(c.ContractError): eng.run()
        self.assertEqual(eng.details['large'],'capacity unavailable'); self.assertEqual(eng.status['notice'],'verified')
        self.assertFalse((self.store/'objects'/n['sha256']).exists())
    def test_install_recover_same_path_twice(self):
        phoenix=self.base/'phoenix.pyz'; build('phoenix',phoenix)
        target=self.base/'target'; cmd=[sys.executable,str(ROOT/'scripts/install_recover.py'),'--phoenix',str(phoenix),'--target',str(target),'--store',str(self.store),'--seed',str(self.seed),'--plan',str(self.fixture/'plan.json'),'--plan-signature',str(self.fixture/'plan.sig'),'--release-pub',str(self.trust/'release.pub'),'--handoff-pub',str(self.trust/'handoff.pub'),'--handoff-key',str(self.trust/'handoff.key'),'--passphrase-file',str(self.trust/'handoff.pass'),'--free-floor-bytes','0','--max-store-bytes',str(128<<20)]
        for _ in range(2):
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=60); self.assertEqual(result.returncode,0,result.stderr)
            identity=(target/'instance-id').read_bytes()
            if _==0: original=identity
            else: self.assertEqual(identity,original)
        self.assertTrue((target/'active.json').exists())
    def test_wrong_signed_handoff_directory_is_refused(self):
        original=self.engine().run(); old_id=original.name
        self.plan['profile']='different-fixture'; write_plan(self.fixture,self.plan)
        new_id=c.digest(c.small(self.fixture/'plan.json')); original.rename(original.parent/new_id)
        with self.assertRaisesRegex(c.ContractError,'existing handoff differs from requested plan'): self.engine().run()
        from tada_core.__main__ import install
        target=self.base/'target'
        with self.assertRaisesRegex(c.ContractError,'handoff differs from requested plan'):
            install(target,self.store,original.parent/new_id,self.trust/'release.pub',self.trust/'handoff.pub',0,expected_plan_sha256=new_id)
        self.assertFalse(target.exists()); self.assertNotEqual(new_id,old_id)
    def test_vault_ceiling_includes_existing_objects(self):
        from vault.__main__ import main,init_vault,used_bytes
        v=init_vault(self.base/'vault'); (v/'objects'/'existing').write_bytes(b'x'*2048)
        src=self.base/'block'; src.write_bytes(b'y'*512)
        args=['encode-block','--vault',str(v),'--source',str(src),'--sha256',c.digest(src.read_bytes()),'--bytes','512','--codec','raw','--free-floor-bytes','0','--max-store-bytes','2304']
        self.assertEqual(main(args),2); self.assertEqual(used_bytes(v),2048)
    def test_reference_adapter_checks_identity_and_content(self):
        from shared import references as refs
        data=b'hello world'; src=self.seed/'ref'; src.write_bytes(data)
        record={'root':str(self.seed),'root_identity':refs.identity(self.seed.stat()),'relative':'ref','stamp':refs.stamp(src.stat())}
        self.assertEqual(rep.read_block(c.digest(data),len(data),reference=record,offset=6,length=5),b'world')
        src.write_bytes(b'hello other')
        with self.assertRaises(c.ContractError): rep.read_block(c.digest(data),len(data),reference=record)
    def test_process_exit_after_block_durable_resumes(self):
        a=b'first'*10000; b=b'second'*10000
        first=self.add('first-block',a); self.add('second-block',b)
        self.add('assembled',a+b,'concat',['first-block','second-block'],'resource'); write_plan(self.fixture,self.plan)
        # Terminate the writer immediately after a durable block receipt, bypassing cleanup.
        code='''import os, sys
from pathlib import Path
from shared import contract as c
from phoenix.engine import Engine, RunJournal
fixture,store=map(Path,sys.argv[1:]); t=fixture/'trust'
original=RunJournal.event
def event(self,name,**fields):
    original(self,name,**fields)
    if name=='node_durable' and fields.get('node')=='first-block': os._exit(91)
RunJournal.event=event
Engine(store,fixture/'seed',c.small(fixture/'plan.json'),c.small(fixture/'plan.sig'),t/'release.pub',t/'handoff.pub',t/'handoff.key',t/'handoff.pass',workers=1,free_floor_bytes=0,max_store_bytes=128<<20,progressive=True).run()
'''
        result=subprocess.run([sys.executable,'-c',code,str(self.fixture),str(self.store)],cwd=ROOT,timeout=30)
        self.assertEqual(result.returncode,91); old=self.store/'objects'/first['sha256']; inode=old.stat().st_ino
        (self.seed/first['sha256']).unlink()
        engine=self.engine(progressive=True); engine.run(); self.assertEqual(engine.details['first-block'],'reused'); self.assertEqual(old.stat().st_ino,inode)
