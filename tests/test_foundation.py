import contextlib, fcntl, hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile, time, unittest
from unittest.mock import patch
from urllib.request import build_opener, ProxyHandler, Request
from urllib.error import HTTPError
from shared import contract as c
from phoenix.engine import Engine, lease
from scripts.make_fixture import make,write_plan,keys
from scripts.build import build
ROOT=pathlib.Path(__file__).resolve().parents[1]
PYTHON=sys.executable

class FoundationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dist=tempfile.TemporaryDirectory(); cls.phoenix=pathlib.Path(cls.dist.name)/'phoenix.pyz'; cls.receiver=pathlib.Path(cls.dist.name)/'tada-core.pyz'
        build('phoenix',cls.phoenix); build('tada_core',cls.receiver)
    @classmethod
    def tearDownClass(cls): cls.dist.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.tmp.name); self.fixture=self.root/'fixture'; self.plan=make(self.fixture); self.store=self.root/'phoenix-store'; self.target=self.root/'tada-target'; self.trust=self.fixture/'trust'; self.seed=self.fixture/'seed'
    def tearDown(self): self.tmp.cleanup()
    def node(self,id): return next(x for x in self.plan['nodes'] if x['id']==id)
    def handoff(self,store=None): return (store or self.store)/'handoffs'/c.digest(c.small(self.fixture/'plan.json'))
    def phoenix_args(self,store=None,seed=None,extra=()):
        return ['reconstruct','--store',str(store or self.store),'--seed',str(seed or self.seed),'--plan',str(self.fixture/'plan.json'),'--plan-signature',str(self.fixture/'plan.sig'),'--release-pub',str(self.trust/'release.pub'),'--handoff-pub',str(self.trust/'handoff.pub'),'--handoff-key',str(self.trust/'handoff.key'),'--passphrase-file',str(self.trust/'handoff.pass'),'--free-floor-bytes',str(64<<20),'--max-store-bytes',str(128<<20),'--workers','4',*extra]
    def run_cmd(self,args,success=True,timeout=40):
        proc=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,cwd=self.root)
        if success: self.assertEqual(proc.returncode,0,proc.stdout+'\n'+proc.stderr)
        else: self.assertNotEqual(proc.returncode,0,proc.stdout+'\n'+proc.stderr)
        return proc
    def reconstruct(self,success=True,store=None,seed=None,extra=()): return self.run_cmd([PYTHON,str(self.phoenix),*self.phoenix_args(store,seed,extra)],success)
    def install(self,success=True,store=None,target=None,handoff=None,extra=()):
        return self.run_cmd([PYTHON,str(self.receiver),'install','--target',str(target or self.target),'--store',str(store or self.store),'--handoff',str(handoff or self.handoff(store)),'--release-pub',str(self.trust/'release.pub'),'--handoff-pub',str(self.trust/'handoff.pub'),'--free-floor-bytes',str(64<<20),*extra],success)
    def engine(self,**kwargs):
        options={'workers':4,'max_store_bytes':128<<20,'free_floor_bytes':64<<20}; options.update(kwargs)
        return Engine(self.store,self.seed,c.small(self.fixture/'plan.json'),c.small(self.fixture/'plan.sig'),self.trust/'release.pub',self.trust/'handoff.pub',self.trust/'handoff.key',self.trust/'handoff.pass',**options)
    def states(self): return c.parse(c.small(self.store/'status.json'))
    @contextlib.contextmanager
    def server(self,target):
        ready=self.root/('ready-'+os.urandom(4).hex()+'.json'); core=target/'bootstrap'/'tada-core.pyz'
        proc=subprocess.Popen([PYTHON,str(core),'serve','--target',str(target),'--port','0','--ready-file',str(ready)],cwd=self.root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            deadline=time.monotonic()+10
            while not ready.exists():
                if proc.poll() is not None: self.fail('service exited: '+proc.communicate()[1])
                if time.monotonic()>deadline: self.fail('service ready timeout')
                time.sleep(.05)
            info=c.parse(c.small(ready)); self.assertEqual(info['pid'],proc.pid)
            yield 'http://127.0.0.1:'+str(info['port'])
        finally:
            if proc.poll() is None: proc.terminate()
            try: proc.communicate(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.communicate()
    def verify_service(self,target):
        token=c.small(target/'admin.token').decode().strip(); opener=build_opener(ProxyHandler({}))
        with self.server(target) as base:
            with opener.open(base+'/health',timeout=3) as r: health=c.parse(r.read()); self.assertEqual(health['state'],'ready')
            with self.assertRaises(HTTPError) as fail: opener.open(base+'/catalogue',timeout=3)
            self.assertEqual(fail.exception.code,401); fail.exception.close()
            with opener.open(Request(base+'/catalogue',headers={'Authorization':'Bearer '+token}),timeout=3) as r: cat=c.parse(r.read())['resources']
            self.assertEqual([n['id'] for n in cat],['notice','recovery-guide'])
            for n in cat:
                with opener.open(Request(base+'/resource/'+n['id'],headers={'Authorization':'Bearer '+token}),timeout=3) as r: self.assertEqual(c.digest(r.read()),n['sha256'])
            return health
    def test_cold_reconstruction_independent_runtime_second_reconstruction(self):
        derived=self.node('recovery-guide'); self.assertFalse((self.seed/derived['sha256']).exists()); self.assertFalse(self.store.exists()); self.assertFalse(self.target.exists())
        run=self.reconstruct(); self.assertFalse(json.loads(run.stdout)['uat_ready']); self.assertTrue((self.store/'objects'/derived['sha256']).exists())
        self.install(); self.assertTrue((self.target/'candidate-qualification.json').exists())
        # Withdraw PHOENIX and all seed/trust paths; runtime must not depend on them.
        moved=self.root/'withdrawn-phoenix'; self.store.rename(moved); fixture_moved=self.root/'withdrawn-fixture'; self.fixture.rename(fixture_moved)
        first=self.verify_service(self.target); self.assertEqual(self.verify_service(self.target),first)
        fixture_moved.rename(self.fixture); second_store=self.root/'second-store'; second_target=self.root/'second-target'
        self.reconstruct(store=second_store); self.install(store=second_store,target=second_target); second=self.verify_service(second_target)
        self.assertEqual(first['profile'],second['profile']); self.assertNotEqual(first['instance_id'],second['instance_id'])
        self.assertNotEqual(c.small(self.target/'admin.token'),c.small(second_target/'admin.token'))
    def test_idempotent_reuse_without_seed_and_receiver_reinstall(self):
        self.reconstruct(); self.install(); inode=(self.store/'objects'/self.node('notice')['sha256']).stat().st_ino; original=c.small(self.handoff()/'handoff.json'); identity=c.small(self.target/'instance-id')
        empty=self.root/'empty-seed'; empty.mkdir(); self.reconstruct(seed=empty); self.assertEqual(self.states()['committed_new_bytes'],0); self.assertEqual((self.store/'objects'/self.node('notice')['sha256']).stat().st_ino,inode); self.assertEqual(c.small(self.handoff()/'handoff.json'),original)
        self.install(); self.assertEqual(c.small(self.target/'instance-id'),identity)
    def test_independent_branch_progress_after_corrupt_input_then_resume(self):
        n=self.node('raw-guide'); p=self.seed/n['sha256']; original=c.small(p); p.chmod(0o600); p.write_bytes(b'bad')
        self.reconstruct(False); self.assertFalse(self.handoff().exists()); state=self.states()['nodes']; self.assertEqual(state['raw-guide'],'failed'); self.assertEqual(state['recovery-guide'],'blocked'); self.assertEqual(state['notice'],'verified'); self.assertEqual(state['tada-core'],'verified')
        notice=self.store/'objects'/self.node('notice')['sha256']; inode=notice.stat().st_ino; p.write_bytes(original); self.reconstruct(); self.assertEqual(notice.stat().st_ino,inode); self.assertEqual(self.states()['committed_new_bytes'],n['bytes']+self.node('recovery-guide')['bytes'])
    def test_corrupt_existing_object_not_overwritten(self):
        self.reconstruct(); p=self.store/'objects'/self.node('notice')['sha256']; p.chmod(0o600); p.write_bytes(b'bad')
        self.reconstruct(False); self.assertEqual(p.read_bytes(),b'bad'); self.install(False); self.assertFalse(self.target.exists())
    def test_wrong_release_signature(self):
        sig=self.fixture/'plan.sig'; sig.chmod(0o600); sig.write_bytes(b'x'*64); self.reconstruct(False); self.assertFalse(self.store.exists())
    def test_wrong_handoff_key_no_publication(self):
        _,pub,_=keys(self.trust,'other'); self.reconstruct(False,extra=['--handoff-pub',str(pub)]); self.assertFalse(self.handoff().exists()); self.assertEqual(self.states()['counts']['verified'],4)
    def test_tampered_receipt_refused_before_target_write(self):
        self.reconstruct(); p=self.handoff()/'handoff.json'; p.chmod(0o600); p.write_bytes(c.small(p)+b' '); self.install(False); self.assertFalse(self.target.exists())
    def test_tampered_journal_refused_before_target_write(self):
        self.reconstruct(); p=self.handoff()/'journal.jsonl'; p.chmod(0o600); p.write_bytes(c.small(p)+b'{}\n'); self.install(False); self.assertFalse(self.target.exists())
    def test_bad_bootstrap_fails_before_active_selector(self):
        bad=self.root/'bad'; self.plan=make(bad,broken_core=True); self.fixture=bad; self.seed=bad/'seed'; self.trust=bad/'trust'
        self.reconstruct(); result=self.install(False); self.assertIn('candidate executable exited',result.stderr); self.assertFalse((self.target/'active.json').exists())
    def test_missing_source_no_implicit_network(self):
        (self.seed/self.node('raw-guide')['sha256']).unlink(); self.reconstruct(False); self.assertIn('no approved local or HTTPS source',self.states()['details']['raw-guide']); self.assertFalse(self.handoff().exists())
    def test_capacity_ceiling_preflight(self):
        self.reconstruct(False,extra=['--max-store-bytes','1']); self.assertFalse(self.handoff().exists()); self.assertEqual(list((self.store/'objects').iterdir()),[])
    def test_capacity_free_floor_preflight(self):
        self.reconstruct(False,extra=['--free-floor-bytes',str(1<<60)]); self.assertFalse(self.handoff().exists()); self.assertEqual(list((self.store/'objects').iterdir()),[])
    def test_writer_lease_refuses_second_writer(self):
        self.store.mkdir(mode=0o700)
        with lease(self.store):
            res=self.reconstruct(False); self.assertIn('another PHOENIX writer',res.stderr)
        self.reconstruct()
    def test_source_symlink_is_not_followed(self):
        n=self.node('notice'); p=self.seed/n['sha256']; real=self.root/'real'; p.rename(real); p.symlink_to(real); self.reconstruct(False); self.assertEqual(self.states()['nodes']['notice'],'failed'); self.assertFalse(self.handoff().exists())
    def test_cycle_and_unsupported_recipe_rejected(self):
        n=self.node('recovery-guide'); n['deps']=['recovery-guide']; write_plan(self.fixture,self.plan); self.reconstruct(False); self.assertFalse(self.store.exists())
        n['deps']=['raw-guide']; n['kind']='unqualified-executable'; write_plan(self.fixture,self.plan); self.reconstruct(False); self.assertFalse(self.store.exists())
    def test_plan_rejects_unsafe_url_and_duplicate_keys(self):
        self.node('notice')['urls']=['http://example.com/not-https']; write_plan(self.fixture,self.plan); self.reconstruct(False); self.assertFalse(self.store.exists())
        with self.assertRaises(c.ContractError): c.parse(b'{"a":1,"a":2}')
    def test_commit_barrier_failure_does_not_credit_object(self):
        engine=self.engine(); old=c.fsync_dir
        def fail_objects(path):
            if pathlib.Path(path).name=='objects': raise OSError('simulated directory durability failure')
            return old(path)
        with patch('shared.contract.fsync_dir',side_effect=fail_objects):
            with self.assertRaises(c.ContractError): engine.run()
        self.assertFalse(self.handoff().exists()); self.assertEqual(self.states()['counts']['verified'],0)
        self.reconstruct(); self.assertTrue(self.handoff().exists())
    def test_real_process_death_after_object_commit(self):
        script='''import os,sys\nfrom phoenix.engine import Engine\nfrom phoenix.__main__ import main\noriginal=Engine._recover\ndef die(self,node):\n result=original(self,node)\n if node['id']=='tada-core': os._exit(91)\n return result\nEngine._recover=die\nraise SystemExit(main(sys.argv[1:]))\n'''
        # Run the same source with an injected death at an exact durable boundary. No production fault switch.
        env=os.environ.copy(); env['PYTHONPATH']=str(ROOT)
        result=subprocess.run([PYTHON,'-c',script,*self.phoenix_args()],env=env,cwd=self.root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        self.assertEqual(result.returncode,91,result.stderr); p=self.store/'objects'/self.node('tada-core')['sha256']; self.assertTrue(p.exists()); inode=p.stat().st_ino; self.assertFalse(self.handoff().exists()); self.reconstruct(); self.assertEqual(p.stat().st_ino,inode); self.assertTrue(self.handoff().exists())
    def test_handoff_rejects_partial_closure_even_if_resigned(self):
        self.reconstruct(); raw=c.parse(c.small(self.handoff()/'handoff.json')); raw['closure'].pop(); encoded=c.canonical(raw); c.atomic_bytes(self.handoff()/'handoff.json',encoded,0o400); c.atomic_bytes(self.handoff()/'handoff.sig',c.sign(encoded,self.trust/'handoff.key',self.trust/'handoff.pass'),0o400); self.install(False); self.assertFalse(self.target.exists())
    def test_independent_build_reproducible_and_package_separation(self):
        import zipfile
        a=self.root/'a.pyz'; b=self.root/'b.pyz'; self.assertEqual(build('phoenix',a),build('phoenix',b)); self.assertEqual(a.read_bytes(),b.read_bytes())
        with zipfile.ZipFile(a) as z: self.assertFalse(any(x.startswith('tada_core/') for x in z.namelist()))
        with zipfile.ZipFile(self.receiver) as z: self.assertFalse(any(x.startswith('phoenix/') for x in z.namelist()))
    def test_core_module_library_is_awareness_not_execution(self):
        from phoenix.library import inspect
        path=ROOT/'module-library'/'tasmania-core-discovery.json'; report=inspect(path.read_bytes())
        self.assertEqual([m['id'] for m in report['modules']],['osm','eox','routing','fallingfruit','hillshade','search'])
        self.assertFalse(report['execution_authorized']); self.assertTrue(all(m['missing'] for m in report['modules']))
        lib=c.parse(path.read_bytes()); lib['execution_authorized']=True
        with self.assertRaises(c.ContractError): inspect(c.canonical(lib))
    def test_no_active_start_without_qualification_receipt(self):
        self.reconstruct(); self.install(); (self.target/'candidate-qualification.json').unlink()
        self.run_cmd([PYTHON,str(self.target/'bootstrap'/'tada-core.pyz'),'verify','--target',str(self.target)],False)
    def test_duplicate_pin_single_object(self):
        n=dict(self.node('notice')); n['id']='notice-alias'; self.plan['nodes'].append(n); write_plan(self.fixture,self.plan); self.reconstruct()
        self.assertEqual(len([p for p in (self.store/'objects').iterdir() if len(p.name)==64]),4); self.assertEqual(self.states()['counts']['verified'],5)
    def test_real_dependency_cycle_rejected(self):
        a=self.node('raw-guide'); b=self.node('recovery-guide'); a['kind']='canonical-json'; a['deps']=[b['id']]; write_plan(self.fixture,self.plan); result=self.reconstruct(False); self.assertIn('dependency cycle',result.stderr); self.assertFalse(self.store.exists())
    def test_target_activation_barrier_restart_reestablishes_durability(self):
        from tada_core.__main__ import install
        self.reconstruct(); old=c.fsync_dir; target=self.target
        def barrier(path):
            if pathlib.Path(path)==target and (target/'active.json').exists(): raise OSError('simulated final directory barrier failure')
            return old(path)
        with patch('shared.contract.fsync_dir',side_effect=barrier):
            with self.assertRaises(OSError): install(self.target,self.store,self.handoff(),self.trust/'release.pub',self.trust/'handoff.pub',64<<20)
        identity=c.small(self.target/'instance-id'); self.install(); self.assertEqual(c.small(self.target/'instance-id'),identity); self.verify_service(self.target)
    def test_target_install_interruption_before_selector(self):
        from tada_core.__main__ import install
        self.reconstruct(); old=c.atomic_bytes
        def fail(path,*args,**kwargs):
            if pathlib.Path(path).name=='active.json': raise OSError('simulated preactivation interruption')
            return old(path,*args,**kwargs)
        with patch('shared.contract.atomic_bytes',side_effect=fail):
            with self.assertRaises(OSError): install(self.target,self.store,self.handoff(),self.trust/'release.pub',self.trust/'handoff.pub',64<<20)
        self.assertFalse((self.target/'active.json').exists()); identity=c.small(self.target/'instance-id'); self.install(); self.assertEqual(c.small(self.target/'instance-id'),identity)
    def test_wrong_journal_even_if_resigned(self):
        self.reconstruct(); directory=self.handoff(); rec=c.parse(c.small(directory/'handoff.json')); raw=b'{"event":"fabricated"}\n'; rec['journal_sha256']=c.digest(raw); encoded=c.canonical(rec)
        c.atomic_bytes(directory/'journal.jsonl',raw,0o400); c.atomic_bytes(directory/'handoff.json',encoded,0o400); c.atomic_bytes(directory/'handoff.sig',c.sign(encoded,self.trust/'handoff.key',self.trust/'handoff.pass'),0o400)
        self.install(False); self.assertFalse(self.target.exists())
    def test_signed_https_source_needs_host_and_transfer_budget(self):
        n=self.node('notice'); n['urls']=['https://example.invalid/pinned-object']; write_plan(self.fixture,self.plan); (self.seed/n['sha256']).unlink()
        result=self.reconstruct(False,extra=['--approve-https-host','example.invalid']); self.assertIn('network transfer budget exhausted',self.states()['details']['notice']); self.assertFalse(self.handoff().exists())
    def test_concat_derivation_from_two_verified_sources(self):
        first=self.node('notice'); second=self.node('raw-guide'); raw=c.small(self.seed/first['sha256'])+c.small(self.seed/second['sha256'])
        self.plan['nodes'].append({'id':'combined','kind':'concat','deps':['notice','raw-guide'],'sha256':c.digest(raw),'bytes':len(raw),'role':'resource','provenance':'fixture','licence':'original'})
        write_plan(self.fixture,self.plan); self.reconstruct(); self.assertEqual(c.small(self.store/'objects'/c.digest(raw)),raw)
    def test_wrong_trust_root_refused(self):
        self.reconstruct(); _,pub,_=keys(self.trust,'wrong'); self.install(False,extra=['--release-pub',str(pub)]); self.assertFalse(self.target.exists())

if __name__=='__main__': unittest.main()
