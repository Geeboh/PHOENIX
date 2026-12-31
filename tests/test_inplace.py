import contextlib, io, json, os, pathlib, shutil, subprocess, sys, tempfile, unittest
from unittest.mock import patch
from shared import contract as c
from shared import references as refs
from scripts import boot_release_reclaim as boot
from scripts.make_fixture import make
from scripts.build import build
from vault import __main__ as v
from phoenix.engine import Engine
from tada_core.__main__ import install, verify_installed

class InPlaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.base=pathlib.Path(self.tmp.name)
        self.fixture=self.base/'fixture'; self.plan=make(self.fixture); self.seed=self.fixture/'seed'; self.trust=self.fixture/'trust'
        self.vault=v.init_vault(self.base/'vault'); self.store=self.base/'store'; self.target=self.base/'target'
    def tearDown(self): self.tmp.cleanup()
    def node(self,ident): return next(n for n in self.plan['nodes'] if n['id']==ident)
    def scan(self,verify=False):
        with contextlib.redirect_stdout(io.StringIO()): return v.index(self.vault,[self.seed],False,0,128<<20,verify_index=verify,reference=True)['run']
    def engine(self,run):
        return Engine(self.store,self.seed,c.small(self.fixture/'plan.json'),c.small(self.fixture/'plan.sig'),self.trust/'release.pub',self.trust/'handoff.pub',self.trust/'handoff.key',self.trust/'handoff.pass',max_store_bytes=128<<20,free_floor_bytes=0,vault=self.vault,reference_run=run)
    def install(self,handoff,opt=True):
        return install(self.target,self.store,handoff,self.trust/'release.pub',self.trust/'handoff.pub',0,opt)
    def test_referenced_end_to_end_no_copy(self):
        run=self.scan(); self.assertEqual(list((self.vault/'objects').iterdir()),[])
        engine=self.engine(run); handoff=engine.run(); receipt=c.parse(c.small(handoff/'handoff.json'))
        self.assertEqual(receipt['protocol'],c.REFERENCE_HANDOFF)
        for name in ('notice','raw-guide'):
            n=self.node(name); self.assertIn(n['sha256'],engine.references); self.assertFalse((self.store/'objects'/n['sha256']).exists())
        with self.assertRaises(c.ContractError): self.install(handoff,False)
        self.assertFalse(self.target.exists())
        self.install(handoff); self.store.rename(self.base/'withdrawn-store'); self.vault.rename(self.base/'withdrawn-vault')
        verify_installed(self.target)
        for name in ('notice','raw-guide'):
            n=self.node(name); self.assertFalse((self.target/'objects'/n['sha256']).exists())
        self.assertTrue((self.target/'bootstrap'/'tada-core.pyz').is_file())
        p=self.seed/self.node('notice')['sha256']; p.chmod(0o600); p.write_bytes(b'tampered')
        with self.assertRaises(c.ContractError): verify_installed(self.target)
    def test_reference_stale_or_corrupt_fails_without_copy(self):
        run=self.scan(); p=self.seed/self.node('notice')['sha256']; p.chmod(0o600); p.write_bytes(b'wrong')
        with self.assertRaises(c.ContractError): self.engine(run).run()
        self.assertFalse((self.store/'objects'/p.name).exists())
        self.assertFalse(any((self.store/'handoffs').iterdir()))
    def test_hash_name_is_only_hint(self):
        p=self.seed/self.node('notice')['sha256']; p.chmod(0o600); p.write_bytes(b'X'*p.stat().st_size)
        with self.assertRaises(c.ContractError): self.engine(self.scan()).run()
        self.assertFalse((self.store/'objects'/p.name).exists())
    def test_verified_arbitrary_filename(self):
        p=self.seed/self.node('notice')['sha256']; p.rename(self.seed/'notice.json')
        engine=self.engine(self.scan(True)); engine.run()
        self.assertEqual(engine.references[p.name]['relative'],'notice.json')
    def test_tampered_reference_manifest_rejected(self):
        handoff=self.engine(self.scan()).run(); p=handoff/'references.json'; p.chmod(0o600); p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaises(c.ContractError): self.install(handoff)
        self.assertFalse(self.target.exists())
    def test_missing_journal_end_rejected(self):
        run=self.scan(); p=self.vault/'runs'/(run+'.jsonl'); p.write_bytes(b'\n'.join(p.read_bytes().splitlines()[:-1])+b'\n')
        with self.assertRaises(c.ContractError): self.engine(run).run()
    def test_symlinked_ancestor_refused(self):
        n=self.node('notice'); sub=self.seed/'sub'; sub.mkdir(); (self.seed/n['sha256']).rename(sub/n['sha256'])
        run=self.scan(); moved=self.base/'outside'; sub.rename(moved); sub.symlink_to(moved,target_is_directory=True)
        with self.assertRaises((OSError,c.ContractError)): self.engine(run).run()
    def test_repeated_handoff_reuses_external_pins(self):
        run=self.scan(); first=self.engine(run).run(); old=c.small(first/'handoff.json')
        second=self.engine(run); self.assertEqual(second.run(),first); self.assertEqual(c.small(first/'handoff.json'),old); self.assertEqual(second.new_bytes,0)
    def test_reference_cli_uses_signed_pins_without_payload_copy(self):
        vault_zip=self.base/'vault.pyz'; phoenix_zip=self.base/'phoenix.pyz'
        build('vault',vault_zip); build('phoenix',phoenix_zip)
        def call(*args):
            result=subprocess.run([sys.executable,*map(str,args)],capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr)
            return json.loads(result.stdout)
        scan=call(vault_zip,'reference','--vault',self.vault,'--root',self.seed,'--free-floor-bytes','0')
        result=call(phoenix_zip,'reconstruct','--store',self.store,'--seed',self.seed,'--vault',self.vault,
                    '--reference-run',scan['run'],'--plan',self.fixture/'plan.json','--plan-signature',self.fixture/'plan.sig',
                    '--release-pub',self.trust/'release.pub','--handoff-pub',self.trust/'handoff.pub',
                    '--handoff-key',self.trust/'handoff.key','--passphrase-file',self.trust/'handoff.pass',
                    '--max-store-bytes',str(128<<20),'--free-floor-bytes','0')
        self.assertEqual(result['external_references'],2)
        self.assertEqual(list((self.vault/'objects').iterdir()),[])
        self.assertFalse((self.store/'objects'/self.node('notice')['sha256']).exists())
    def test_setgid_parent_creation_and_repair(self):
        parent=self.base/'group'; parent.mkdir(); parent.chmod(0o2770)
        fresh=c.private_dir(parent/'fresh',True); self.assertEqual(fresh.stat().st_mode&0o7777,0o700)
        existing=parent/'existing'; existing.mkdir(); existing.chmod(0o2700)
        with self.assertRaises(c.ContractError): c.private_dir(existing,True)
        with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(v.main(['repair-private-dir','--vault',str(existing)]),0)
        self.assertEqual(existing.stat().st_mode&0o7777,0o700)
        existing.chmod(0o2750)
        with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(v.main(['repair-private-dir','--vault',str(existing)]),2)
        self.assertEqual(existing.stat().st_mode&0o7777,0o2750)

class BootComparisonTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.base=pathlib.Path(self.tmp.name)
        if not pathlib.Path('/dev/shm').is_dir() or self.base.stat().st_dev==pathlib.Path('/dev/shm').stat().st_dev: self.skipTest('independent disposable filesystem unavailable')
        self.other=tempfile.TemporaryDirectory(dir='/dev/shm'); self.data=pathlib.Path(self.other.name)
        self.source=self.base/'releases'; self.destination=self.data/'releases'; self.archive=self.data/'archive'; self.receipts=self.data/'receipts'
        self.source.mkdir(); self.destination.mkdir(); self.archive.mkdir(); self.name='pilot-123456789abc-0123456789abcdef'
        self.a=self.source/self.name; self.a.mkdir(); (self.a/'data').write_bytes(b'completed work'); (self.a/'link').symlink_to('data')
        self.b=self.destination/self.name; self.saved=self.archive/self.name
        shutil.copytree(self.a,self.b,symlinks=True,copy_function=shutil.copy2)
        shutil.copytree(self.a,self.saved,symlinks=True,copy_function=shutil.copy2)
    def tearDown(self):
        self.tmp.cleanup()
        if hasattr(self,'other'): self.other.cleanup()
    def compare(self):
        with contextlib.redirect_stderr(io.StringIO()): return boot.compare(self.source,self.destination)
    def reclaim(self,plan,offline=lambda:None,archive_check=lambda:None):
        with contextlib.redirect_stdout(io.StringIO()): boot.reclaim(plan,[self.name],self.receipts,offline,self.archive,archive_check)
    def test_verified_tree_reclaim_and_restore_from_protected_copy(self):
        plan=self.compare(); self.assertEqual([e['name'] for e in plan['verified']],[self.name]); self.reclaim(plan)
        self.assertFalse(self.a.exists()); self.assertTrue(self.b.exists()); self.assertTrue(self.saved.exists())
        shutil.copytree(self.saved,self.a,symlinks=True,copy_function=shutil.copy2)
        self.assertEqual(boot.tree(self.a),plan['verified'][0]['fingerprint'])
    def test_same_name_different_contents_not_eligible(self):
        (self.b/'data').write_bytes(b'different work'); self.assertEqual(self.compare()['verified'],[]); self.assertTrue(self.a.exists())
    def test_changed_retained_copy_blocks_reclaim(self):
        plan=self.compare(); (self.b/'data').write_bytes(b'different work')
        with self.assertRaises(c.ContractError): self.reclaim(plan)
        self.assertTrue(self.a.exists())
    def test_changed_protected_archive_blocks_reclaim(self):
        plan=self.compare(); (self.saved/'data').write_bytes(b'different work')
        with self.assertRaises(c.ContractError): self.reclaim(plan)
        self.assertTrue(self.a.exists())
    def test_offline_gate_and_hold_gate(self):
        plan=self.compare()
        def denied(): raise c.ContractError('gate blocked')
        with self.assertRaises(c.ContractError): self.reclaim(plan,offline=denied)
        with self.assertRaises(c.ContractError): self.reclaim(plan,archive_check=denied)
        self.assertTrue(self.a.exists())
    def test_special_file_and_external_hardlink_rejected(self):
        os.mkfifo(self.a/'fifo')
        self.assertEqual(self.compare()['verified'],[]); (self.a/'fifo').unlink()
        os.link(self.a/'data',self.base/'outside')
        self.assertEqual(self.compare()['verified'],[])
    def test_metadata_difference_retained(self):
        (self.b/'data').chmod(0o400)
        self.assertEqual(self.compare()['verified'],[])
