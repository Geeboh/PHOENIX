import json, os, pathlib, subprocess, sys, tempfile, unittest
from shared import contract as c
from scripts.build import build

class VaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dist=tempfile.TemporaryDirectory(); cls.tool=pathlib.Path(cls.dist.name)/'vault.pyz'; build('vault',cls.tool)
    @classmethod
    def tearDownClass(cls): cls.dist.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.base=pathlib.Path(self.tmp.name); self.vault=self.base/'vault'; self.retired=self.base/'phoenix-retired-fixture'; self.retired.mkdir(mode=0o700); self.data=b'verified original dataset\n'; (self.retired/'a.tif').write_bytes(self.data); (self.retired/'copy.tif').write_bytes(self.data); (self.retired/'orphan.partial').write_bytes(b'not safe to delete'); (self.retired/'credentials.json').write_bytes(b'not for vault'); (self.retired/'unknown.txt').write_bytes(b'unknown'); (self.retired/'sub').mkdir(); (self.retired/'sub'/'map.geojson').write_bytes(b'{"type":"FeatureCollection","features":[]}')
    def tearDown(self): self.tmp.cleanup()
    def cmd(self,*args,ok=True):
        result=subprocess.run([sys.executable,str(self.tool),*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=25)
        if ok: self.assertEqual(result.returncode,0,result.stderr)
        else: self.assertNotEqual(result.returncode,0,result.stdout)
        return result
    def scan(self,kind='consolidate',root=None,ok=True,extra=()):
        result=self.cmd(kind,'--vault',self.vault,'--root',root or self.retired,'--max-store-bytes',128<<20,'--free-floor-bytes',64<<20,*extra,ok=ok)
        return json.loads(result.stdout) if result.stdout.strip() else result
    def plan(self,run,ok=True):
        result=self.cmd('plan-cleanup','--vault',self.vault,'--run',run,'--inactive-retired-root',self.retired,ok=ok)
        return json.loads(result.stdout) if ok else result
    def reclaim(self,plan,ok=True,extra=()):
        return self.cmd('reclaim','--vault',self.vault,'--plan',plan['plan'],'--confirm-sha256',plan['confirm_sha256'],'--attest-inactive-data-only','--allow-same-device',*extra,ok=ok)
    def test_reference_reports_progress_without_polluting_json(self):
        result=self.cmd('reference','--vault',self.vault,'--root',self.retired,'--free-floor-bytes','0')
        summary=json.loads(result.stdout)
        self.assertIn('PHOENIX Vault [',result.stderr)
        self.assertIn('entries/s',result.stderr)
        self.assertEqual(summary['state'],'complete')
        self.assertEqual(summary['new_bytes'],0)
        self.assertGreaterEqual(summary['elapsed_seconds'],0)
        status=json.loads(self.cmd('status','--vault',self.vault).stdout)['latest_index_run']
        self.assertEqual(status['durable_entries'],summary['entries'])
        self.assertIn('entries_per_second',status)
    def test_index_only_does_not_adopt_or_remove(self):
        state=self.scan('index'); self.assertEqual(state['state'],'complete'); self.assertEqual(list((self.vault/'objects').iterdir()),[]); self.assertTrue((self.retired/'a.tif').exists())
    def test_import_deduplicates_and_preserves_every_original(self):
        state=self.scan(); self.assertEqual(state['counts']['imported'],2); self.assertEqual(state['counts']['duplicate'],1); self.assertEqual(state['duplicate_logical_bytes'],len(self.data)); self.assertEqual(c.small(self.vault/'objects'/c.digest(self.data)),self.data); self.assertEqual(len(list((self.vault/'objects').iterdir())),2); self.assertTrue((self.retired/'orphan.partial').exists()); self.assertTrue((self.retired/'credentials.json').exists()); self.assertTrue((self.retired/'a.tif').exists()); self.assertEqual(self.scan()['new_bytes'],0)
    def test_explicit_reclaim_restores_exact_data_and_leaves_exclusions(self):
        run=self.scan(); plan=self.plan(run['run']); self.assertEqual(plan['entries'],3); self.reclaim(plan); self.assertFalse((self.retired/'a.tif').exists()); self.assertFalse((self.retired/'copy.tif').exists()); self.assertTrue((self.retired/'orphan.partial').exists()); self.assertTrue((self.retired/'credentials.json').exists()); self.assertTrue((self.retired/'sub').is_dir())
        target=self.base/'restored'; self.cmd('restore','--vault',self.vault,'--plan',plan['plan'],'--confirm-sha256',plan['confirm_sha256'],'--target',target); self.assertEqual(c.small(target/'a.tif'),self.data); self.assertEqual(c.small(target/'copy.tif'),self.data); self.assertEqual(c.small(target/'sub'/'map.geojson'),b'{"type":"FeatureCollection","features":[]}')
    def test_changed_source_blocks_entire_reclamation(self):
        plan=self.plan(self.scan()['run']); (self.retired/'copy.tif').write_bytes(b'newer version'); self.reclaim(plan,False); self.assertEqual(c.small(self.retired/'copy.tif'),b'newer version'); self.assertTrue((self.retired/'a.tif').exists())
    def test_corrupt_vault_object_blocks_reclamation(self):
        plan=self.plan(self.scan()['run']); obj=self.vault/'objects'/c.digest(self.data); obj.chmod(0o600); obj.write_bytes(b'damaged'); self.reclaim(plan,False); self.assertTrue((self.retired/'a.tif').exists())
    def test_confirm_exact_plan_and_require_separate_filesystem_by_default(self):
        plan=self.plan(self.scan()['run']); self.reclaim(plan,False,extra=['--confirm-sha256','0'*64]); self.cmd('reclaim','--vault',self.vault,'--plan',plan['plan'],'--confirm-sha256',plan['confirm_sha256'],'--attest-inactive-data-only',ok=False); self.assertTrue((self.retired/'a.tif').exists())
    def test_reject_live_unretired_root(self):
        live=self.base/'live'; self.retired.rename(live); run=self.scan(root=live); self.cmd('plan-cleanup','--vault',self.vault,'--run',run['run'],'--inactive-retired-root',live,ok=False); self.assertTrue((live/'a.tif').exists())
    def test_symlink_is_not_followed(self):
        (self.retired/'outside.tif').symlink_to(self.retired/'a.tif'); state=self.scan(); self.assertEqual(state['counts']['imported'],2); self.assertTrue((self.retired/'outside.tif').is_symlink())
    def test_hash_named_source_mismatch_not_adopted(self):
        (self.retired/('a'*64)).write_bytes(b'wrong'); state=self.scan(ok=False); self.assertEqual(state['state'],'incomplete'); self.assertFalse((self.vault/'objects'/('a'*64)).exists()); self.plan(state['run'],False)
    def test_verified_inventory_no_copy_and_no_cleanup_authority(self):
        state=self.scan('index',extra=['--verify']); self.assertEqual(state['counts']['verified-source-not-imported'],3); self.assertEqual(list((self.vault/'objects').iterdir()),[]); self.plan(state['run'],False)
        stats=state['roots'][str(self.retired)]; self.assertEqual(stats['candidate_logical_bytes'],len(self.data)*2+len(b'{"type":"FeatureCollection","features":[]}')); self.assertEqual(stats['excluded_regular_logical_bytes'],len(b'not safe to delete')+len(b'not for vault')); self.assertEqual(stats['unknown_logical_bytes'],len(b'unknown')); self.assertEqual(state['durable_entries'],state['entries'])
    def test_nested_vault_refused_before_any_creation(self):
        nested=self.retired/'vault'; self.cmd('index','--vault',nested,'--root',self.retired,'--free-floor-bytes','0',ok=False); self.assertFalse(nested.exists())
    def test_hash_named_corruption_detected_in_verify_index(self):
        (self.retired/('b'*64)).write_bytes(b'not the pinned object'); s=self.scan('index',ok=False,extra=['--verify']); self.assertEqual(s['state'],'incomplete'); self.assertEqual(list((self.vault/'objects').iterdir()),[])
    def test_index_metadata_durability_batched(self):
        import contextlib,io
        from unittest.mock import patch
        import vault.__main__ as v
        many=self.base/'many'; many.mkdir()
        for idx in range(300): (many/f'{idx}.tif').touch()
        root=v.init_vault(self.vault); real=os.fsync; calls=[]
        def sync(fd):
            try: name=os.readlink(f'/proc/self/fd/{fd}')
            except OSError: name=''
            if name.endswith('.jsonl'): calls.append(name)
            return real(fd)
        with patch.object(v.os,'fsync',side_effect=sync),contextlib.redirect_stdout(io.StringIO()): state=v.index(root,[many],False,0,128<<20)
        self.assertEqual(state['entries'],300); self.assertEqual(state['durable_entries'],300); self.assertLess(len(calls),20); self.assertGreaterEqual(len(calls),4)
        records=[json.loads(l) for l in (root/'runs'/(state['run']+'.jsonl')).read_text().splitlines()]; self.assertEqual(len(records),302); self.assertEqual(records[-1]['state'],'complete')
    def test_incomplete_journal_cannot_authorize_cleanup(self):
        from unittest.mock import patch
        import vault.__main__ as v
        root=v.init_vault(self.vault); real=v.append
        def interrupt(fd,record,durable=True):
            if record.get('event')=='end': raise OSError('injected journal end failure')
            return real(fd,record,durable)
        with patch.object(v,'append',side_effect=interrupt):
            with self.assertRaises(OSError): v.index(root,[self.retired],True,0,128<<20)
        run=c.parse(c.small(root/'latest.json'))['run']; self.plan(run,False); self.assertTrue((self.retired/'a.tif').exists()); self.assertTrue((root/'objects'/c.digest(self.data)).is_file())
    def test_boot_first_same_filesystem_refused_without_writes(self):
        from scripts.boot_first import prepare
        with self.assertRaises(c.ContractError): prepare(self.base,self.vault,[self.retired])
        self.assertFalse(self.vault.exists())
    def test_boot_first_different_filesystem_preflight(self):
        from scripts.boot_first import prepare
        if not pathlib.Path('/dev/shm').is_dir() or pathlib.Path('/dev/shm').stat().st_dev==self.base.stat().st_dev: self.skipTest('no independent disposable mount')
        with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
            candidate=pathlib.Path(tmp)/'vault'; selected,roots,report=prepare(self.base,candidate,[self.retired]); self.assertNotEqual(report['boot_volume']['device'],report['vault_volume']['device']); self.assertFalse(report['deletion_authorized']); self.assertFalse(selected.exists())
    def test_cleanup_rejects_replaced_vault_copy_after_preflight(self):
        from unittest.mock import patch
        import vault.__main__ as v
        p=self.plan(self.scan()['run']); real=v.append; damaged=False
        def mutate(fd,row,durable=True):
            nonlocal damaged
            # The start receipt follows the full preflight; simulate another process changing the destination.
            if row.get('event')=='start' and 'plan_sha256' in row and not damaged:
                proof=c.parse(c.small(p['plan']))['entries'][0]['sha256']; obj=self.vault/'objects'/proof; obj.chmod(0o600); obj.write_bytes(b'changed after preflight'); damaged=True
            return real(fd,row,durable)
        with patch.object(v,'append',side_effect=mutate):
            with self.assertRaises(c.ContractError): v.reclaim(self.vault,pathlib.Path(p['plan']),p['confirm_sha256'],True)
        self.assertTrue((self.retired/'a.tif').exists()); self.assertTrue((self.retired/'copy.tif').exists())
    def test_vault_directly_seeds_phoenix(self):
        from scripts.make_fixture import make
        f=self.base/'fixture'; make(f); self.scan(root=f/'seed'); plan=c.parse(c.small(f/'plan.json')); boot=next(n for n in plan['nodes'] if n['role']=='bootstrap'); self.assertTrue((self.vault/'objects'/boot['sha256']).exists())
        import subprocess
        phoenix=self.base/'phoenix.pyz'; build('phoenix',phoenix); store=self.base/'store'; trust=f/'trust'; f.joinpath('seed').rename(f/'withdrawn-seed'); result=subprocess.run([sys.executable,str(phoenix),'reconstruct','--store',str(store),'--seed',str(self.vault/'objects'),'--plan',str(f/'plan.json'),'--plan-signature',str(f/'plan.sig'),'--release-pub',str(trust/'release.pub'),'--handoff-pub',str(trust/'handoff.pub'),'--handoff-key',str(trust/'handoff.key'),'--passphrase-file',str(trust/'handoff.pass'),'--max-store-bytes',str(128<<20),'--free-floor-bytes',str(64<<20)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=25); self.assertEqual(result.returncode,0,result.stderr)

if __name__=='__main__': unittest.main()
