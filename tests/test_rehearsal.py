import contextlib, io, pathlib, subprocess, sys, tempfile, unittest
from unittest.mock import patch
from shared import contract as c
from shared import references as refs
from scripts.qualify_local import Rehearsal
from phoenix.library import locate
from vault import __main__ as v

class LocalRehearsalTests(unittest.TestCase):
    def test_complete_isolated_rehearsal(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent=pathlib.Path(tmp)
            sentinel=parent/'preserve'; sentinel.write_bytes(b'untouched')
            with contextlib.redirect_stderr(io.StringIO()):
                rehearsal=Rehearsal(parent,0,require_nonboot=False)
                result=rehearsal.run()
            self.assertEqual(result['state'],'passed')
            self.assertEqual(len(result['steps']),10)
            self.assertTrue(all(x['state']=='pass' for x in result['steps']))
            self.assertTrue(result['fixture_only'])
            self.assertFalse(result['real_vault_modified'])
            self.assertFalse(result['production_handoff_qualified'])
            self.assertFalse(result['lan_qualified'])
            self.assertFalse(result['physical_boot_qualified'])
            self.assertEqual(c.parse(c.small(rehearsal.evidence)),result)
            self.assertEqual(sentinel.read_bytes(),b'untouched')
            self.assertTrue((rehearsal.root/'fixture'/'seed').is_dir())
            self.assertTrue((rehearsal.root/'portable-store').is_dir())
            self.assertTrue((rehearsal.root/'reference-store').is_dir())

    def test_refuses_root_before_creation(self):
        with self.assertRaises(c.ContractError): Rehearsal(pathlib.Path('/'),0)

    def test_failed_step_is_durable_nonpass(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Rehearsal(pathlib.Path(tmp),0,require_nonboot=False)
            def fail(): raise c.ContractError('injected failure')
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(c.ContractError): r.step('injected',fail)
            result=c.parse(c.small(r.evidence))
            self.assertEqual(result['state'],'failed'); self.assertEqual(result['steps'][0]['state'],'failed')

class LibraryLocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.base=pathlib.Path(self.tmp.name)
        self.seed=self.base/'source'; self.seed.mkdir()
        self.vault=v.init_vault(self.base/'vault')
        self.known=b'test image payload'; self.sha=c.digest(self.known)
        self.unknown=b'another payload'; self.unknown_sha=c.digest(self.unknown)
        self.semantic=c.digest(b'semantic object')
        self.manifest={'schema':'phoenix.module-awareness/v1','state':'discovery-only','source':{},'region':{'geographic_complete':False},
                       'modules':[{'id':'map','feature':'Mapping','packages':[],'depends_on':[],'artifacts':[
                           {'id':'known','identity':self.sha,'identity_kind':'declared-sha256','bytes':len(self.known)},
                           {'id':'unknown','identity':self.unknown_sha,'identity_kind':'declared-sha256','bytes':None},
                           {'id':'semantic','identity':self.semantic,'identity_kind':'legacy-semantic-identity','bytes':None}],
                           'legacy_evidence':[],'missing':['production qualification'],'limitations':[]}],
                       'execution_authorized':False}
    def tearDown(self): self.tmp.cleanup()
    def scan(self):
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            return v.index(self.vault,[self.seed],False,0,128<<20,reference=True)['run']
    def lookup(self,run,budget=0):
        return locate(c.canonical(self.manifest),self.vault,run,budget)['vault_discovery']
    def test_metadata_only_no_payload_reads_or_copies(self):
        (self.seed/self.sha).write_bytes(self.known)
        (self.seed/self.unknown_sha).write_bytes(self.unknown)
        (self.seed/self.semantic).write_bytes(b'semantic object')
        run=self.scan()
        with patch.object(refs,'verify_object',side_effect=AssertionError('metadata-only lookup read a payload')):
            report=self.lookup(run)
        self.assertEqual(report['inventory_entries'],3)
        self.assertEqual(report['artifacts'][0]['sha_label_matches'],1)
        self.assertEqual(report['artifacts'][1]['state'],'candidate-not-verified')
        self.assertEqual(report['artifacts'][2]['state'],'semantic-identity-not-a-content-pin')
        self.assertEqual(report['verification_bytes_reserved'],0)
        self.assertFalse(report['admission_authorized'])
        self.assertEqual(list((self.vault/'objects').iterdir()),[])
    def test_bounded_verification_and_unknown_size_discovery(self):
        (self.seed/self.sha).write_bytes(self.known)
        (self.seed/self.unknown_sha).write_bytes(self.unknown)
        run=self.scan()
        cheap=self.lookup(run,min(len(self.known),len(self.unknown)))
        self.assertLessEqual(cheap['verification_bytes_reserved'],min(len(self.known),len(self.unknown)))
        report=self.lookup(run,len(self.known)+len(self.unknown))
        self.assertEqual(report['artifacts'][0]['verified_bytes'],len(self.known))
        self.assertEqual(report['artifacts'][1]['verified_bytes'],len(self.unknown))
        self.assertEqual(report['artifacts'][0]['state'],'content-verified-discovery-only')
        self.assertFalse(report['admission_authorized'])
    def test_size_only_candidate_requires_content_proof(self):
        (self.seed/'image.tif').write_bytes(self.known)
        run=self.scan(); meta=self.lookup(run)
        self.assertEqual(meta['artifacts'][0]['known_size_only_matches'],1)
        self.assertEqual(meta['artifacts'][0]['state'],'candidate-not-verified')
        report=self.lookup(run,len(self.known))
        self.assertEqual(report['artifacts'][0]['state'],'content-verified-discovery-only')
    def test_library_zipapp_lookup_preserves_existing_inventory(self):
        from scripts.build import build
        (self.seed/self.sha).write_bytes(self.known)
        run=self.scan(); journal=self.vault/'runs'/(run+'.jsonl')
        before=c.digest(journal.read_bytes())
        app=self.base/'phoenix.pyz'; build('phoenix',app)
        manifest=self.base/'manifest.json'; manifest.write_bytes(c.canonical(self.manifest))
        result=subprocess.run([sys.executable,str(app),'library','--manifest',str(manifest),'--vault',str(self.vault),
                               '--reference-run',run,'--verification-budget-bytes',str(len(self.known))],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr)
        report=c.parse(result.stdout)
        self.assertEqual(report['vault_discovery']['artifacts'][0]['verified_bytes'],len(self.known))
        self.assertEqual(c.digest(journal.read_bytes()),before)
        self.assertFalse(report['execution_authorized'])
    def test_corrupt_claim_and_incomplete_journal_refused(self):
        (self.seed/self.sha).write_bytes(b'X'*len(self.known)); run=self.scan()
        report=self.lookup(run,len(self.known))
        self.assertEqual(report['artifacts'][0]['rejected'],1)
        self.assertIsNone(report['artifacts'][0]['verified_bytes'])
        path=self.vault/'runs'/(run+'.jsonl')
        path.write_bytes(b'\n'.join(path.read_bytes().splitlines()[:-1])+b'\n')
        with self.assertRaises(c.ContractError): self.lookup(run)
