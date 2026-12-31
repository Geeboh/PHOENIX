import pathlib,tempfile,unittest
from scripts.architecture_gate import check_file
class BoundaryGateTests(unittest.TestCase):
    def check(self,code):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'fixture.py'; p.write_text(code); return check_file(p,'phoenix')
    def test_reference_allowed(self): self.assertEqual(self.check('import hashlib\nfrom shared import contract\n'),[])
    def test_sqlite_refused(self): self.assertIn('forbidden runtime dependency sqlite3',self.check('import sqlite3')[0])
    def test_cross_runtime_refused(self): self.assertIn('cross-runtime implementation dependency tada_core',self.check('from tada_core import __main__')[0])
    def test_git_runtime_refused(self): self.assertIn('development executable in runtime',self.check('import subprocess\nsubprocess.run(["git","fetch"])')[0])
    def test_shell_runtime_refused(self): self.assertIn('shell execution in runtime',self.check('import subprocess\nsubprocess.run("x",shell=True)')[0])
