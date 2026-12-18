"""Copy the source to an unrelated directory and block original module imports."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class IndependenceTests(unittest.TestCase):
    def test_relocated_source_has_no_parent_project_dependency(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "standalone"
            shutil.copytree(root, destination, ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "cache", "data", "dist", ".env"))
            code = '''
import importlib.abc, sys, tempfile
from pathlib import Path
class BlockOriginal(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'core','config','webui'}:
            raise ImportError('Parent project dependency: '+fullname)
sys.meta_path.insert(0, BlockOriginal())
from app import create_app
from protocol.session import BrowserSession
from protocol.sentinel_runner import _ensure_runner_environment
with tempfile.TemporaryDirectory() as data:
    app=create_app(data)
    assert app.test_client().get('/').status_code==200
    assert app.test_client().get('/api/accounts').status_code==200
    session=BrowserSession(proxy='',detect_exit_geo=False)
    session.close()
    _ensure_runner_environment()
    app.extensions['twofa_service'].close()
print('Relocated source passed')
'''
            result = subprocess.run([sys.executable,"-c",code],cwd=destination,capture_output=True,text=True,encoding="utf-8",timeout=30)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)


if __name__ == "__main__":
    unittest.main()
