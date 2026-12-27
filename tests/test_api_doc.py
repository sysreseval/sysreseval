"""scripts/api-doc.py: the API pages show the paths of an install in /opt/sre, not the checkout
they are built from."""
import importlib.util
import os
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / 'scripts' / 'api-doc.py'

if not SCRIPT.is_file():
    pytest.skip(f"no {SCRIPT} in this tree", allow_module_level=True)

spec = importlib.util.spec_from_file_location('api_doc', SCRIPT)
api_doc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api_doc)


class TestMoved:
    @pytest.mark.parametrize('value, expected', [
        ('/a/b', '/opt/sre'),
        ('/a/b/lab', '/opt/sre/lab'),
        ('`make venv` in /a/b, or /a/b/bin', '`make venv` in /opt/sre, or /opt/sre/bin'),
        ('/var/lib/sre', '/var/lib/sre'),
        (['/a/b/lab', '/home'], ['/opt/sre/lab', '/home']),
        (('/a/b/lab', 3), ('/opt/sre/lab', 3)),
        ({'/a/b/x'}, {'/opt/sre/x'}),
        ({'B': '/a/b/x', '/a/b/k': [{'y': '/a/b/z'}]}, {'B': '/opt/sre/x', '/opt/sre/k': [{'y': '/opt/sre/z'}]}),
        (None, None), (988, 988), (True, True),
    ])
    def test_values(self, value, expected):
        result = api_doc.moved(value, '/a/b', '/opt/sre')
        assert result == expected and type(result) is type(expected)

    def test_the_value_given_is_not_changed(self):
        value = {'a': ['/a/b/x']}
        api_doc.moved(value, '/a/b', '/opt/sre')
        assert value == {'a': ['/a/b/x']}

    def test_module(self):
        module = types.ModuleType('m')
        module.__file__ = '/a/b/m.py'
        module.lab_dir, module.function = '/a/b/lab', len
        api_doc.move_module(module, '/a/b', '/opt/sre')
        assert (module.lab_dir, module.function, module.__file__) == ('/opt/sre/lab', len, '/a/b/m.py')


def test_files_naming(tmp_path):
    (tmp_path / 'SRE').mkdir()
    (tmp_path / 'SRE' / 'params.html').write_text("'/a/b/lab'")
    (tmp_path / 'index.html').write_text("'/opt/sre/lab'")
    assert api_doc.files_naming(tmp_path, '/a/b') == [tmp_path / 'SRE' / 'params.html']


def test_the_target_runs_the_script():
    recipe = (ROOT / 'Makefile').read_text().split('\napi_doc:\n', 1)[1].split('\n\n', 1)[0]
    assert 'venv/bin/python3 ${ROOT_DIR}/scripts/api-doc.py' in recipe
    assert 'venv/bin/pdoc ' not in recipe


def test_page_of_params(tmp_path):
    """The real pdoc on the real params.py, as make runs it: from the checkout, which is $PWD."""
    pytest.importorskip('pdoc')
    env = {**os.environ, 'PWD': str(ROOT), 'PYTHONPATH': str(ROOT / 'src')}
    done = subprocess.run([sys.executable, str(SCRIPT), '--output-dir', str(tmp_path), 'SRE.params'],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    page = re.sub(r'<[^>]*>', '', (tmp_path / 'SRE' / 'params.html').read_text()).replace('&#39;', "'")
    assert re.search(r"main_sre_dir\s*=\s*'/opt/sre'", page)
    assert re.search(r"lib_dir\s*=\s*'/opt/sre/lib'", page)
    if str(ROOT) != '/opt/sre':
        assert api_doc.files_naming(tmp_path, str(ROOT)) == []
