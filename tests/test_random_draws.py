"""The random draws of the test files (`draws_of_the_file` of conftest.py): what a file draws depends on the seed of
the run and on its name, never on the files that ran before it.  Each case runs pytest on small files with the real
conftest.py.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).parent

# draws, then fixes the seed of the shared generator and leaves it so, as many test files do
_LEAVES_ITS_SEED = '''
import json, random
import pytest

@pytest.fixture(scope='module')
def data():
    random.seed(20261218)
    return random.random()

def test_draw(data):
    with open('drawn.jsonl', 'a') as f:
        f.write(json.dumps(['own seed', data]) + '\\n')
'''

_DRAWS = '''
import json, random
import pytest

@pytest.fixture(scope='module')
def data():
    return random.random()

def test_draw(data):
    with open('drawn.jsonl', 'a') as f:
        f.write(json.dumps([__name__, data, random.random()]) + '\\n')
'''

_FAILS = '''
def test_fails():
    assert False
'''


@pytest.fixture
def run(tmp_path):
    (tmp_path / 'test_a_seed.py').write_text(_LEAVES_ITS_SEED)
    (tmp_path / 'test_b_draw.py').write_text(_DRAWS)
    (tmp_path / 'test_c_draw.py').write_text(_DRAWS)
    (tmp_path / 'test_d_fails.py').write_text(_FAILS)

    def _run(*files, seed=None, status=0):
        """({name of a file: what it drew}, the output of pytest) of a run of *files*."""
        drawn = tmp_path / 'drawn.jsonl'
        drawn.unlink(missing_ok=True)
        env = {k: v for k, v in os.environ.items() if k not in ('SRE_TEST_SEED', 'PYTEST_ADDOPTS')}
        env['PYTHONPATH'] = str(TESTS)
        if seed is not None:
            env['SRE_TEST_SEED'] = seed
        done = subprocess.run([sys.executable, '-m', 'pytest', '-p', 'conftest', '-p', 'no:cacheprovider',
                               f'--rootdir={tmp_path}', f'--basetemp={tmp_path / "tmp"}', *files],
                              cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
        assert done.returncode == status, done.stdout + done.stderr
        lines = drawn.read_text().splitlines() if drawn.exists() else []
        return {name: values for name, *values in map(json.loads, lines)}, done.stdout
    return _run


class TestDraws:
    def test_a_seed_left_by_a_file_does_not_reach_the_next_one(self, run):
        first, _ = run('test_a_seed.py', 'test_b_draw.py')
        second, _ = run('test_a_seed.py', 'test_b_draw.py')
        assert first['own seed'] == second['own seed']          # the file that fixes its seed keeps its values
        assert first['test_b_draw'] != second['test_b_draw']

    def test_one_seed_gives_one_draw_whatever_ran_before(self, run):
        after, _ = run('test_a_seed.py', 'test_b_draw.py', 'test_c_draw.py', seed='41')
        other_order, _ = run('test_c_draw.py', 'test_b_draw.py', seed='41')
        alone, _ = run('test_b_draw.py', seed='41')
        assert after['test_b_draw'] == other_order['test_b_draw'] == alone['test_b_draw']
        assert after['test_c_draw'] == other_order['test_c_draw']

    def test_two_files_do_not_draw_the_same(self, run):
        drawn, _ = run('test_b_draw.py', 'test_c_draw.py', seed='41')
        assert drawn['test_b_draw'] != drawn['test_c_draw']

    def test_another_seed_draws_something_else(self, run):
        assert run('test_b_draw.py', seed='41')[0] != run('test_b_draw.py', seed='42')[0]


class TestTheSeedIsNamed:
    def test_the_seed_a_run_names_replays_it(self, run):
        drawn, output = run('test_b_draw.py')
        seed = re.search(r'^random draws: SRE_TEST_SEED=(\d+)$', output, re.M).group(1)
        assert run('test_b_draw.py', seed=seed)[0] == drawn

    def test_a_run_that_fails_names_it_at_its_end_too(self, run):
        _, output = run('-q', 'test_d_fails.py', seed='41', status=1)       # -q: no header
        assert 'random draws of this run: SRE_TEST_SEED=41' in output
        assert 'random draws of this run' not in run('test_b_draw.py', seed='41')[1]
