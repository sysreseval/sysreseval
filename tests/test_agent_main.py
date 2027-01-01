"""The entry point of ``sre-agent`` (``sreweb.agent.__main__.main``): a configuration error exits
with ``os.EX_CONFIG`` (78), the status the systemd unit does not restart
(``RestartPreventExitStatus=78``), with a one-line message naming the file."""
import json
import logging
import os
import ssl

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import shipped_examples  # noqa: E402  (the example files)
from SRE import agent_state, params  # noqa: E402
from sreweb.agent import __main__ as agent_main  # noqa: E402

TOKEN = 't' * 32


def _config(tmp_path, text):
    f = tmp_path / 'agent.toml'
    f.write_text(text)
    return str(f)


def test_ex_config_is_78():
    assert os.EX_CONFIG == 78


def test_missing_config_file(tmp_path, capsys):
    missing = str(tmp_path / 'agent.toml')
    assert agent_main.main(['--config', missing]) == os.EX_CONFIG
    err = capsys.readouterr().err
    assert err.startswith('sre-agent: ') and missing in err and 'no such file' in err


def test_bad_config(tmp_path, capsys):
    f = _config(tmp_path, 'token = "short"\n')
    assert agent_main.main(['--config', f]) == os.EX_CONFIG
    err = capsys.readouterr().err
    assert err.startswith('sre-agent: ') and 'token must have at least' in err


def test_the_example_file_as_it_ships(tmp_path, capsys, monkeypatch):
    """``sre-agent`` on scripts/etc/agent.toml: its token is public, so it does not start.  One
    line that names the file and the key and not the value, the status its unit does not
    restart on, and no agent made."""
    made = []
    monkeypatch.setattr(agent_main, 'Agent', lambda *a, **kw: made.append('agent'))
    f = _config(tmp_path, shipped_examples.shipped('agent.toml'))
    assert agent_main.main(['--config', f]) == os.EX_CONFIG
    assert capsys.readouterr().err == (f"sre-agent: {f}: token is the value of the example file, which everybody can "
                                       "read: put a random one, for instance the output of: openssl rand -hex 32\n")
    assert made == []


@pytest.mark.parametrize('missing', ['tls_cert', 'tls_key', 'tls_ca'])
def test_missing_tls_file(tmp_path, capsys, missing):
    files = {'tls_cert': tmp_path / 'a01.crt', 'tls_key': tmp_path / 'a01.key', 'tls_ca': tmp_path / 'ca.crt'}
    for key, file in files.items():
        if key != missing:
            file.write_text('placeholder\n')
    f = _config(tmp_path, f'token = "{TOKEN}"\n' + ''.join(f'{k} = "{v}"\n' for k, v in files.items()))
    assert agent_main.main(['--config', f]) == os.EX_CONFIG
    err = capsys.readouterr().err
    assert err == f"sre-agent: {missing}: {files[missing]}: no such file\n"


def test_unreadable_certificate(tmp_path, capsys):
    (tmp_path / 'a01.crt').write_text('not a certificate\n')
    (tmp_path / 'a01.key').write_text('not a key\n')
    f = _config(tmp_path, f'token = "{TOKEN}"\ntls_cert = "{tmp_path}/a01.crt"\ntls_key = "{tmp_path}/a01.key"\n')
    assert agent_main.main(['--config', f]) == os.EX_CONFIG
    err = capsys.readouterr().err
    assert err.startswith(f"sre-agent: TLS ({tmp_path}/a01.crt, {tmp_path}/a01.key): ")


def test_good_config_runs_the_app(tmp_path, capsys, monkeypatch):
    """The success path still returns 0: the app is run with no TLS context."""
    calls = []
    monkeypatch.setattr(agent_main.web, 'run_app', lambda app, **kw: calls.append(kw))
    f = _config(tmp_path, f'token = "{TOKEN}"\nlisten = "127.0.0.1:8451"\n')
    assert agent_main.main(['--config', f, '--pub-dir', str(tmp_path / 'pub')]) == 0
    assert capsys.readouterr().err == ''
    assert len(calls) == 1 and calls[0]['ssl_context'] is None and calls[0]['port'] == 8451


# -- the state directory -------------------------------------------------------------------------
#
# The agent of a host (no --pub-dir) keeps its state files in a directory only root changes, and
# takes over, once, those an agent of before left in the directory of the sre account.  The
# checks ask for the user who runs the tests where they ask for root on a host, and stop at the
# directory of the test: the real ones, for a user and for root alike.

RLN = '20260101000000@@@x@lab.py@@@alice'
STATE = {'idle_timeout': None, 'owner': 'alice', 'exam': {'id': 'e1'}}


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A host: ``lib/sre`` the directory of the account (others write in it: it is not the
    user's who plays root here), ``lib/sre-agent`` the default state directory."""
    monkeypatch.setattr(agent_state, 'OWNER', os.geteuid())
    monkeypatch.setattr(agent_state, 'TOP', str(tmp_path))
    lib = tmp_path / 'lib'
    (lib / 'sre').mkdir(parents=True)
    (lib / 'sre').chmod(0o777)
    monkeypatch.setattr(params, 'sre_pub_dir', str(lib / 'sre'))
    monkeypatch.setattr(params, 'agent_state_dir', str(lib / 'sre-agent'))
    return lib


def state_directory_as_the_agent_made_it(directory):
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    (directory / f'{RLN}.json').write_text(json.dumps(STATE))
    return directory


def said(caplog) -> list:
    return [(r.levelname, r.getMessage()) for r in caplog.records]


class TestTheStateDirectory:
    def test_the_default_one(self, host, caplog):
        with caplog.at_level(logging.INFO):
            assert agent_main.state_directory('', logging.getLogger('test')) == str(host / 'sre-agent')
        assert said(caplog) == []

    def test_the_state_of_an_agent_of_before_is_taken_over(self, host, caplog):
        former = state_directory_as_the_agent_made_it(host / 'sre' / 'web-agent')
        with caplog.at_level(logging.INFO):
            assert agent_main.state_directory('', logging.getLogger('test')) == str(host / 'sre-agent')
        assert json.loads((host / 'sre-agent' / f'{RLN}.json').read_text()) == STATE and not former.exists()
        assert said(caplog) == [('INFO', f"state files: 1 taken over from {former} into {host / 'sre-agent'}")]
        caplog.clear()
        with caplog.at_level(logging.INFO):                     # the next start of the agent
            assert agent_main.state_directory('', logging.getLogger('test')) == str(host / 'sre-agent')
        assert said(caplog) == []

    def test_a_directory_of_before_that_is_not_the_agents_is_left_and_said(self, host, caplog):
        former = state_directory_as_the_agent_made_it(host / 'sre' / 'web-agent')
        former.chmod(0o755)
        with caplog.at_level(logging.INFO):
            assert agent_main.state_directory('', logging.getLogger('test')) == str(host / 'sre-agent')
        assert (former / f'{RLN}.json').exists() and not (host / 'sre-agent').exists()
        (level, message), = said(caplog)
        assert level == 'ERROR' and message.startswith(f"state files: those of {former} are not taken (open to others)")
        assert 'no longer managed' in message and 'exam' in message

    def test_a_directory_of_the_configuration_in_the_one_of_the_account(self, host, caplog):
        """What the documentation gave: not used, the default one is, and its files are taken."""
        configured = state_directory_as_the_agent_made_it(host / 'sre' / 'state')
        with caplog.at_level(logging.INFO):
            assert agent_main.state_directory(str(configured), logging.getLogger('test')) == str(host / 'sre-agent')
        assert said(caplog) == [
            ('ERROR', f"state files: state_dir {configured} is not used ({host / 'sre'} can be written by others): "
                      f"{host / 'sre-agent'} is"),
            ('INFO', f"state files: 1 taken over from {configured} into {host / 'sre-agent'}")]
        assert json.loads((host / 'sre-agent' / f'{RLN}.json').read_text()) == STATE

    def test_a_directory_of_the_configuration_in_a_place_of_roots(self, host, caplog):
        (host / 'run').mkdir()
        former = state_directory_as_the_agent_made_it(host / 'sre' / 'web-agent')
        with caplog.at_level(logging.INFO):
            assert agent_main.state_directory(str(host / 'run' / 'state'), logging.getLogger('test')) \
                == str(host / 'run' / 'state')
        assert json.loads((host / 'run' / 'state' / f'{RLN}.json').read_text()) == STATE and not former.exists()

    def test_no_place_for_the_state(self, host, caplog):
        host.chmod(0o777)
        try:
            with caplog.at_level(logging.INFO):
                assert agent_main.state_directory('', logging.getLogger('test')) == ''
            assert said(caplog) == [('ERROR', f"state files: no state is kept: {host} can be written by others")]
        finally:
            host.chmod(0o755)


class _AgentNotStarted:
    """In the place of the agent: what it would have been given."""
    made = []

    def __init__(self, cfg, **kw):
        type(self).made.append((cfg, kw))

    def make_app(self):
        return None


@pytest.fixture
def no_agent(monkeypatch):
    monkeypatch.setattr(_AgentNotStarted, 'made', [])
    monkeypatch.setattr(agent_main, 'Agent', _AgentNotStarted)
    monkeypatch.setattr(agent_main.web, 'run_app', lambda app, **kw: None)
    return _AgentNotStarted.made


def test_the_agent_of_a_host_is_given_the_directory_decided(tmp_path, monkeypatch, no_agent):
    asked = []
    monkeypatch.setattr(agent_main, 'state_directory', lambda configured, log: asked.append(configured) or '/decided')
    f = _config(tmp_path, f'token = "{TOKEN}"\nlisten = "127.0.0.1:8451"\nstate_dir = "/configured"\n')
    assert agent_main.main(['--config', f]) == 0
    assert asked == ['/configured'] and no_agent[0][0].state_dir == '/decided' and no_agent[0][1] == {}
    f = _config(tmp_path, f'token = "{TOKEN}"\nlisten = "127.0.0.1:8451"\n')
    assert agent_main.main(['--config', f]) == 0
    assert asked == ['/configured', ''] and no_agent[1][0].state_dir == '/decided'


@pytest.mark.parametrize('configured, kept', [(None, False), ('{pub}/web-agent', False), ('{pub}-agent', False),
                                              ('{pub}-agent/sub', False), ('{pub}-other/state', True)],
                         ids=['none', 'in the public directory', 'the default one', 'under the default one', 'elsewhere'])
def test_a_development_agent_keeps_its_state_in_its_own_directory(tmp_path, monkeypatch, no_agent, configured, kept):
    """With --pub-dir nothing of the host is used, checked or taken over."""
    monkeypatch.setattr(params, 'sre_pub_dir', '/var/lib/sre')
    monkeypatch.setattr(params, 'agent_state_dir', '/var/lib/sre-agent')
    monkeypatch.setattr(agent_main, 'state_directory', lambda configured, log: pytest.fail("the directory of the host"))
    state = configured.format(pub='/var/lib/sre') if configured else None
    f = _config(tmp_path, f'token = "{TOKEN}"\nlisten = "127.0.0.1:8451"\n'
                + (f'state_dir = "{state}"\n' if state else ''))
    pub = tmp_path / 'pub'
    assert agent_main.main(['--config', f, '--pub-dir', str(pub)]) == 0
    assert no_agent[0][0].state_dir == (state if kept else str(pub / 'web-agent'))
    assert no_agent[0][1]['projects_dir'] == str(pub / 'projects')


@pytest.mark.parametrize('entries, given', [
    (['/var/lib/sre/archives'], ['{pub}/archives']),
    (['/var/lib/sre/archives@@@day'], ['{pub}/archives@@@day']),
    (['/var/lib/sre/archives@@@day/'], ['{pub}/archives@@@day']),
    (['/var/lib/sre/archives@@@day', '/net/site/archives@@@day', '/net/site/flat'],
     ['{pub}/archives@@@day', '/net/site/archives@@@day', '/net/site/flat']),
    (['/var/lib/sre/archives', '/var/lib/sre/more'], ['{pub}/archives']),
    (['/var/lib/sre/archives', '/var/lib/sre/archives@@@day'], ['{pub}/archives', '{pub}/archives@@@day']),
    (['/var/lib/sre/archives@@@start'], ['{pub}/archives@@@start']),
    (['/var/lib/sre/archives@@@daystart'], ['{pub}/archives@@@daystart']),
    (['/var/lib/sre/archives@@@day@@@start/'], ['{pub}/archives@@@day@@@start']),
    (['/var/lib/sre/archives@@@daystart@@@start', '/net/site/archives@@@daystart@@@start'],
     ['{pub}/archives@@@daystart@@@start', '/net/site/archives@@@daystart@@@start']),
    (['/var/lib/sre/archives@@@start@@@day'], ['{pub}/archives@@@day@@@start']),
    (['/var/lib/sre/archives@@@day@@@daystart'], ['{pub}/archives@@@daystart']),
    (['/var/lib/sre/x@@@days', '/var/lib/sre/y@@@start'], ['{pub}/archives', '{pub}/archives@@@start']),
], ids=['plain', 'by day', 'by day with a slash', 'a site directory elsewhere', 'two of the host', 'both forms',
        'by project', 'by start day', 'by day and project', 'by start day and project', 'the suffixes in the other order',
        'both days', 'no suffix and one'])
def test_a_development_agent_reads_the_archives_of_its_own_directory(tmp_path, monkeypatch, no_agent, entries, given):
    """With --pub-dir an archive directory of the host's sre is the one of the sre the agent is
    given, with the subdirectories the entry has (the suffixes of params.py kept, as
    params.split_archive_dir reads them); a directory elsewhere stays."""
    monkeypatch.setattr(params, 'sre_pub_dir', '/var/lib/sre')
    monkeypatch.setattr(params, 'agent_state_dir', '/var/lib/sre-agent')
    monkeypatch.setattr(params, 'archive_dirs', entries)
    monkeypatch.setattr(agent_main, 'state_directory', lambda configured, log: pytest.fail("the directory of the host"))
    f = _config(tmp_path, f'token = "{TOKEN}"\nlisten = "127.0.0.1:8451"\n')
    pub = tmp_path / 'pub'
    assert agent_main.main(['--config', f, '--pub-dir', str(pub)]) == 0
    assert no_agent[0][1]['archive_dirs'] == [d.format(pub=pub) for d in given]
