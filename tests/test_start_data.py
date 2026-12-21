"""``sre start -d <file>`` and ``sre start <lab> <data_version>``: a project started with the
data of another one (its ``data.json``, or the archive of one of its evaluations), and a project
whose lab draws its data from a version.

The real command on real projects, with the stubbed engine, in the lab tree of
``tests/test_titles_settings_commands.py``: ``shipped/flavors.py`` and ``shipped/hints.py`` (the
fixture labs) and ``course/`` with a link to each."""
import json
import os
from pathlib import Path
from types import SimpleNamespace

import msgpack
import pytest
import zstandard

from SRE import params
from SRE.command import start as start_cmd
from SRE.params import SRE
from test_functional import functional_env    # noqa: F401  (a fixture the ones below use)
from test_titles_settings_commands import (BIG_MACHINES, DEFAULT_MACHINES, LAB, _project_dirs, archives,
                                           data_of, env, evaluate, flavor_of, grades, machines,      # noqa: F401
                                           not_started, project, settings, start, tree)              # noqa: F401

DEFAULT_FLAVOR = {'size': 'small', 'clients': 1, 'hosts': True, 'label': 'plain'}
TYPE, DATA = params.data_json_type_key, params.data_json_data_key
ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'        # how a zstandard file begins


def data_file(rln) -> Path:
    return project(rln) / '.private' / params.data_json_name


def copy_of(rln, directory: Path, **changes) -> Path:
    """A copy of the data of the project *rln*, some of its fields changed (``None``: removed)."""
    given = json.loads(data_file(rln).read_text())
    for name, value in changes.items():
        if value is None:
            del given[DATA][name]
        else:
            given[DATA][name] = value
    path = directory / f'data-of-{len(list(directory.iterdir()))}.json'
    path.write_text(json.dumps(given))
    return path


def archive_of(content, directory: Path) -> Path:
    """An archive as an evaluation writes one, holding *content*."""
    path = directory / 'an-archive.zst'
    path.write_bytes(zstandard.ZstdCompressor().compress(msgpack.packb(content)))
    return path


def lab_with(directory: Path, name: str, *changes) -> str:
    """A copy of the fixture lab in *directory*, each ``(before, after)`` of *changes* applied
    to its text; its name in the lab tree."""
    text = LAB.read_text()
    for before, after in changes:
        assert text.count(before) == 1, before
        text = text.replace(before, after)
    (directory / name).write_text(text)
    return f'{directory.name}/{name}'


# -- a data file -----------------------------------------------------------------------------------

class TestTheDataOfAnotherProject:
    def test_the_data_file_of_a_project(self, tree, tmp_path, capsys):
        """The new project has the data of the file, not drawn ones: the flavor, the name of its
        preset, the fields and the addresses, changed here in the copy to tell them from what
        the lab would have drawn."""
        first = start('shipped/flavors.py', flavor_name='big')
        given = copy_of(first, tmp_path, label='from the file', ips={'router': '10.1.2.3/24'},
                        nets={'lan': '10.1.2.0/24'}, macs={'router': '02-00-00-00-00-01'})
        capsys.readouterr()
        second = start('shipped/flavors.py', data_file=str(given))
        assert second != first
        assert data_of(second) == json.loads(given.read_text())[DATA]
        assert data_of(second)['label'] == 'from the file' and data_of(second)['__flavor_name'] == 'big'
        assert data_of(second)['ips'] == {'router': '10.1.2.3/24'}
        assert flavor_of(second) == flavor_of(first) and flavor_of(second)['clients'] == 3
        assert machines(second) == machines(first) == BIG_MACHINES
        # the same lab file: nothing to tell
        assert 'drawn for' not in capsys.readouterr().err
        # a project like any other
        assert grades(evaluate(second)) == grades(evaluate(first))

    def test_the_archive_of_an_evaluation(self, tree):
        first = start('shipped/flavors.py', flavor_name='big')
        evaluate(first)
        (archive,) = archives(first)
        second = start('shipped/flavors.py', data_file=str(archive))
        assert data_of(second) == data_of(first)
        assert machines(second) == BIG_MACHINES

    def test_the_type_of_the_file_is_what_it_holds_not_its_name(self, tree, tmp_path):
        first = start('shipped/flavors.py', flavor_name='tiny')
        evaluate(first)
        (archive,) = archives(first)
        for content, name in ((archive.read_bytes(), 'archive.json'), (data_file(first).read_bytes(), 'data.zst')):
            (tmp_path / name).write_bytes(content)
            assert data_of(start('shipped/flavors.py', data_file=str(tmp_path / name))) == data_of(first)

    def test_a_file_without_flavor_gets_the_default_one(self, tree, tmp_path):
        first = start('shipped/flavors.py', flavor_name='big')
        second = start('shipped/flavors.py', data_file=str(copy_of(first, tmp_path, flavor=None, __flavor_name=None)))
        assert flavor_of(second) == DEFAULT_FLAVOR and '__flavor_name' not in data_of(second)
        assert data_of(second)['label'] == 'preset big'             # the fields are those of the file
        assert machines(second) == DEFAULT_MACHINES

    def test_the_lab_under_another_name(self, tree, capsys):
        """The data record the lab file they were drawn for, which the new project replaces by
        its own; the caller is told when they differ (fields that fit prove nothing)."""
        first = start('shipped/flavors.py')
        capsys.readouterr()
        second = start('course/flavors.py', data_file=str(data_file(first)))
        said = capsys.readouterr().err.splitlines()          # (then the events of the start)
        assert said[0] == f"sre: --data: these data were drawn for {tree.shipped / 'flavors.py'}"
        assert [line for line in said if 'drawn for' in line] == said[:1]
        assert data_of(second)['__current_srelab_file'] == str(tree.course / 'flavors.py')
        assert data_of(first)['__current_srelab_file'] == str(tree.shipped / 'flavors.py')

    def test_the_hooks_of_the_lab_run_once(self, tree, tmp_path):
        """``compute_post_generate()`` once, as for drawn data: a lab that adds to a field there
        would else add twice."""
        lab = lab_with(tree.shipped, 'counting.py', (
            "        return cls(size=flavor.size, clients=flavor.clients, label=flavor.label, hosts=flavor.hosts)\n",
            "        return cls(size=flavor.size, clients=flavor.clients, label=flavor.label, hosts=flavor.hosts)\n\n"
            "    def compute_post_generate(self):\n"
            "        self.clients += 10\n"))
        first = start(lab)
        assert data_of(first)['clients'] == 11
        second = start(lab, data_file=str(copy_of(first, tmp_path, clients=1)))
        assert data_of(second)['clients'] == 11

    def test_the_class_hook_gets_the_flavor_of_the_file(self, tree, tmp_path):
        """``compute_pre_generate()`` is given the flavor the data carry: the machines of the
        project are those of that flavor."""
        first = start('shipped/flavors.py', flavor_name='big')
        assert machines(start('shipped/flavors.py', data_file=str(data_file(first)))) == BIG_MACHINES
        assert machines(start('shipped/flavors.py')) == DEFAULT_MACHINES

    def test_the_flavor_of_the_directory_is_not_put_on_them(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'})
        first = start('shipped/flavors.py')
        second = start('course/flavors.py', data_file=str(data_file(first)))
        assert flavor_of(second) == DEFAULT_FLAVOR and '__flavor_name' not in data_of(second)
        assert machines(second) == DEFAULT_MACHINES
        # ... which the lab gets without the file
        assert machines(start('course/flavors.py')) == BIG_MACHINES

    def test_a_faulty_entry_of_the_directory_still_stops_the_start(self, tree, capsys):
        first = start('shipped/flavors.py')
        titles = settings(tree.course, flavors={'flavors.py': 'no such preset'})
        code, err = not_started(capsys, 'course/flavors.py', data_file=str(data_file(first)))
        assert code == 1 and err.startswith(f"sre: {titles}: ")


class TestWhenTheFileIsRead:
    @pytest.fixture
    def steps(self, monkeypatch):
        """What the start does with the rights of root around the reading of the file."""
        steps = []
        read, lab_import = start_cmd._read_given_data, start_cmd.set_lab_dir_and_import_module
        monkeypatch.setattr(start_cmd, 'gain_privileges', lambda: steps.append('root'))
        monkeypatch.setattr(start_cmd, 'drop_privileges_temporarily', lambda: steps.append('account'))
        monkeypatch.setattr(start_cmd, '_read_given_data', lambda path: (steps.append('read'), read(path))[1])
        monkeypatch.setattr(start_cmd, 'set_lab_dir_and_import_module',
                            lambda **kwargs: (steps.append('import'), lab_import(**kwargs))[1])
        return steps

    def test_before_the_lab_is_imported_with_the_rights_of_the_caller(self, tree, steps):
        """Root is given up for good at the import of the lab on a host whose engines need
        none, and the file may be root's alone."""
        first = start('shipped/flavors.py')
        del steps[:]
        start('shipped/flavors.py', data_file=str(data_file(first)))
        assert steps[:4] == ['root', 'read', 'account', 'import']

    def test_a_file_gone_once_the_lab_is_imported(self, tree, tmp_path, monkeypatch):
        first = start('shipped/flavors.py', flavor_name='big')
        given = copy_of(first, tmp_path)
        lab_import = start_cmd.set_lab_dir_and_import_module
        monkeypatch.setattr(start_cmd, 'set_lab_dir_and_import_module',
                            lambda **kwargs: (given.unlink(), lab_import(**kwargs))[1])
        second = start('shipped/flavors.py', data_file=str(given))
        assert not given.exists() and data_of(second) == data_of(first)

    def test_the_rights_are_given_back_when_the_file_is_refused(self, tree, tmp_path, steps, capsys):
        not_started(capsys, 'shipped/flavors.py', data_file=str(tmp_path / 'missing.json'))
        assert steps == ['root', 'read', 'account']

    def test_no_file_no_reading(self, tree, steps):
        start('shipped/flavors.py')
        assert steps[0] == 'import' and 'read' not in steps


def the_command(capsys, **given) -> tuple:
    """`sre start` itself (``action_start()``) with the arguments *given*, which must refuse and
    leave no project: the exit code and what it says."""
    arguments = dict(lab='shipped/flavors.py', path=False, xauth_file=None, debug_project=False)
    for name, value in {**arguments, **given}.items():
        setattr(SRE.args, name, value)
    before = _project_dirs()
    capsys.readouterr()
    try:
        with pytest.raises(SystemExit) as e:
            start_cmd.action_start()
    finally:
        SRE.args.user = False
    assert _project_dirs() == before
    return e.value.code, capsys.readouterr().err


class TestRefused:
    def test_a_student(self, tree, tmp_path, capsys):
        """The data of another project carry its flavor, which nobody checked for a student:
        refused before the file is looked at."""
        first = start('shipped/flavors.py')
        assert the_command(capsys, user=True, data=str(data_file(first))) == (
            1, "sre: --data is only available to privileged users\n")
        assert the_command(capsys, user=True, data=str(tmp_path / 'missing')) == (
            1, "sre: --data is only available to privileged users\n")

    def test_with_a_data_version(self, tree, capsys):
        first = start('shipped/flavors.py')
        assert the_command(capsys, data=str(data_file(first)), data_version='3') == (
            1, "sre: --data and data_version are mutually exclusive\n")

    @pytest.mark.parametrize('given, option', [
        ({'flavor_json': '{"clients": "2"}'}, '--flavor/--flavor-json'),
        ({'flavor': ['clients:2']}, '--flavor/--flavor-json'),
        ({'set_flavor_name': 'big'}, '--set-flavor-name'),
    ])
    def test_with_a_flavor(self, tree, capsys, given, option):
        """The data carry their flavor."""
        first = start('shipped/flavors.py')
        for name, value in given.items():
            setattr(SRE.args, name, value)
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(data_file(first))) == (
            1, f"sre: {option} and --data are mutually exclusive\n")

    def test_with_the_preset_of_an_exam(self, tree, capsys):
        first = start('shipped/flavors.py')
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(data_file(first)), flavor_name='big') == (
            1, "sre: --set-flavor-name and --data are mutually exclusive\n")

    @pytest.mark.parametrize('content, reason', [
        (b'the data', "neither a data file nor an archive of an evaluation (Expecting value: line 1 column 1 (char 0))"),
        (b'[]', "no data file: its type and its data are expected"),
        (b'{"data": {}}', "no data file: its type and its data are expected"),
        (b'{"__type__": 3, "data": {}}', "no data file: its type and its data are expected"),
        (b'{"__type__": "srelab.Data", "data": []}', "no data file: its type and its data are expected"),
        (b'{"__type__": "srelab.Data"}', "no data file: its type and its data are expected"),
    ])
    def test_a_file_that_is_no_data_file(self, tree, tmp_path, capsys, content, reason):
        path = tmp_path / 'given'
        path.write_bytes(content)
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(path)) == (
            1, f"sre: --data: cannot read '{path}': {reason}\n")

    @pytest.mark.parametrize('content', [b'\xff\xfe{}', b'{"a": "' + ZSTD_MAGIC + b'"}'])
    def test_a_file_that_is_not_text(self, tree, tmp_path, capsys, content):
        """(the second one holds the first bytes of an archive, but does not begin with them)"""
        path = tmp_path / 'given'
        path.write_bytes(content)
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(path))
        assert code == 1 and err.startswith(f"sre: --data: cannot read '{path}': 'utf-8' codec can't decode")

    def test_a_file_that_is_not_there(self, tree, tmp_path, capsys):
        path = tmp_path / 'missing.json'
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(path)) == (
            1, f"sre: --data: cannot read '{path}': {os.strerror(2)}\n")
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(tmp_path)) == (
            1, f"sre: --data: cannot read '{tmp_path}': {os.strerror(21)}\n")

    def test_a_file_nested_too_deep(self, tree, tmp_path, capsys, monkeypatch):
        """(the parser is made to say so: the depth it refuses depends on the Python)"""
        def too_deep(text):
            raise RecursionError()
        path = tmp_path / 'given'
        path.write_text('{}')
        monkeypatch.setattr(start_cmd, '_json', SimpleNamespace(loads=too_deep))
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(path)) == (
            1, f"sre: --data: cannot read '{path}': no data file: nested too deep\n")

    def test_a_file_over_the_limit(self, tree, tmp_path, capsys, monkeypatch):
        first = start('shipped/flavors.py')
        size = data_file(first).stat().st_size
        monkeypatch.setattr(params, 'archive_max_size', size - 1)
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(data_file(first))) == (
            1, f"sre: --data: cannot read '{data_file(first)}': a file bigger than {size - 1} bytes\n")
        monkeypatch.setattr(params, 'archive_max_size', size)
        start('shipped/flavors.py', data_file=str(data_file(first)))

    def test_no_more_than_the_limit_is_read(self, tree, tmp_path, capsys, monkeypatch):
        """A file far over the limit is refused without being read whole."""
        asked = []

        class Reader:
            def __init__(self, file):
                self.file = file

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.file.close()

            def read(self, size=-1):
                asked.append(size)
                return self.file.read(size)
        path = tmp_path / 'given'
        path.write_bytes(b' ' * 5000)
        monkeypatch.setattr(params, 'archive_max_size', 100)
        monkeypatch.setattr(start_cmd, 'open', lambda *args: Reader(open(*args)), raising=False)
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(path)) == (
            1, f"sre: --data: cannot read '{path}': a file bigger than 100 bytes\n")
        assert asked == [101]

    @pytest.mark.parametrize('content', [{'tests': {}}, {params.archive_data_json_keyword: 3}, ['a list']])
    def test_an_archive_without_data(self, tree, tmp_path, capsys, content):
        path = archive_of(content, tmp_path)
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(path)) == (
            1, f"sre: --data: cannot read '{path}': an archive without the data of its project\n")

    def test_a_file_that_only_begins_like_an_archive(self, tree, tmp_path, capsys):
        """(what the decoder says of it is an error of its own kind)"""
        path = tmp_path / 'given'
        path.write_bytes(ZSTD_MAGIC + b'this is no archive at all, only text')
        with path.open('rb') as f, pytest.raises(zstandard.ZstdError):
            zstandard.ZstdDecompressor().stream_reader(f).read()
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(path))
        assert code == 1 and err.startswith(f"sre: --data: cannot read '{path}': not an archive of an evaluation (")

    def test_an_archive_that_was_cut(self, tree, tmp_path, capsys):
        first = start('shipped/flavors.py')
        evaluate(first)
        (archive,) = archives(first)
        path = tmp_path / 'cut.zst'
        path.write_bytes(archive.read_bytes()[:40])
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(path))
        assert code == 1 and err.startswith(f"sre: --data: cannot read '{path}': not an archive of an evaluation (")

    def test_an_archive_bigger_than_the_limit_once_unpacked(self, tree, tmp_path, capsys, monkeypatch):
        path = archive_of({params.archive_data_json_keyword: 'x' * 100_000}, tmp_path)
        assert path.stat().st_size < 1000
        monkeypatch.setattr(params, 'archive_max_size', 1000)
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(path))
        assert code == 1 and err.startswith(f"sre: --data: cannot read '{path}': not an archive of an evaluation (")
        assert 'bigger than 1000 bytes' in err

    def test_the_data_of_another_lab(self, tree, capsys):
        """Every lab file is imported under one module name, so the type of the data is the
        same for all: the fields tell."""
        other = start('shipped/hints.py')
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(data_file(other)))
        assert code == 1
        assert err.startswith(f"sre: --data: '{data_file(other)}' does not hold the data of this lab: ")
        assert "unexpected keyword argument 'value'" in err

    def test_data_of_another_type(self, tree, tmp_path, capsys):
        first = start('shipped/flavors.py')
        given = json.loads(data_file(first).read_text())
        assert given[TYPE] == 'srelab.Data'
        given[TYPE] = 'srelab.Other'
        path = tmp_path / 'given.json'
        path.write_text(json.dumps(given))
        assert not_started(capsys, 'shipped/flavors.py', data_file=str(path)) == (
            1, f"sre: --data: '{path}' does not hold the data of this lab: "
               "data of the type 'srelab.Other', 'srelab.Data' is expected\n")

    @pytest.mark.parametrize('changes, said', [
        ({'flavor': {'__flavor_type__': 'srelab.Other', 'data': {}}}, "unknown Flavor0 type: 'srelab.Other'"),
        ({'ips': {'router': 'no address'}}, "no address"),
        ({'removed_since': 1}, "unexpected keyword argument 'removed_since'"),
    ])
    def test_data_the_class_of_the_lab_refuses(self, tree, tmp_path, capsys, changes, said):
        first = start('shipped/flavors.py')
        path = copy_of(first, tmp_path, **changes)
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(path))
        assert code == 1 and err.startswith(f"sre: --data: '{path}' does not hold the data of this lab: ")
        assert said in err


# -- a data version --------------------------------------------------------------------------------

# the fixture lab with a `generate()` that takes a version, and that records in the label what
# each of the two hooks was given
VERSIONS = (
    ("    def compute_pre_generate(cls, flavor=None):\n",
     "    def compute_pre_generate(cls, flavor=None):\n        cls.given_to_the_class_hook = flavor\n"),
    ("    def generate(cls, flavor: Flavor = None):\n",
     "    def generate(cls, flavor: Flavor = None, data_version=None):\n"),
    ("label=flavor.label, hosts=flavor.hosts)",
     "label=f'version {data_version!r}, flavor {cls.given_to_the_class_hook!r}', hosts=flavor.hosts)"),
)


class TestADataVersion:
    @pytest.fixture
    def version(self):
        """Give the command its ``data_version`` argument."""
        def give(value):
            SRE.args.data_version = value
        yield give
        SRE.args.data_version = None

    def test_the_lab_is_given_the_version(self, tree, version):
        """As the string of the command line, in ``data_version``: not as the flavor, and the
        class hook is given no flavor."""
        lab = lab_with(tree.shipped, 'versions.py', *VERSIONS)
        version('7')
        rln = start(lab)
        assert data_of(rln)['label'] == "version '7', flavor None"
        assert flavor_of(rln) == DEFAULT_FLAVOR and '__flavor_name' not in data_of(rln)
        assert machines(rln) == DEFAULT_MACHINES
        version('2027-A')
        assert data_of(start(lab))['label'] == "version '2027-A', flavor None"
        # without one, the lab is not given the argument
        version(None)
        assert data_of(start(lab))['label'] == "version None, flavor None"

    def test_a_lab_that_takes_no_version(self, tree, version, capsys):
        version('7')
        assert not_started(capsys, 'shipped/flavors.py') == (
            1, "sre: this lab's Data.generate() does not accept a data_version argument\n")

    def test_a_student(self, tree, version, capsys):
        lab_with(tree.shipped, 'versions.py', *VERSIONS)
        assert the_command(capsys, lab='shipped/versions.py', user=True, data_version='7') == (
            1, "sre: data_version argument is only available to privileged users\n")

    @pytest.mark.parametrize('given, message', [
        ({'flavor_json': '{"clients": "2"}'}, '--flavor/--flavor-json and data_version are mutually exclusive'),
        ({'flavor': ['clients:2']}, '--flavor/--flavor-json and data_version are mutually exclusive'),
        ({'set_flavor_name': 'big'}, '--set-flavor and data_version are mutually exclusive'),
    ])
    def test_with_a_flavor(self, tree, version, capsys, given, message):
        lab = lab_with(tree.shipped, 'versions.py', *VERSIONS)
        version('7')
        for name, value in given.items():
            setattr(SRE.args, name, value)
        assert not_started(capsys, lab) == (1, f"sre: {message}\n")
