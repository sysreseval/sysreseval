"""
`sre preload-images`: the images named by the lab files (the files are parsed, never imported),
one `docker pull` each, and with ``--progress`` the same steps as JSON lines on stderr for the
web agent.  No Docker here: the pull is replaced by a recorder.
"""
import ast
import json
import re
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params
from SRE.command import preload_images
from SRE.engine import EngineError
from SRE.params import SRE

_REPO = Path(__file__).resolve().parents[1]
_LAB_TREE = _REPO / 'lab' / 'sre'

LAB = '''
from SRE.lib_sre import *
from SRE.params import sre_docker_image

class NetScheme(NetScheme0):
    _machine_specs = {
        "m1": {"image": "debian:12"},
        'r1': {'image': sre_docker_image("netdev13")},
        "srv": {"image": params.sre_docker_image()},
    }
    extra = Machine("m2", image='alpine:3.20')
'''


@pytest.fixture
def lab_dir(tmp_path):
    (tmp_path / 'sub').mkdir()
    (tmp_path / 'lab.py').write_text(LAB)
    (tmp_path / 'sub' / 'other.py').write_text('specs = {"m": {"image": "debian:12"}}\n')
    (tmp_path / 'notes.txt').write_text('"image": "never/read:1"\n')
    return tmp_path


@pytest.fixture
def pulls(monkeypatch):
    """The images asked to ``_pull_image``, in order; those of ``pulls.failing`` fail."""
    asked = []

    def pull(image, engine_name=None):
        asked.append(image if engine_name is None else (engine_name, image))
        return image not in pull.failing
    pull.failing = set()
    pull.asked = asked
    monkeypatch.setattr(preload_images, '_pull_image', pull)
    return pull


def run(paths, *, progress=False, random_delay=0, user=False, engine=None, from_other_stores=False, uid_ranges=0,
        min_free_space=0):
    SRE.args = SimpleNamespace(paths=[str(p) for p in paths], progress=progress, random_delay=random_delay,
                               user=user, debug=False, engine=engine, from_other_stores=from_other_stores,
                               uid_ranges=uid_ranges, min_free_space=min_free_space)
    preload_images.action_preload_images()


def events(err: str) -> list:
    return [json.loads(line) for line in err.splitlines() if line.startswith('{')]


EXPECTED = sorted({'debian:12', 'alpine:3.20', params.sre_docker_image('netdev13'), params.default_docker_image})


class TestImages:
    def test_forms_found_in_a_lab_file(self, lab_dir):
        found = preload_images._extract_images_from_file(lab_dir / 'lab.py')
        assert found == {'debian:12', 'alpine:3.20', params.sre_docker_image('netdev13'), params.sre_docker_image()}

    def test_directory_scanned_recursively(self, lab_dir, pulls, capsys):
        run([lab_dir])
        assert pulls.asked == EXPECTED      # each image once, the default image always
        out = capsys.readouterr().out
        assert f"Found {len(EXPECTED)} image(s) across 2 file(s):" in out
        assert f"All {len(EXPECTED)} image(s) preloaded successfully." in out

    def test_one_file(self, lab_dir, pulls):
        run([lab_dir / 'sub' / 'other.py'])
        assert pulls.asked == sorted({'debian:12', params.default_docker_image})

    @pytest.mark.parametrize('name', ['missing', 'notes.txt'])
    def test_bad_path(self, lab_dir, pulls, capsys, name):
        with pytest.raises(SystemExit) as e:
            run([lab_dir / name])
        assert e.value.code == 1 and pulls.asked == []


def found_in(tmp_path, source: str) -> set:
    path = tmp_path / 'lab.py'
    path.write_text(source)
    return preload_images._extract_images_from_file(path)


class TestFormsOfALabFile:
    """An image is found wherever the lab file writes it, not only right after an ``image`` key."""

    def test_helper_call_kept_in_a_constant(self, tmp_path):
        # the form of lab/sre/_DRAFT_misc/scan-hardening.py, whose image was never pulled
        assert found_in(tmp_path, '''
SCAN_IMAGE = sre_docker_image("scan13")
INIT_MACHINE = {"image": SCAN_IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
BASE_MACHINE = {"image": sre_docker_image("base13")}
''') == {params.sre_docker_image('scan13'), params.sre_docker_image('base13')}

    def test_helper_call_assigned_to_the_key_of_a_spec(self, tmp_path):
        assert found_in(tmp_path, '''
class NetScheme(NetScheme0):
    def __init__(self, data):
        for spec in self._machine_specs.values():
            spec['image'] = sre_docker_image("netdev13")
''') == {params.sre_docker_image('netdev13')}

    @pytest.mark.parametrize('call, name', [
        ('sre_docker_image()', None),
        ('sre_docker_image("")', None),
        ("params.sre_docker_image('init12')", 'init12'),
        ('SRE.params.sre_docker_image("voip13")', 'voip13'),
        ('sre_docker_image(image_name="netdev13")', 'netdev13'),
    ])
    def test_helper_call_forms(self, tmp_path, call, name):
        expected = params.sre_docker_image(name) if name else params.default_docker_image
        assert found_in(tmp_path, f'IMAGE = {call}\n') == {expected}

    def test_helper_call_with_a_computed_name_is_left_out(self, tmp_path):
        assert found_in(tmp_path, '''
for name in ("proxy13", "voip13"):
    specs[name] = {"image": sre_docker_image(name)}
other = sre_docker_image(*names)
''') == set()

    def test_default_image_of_the_lab(self, tmp_path):
        assert found_in(tmp_path, 'default_image = sre_docker_image("base12")\n') == {params.sre_docker_image('base12')}
        assert found_in(tmp_path, 'default_image = "debian:11"\n') == {'debian:11'}
        assert found_in(tmp_path, 'default_image: str = "debian:10"\n') == {'debian:10'}

    def test_plain_string_through_names(self, tmp_path):
        assert found_in(tmp_path, '''
PLAIN = "debian:12"
SAME = PLAIN
LOOP = LOOP
UNUSED = "never/used-as-image:1"
class NetScheme(NetScheme0):
    _machine_specs = {"m1": {"image": SAME}, "m2": {"image": LOOP}, "m3": {"image": unknown}}
    extra = Machine("m4", image=PLAIN)
    more = dict(BASE, image="alpine:3.20")
    def __init__(self, data):
        self._machine_specs["m5"]["image"] = "busybox:1.36"
''') == {'debian:12', 'alpine:3.20', 'busybox:1.36'}

    def test_each_side_of_a_choice(self, tmp_path):
        assert found_in(tmp_path, '''
OLD = "debian:11"
specs = {"m1": {"image": OLD if legacy else "debian:12"}, "m2": {"image": chosen or "alpine:3.20"}}
''') == {'debian:11', 'debian:12', 'alpine:3.20'}

    def test_what_is_not_an_image(self, tmp_path):
        assert found_in(tmp_path, '''
# "image": "never/in-a-comment:1" and sre_docker_image("never-comment")
text = """ "image": "never/in-a-text:1" and sre_docker_image("never-text") """
specs = {"m1": {"image": f"{namespace}/computed:1"}, "m2": {"image": ""}, "m3": {"picture": "never/other-key:1"}}
logo = load(image="never/other-call.png")
''') == set()

    def test_file_that_does_not_parse(self, lab_dir, pulls, capsys):
        (lab_dir / 'broken.py').write_text('specs = {"m": {"image": "never/pulled:1"}\n')
        run([lab_dir])
        assert pulls.asked == EXPECTED      # the other files are read as usual, the exit status stays 0
        captured = capsys.readouterr()
        assert f"warning: cannot parse '{lab_dir / 'broken.py'}':" in captured.err
        assert "Found %d image(s) across 3 file(s):" % len(EXPECTED) in captured.out

    def test_syntax_warning_of_a_lab_is_not_printed(self, tmp_path):
        source = 'pattern = "\\d+"\nspecs = {"m": {"image": "debian:12"}}\n'
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter('always')
            assert found_in(tmp_path, source) == {'debian:12'}
            assert seen == []
            ast.parse(source)       # what the parser says about this source when nothing silences it
            assert len(seen) == 1


def _helper_names(path: Path) -> set:
    """The names a lab file gives to ``sre_docker_image("...")`` outside its comments."""
    code = '\n'.join(line.split('#')[0] for line in path.read_text().splitlines())
    return set(re.findall(r'''sre_docker_image\(\s*["']([^"']+)["']\s*\)''', code))


class TestLabTree:
    """The labs of the repository: no image a lab file asks the helper for is missed."""

    def test_scan_hardening_lab(self):
        found = preload_images._extract_images_from_file(_LAB_TREE / '_DRAFT_misc' / 'scan-hardening.py')
        assert found == {params.sre_docker_image('scan13'), params.sre_docker_image('base13')}

    def test_every_helper_call_of_every_lab(self):
        files = sorted(_LAB_TREE.rglob('*.py'))
        assert files
        missed = {}
        for path in files:
            expected = {params.sre_docker_image(name) for name in _helper_names(path)}
            lost = expected - preload_images._extract_images_from_file(path)
            if lost:
                missed[str(path.relative_to(_REPO))] = sorted(lost)
        assert missed == {}


class TestProgress:
    def test_no_json_unless_asked(self, lab_dir, pulls, capsys):
        run([lab_dir])
        assert events(capsys.readouterr().err) == []

    def test_steps_in_order(self, lab_dir, pulls, capsys):
        run([lab_dir], progress=True)
        captured = capsys.readouterr()
        total = len(EXPECTED)
        assert events(captured.err) == [{'phase': 'preload', 'status': 'start', 'total': total}] + [
            {'phase': 'preload', 'status': 'pull', 'image': image, 'current': i, 'total': total}
            for i, image in enumerate(EXPECTED, 1)]
        # what is printed on stdout is the same with or without the option
        assert f"All {total} image(s) preloaded successfully." in captured.out

    def test_a_failed_pull_does_not_stop_the_others(self, lab_dir, pulls, capsys):
        pulls.failing = {'debian:12'}
        with pytest.raises(SystemExit) as e:
            run([lab_dir], progress=True)
        assert e.value.code == 1 and pulls.asked == EXPECTED
        captured = capsys.readouterr()
        seen = events(captured.err)
        failed = seen.index({'phase': 'preload', 'status': 'error', 'image': 'debian:12'})
        assert seen[failed - 1]['status'] == 'pull' and seen[failed - 1]['image'] == 'debian:12'
        assert [e for e in seen if e['status'] == 'error'] == [seen[failed]]
        assert [e['image'] for e in seen if e['status'] == 'pull'] == EXPECTED
        assert "1 image(s) failed to pull" in captured.err

    def test_no_python_file(self, tmp_path, pulls, capsys):
        run([tmp_path], progress=True)
        assert pulls.asked == [] and events(capsys.readouterr().err) == []


class TestAccess:
    def test_refused_in_user_mode(self, lab_dir, pulls):
        with pytest.raises(SystemExit) as e:
            run([lab_dir], user=True)
        assert e.value.code == 1 and pulls.asked == []


class TestEveryEngineOfTheHost:
    """Each engine has an image store of its own: a host that allows several gets the images in
    each of them."""

    @pytest.fixture
    def two_engines(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))

    def test_each_image_for_each_engine(self, lab_dir, pulls, capsys, two_engines):
        run([lab_dir], progress=True)
        assert pulls.asked == [('podman', image) for image in EXPECTED] + [('kathara', image) for image in EXPECTED]
        captured = capsys.readouterr()
        assert f"Found {len(EXPECTED)} image(s) across 2 file(s):" in captured.out
        steps = events(captured.err)
        assert steps[0] == {'phase': 'preload', 'status': 'start', 'total': 2 * len(EXPECTED)}
        assert [step['current'] for step in steps if step['status'] == 'pull'] == list(range(1, 2 * len(EXPECTED) + 1))

    def test_one_engine_asked_for(self, lab_dir, pulls, two_engines):
        run([lab_dir], engine=['kathara'])
        assert pulls.asked == [('kathara', image) for image in EXPECTED]

    def test_several_engines_asked_for(self, lab_dir, pulls, two_engines):
        """In the order given (the first one pulls what the second could copy), each once."""
        run([lab_dir], engine=['kathara', 'podman', 'kathara'])
        assert pulls.asked == [('kathara', image) for image in EXPECTED] + [('podman', image) for image in EXPECTED]

    def test_one_of_the_engines_asked_for_is_not_allowed(self, lab_dir, pulls, capsys):
        with pytest.raises(SystemExit) as exit_info:
            run([lab_dir], engine=['kathara', 'podman'])
        assert exit_info.value.code == 1 and pulls.asked == []
        assert "this host does not allow the engine podman (it allows: kathara)" in capsys.readouterr().err

    def test_an_engine_the_host_does_not_allow(self, lab_dir, pulls, capsys):
        with pytest.raises(SystemExit) as exit_info:
            run([lab_dir], engine=['podman'])
        assert exit_info.value.code == 1 and pulls.asked == []
        assert "this host does not allow the engine podman (it allows: kathara)" in capsys.readouterr().err

    def test_a_host_with_one_engine_names_none(self, lab_dir, pulls, capsys):
        """The output of before: the engine is the default one, named nowhere."""
        run([lab_dir])
        assert pulls.asked == EXPECTED

    def test_the_engine_is_said_when_it_is_named(self, monkeypatch, capsys):
        asked = []
        monkeypatch.setattr(preload_images, 'get_engine',
                            lambda name=None: SimpleNamespace(pull_image=lambda image: (asked.append(name), (True, ''))[1]))
        assert preload_images._pull_image('debian:12', 'podman') and preload_images._pull_image('debian:12')
        assert asked == ['podman', None]
        assert capsys.readouterr().out == "  pulling debian:12 (podman) …\n  pulling debian:12 …\n"


class TestUidRanges:
    """`--uid-ranges N`: once the images are there, each is made ready for the first N uid
    ranges by the engines whose projects have a range each (Podman): the first project of a
    range then does not wait for the copy of the image Podman makes for it."""

    @pytest.fixture
    def engines(self, monkeypatch):
        """The engines of the host by name; what the Podman one was asked to prepare is in
        ``engines.prepared``, and the images of ``engines.failing`` cannot be prepared."""
        prepared, failing, asked = [], set(), []

        def prepare(image, count):
            prepared.append((image, count))
            return (False, 'uid range 1: Error: no space left on device') if image in failing else (True, '')

        def engine(name=None):
            asked.append(name)
            podman = (name or params.host_container_engine()) == params.container_engine_podman
            return SimpleNamespace(prepares_uid_ranges=podman, prepare_uid_ranges=prepare)

        monkeypatch.setattr(preload_images, 'get_engine', engine)
        engine.prepared, engine.failing, engine.asked = prepared, failing, asked
        return engine

    @pytest.fixture
    def podman(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)

    def test_nothing_without_the_option(self, lab_dir, pulls, engines, podman, capsys):
        run([lab_dir], progress=True)
        captured = capsys.readouterr()
        assert engines.prepared == [] and engines.asked == [] and 'preparing' not in captured.out
        assert {e['status'] for e in events(captured.err)} == {'start', 'pull'}

    @pytest.mark.parametrize('value', [0, True, '3', None, 2.0])
    def test_only_a_positive_integer_asks_for_it(self, lab_dir, pulls, engines, podman, value):
        run([lab_dir], uid_ranges=value)
        assert engines.prepared == []

    def test_each_image_once_the_images_are_there(self, lab_dir, pulls, engines, podman, capsys):
        run([lab_dir], progress=True, uid_ranges=3)
        assert engines.prepared == [(image, 3) for image in EXPECTED]
        captured = capsys.readouterr()
        total = 2 * len(EXPECTED)
        steps = events(captured.err)
        assert steps[0] == {'phase': 'preload', 'status': 'start', 'total': total}
        assert steps[1:] == [{'phase': 'preload', 'status': 'pull', 'image': image, 'current': i, 'total': total}
                             for i, image in enumerate(EXPECTED, 1)] + [
            {'phase': 'preload', 'status': 'prepare', 'image': image, 'current': i, 'total': total}
            for i, image in enumerate(EXPECTED, len(EXPECTED) + 1)]
        lines = captured.out.splitlines()
        assert lines[-len(EXPECTED) - 1:-1] == [f"  preparing {image} for 3 uid range(s) …" for image in EXPECTED]
        assert lines[-1] == f"All {len(EXPECTED)} image(s) preloaded successfully."

    def test_an_image_that_was_not_pulled_is_not_prepared(self, lab_dir, pulls, engines, podman, capsys):
        pulls.failing = {'debian:12'}
        with pytest.raises(SystemExit) as e:
            run([lab_dir], progress=True, uid_ranges=2)
        assert e.value.code == 1
        assert engines.prepared == [(image, 2) for image in EXPECTED if image != 'debian:12']
        # its step is still counted: the total told at the start holds
        assert [s['image'] for s in events(capsys.readouterr().err) if s['status'] == 'prepare'] == EXPECTED

    def test_a_range_that_cannot_be_prepared_is_no_error_of_the_preload(self, lab_dir, pulls, engines, podman, capsys):
        engines.failing.add('alpine:3.20')
        run([lab_dir], uid_ranges=2)
        captured = capsys.readouterr()
        assert engines.prepared == [(image, 2) for image in EXPECTED]
        assert ("  warning: alpine:3.20: its uid ranges are not prepared:\n"
                "uid range 1: Error: no space left on device\n") in captured.err
        assert f"All {len(EXPECTED)} image(s) preloaded successfully." in captured.out

    def test_only_the_engines_whose_projects_have_a_range_each(self, lab_dir, pulls, engines, monkeypatch, capsys):
        monkeypatch.setattr(params, 'container_engine', params.container_engine_kathara)
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        run([lab_dir], progress=True, uid_ranges=4)
        assert engines.prepared == [(image, 4) for image in EXPECTED]
        captured = capsys.readouterr()
        assert f"  preparing {EXPECTED[0]} for 4 uid range(s) (podman) …" in captured.out
        assert '(kathara) …' not in ''.join(line for line in captured.out.splitlines() if 'preparing' in line)
        steps = events(captured.err)
        assert steps[0]['total'] == 3 * len(EXPECTED) and len([s for s in steps if s['status'] == 'prepare']) == len(EXPECTED)

    def test_a_host_whose_engine_has_no_range(self, lab_dir, pulls, engines, capsys):
        run([lab_dir], progress=True, uid_ranges=4)     # Kathara alone: nothing to prepare
        captured = capsys.readouterr()
        assert engines.prepared == [] and 'preparing' not in captured.out
        assert events(captured.err)[0]['total'] == len(EXPECTED)


class FakeHost:
    """The image stores of a host, one per engine SRE knows, behind the three things the
    command asks of the engine package: an engine by name (`has_image`, `pull_image`), the
    other stores that have an image, a copy from one store to another.  Everything asked is
    kept in ``done``, in order."""

    def __init__(self, monkeypatch, **stores):
        self.stores = {name: set(images) for name, images in stores.items()}
        self.done = []
        self.failing_pulls, self.failing_copies, self.not_installed, self.copies_nothing = set(), set(), set(), False
        self.silent = set()         # the stores that cannot be asked
        self.directories = {name: f'/stores/{name}' for name in self.stores}
        self.free = {}              # directory -> the bytes free there
        monkeypatch.setattr(preload_images, '_free_space', lambda directory: self.free.get(directory))
        monkeypatch.setattr(preload_images, 'get_engine', self.engine)
        monkeypatch.setattr(preload_images, 'source_engine', self.engine)
        monkeypatch.setattr(preload_images, 'image_sources', self.sources)
        monkeypatch.setattr(preload_images, 'copy_image', self.copy)

    def engine(self, name=None):
        name = name or params.host_container_engine()
        host = self

        class Engine:
            def has_image(self, image):
                host.done.append(('has', name, image))
                if name in host.silent:
                    raise EngineError('the machine of this store does not answer')
                return image in host.stores[name]

            def store_directory(self):
                host.done.append(('where', name))
                return host.directories.get(name)

            def pull_image(self, image):
                host.done.append(('pull', name, image))
                if (name, image) in host.failing_pulls:
                    return False, 'manifest unknown'
                host.stores[name].add(image)
                host.take(name)
                return True, 'pulled'
        Engine.name = name
        return Engine()

    def sources(self, image, but=None, unreachable=None):
        target = but or params.host_container_engine()
        found = []
        for name in self.stores:
            if name == target or name in unreachable:
                continue
            if name in self.not_installed:
                self.done.append(('not installed', name))
                unreachable[name] = 'not installed'
            elif image in self.stores[name]:
                found.append(name)
        return found

    def copy(self, image, source, target):
        self.done.append(('copy', source.name, target.name, image))
        if (source.name, image) in self.failing_copies:
            return False, 'Error: reading the archive'
        if not self.copies_nothing:
            self.stores[target.name].add(image)
            self.take(target.name)
        return True, 'Loaded image'

    def take(self, name):
        """An image takes a gibibyte of the disk its store is on."""
        directory = self.directories.get(name)
        if directory in self.free:
            self.free[directory] -= 1 << 30

    def of(self, *kinds):
        return [step for step in self.done if step[0] in kinds]


class TestFromOtherStores:
    """`--from-other-stores`: an image the store of an engine lacks is copied from the store of
    another engine of the host when one has it, and pulled otherwise."""

    ONE, OTHER = 'debian:12', 'alpine:3.20'

    @pytest.fixture
    def lab(self, tmp_path):
        """A lab file naming two images (and the default one, which every lab file gets)."""
        (tmp_path / 'lab.py').write_text('specs = {"a": {"image": "debian:12"}, "b": {"image": "alpine:3.20"}}\n')
        return tmp_path

    @pytest.fixture
    def both_allowed(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara'))

    @property
    def images(self):
        return sorted({self.ONE, self.OTHER, params.default_docker_image})

    def test_without_the_option_no_store_is_asked_anything(self, lab, both_allowed, monkeypatch):
        """The command of before: one pull per engine and image, whatever the stores hold."""
        host = FakeHost(monkeypatch, podman=[], kathara=self.images)
        run([lab])
        assert host.done == [('pull', 'podman', image) for image in self.images] + [
            ('pull', 'kathara', image) for image in self.images]

    def test_an_image_another_store_has_is_copied_and_not_pulled(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=[], kathara=[self.ONE])
        run([lab], engine=['podman'], from_other_stores=True)
        assert host.of('copy', 'pull') == [
            ('pull', 'podman', self.OTHER),                     # nobody has it: the registry
            ('copy', 'kathara', 'podman', self.ONE),            # no pull after the copy
            ('pull', 'podman', params.default_docker_image)]
        assert host.stores['podman'] == set(self.images)
        out = capsys.readouterr().out
        assert f"  copying {self.ONE} from kathara to podman …\n" in out
        assert f"  pulling {self.OTHER} (podman) …\n" in out and f"pulling {self.ONE}" not in out
        assert "All 3 image(s) preloaded successfully." in out

    def test_an_image_the_store_already_has_is_left_as_it_is(self, lab, both_allowed, monkeypatch, capsys):
        """The registry is not asked: a pull would download again the layers of an image that
        came by a copy.  Nothing is copied either, whatever the other store holds."""
        host = FakeHost(monkeypatch, podman=self.images, kathara=self.images)
        run([lab], from_other_stores=True, progress=True)
        assert host.of('copy', 'pull') == []
        captured = capsys.readouterr()
        assert f"  {self.ONE} (podman): already there\n" in captured.out
        assert f"  {self.ONE} (kathara): already there\n" in captured.out
        assert "All 3 image(s) preloaded successfully." in captured.out
        # each of them is a step for the agent all the same
        assert [step['current'] for step in events(captured.err) if step['status'] == 'pull'] == [1, 2, 3, 4, 5, 6]

    def test_an_image_nobody_has_is_pulled_once_and_copied(self, lab, both_allowed, monkeypatch):
        """The first engine downloads it, the second takes it from the first."""
        host = FakeHost(monkeypatch, podman=[], kathara=[])
        run([lab], from_other_stores=True)
        assert host.of('copy', 'pull') == [('pull', 'podman', image) for image in self.images] + [
            ('copy', 'podman', 'kathara', image) for image in self.images]
        assert host.stores['kathara'] == host.stores['podman'] == set(self.images)

    def test_a_copy_that_fails_is_followed_by_the_pull(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=[], kathara=self.images)
        host.failing_copies.add(('kathara', self.ONE))
        run([lab], engine=['podman'], from_other_stores=True, progress=True)
        assert host.of('copy', 'pull')[1:3] == [('copy', 'kathara', 'podman', self.ONE), ('pull', 'podman', self.ONE)]
        captured = capsys.readouterr()
        assert f"  ERROR copying {self.ONE} from kathara to podman:\nError: reading the archive\n" in captured.err
        # the image is there in the end: no error step for the agent
        assert [step['status'] for step in events(captured.err)] == ['start', 'pull', 'pull', 'pull']

    def test_a_copy_that_leaves_nothing_in_the_store_is_a_failed_copy(self, lab, both_allowed, monkeypatch, capsys):
        """An archive loaded under another name: the store is asked again, then the registry."""
        host = FakeHost(monkeypatch, podman=[], kathara=[self.ONE])
        host.copies_nothing = True
        run([lab], engine=['podman'], from_other_stores=True)
        assert ('pull', 'podman', self.ONE) in host.done
        assert "the store of podman does not hold the image after the copy" in capsys.readouterr().err

    def test_neither_copied_nor_pulled_is_an_error(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=[], kathara=[self.ONE])
        host.failing_copies.add(('kathara', self.ONE))
        host.failing_pulls.add(('podman', self.ONE))
        with pytest.raises(SystemExit) as exit_info:
            run([lab], engine=['podman'], from_other_stores=True, progress=True)
        assert exit_info.value.code == 1
        steps = events(capsys.readouterr().err)
        assert [step for step in steps if step['status'] == 'error'] == [
            {'phase': 'preload', 'status': 'error', 'image': self.ONE}]

    def test_a_store_the_host_does_not_allow_is_used(self, lab, monkeypatch, capsys):
        """A host with one engine (named nowhere in the output of before): the store of the
        engine it had gives its images."""
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        host = FakeHost(monkeypatch, podman=[self.OTHER], kathara=self.images)
        run([lab], from_other_stores=True)
        assert host.of('copy', 'pull') == [('copy', 'kathara', 'podman', image)
                                           for image in self.images if image != self.OTHER]
        out = capsys.readouterr().out
        assert f"  copying {self.ONE} from kathara to podman …\n" in out
        assert f"  {self.OTHER}: already there\n" in out        # the engine of such a host is named nowhere

    def test_an_engine_that_is_not_installed_is_asked_once(self, lab, both_allowed, monkeypatch):
        host = FakeHost(monkeypatch, podman=[], kathara=self.images)
        host.not_installed.add('kathara')
        run([lab], engine=['podman'], from_other_stores=True)
        assert host.of('not installed') == [('not installed', 'kathara')]
        assert host.of('copy', 'pull') == [('pull', 'podman', image) for image in self.images]

    def test_the_steps_told_to_the_agent_keep_their_form(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=[], kathara=self.images)
        run([lab], engine=['podman'], from_other_stores=True, progress=True)
        assert host.of('pull') == []
        assert events(capsys.readouterr().err) == [{'phase': 'preload', 'status': 'start', 'total': 3}] + [
            {'phase': 'preload', 'status': 'pull', 'image': image, 'current': n, 'total': 3}
            for n, image in enumerate(self.images, 1)]

    def test_only_the_value_true_turns_it_on(self, lab, both_allowed, monkeypatch):
        """An argument object that answers anything (a mock) does not ask for copies."""
        host = FakeHost(monkeypatch, podman=[], kathara=self.images)
        run([lab], engine=['podman'], from_other_stores=object())
        assert host.of('copy', 'has') == []

    def test_a_store_that_cannot_be_asked_has_its_pull_say_why(self, lab, both_allowed, monkeypatch, capsys):
        """The virtual machine of an engine that does not answer: the preload goes on, and each
        image is an error of the store, not of the command."""
        host = FakeHost(monkeypatch, podman=[], kathara=self.images)
        host.silent.add('podman')
        host.failing_pulls = {('podman', image) for image in self.images}
        host.copies_nothing = True
        with pytest.raises(SystemExit):
            run([lab], from_other_stores=True)
        assert host.of('pull') == [('pull', 'podman', image) for image in self.images]
        assert "3 image(s) failed to pull" in capsys.readouterr().err


class TestMinFreeSpace:
    """`--min-free-space`: a preload stops loading images before the disk is full."""

    GIB = 1 << 30
    ONE, OTHER = 'debian:12', 'alpine:3.20'
    lab, both_allowed, images = TestFromOtherStores.lab, TestFromOtherStores.both_allowed, TestFromOtherStores.images

    def test_nothing_is_looked_at_without_the_option(self, lab, both_allowed, monkeypatch):
        host = FakeHost(monkeypatch, podman=[], kathara=[])
        run([lab])
        assert host.of('where', 'has') == [] and len(host.of('pull')) == 6

    @pytest.mark.parametrize('value', [0, True, object(), -1, '10G'])
    def test_only_a_positive_integer_asks_for_it(self, lab, both_allowed, monkeypatch, value):
        host = FakeHost(monkeypatch, podman=[], kathara=[])
        run([lab], min_free_space=value)
        assert host.of('where', 'has') == [] and len(host.of('pull')) == 6

    def test_an_image_missing_is_not_downloaded(self, lab, both_allowed, monkeypatch, capsys):
        """Looked at before each image: the one before it took its part.  The other engine, on
        another disk, gets its images."""
        host = FakeHost(monkeypatch, podman=[], kathara=[])
        host.free = {'/stores/podman': 11 * self.GIB, '/stores/kathara': 500 * self.GIB}
        with pytest.raises(SystemExit) as exit_info:
            run([lab], min_free_space=10 * self.GIB, progress=True)
        assert exit_info.value.code == 1
        first, second, third = self.images
        assert host.of('pull') == [('pull', 'podman', first), ('pull', 'podman', second)] + [
            ('pull', 'kathara', image) for image in self.images]
        err = capsys.readouterr().err
        assert f"  ERROR {third} (podman): not downloaded: 9 GiB free on /stores/podman, 10 GiB asked\n" in err
        assert "1 image(s) not downloaded for lack of free space" in err and "failed to pull" not in err
        assert [step for step in events(err) if step['status'] == 'error'] == [
            {'phase': 'preload', 'status': 'error', 'image': third, 'reason': 'space'}]
        # every image is a step of the preload all the same
        assert [step['current'] for step in events(err) if step['status'] == 'pull'] == [1, 2, 3, 4, 5, 6]
        assert host.of('where') == [('where', 'podman'), ('where', 'kathara')]      # asked once per engine

    def test_an_image_the_store_has_is_no_error(self, lab, both_allowed, monkeypatch, capsys):
        """Left as it is: the registry is not asked for a newer one."""
        host = FakeHost(monkeypatch, podman=self.images, kathara=[])
        host.free = {'/stores/podman': self.GIB}
        run([lab], engine=['podman'], min_free_space=10 * self.GIB)
        assert host.of('pull') == []
        captured = capsys.readouterr()
        assert (f"  {self.ONE} (podman): already there (the registry is not asked: 1 GiB free on /stores/podman, "
                f"10 GiB asked)\n") in captured.out
        assert captured.err == ''

    def test_nor_copied_from_another_store(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=[self.ONE], kathara=self.images)
        host.free = {'/stores/podman': self.GIB}
        with pytest.raises(SystemExit):
            run([lab], engine=['podman'], from_other_stores=True, min_free_space=10 * self.GIB)
        assert host.of('copy', 'pull') == [] and host.of('has') == [('has', 'podman', image) for image in self.images]
        assert "2 image(s) not downloaded for lack of free space" in capsys.readouterr().err

    def test_both_kinds_of_errors_are_counted(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=[], kathara=[])
        host.free = {'/stores/podman': 10 * self.GIB}
        host.failing_pulls.add(('podman', self.images[0]))      # (it takes nothing)
        with pytest.raises(SystemExit):
            run([lab], engine=['podman'], min_free_space=10 * self.GIB)
        assert "1 image(s) failed to pull, 1 image(s) not downloaded for lack of free space" in capsys.readouterr().err

    @pytest.mark.parametrize('known', [False, True])
    def test_a_store_whose_free_space_is_not_known(self, lab, both_allowed, monkeypatch, capsys, known):
        """The images are downloaded, as without the option, and it is said once."""
        host = FakeHost(monkeypatch, podman=[], kathara=[])
        host.directories = {'podman': '/stores/podman'} if known else {}
        run([lab], engine=['podman'], min_free_space=10 * self.GIB)
        assert len(host.of('pull')) == 3
        assert capsys.readouterr().err == "  warning: the free space of the image store (podman) is not known: not checked\n"

    def test_no_uid_range_is_prepared_either(self, lab, monkeypatch, capsys):
        """(A copy of the image per range, on a file system that does not share blocks.)"""
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        host = FakeHost(monkeypatch, podman=self.images, kathara=[])
        host.free = {'/stores/podman': self.GIB}
        prepared = []
        engine_of = host.engine

        def engine(name=None):
            engine = engine_of(name)
            engine.prepares_uid_ranges = True
            engine.prepare_uid_ranges = lambda image, count: prepared.append(image) or (True, '')
            return engine
        monkeypatch.setattr(preload_images, 'get_engine', engine)
        run([lab], uid_ranges=4, min_free_space=10 * self.GIB)
        assert prepared == []
        assert (f"  warning: {self.ONE}: its uid ranges are not prepared: 1 GiB free on /stores/podman, "
                f"10 GiB asked\n") in capsys.readouterr().err
        host.free['/stores/podman'] = 50 * self.GIB
        run([lab], uid_ranges=4, min_free_space=10 * self.GIB)
        assert prepared == self.images


class TestFreeSpace:
    def test_of_a_store_that_does_not_exist_yet(self, tmp_path):
        free = preload_images._free_space(str(tmp_path))
        assert free > 0
        assert abs(preload_images._free_space(str(tmp_path / 'not' / 'made' / 'yet')) - free) < 1 << 30

    def test_not_known(self, tmp_path, monkeypatch):
        def refused(path):
            raise PermissionError(13, 'Permission denied', path)
        monkeypatch.setattr(preload_images.os, 'statvfs', refused)
        assert preload_images._free_space(str(tmp_path)) is None
