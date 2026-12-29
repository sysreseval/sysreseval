"""
`sre preload-images`: the images named by the lab files (the files are parsed, never imported),
one `docker pull` each, and with ``--progress`` the same steps as JSON lines on stderr for the
web agent.  No Docker here: the pull is replaced by a recorder.
"""
import ast
import hashlib
import json
import re
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from SRE import params
from SRE.command import preload_images
from SRE.engine import EngineError
from SRE.engine.base import StoredImage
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
        min_free_space=0, **prune):
    """*prune*: `prune`, `prune_only`, `keep_labs`, `dry_run`; the arguments have none of them
    without them, as those of a caller written before the options."""
    SRE.args = SimpleNamespace(paths=[str(p) for p in paths], progress=progress, random_delay=random_delay,
                               user=user, debug=False, engine=engine, from_other_stores=from_other_stores,
                               uid_ranges=uid_ranges, min_free_space=min_free_space, **prune)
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


def image_id(name: str) -> str:
    """The id a fake store gives the image *name*."""
    return 'sha256:' + hashlib.sha256(name.encode()).hexdigest()


class FakeHost:
    """The image stores of a host, one per engine SRE knows, behind the three things the
    command asks of the engine package: an engine by name (`has_image`, `pull_image`, and for a
    prune `stored_images`, `remove_image`), the other stores that have an image, a copy from
    one store to another.  Everything asked is kept in ``done``, in order."""

    def __init__(self, monkeypatch, **stores):
        self.stores = {name: set(images) for name, images in stores.items()}
        self.done = []
        self.failing_pulls, self.failing_copies, self.not_installed, self.copies_nothing = set(), set(), set(), False
        self.silent = set()         # the stores that cannot be asked
        self.down = set()           # the stores that something would have to be started for
        self.in_use = set()         # (engine, image): the images a container was made from
        self.refusals = {}          # (engine, name or id) -> why the engine keeps it
        self.unlisted = {}          # engine -> why its store cannot be listed
        # engine -> its images that are not one image with one name: [StoredImage]
        self.more = {name: [] for name in self.stores}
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

            def stored_images(self):
                host.done.append(('list', name))
                if name in host.unlisted:
                    raise EngineError(host.unlisted[name])
                return ([StoredImage(image_id(image), [image], (name, image) in host.in_use)
                         for image in sorted(host.stores[name])]
                        + [StoredImage(image.id, list(image.names), image.in_use, image.digests)
                           for image in host.more[name]])

            def remove_image(self, reference):      # (no way to force it: the command never may)
                host.done.append(('remove', name, reference))
                if (name, reference) in host.refusals:
                    return False, host.refusals[(name, reference)]
                if reference in host.stores[name]:
                    host.stores[name].discard(reference)
                    host.give(name)
                    return True, 'Deleted'
                for image in host.more[name]:
                    if reference == image.id or image.names == [reference]:
                        host.more[name].remove(image)
                        host.give(name)
                        return True, 'Deleted'
                    if reference in image.names:
                        image.names.remove(reference)
                        return True, 'Untagged'
                return False, f'no such image: {reference}'

            def store_is_up(self):      # (asked by a dry run alone)
                host.done.append(('up', name))
                if name in host.silent:
                    raise EngineError('the machine of this store does not answer')
                return name not in host.down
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

    def give(self, name):
        """... and gives it back when it is removed."""
        directory = self.directories.get(name)
        if directory in self.free:
            self.free[directory] += 1 << 30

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


class TestPrune:
    """`--prune` and `--prune-only`: the images no lab file names leave the stores, but those
    a container was made from and those ``images_kept_by_prune`` keeps."""

    GIB = 1 << 30
    ONE, OTHER = 'debian:12', 'alpine:3.20'
    OLD, OLDER = 'sysreseval/base13:1.38', 'sysreseval/netdev13:1.38'
    lab, both_allowed, images = TestFromOtherStores.lab, TestFromOtherStores.both_allowed, TestFromOtherStores.images

    @pytest.fixture
    def host(self, monkeypatch):
        """A host with the Kathara engine alone (named nowhere in the output), whose store has
        the images of the lab and two old ones."""
        return FakeHost(monkeypatch, kathara=self.images + [self.OLD, self.OLDER], podman=[])

    # ---- only when asked ------------------------------------------------------------------

    def test_nothing_is_removed_without_the_options(self, lab, host):
        run([lab])
        assert host.of('list', 'remove') == [] and len(host.of('pull')) == 3

    @pytest.mark.parametrize('value', [1, 'yes', object(), None, False, ['x']])
    def test_only_the_value_true_turns_it_on(self, lab, host, value):
        run([lab], prune=value, prune_only=value, keep_labs=[str(lab)])
        assert host.of('list', 'remove') == [] and len(host.of('pull')) == 3

    def test_refused_in_user_mode(self, lab, host):
        with pytest.raises(SystemExit):
            run([lab], prune_only=True, user=True)
        assert host.done == []

    # ---- what goes, what stays -------------------------------------------------------------

    def test_prune_only_removes_and_downloads_nothing(self, lab, host, capsys):
        host.stores['kathara'].discard(self.OTHER)      # an image of the lab the store lacks stays missing
        run([lab], prune_only=True)
        assert host.of('pull', 'has', 'copy', 'where') == [('where', 'kathara')]
        assert host.of('remove') == [('remove', 'kathara', self.OLD), ('remove', 'kathara', self.OLDER)]
        assert host.stores['kathara'] == {self.ONE, params.default_docker_image}
        out = capsys.readouterr().out
        assert "Found 3 image(s) across 1 file(s):" in out
        assert ("Removing the images no lab uses …\n"
                f"  removed: {self.OLD}\n  removed: {self.OLDER}\n  2 image(s) removed\n") in out
        assert "preloaded successfully" not in out

    def test_prune_after_the_downloads(self, lab, host, capsys):
        host.stores['kathara'] -= {self.ONE}
        run([lab], prune=True)
        kinds = [step[0] for step in host.done if step[0] in ('pull', 'list', 'remove')]
        assert kinds == ['pull'] * 3 + ['list'] + ['remove'] * 2
        assert host.stores['kathara'] == set(self.images)
        out = capsys.readouterr().out
        assert out.index("pulling") < out.index("Removing the images no lab uses") < out.index("All 3 image(s) preloaded")

    def test_the_default_image_is_always_kept(self, tmp_path, host):
        (tmp_path / 'lab.py').write_text('x = 1\n')
        run([tmp_path], prune_only=True)
        assert host.stores['kathara'] == {params.default_docker_image}

    def test_the_names_are_compared_in_one_form(self, lab, monkeypatch):
        """Podman spells with its registry what a lab names as for Docker."""
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        default = 'docker.io/' + params.default_docker_image
        host = FakeHost(monkeypatch, kathara=[], podman=[
            'docker.io/library/debian:12', 'docker.io/library/alpine:3.20', default,
            'docker.io/library/debian:11', 'docker.io/sysreseval/base13:1.38', 'quay.io/library/debian:12'])
        run([lab], prune_only=True)
        assert host.stores['podman'] == {'docker.io/library/debian:12', 'docker.io/library/alpine:3.20', default}

    def test_an_image_a_container_was_made_from_stays(self, lab, host, capsys):
        host.in_use = {('kathara', self.OLD)}
        run([lab], prune_only=True, progress=True)
        assert host.of('remove') == [('remove', 'kathara', self.OLDER)]
        captured = capsys.readouterr()
        assert f"  kept (in use): {self.OLD}\n" in captured.out
        assert "  1 image(s) removed, 1 in use\n" in captured.out
        assert events(captured.err)[-1] == {'phase': 'preload', 'status': 'pruned', 'removed': 1, 'in_use': 1,
                                            'kept': 0, 'not_removed': 0, 'freed': 0}

    def test_the_images_the_site_keeps(self, lab, host, monkeypatch, capsys):
        monkeypatch.setattr(params, 'images_kept_by_prune', ['prom/*', 'sysreseval/base13'])
        host.stores['kathara'].add('prom/node-exporter:latest')
        run([lab], prune_only=True, progress=True)
        assert host.of('remove') == [('remove', 'kathara', self.OLDER)]
        captured = capsys.readouterr()
        assert "  kept (images_kept_by_prune, prom/*): prom/node-exporter:latest\n" in captured.out
        assert f"  kept (images_kept_by_prune, sysreseval/base13): {self.OLD}\n" in captured.out
        assert "  1 image(s) removed, 2 kept by images_kept_by_prune\n" in captured.out
        assert events(captured.err)[-1]['kept'] == 2

    @pytest.mark.parametrize('value', ['prom/*', None, ('prom/*', 3), ('',), {'prom/*'}])
    def test_a_keep_list_that_is_not_one_ends_the_command_first(self, lab, host, monkeypatch, capsys, value):
        monkeypatch.setattr(params, 'images_kept_by_prune', value)
        host.stores['kathara'] -= {self.ONE}
        for option in ('prune', 'prune_only'):
            with pytest.raises(SystemExit) as exit_info:
                run([lab], **{option: True})
            assert exit_info.value.code == 1 and host.done == []
            assert "images_kept_by_prune of params.py must be a list" in capsys.readouterr().err
        run([lab])      # a preload without a prune never reads it
        assert len(host.of('pull')) == 3

    def test_an_image_with_several_names(self, lab, host):
        """One of its names kept: left whole.  None: each name is removed, the image with the last."""
        kept = StoredImage('sha256:11', [self.ONE, 'debian:old'], False)
        gone = StoredImage('sha256:22', ['debian:10', 'debian:buster'], False)
        host.stores['kathara'] = set()
        host.more['kathara'] = [kept, gone]
        run([lab], prune_only=True)
        assert host.of('remove') == [('remove', 'kathara', 'debian:10'), ('remove', 'kathara', 'debian:buster')]
        assert host.more['kathara'] == [kept] and kept.names == [self.ONE, 'debian:old']

    def test_an_image_without_a_name_goes_by_its_id(self, lab, host, capsys):
        host.stores['kathara'] = set()
        host.more['kathara'] = [StoredImage('sha256:' + '0123456789abcdef' * 4, [], False),
                                StoredImage('sha256:22', [], True),
                                StoredImage('sha256:33', [], False, ('debian@sha256:' + 'ab' * 32,))]
        run([lab], prune_only=True)
        assert host.of('remove') == [('remove', 'kathara', 'sha256:' + '0123456789abcdef' * 4),
                                     ('remove', 'kathara', 'sha256:33')]
        out = capsys.readouterr().out
        assert "  removed: image 0123456789ab (no name)\n" in out and "  kept (in use): image 22 (no name)\n" in out
        assert f"  removed: debian@sha256:{'ab' * 32}\n" in out

    def test_an_image_the_engine_keeps_is_no_error(self, lab, host, capsys):
        """A container made since the store was listed, an image another one is built on."""
        host.refusals = {('kathara', self.OLD): 'conflict: container 0123 is using its referenced image'}
        run([lab], prune_only=True, progress=True)
        assert host.of('remove') == [('remove', 'kathara', self.OLD), ('remove', 'kathara', self.OLDER)]
        assert self.OLD in host.stores['kathara'] and self.OLDER not in host.stores['kathara']
        captured = capsys.readouterr()
        assert f"  not removed: {self.OLD}: conflict: container 0123 is using its referenced image\n" in captured.out
        assert "  1 image(s) removed, 1 not removed\n" in captured.out
        assert events(captured.err)[-1]['not_removed'] == 1 and "ERROR" not in captured.err

    def test_a_refusal_stops_the_removal_of_that_image(self, lab, host, capsys):
        image = StoredImage('sha256:22', ['debian:10', 'debian:buster'], False)
        host.stores['kathara'], host.more['kathara'] = set(), [image]
        host.refusals = {('kathara', 'debian:10'): ''}
        run([lab], prune_only=True)
        assert host.of('remove') == [('remove', 'kathara', 'debian:10')] and image.names == ['debian:10', 'debian:buster']
        assert "  not removed: debian:10: the engine did not say why\n" in capsys.readouterr().out

    # ---- nothing removed when the images of the labs are not all known ----------------------

    @pytest.mark.parametrize('broken', ['specs = {"m": {"image": "x:1"}\n', None])
    def test_a_lab_file_that_cannot_be_read(self, lab, host, capsys, broken):
        """It may name images: with `--prune` the downloads are made and nothing is removed."""
        if broken is None:
            (lab / 'unreadable.py').mkdir()     # read as a file, it is an error of the system
        else:
            (lab / 'broken.py').write_text(broken)
        host.stores['kathara'] -= {self.ONE}
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune_only=True, progress=True)
        assert exit_info.value.code == 1 and host.of('list', 'remove', 'pull') == []
        err = capsys.readouterr().err
        name = lab / ('unreadable.py' if broken is None else 'broken.py')
        assert f"ERROR no image is removed: 1 lab file(s) could not be read and may name images ({name})\n" in err
        assert "no image removed, a lab file could not be read" in err
        assert [step['status'] for step in events(err)] == ['prune_error']
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune=True)
        assert exit_info.value.code == 1 and host.of('list', 'remove') == [] and len(host.of('pull')) == 3
        assert {self.OLD, self.OLDER} <= host.stores['kathara']

    def test_a_lab_file_of_keep_labs_that_cannot_be_read(self, lab, host, tmp_path_factory):
        other = tmp_path_factory.mktemp('other')
        (other / 'broken.py').write_text('def f(:\n')
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune_only=True, keep_labs=[str(other)])
        assert exit_info.value.code == 1 and host.of('list', 'remove') == []

    def test_several_files_that_cannot_be_read(self, lab, host, capsys):
        for number in range(5):
            (lab / f'broken{number}.py').write_text('def f(:\n')
        with pytest.raises(SystemExit):
            run([lab], prune_only=True)
        err = capsys.readouterr().err
        assert "5 lab file(s) could not be read and may name images (" in err and "broken2.py, …)" in err
        assert "broken3.py" not in err.split("ERROR no image is removed")[1]

    @pytest.mark.parametrize('option', ['prune', 'prune_only'])
    def test_a_path_that_does_not_exist(self, lab, host, option):
        with pytest.raises(SystemExit) as exit_info:
            run([lab, lab / 'missing'], **{option: True})
        assert exit_info.value.code == 1 and host.done == []
        with pytest.raises(SystemExit) as exit_info:
            run([lab], keep_labs=[str(lab / 'missing')], **{option: True})
        assert exit_info.value.code == 1 and host.of('list', 'remove') == []

    def test_no_python_file(self, tmp_path, host, capsys):
        with pytest.raises(SystemExit) as exit_info:
            run([tmp_path], prune_only=True, progress=True)
        assert exit_info.value.code == 1 and host.done == []
        assert "no .py file found: the images of the labs are not known, none is removed" in capsys.readouterr().err

    # ---- the labs whose images are kept without being downloaded ----------------------------

    def test_keep_labs(self, lab, host, tmp_path_factory, capsys):
        other = tmp_path_factory.mktemp('other')
        (other / 'old.py').write_text(f'specs = {{"a": {{"image": "{self.OLD}"}}, "b": {{"image": "{self.ONE}"}}}}\n')
        more = tmp_path_factory.mktemp('more')
        (more / 'x.py').write_text('specs = {"a": {"image": "never/there:1"}}\n')
        host.stores['kathara'] -= {self.ONE}
        run([lab], prune=True, keep_labs=[str(other / 'old.py'), str(more)])
        assert [step[2] for step in host.of('pull')] == self.images         # never those of the kept labs
        assert host.of('remove') == [('remove', 'kathara', self.OLDER)]
        out = capsys.readouterr().out
        assert f"Kept too, 2 image(s) of the lab files of --keep-labs:\n  never/there:1\n  {self.OLD}\n" in out
        assert "Found 3 image(s) across 1 file(s):" in out and "All 3 image(s) preloaded successfully." in out

    def test_keep_labs_naming_nothing_new_says_nothing(self, lab, host, capsys):
        run([lab], prune_only=True, keep_labs=[str(lab)])
        assert "Kept too" not in capsys.readouterr().out and len(host.of('remove')) == 2

    # ---- the engines ------------------------------------------------------------------------

    def test_the_store_of_each_engine_served(self, lab, both_allowed, monkeypatch, capsys):
        host = FakeHost(monkeypatch, podman=self.images + ['docker.io/' + self.OLD], kathara=self.images + [self.OLDER])
        run([lab], prune_only=True)
        assert host.of('list', 'remove') == [('list', 'podman'), ('remove', 'podman', 'docker.io/' + self.OLD),
                                             ('list', 'kathara'), ('remove', 'kathara', self.OLDER)]
        out = capsys.readouterr().out
        assert "Removing the images no lab uses (podman) …\n" in out and "  1 image(s) removed (kathara)\n" in out

    def test_the_engines_asked_for_alone(self, lab, both_allowed, monkeypatch):
        host = FakeHost(monkeypatch, podman=self.images + [self.OLD], kathara=self.images + [self.OLDER])
        run([lab], prune=True, engine=['kathara'])
        assert host.of('list', 'remove') == [('list', 'kathara'), ('remove', 'kathara', self.OLDER)]
        assert self.OLD in host.stores['podman']

    def test_a_store_that_cannot_be_listed(self, lab, both_allowed, monkeypatch, capsys):
        """Nothing of it is removed; the other store is pruned; an error of the command."""
        host = FakeHost(monkeypatch, podman=self.images + [self.OLD], kathara=self.images + [self.OLDER])
        host.unlisted = {'podman': 'podman image: the store is locked'}
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune_only=True, progress=True)
        assert exit_info.value.code == 1
        assert host.of('remove') == [('remove', 'kathara', self.OLDER)] and self.OLD in host.stores['podman']
        err = capsys.readouterr().err
        said = "the images of the store (podman) cannot be listed, none is removed: podman image: the store is locked"
        assert f"  ERROR {said}\n" in err and "the images of 1 store(s) could not be listed" in err
        assert [step for step in events(err) if step['status'] == 'prune_error'] == [
            {'phase': 'preload', 'status': 'prune_error', 'text': said}]

    def test_an_engine_that_is_not_installed(self, lab, host, monkeypatch, capsys):
        def no_engine(name=None):
            raise EngineError("the Kathara engine is asked for on this host and is not installed")
        monkeypatch.setattr(preload_images, 'get_engine', no_engine)
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune_only=True)
        assert exit_info.value.code == 1 and "cannot be listed, none is removed: the Kathara engine" in capsys.readouterr().err

    # ---- what the web agent is told ---------------------------------------------------------

    def test_the_steps_told_to_the_agent(self, lab, host, capsys):
        host.stores['kathara'] -= {self.ONE}
        host.free = {'/stores/kathara': 50 * self.GIB}
        run([lab], prune=True, progress=True)
        steps = events(capsys.readouterr().err)
        assert steps[0] == {'phase': 'preload', 'status': 'start', 'total': 3}      # the prune is no step of the count
        assert [step['status'] for step in steps] == ['start', 'pull', 'pull', 'pull', 'prune', 'prune', 'pruned']
        assert steps[4:] == [
            {'phase': 'preload', 'status': 'prune', 'image': self.OLD},
            {'phase': 'preload', 'status': 'prune', 'image': self.OLDER},
            {'phase': 'preload', 'status': 'pruned', 'removed': 2, 'in_use': 0, 'kept': 0, 'not_removed': 0,
             'freed': 2 * self.GIB}]

    def test_a_prune_alone_tells_no_download(self, lab, host, capsys):
        run([lab], prune_only=True, progress=True)
        assert [step['status'] for step in events(capsys.readouterr().err)] == ['prune', 'prune', 'pruned']

    def test_nothing_to_remove(self, lab, host, capsys):
        host.stores['kathara'] = set(self.images)
        run([lab], prune_only=True, progress=True)
        captured = capsys.readouterr()
        assert "  0 image(s) removed\n" in captured.out and host.of('where') == []    # no space is measured
        assert events(captured.err) == [{'phase': 'preload', 'status': 'pruned', 'removed': 0, 'in_use': 0, 'kept': 0,
                                         'not_removed': 0, 'freed': 0}]

    # ---- the space ----------------------------------------------------------------------------

    def test_the_space_freed_is_said(self, lab, host, capsys):
        host.free = {'/stores/kathara': 5 * self.GIB}
        run([lab], prune_only=True)
        assert "  2 image(s) removed, 2 GiB freed\n" in capsys.readouterr().out

    @pytest.mark.parametrize('known', ['no directory', 'no figure', 'less after'])
    def test_a_space_that_is_not_known_is_not_said(self, lab, host, monkeypatch, capsys, known):
        if known == 'no directory':
            host.directories = {}
        elif known == 'less after':     # something else wrote meanwhile
            host.free = {'/stores/kathara': 5 * self.GIB}
            monkeypatch.setattr(host, 'give', lambda name: host.take(name))
        run([lab], prune_only=True, progress=True)
        captured = capsys.readouterr()
        assert "  2 image(s) removed\n" in captured.out and events(captured.err)[-1]['freed'] == 0

    def test_the_file_system_is_asked_to_count_what_was_removed(self, lab, host, monkeypatch, tmp_path):
        """Before the free space is read again (btrfs gives the blocks back once it has written)."""
        store = tmp_path / 'store'
        store.mkdir()
        host.directories = {'kathara': str(store)}
        host.free = {str(store): 5 * self.GIB}
        synced = []

        class Library:
            def syncfs(self, descriptor):
                synced.append((preload_images.os.fstat(descriptor).st_ino, len(host.of('remove'))))
                return 0
        monkeypatch.setattr(preload_images.ctypes, 'CDLL', lambda name, use_errno=False: Library())
        run([lab], prune_only=True)
        assert synced == [(store.stat().st_ino, 2)]

    def test_a_store_this_account_may_not_open(self, tmp_path, monkeypatch):
        """The store of a Docker daemon is root's alone and the command runs as the account: the
        nearest directory above it on the same file system is as good, and no other one."""
        store = tmp_path / 'lib' / 'docker'
        store.mkdir(parents=True)
        synced = []

        class Library:
            def syncfs(self, descriptor):
                synced.append(preload_images.os.fstat(descriptor).st_ino)
                return 0
        monkeypatch.setattr(preload_images.ctypes, 'CDLL', lambda name, use_errno=False: Library())
        real_open = preload_images.os.open
        closed = {str(store)}

        def opened(path, flags, *args, **kwargs):
            if str(path) in closed:
                raise PermissionError(13, 'Permission denied', str(path))
            return real_open(path, flags, *args, **kwargs)
        monkeypatch.setattr(preload_images.os, 'open', opened)
        preload_images._written(str(store))
        assert synced == [(tmp_path / 'lib').stat().st_ino]
        # the directory above is on another file system: that one is not asked in its place
        del synced[:]
        real_stat = preload_images.os.stat

        class Elsewhere:
            """What the system tells of a directory, on another device."""
            def __init__(self, there):
                self.there = there

            def __getattr__(self, name):
                value = getattr(self.there, name)
                return value + 1 if name == 'st_dev' else value

        def stat(path, *args, **kwargs):
            there = real_stat(path, *args, **kwargs)
            return Elsewhere(there) if str(path) == str(tmp_path / 'lib') else there
        monkeypatch.setattr(preload_images.os, 'stat', stat)
        preload_images._written(str(store))
        assert synced == []
        # nor when nothing above can be opened either, up to the root
        monkeypatch.setattr(preload_images.os, 'stat', real_stat)
        monkeypatch.setattr(preload_images.os, 'open', MagicMock(side_effect=PermissionError(13, 'Permission denied')))
        preload_images._written(str(store))
        assert synced == []

    def test_a_system_without_that_call(self, tmp_path, monkeypatch):
        preload_images._written(None)
        preload_images._written(str(tmp_path / 'missing'))
        monkeypatch.setattr(preload_images.ctypes, 'CDLL', lambda name, use_errno=False: SimpleNamespace())
        preload_images._written(str(tmp_path))
        monkeypatch.setattr(preload_images.ctypes, 'CDLL', MagicMock(side_effect=OSError('no library')))
        preload_images._written(str(tmp_path))

    def test_an_image_no_space_was_left_for_is_tried_again_after_the_prune(self, lab, host, capsys):
        """The old versions held that space."""
        host.stores['kathara'] -= {self.ONE, self.OTHER}
        host.free = {'/stores/kathara': 10 * self.GIB + 1}
        run([lab], prune=True, min_free_space=10 * self.GIB, progress=True)
        first, second, third = self.images
        assert first == self.OTHER and second == self.ONE
        kinds = [step[:1] + step[2:] for step in host.done if step[0] in ('pull', 'remove')]
        assert kinds == [('pull', first), ('remove', self.OLD), ('remove', self.OLDER), ('pull', second)]
        captured = capsys.readouterr()
        assert f"  {second}: not downloaded yet: 9 GiB free on /stores/kathara, 10 GiB asked\n" in captured.out
        assert "ERROR" not in captured.err and "All 3 image(s) preloaded successfully." in captured.out
        steps = events(captured.err)
        assert [step['status'] for step in steps] == ['start', 'pull', 'pull', 'pull', 'prune', 'prune', 'pruned', 'pull']
        assert [step['current'] for step in steps if step['status'] == 'pull'] == [1, 2, 3, 2]
        assert f"  {third}: already there (the registry is not asked: 9 GiB free" in captured.out

    def test_an_image_still_without_space_after_the_prune_is_the_error_of_before(self, lab, host, capsys):
        host.stores['kathara'] -= {self.ONE, self.OTHER, self.OLD, self.OLDER}
        host.free = {'/stores/kathara': 10 * self.GIB + 1}
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune=True, min_free_space=10 * self.GIB, progress=True)
        assert exit_info.value.code == 1 and len(host.of('pull')) == 1
        err = capsys.readouterr().err
        assert f"  ERROR {self.ONE}: not downloaded: 9 GiB free on /stores/kathara, 10 GiB asked\n" in err
        assert "1 image(s) not downloaded for lack of free space" in err
        statuses = [step['status'] for step in events(err)]
        assert statuses == ['start', 'pull', 'pull', 'pull', 'pruned', 'pull', 'error']     # told once, at the end
        assert events(err)[-1] == {'phase': 'preload', 'status': 'error', 'image': self.ONE, 'reason': 'space'}

    def test_no_second_try_when_nothing_is_pruned(self, lab, host, capsys):
        (lab / 'broken.py').write_text('def f(:\n')
        host.stores['kathara'] -= {self.ONE, self.OTHER}
        host.free = {'/stores/kathara': 10 * self.GIB + 1}
        with pytest.raises(SystemExit):
            run([lab], prune=True, min_free_space=10 * self.GIB, progress=True)
        err = capsys.readouterr().err
        assert len(host.of('pull')) == 1 and host.of('remove') == []
        assert [step['status'] for step in events(err)] == ['start', 'pull', 'pull', 'error', 'pull', 'prune_error']
        assert "1 image(s) not downloaded for lack of free space, no image removed, a lab file could not be read" in err

    def test_the_uid_ranges_are_prepared_after_the_prune(self, lab, monkeypatch):
        """On what is left: the copies of an image for its ranges take space too."""
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        host = FakeHost(monkeypatch, podman=self.images + [self.OLD], kathara=[])
        engine_of = host.engine

        def engine(name=None):
            engine = engine_of(name)
            engine.prepares_uid_ranges = True
            engine.prepare_uid_ranges = lambda image, count: host.done.append(('prepare', image)) or (True, '')
            return engine
        monkeypatch.setattr(preload_images, 'get_engine', engine)
        run([lab], prune=True, uid_ranges=2)
        kinds = [step[0] for step in host.done if step[0] in ('pull', 'remove', 'prepare')]
        assert kinds == ['pull'] * 3 + ['remove'] + ['prepare'] * 3
        host.done.clear()
        run([lab], prune_only=True, uid_ranges=2)       # (the parser refuses the two together)
        assert host.of('prepare', 'pull') == []

    # ---- a dry run ----------------------------------------------------------------------------

    def test_a_dry_run_removes_nothing(self, lab, host, capsys):
        """`--prune-only --dry-run`: the images that would go are told, the store is left as it is."""
        before = set(host.stores['kathara'])
        run([lab], prune_only=True, dry_run=True)
        assert host.of('remove', 'pull', 'copy', 'where') == [] and host.stores['kathara'] == before
        assert host.of('list') == [('list', 'kathara')]
        out = capsys.readouterr().out
        assert "Dry run: nothing is downloaded and nothing is removed.\n" in out
        assert ("The images no lab uses, dry run: none is removed …\n"
                f"  would be removed: {self.OLD}\n  would be removed: {self.OLDER}\n"
                "  2 image(s) would be removed\n") in out
        assert "Removing" not in out and "  removed:" not in out and "preloaded successfully" not in out

    def test_a_dry_run_of_a_prune_after_the_downloads_downloads_nothing(self, lab, host, capsys):
        """`--prune --dry-run`: nothing changes on the host, the downloads included, whatever the
        other options of the run it shows."""
        host.stores['kathara'] -= {self.ONE}
        host.free = {'/stores/kathara': 1 * self.GIB}
        before = set(host.stores['kathara'])
        run([lab], prune=True, dry_run=True, from_other_stores=True, uid_ranges=2, min_free_space=10 * self.GIB)
        assert host.of('remove', 'pull', 'copy', 'has', 'where') == [] and host.stores['kathara'] == before
        out = capsys.readouterr().out
        assert "  2 image(s) would be removed\n" in out and "pulling" not in out
        assert "preloaded successfully" not in out and "not downloaded" not in out

    @pytest.mark.parametrize('value', [1, 'yes', object(), None, False, ['x']])
    def test_only_the_value_true_makes_a_dry_run(self, lab, host, value):
        run([lab], prune_only=True, dry_run=value)
        assert host.of('remove') == [('remove', 'kathara', self.OLD), ('remove', 'kathara', self.OLDER)]

    def test_a_dry_run_without_a_prune_is_the_preload(self, lab, host):
        """(The parser refuses it; the command then does what it does without the option.)"""
        host.stores['kathara'] -= {self.ONE}
        run([lab], dry_run=True)
        assert host.of('list', 'remove') == [] and len(host.of('pull')) == 3

    def test_a_dry_run_tells_what_stays_and_why(self, lab, host, monkeypatch, capsys):
        host.stores['kathara'] |= {'prom/node-exporter:latest', 'old/tool:1'}
        host.in_use = {('kathara', self.OLD)}
        monkeypatch.setattr(params, 'images_kept_by_prune', ('prom/*',))
        run([lab], prune_only=True, dry_run=True)
        out = capsys.readouterr().out
        assert f"  kept (in use): {self.OLD}\n" in out
        assert "  kept (images_kept_by_prune, prom/*): prom/node-exporter:latest\n" in out
        assert f"  would be removed: old/tool:1\n  would be removed: {self.OLDER}\n" in out
        assert "  2 image(s) would be removed, 1 in use, 1 kept by images_kept_by_prune\n" in out
        assert host.of('remove') == []

    def test_what_a_dry_run_tells_is_what_the_removal_does(self, lab, host, capsys):
        host.stores['kathara'] |= {'old/tool:1', 'old/tool:2'}
        host.in_use = {('kathara', 'old/tool:2')}
        run([lab], prune_only=True, dry_run=True)
        told = [line.split(': ', 1)[1] for line in capsys.readouterr().out.splitlines() if line.startswith('  would be removed: ')]
        run([lab], prune_only=True)
        done = [line.split(': ', 1)[1] for line in capsys.readouterr().out.splitlines() if line.startswith('  removed: ')]
        assert told == done == ['old/tool:1', self.OLD, self.OLDER]

    def test_the_steps_of_a_dry_run(self, lab, host, capsys):
        """Events of their own: nothing that reads them may take an image for one being removed."""
        host.in_use = {('kathara', self.OLD)}
        run([lab], prune=True, dry_run=True, progress=True)
        assert events(capsys.readouterr().err) == [
            {'phase': 'preload', 'status': 'would_prune', 'image': self.OLDER},
            {'phase': 'preload', 'status': 'pruned', 'dry_run': True, 'would_remove': 1, 'removed': 0, 'in_use': 1,
             'kept': 0, 'not_removed': 0, 'freed': 0}]

    def test_a_dry_run_with_a_lab_file_that_cannot_be_read(self, lab, host, capsys):
        """What the removal would say and do: nothing, and an error."""
        (lab / 'broken.py').write_text('def broken(:\n')
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune_only=True, dry_run=True)
        assert exit_info.value.code == 1 and host.of('list', 'remove', 'up') == []
        captured = capsys.readouterr()
        assert "ERROR no image is removed: 1 lab file(s) could not be read" in captured.err
        assert "would be removed" not in captured.out

    def test_a_dry_run_with_a_keep_list_that_is_not_one(self, lab, host, monkeypatch, capsys):
        monkeypatch.setattr(params, 'images_kept_by_prune', 'prom/*')
        with pytest.raises(SystemExit):
            run([lab], prune_only=True, dry_run=True)
        assert host.done == [] and "images_kept_by_prune of params.py must be a list" in capsys.readouterr().err

    def test_a_dry_run_starts_nothing_to_list_a_store(self, lab, both_allowed, monkeypatch, capsys):
        """A store behind a machine that is down: the removal starts it, a dry run does not."""
        host = FakeHost(monkeypatch, podman=self.images + ['docker.io/' + self.OLD], kathara=self.images + [self.OLDER])
        host.down = {'kathara'}
        run([lab], prune_only=True, dry_run=True, progress=True)
        assert host.of('up', 'list', 'remove') == [('up', 'podman'), ('list', 'podman'), ('up', 'kathara')]
        captured = capsys.readouterr()
        assert ("The images no lab uses (kathara), dry run: none is removed …\n"
                "  not listed (kathara): the store does not run, and a dry run starts nothing "
                "(the removal itself starts it)\n") in captured.out
        assert "  1 image(s) would be removed (podman)\n" in captured.out
        assert [step['status'] for step in events(captured.err)] == ['would_prune', 'pruned']
        host.done.clear()
        with pytest.raises(SystemExit):      # the removal itself asks the store, which fails here if it must
            host.unlisted = {'kathara': 'the machine does not start'}
            run([lab], prune_only=True)
        assert host.of('up') == [] and ('list', 'kathara') in host.done

    def test_a_dry_run_and_a_store_that_does_not_answer(self, lab, both_allowed, monkeypatch, capsys):
        """An error as for the removal: what would go there is not known."""
        host = FakeHost(monkeypatch, podman=self.images + [self.OLD], kathara=self.images + [self.OLDER])
        host.silent = {'podman'}
        with pytest.raises(SystemExit) as exit_info:
            run([lab], prune_only=True, dry_run=True)
        assert exit_info.value.code == 1 and host.of('list', 'remove') == [('list', 'kathara')]
        captured = capsys.readouterr()
        assert ("the images of the store (podman) cannot be listed, none is removed: "
                "the machine of this store does not answer") in captured.err
        assert f"  would be removed: {self.OLDER}\n" in captured.out

    def test_a_dry_run_does_not_wait(self, lab, host, monkeypatch):
        """The random delay spreads the downloads and the removals of the hosts; a dry run is
        read by who typed it."""
        waits = []
        monkeypatch.setattr(preload_images.time, 'sleep', waits.append)
        run([lab], prune=True, dry_run=True, random_delay=600)
        assert waits == []
        run([lab], prune_only=True, random_delay=600)
        assert len(waits) == 1 and 0 <= waits[0] <= 600
