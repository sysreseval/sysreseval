"""
`sre restore` and the archive of the machines of a save file (`src/SRE/command/restore.py`).

A save file may be written by a student.  The archive of the machines it holds went to the
engine as it was, and the Kathara fork loads into the image store of the host whatever image
such an archive holds, under the names it holds: a file could so replace an image of the site
for every later project of the host.  The restore now reads the archive itself, before any
engine, and gives the engine one it wrote from what it read:

- whole images are refused in user mode, and to a privileged caller who does not ask for them;
- in user mode a machine was saved from an image of the repository of the lab's image for it;
- the engine gets the machines of the lab and their diffs: nothing else of the file.

The engine is the stand-in of `tests/test_functional.py`, which notes what it is given.
"""
import gzip
import hashlib
import io
import json
import errno
import os
import tarfile
from pathlib import Path

import pytest

from SRE import params
from SRE.command import restore as restore_cmd
from SRE.command.restore import action_restore
from SRE.command.save import do_action_save
from SRE.command.start import do_action_start
from SRE.engine import kathara_engine, save_format

from test_functional import (  # noqa: F401  (functional_env, save_restore_env: fixtures)
    _LAB_PATH, _diff_bytes, _project_dirs, _with_machines_archive, _write_machines_archive, functional_env,
    save_restore_env)
from test_local_run import (  # noqa: F401  (plain_environment: a fixture)
    as_a_student, as_an_instructor, as_root, as_the_web_agent, from_stdin, plain_environment)
from test_save_store import (  # noqa: F401  (configure, store_dir: fixtures)
    LAB, configure, refused, save_to_store, store_dir)

LAB_IMAGE = params.default_docker_image
REPOSITORY = LAB_IMAGE.rpartition(':')[0]
HASH = 'fake-lab-hash-1234'                 # the hash the stand-in engine gives every project
BUILT_AS = 'kathara_save_fakelabhash1234'   # the repository of the images a restore may build for it
IN_USER_MODE = [as_a_student, as_an_instructor, as_the_web_agent]
CHECKED = 'machines.checked.tar'


def machines(**images):
    """The machines of an archive: `router` and `client`, each saved from the image of the lab
    unless *images* names another one, with one file of its own."""
    return {name: (images.get(name, LAB_IMAGE), [], {f'root/{name}.txt': name.encode()})
            for name in ('router', 'client', *sorted(set(images) - {'router', 'client'}))}


def inner(**archive) -> bytes:
    out = io.BytesIO()
    _write_machines_archive(out, **archive)
    return out.getvalue()


def manifest_for(saved: dict) -> dict:
    """The manifest the restore writes for the machines *saved* (`{name: (image, deletions)}`)."""
    return {
        'save_format_version': 1,
        'lab': {'name': 'reconstructed_lab', 'hash': HASH, 'description': None, 'version': None, 'author': None,
                'email': None, 'web': None, 'general_options': {}, 'global_machine_metadata': {}},
        'machines': [{'name': name, 'meta': {'image': f'{BUILT_AS}:{name}'}, 'interfaces': [],
                      'original_image': image, 'deletions': deletions}
                     for name, (image, deletions) in sorted(saved.items())],
        'links': [],
        'save_mode': 'diff'}


@pytest.fixture
def host(save_restore_env, tmp_lab_dir, tmp_path, monkeypatch, mock_sre_args):
    """A host with the fixture lab as the lab `x/lab.py` of its lab directory, one project of it
    saved by a privileged caller, and an engine that notes what a restore gives it.

    `host.file`: the save file; `host.restore(caller, data)` restores *data* as *caller* (a
    function of `test_local_run`) and gives the new project; `host.refusal(caller, data, capsys)`
    the line of a restore that is refused; `host.given()` what the engine was given;
    `host.nothing_was_made()`."""
    from SRE.engine import kathara_engine
    engine = kathara_engine.Kathara.get_instance()
    noted = tmp_path / 'given to the engine.json'
    home = Path(params.sre_user_public_dir)

    class Host:
        lab = tmp_lab_dir / 'x' / 'lab.py'

        def write_lab(self, specs=None):
            text = _LAB_PATH.read_text()
            if specs is not None:
                before = "_machine_specs = {'router': {}, 'client': {}}"
                assert before in text
                text = text.replace(before, f"_machine_specs = {specs!r}")
            self.lab.write_text(text)

        def save(self, specs=None) -> bytes:
            self.write_lab(specs)
            do_action_start(lab_cli_arg=LAB)
            (self.saved,) = _project_dirs()
            out = tmp_path / 'p.sre'
            do_action_save(self.saved, output=str(out))
            self.home_before = sorted(p.name for p in home.iterdir())
            self.file = out.read_bytes()
            return self.file

        def call(self, caller, data, **options):
            mock_sre_args.full_images = False
            for name, value in options.items():
                setattr(mock_sre_args, name, value)
            caller(mock_sre_args, monkeypatch)
            from_stdin(mock_sre_args, monkeypatch, data)

        def restore(self, caller, data, **options) -> str:
            self.call(caller, data, **options)
            action_restore()
            (new,) = set(_project_dirs()) - {self.saved}
            return new

        def refusal(self, caller, data, capsys, **options) -> str:
            self.call(caller, data, **options)
            return refused(action_restore, capsys)

        def given(self) -> dict:
            return json.loads(noted.read_text())

        def nothing_was_made(self):
            assert _project_dirs() == [self.saved]
            assert sorted(p.name for p in home.iterdir()) == self.home_before
            assert list(Path(params.save_tmp_dir).iterdir()) == []
            assert not noted.exists(), "the engine was given an archive"

    def restore_lab(archive_path, lab=None, **kwargs):
        # read when it is given: the directory it is in goes with the restore
        with open(archive_path, 'rb') as f:
            head = f.read(13)
        with tarfile.open(archive_path, 'r:') as tar:
            members = {member.name: tar.extractfile(member).read() for member in tar.getmembers()}
            names = tar.getnames()
        noted.write_text(json.dumps({
            'name': os.path.basename(archive_path), 'head': head.decode('latin-1'), 'names': names,
            'manifest': json.loads(members['manifest.json']),
            'sha256': {name: hashlib.sha256(data).hexdigest() for name, data in members.items()},
            'beside': sorted(os.listdir(os.path.dirname(archive_path)))}))
        return lab

    engine.restore_lab.side_effect = restore_lab
    Host.lab.parent.mkdir()
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])
    mock_sre_args.lab, mock_sre_args.path, mock_sre_args.debug_project = LAB, None, False
    mock_sre_args.xauth_file = None
    here = Host()
    here.save()
    return here


def sha256(files: dict) -> str:
    return hashlib.sha256(_diff_bytes(files)).hexdigest()


class TestWhatTheEngineIsGiven:
    """Never the archive of the save file: one the restore wrote from what it read in it."""

    # what a student may put in the archive of a save file beside what a save writes
    MORE = dict(more_members=[('images/site.tar', b'an image to load under a name of the site'),
                              ('lab/shared.startup', b'echo theirs'), ('lab/router.startup', b'echo theirs'),
                              ('images/router.tar', b'another image'), ('anything', b'else')],
                more_keys={'more': {'of': 'the file'}, 'links': [{'name': 'A'}],
                           'lab': {'name': 'theirs', 'hash': 'THEIRS', 'general_options': {'privileged': True}}})

    @pytest.mark.parametrize('caller', [as_root, *IN_USER_MODE])
    def test_an_archive_written_by_the_restore(self, host, caller):
        saved = machines(ghost=LAB_IMAGE)
        saved['router'] = (LAB_IMAGE, ['/etc/motd', '/etc/../etc/issue'], {'root/router.txt': b'router'})
        new = host.restore(caller, _with_machines_archive(host.file, inner(machines=saved, **self.MORE)))
        assert _project_dirs() == sorted([host.saved, new])
        given = host.given()
        assert given['name'] == CHECKED and given['name'] != params.save_kathara_name
        assert given['head'] == 'manifest.json'      # a plain tar
        assert given['names'] == ['manifest.json', 'images/client.diff.tar', 'images/router.diff.tar']
        assert given['manifest'] == manifest_for({'router': (LAB_IMAGE, ['/etc/issue', '/etc/motd']),
                                                  'client': (LAB_IMAGE, [])})
        assert given['sha256']['images/router.diff.tar'] == sha256({'root/router.txt': b'router'})
        assert given['sha256']['images/client.diff.tar'] == sha256({'root/client.txt': b'client'})

    def test_the_archive_of_the_file_is_gone_when_the_engine_starts(self, host):
        host.restore(as_a_student, host.file)
        beside = host.given()['beside']
        assert CHECKED in beside and params.save_kathara_name not in beside

    def test_the_name_of_the_new_archive_is_none_a_save_file_brings(self, host, capsys):
        """The payload of a save file is extracted beside it: a member under that name is left
        out like any other the format does not know."""
        magic, header, payload = host.file.split(b'\n', 2)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w|') as target:
            info = tarfile.TarInfo(CHECKED)
            info.size = 5
            target.addfile(info, io.BytesIO(b'mine!'))
            with tarfile.open(fileobj=io.BytesIO(payload), mode='r|') as source:
                for member in source:
                    target.addfile(member, source.extractfile(member) if member.isfile() else None)
        host.restore(as_root, magic + b'\n' + header + b'\n' + out.getvalue())
        assert f"skipping unexpected member '{CHECKED}'" in capsys.readouterr().err     # told to a privileged caller
        assert host.given()['names'] == ['manifest.json', 'images/client.diff.tar', 'images/router.diff.tar']

    def test_the_images_looked_for_in_the_other_stores_are_those_of_that_archive(self, host, monkeypatch):
        asked = []
        monkeypatch.setattr(restore_cmd, 'images_from_other_stores',
                            lambda net_scheme, save_archive=None, report=False: asked.append(
                                (os.path.basename(save_archive), os.path.exists(save_archive))))
        host.restore(as_a_student, host.file)
        assert asked == [(CHECKED, True)]

    def test_the_names_a_restore_may_build_are_those_of_the_new_project(self, host, monkeypatch):
        """An image an engine builds for a restored machine has the hash of the project being
        made in its name: it is removed with that project, and is the image of no other."""
        monkeypatch.setattr(kathara_engine.KatharaEngine, 'lab_hash', lambda self, name: 'Hash of ' + name)
        new = host.restore(as_a_student, host.file)
        manifest = host.given()['manifest']
        assert manifest['lab']['hash'] == 'Hash of ' + new
        assert {machine['name']: machine['meta']['image'] for machine in manifest['machines']} == {
            name: save_format.restored_image_name('Hash of ' + new, name) for name in ('client', 'router')}
        assert save_format.restored_image_name('Hash of ' + new, 'router') != \
            save_format.restored_image_name('Hash of ' + host.saved, 'router')

    @pytest.mark.parametrize('caller', [as_root, as_a_student])
    def test_an_archive_that_cannot_be_copied(self, host, capsys, monkeypatch, caller):
        """The archive is read a second time when the one of the engine is written: what goes
        wrong then is told like the rest, and the project being made is undone."""
        def no_copy(tar, name, source, size):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        monkeypatch.setattr(save_format, '_add_file', no_copy)
        said = host.refusal(caller, host.file, capsys)
        assert said.strip() == f"sre: not a valid save file: its files cannot be read: {os.strerror(errno.EIO)}"
        host.nothing_was_made()

    def test_a_machine_the_lab_does_not_have(self, host):
        """Left out, whatever image the file gives it: no machine is made for it."""
        host.restore(as_a_student, _with_machines_archive(host.file, inner(machines=machines(ghost='debian:13'))))
        given = host.given()
        assert [machine['name'] for machine in given['manifest']['machines']] == ['client', 'router']
        assert 'images/ghost.diff.tar' not in given['names']

    def test_a_machine_the_file_does_not_have(self, host):
        only = {'client': machines()['client']}
        host.restore(as_a_student, _with_machines_archive(host.file, inner(machines=only)))
        given = host.given()
        assert given['manifest'] == manifest_for({'client': (LAB_IMAGE, [])})
        assert given['names'] == ['manifest.json', 'images/client.diff.tar']

    def test_a_machine_without_files(self, host):
        saved = machines()
        saved['router'] = (LAB_IMAGE, ['/etc/motd'], None)
        host.restore(as_a_student, _with_machines_archive(host.file, inner(machines=saved)))
        given = host.given()
        assert given['names'] == ['manifest.json', 'images/client.diff.tar']
        assert given['manifest'] == manifest_for({'router': (LAB_IMAGE, ['/etc/motd']), 'client': (LAB_IMAGE, [])})


class TestWholeImages:
    """An archive of whole images is loaded by the engine into the image store of the host, under
    the names the images have in it."""
    IN_USER_MODE_SAID = f"sre: {restore_cmd.WHOLE_IMAGES_NEED_PRIVILEGES}"
    WITHOUT_THE_OPTION_SAID = f"sre: {restore_cmd.WHOLE_IMAGES_NEED_THE_OPTION}"

    def whole(self, host, save_mode='full') -> bytes:
        return _with_machines_archive(host.file, inner(
            save_mode=save_mode, more_members=[('images/router.tar', b'the image of the router'),
                                               ('images/client.tar', b'the image of the client')]))

    def test_what_is_said(self):
        assert self.IN_USER_MODE_SAID == "sre: this save file holds whole images: restoring it requires privileges"
        assert '--full-images' in self.WITHOUT_THE_OPTION_SAID and 'image store of this host' in self.WITHOUT_THE_OPTION_SAID
        # a student reads the first one: it names no engine
        assert not [word for word in ('docker', 'kathara', 'podman') if word in self.IN_USER_MODE_SAID.lower()]

    @pytest.mark.parametrize('save_mode', ['full', None, 'something else', 'DIFF'])
    @pytest.mark.parametrize('caller', IN_USER_MODE)
    def test_refused_in_user_mode(self, host, capsys, caller, save_mode):
        """Any mode that is not `diff` is one of whole images for the engine."""
        assert host.refusal(caller, self.whole(host, save_mode), capsys) == self.IN_USER_MODE_SAID
        host.nothing_was_made()

    @pytest.mark.parametrize('save_mode', ['full', None, 'something else'])
    def test_a_privileged_caller_is_asked_to_say_so(self, host, capsys, save_mode):
        assert host.refusal(as_root, self.whole(host, save_mode), capsys) == self.WITHOUT_THE_OPTION_SAID
        host.nothing_was_made()

    def test_a_privileged_caller_who_says_so_restores_the_file_as_it_is(self, host):
        data = self.whole(host)
        new = host.restore(as_root, data, full_images=True)
        assert _project_dirs() == sorted([host.saved, new])
        given = host.given()
        assert given['name'] == params.save_kathara_name and CHECKED not in given['beside']
        assert given['names'][-2:] == ['images/router.tar', 'images/client.tar']
        assert given['sha256']['images/router.tar'] == hashlib.sha256(b'the image of the router').hexdigest()
        assert given['manifest']['save_mode'] == 'full'
        assert given['manifest']['machines'][0]['meta'] == {'image': 'kathara_save_h:client'}

    def test_the_option_changes_nothing_for_a_file_without_whole_images(self, host):
        host.restore(as_root, host.file, full_images=True)
        assert host.given()['name'] == CHECKED

    @pytest.mark.parametrize('caller', IN_USER_MODE)
    def test_the_option_is_not_for_user_mode(self, host, capsys, caller):
        for data in (self.whole(host), host.file):
            assert host.refusal(caller, data, capsys, full_images=True) == \
                "sre: --full-images is only available to privileged users"
            host.nothing_was_made()

    def test_the_option_goes_with_a_file(self, host, capsys, mock_sre_args, monkeypatch):
        as_root(mock_sre_args, monkeypatch)
        mock_sre_args.store, mock_sre_args.save_file, mock_sre_args.full_images = 'an-id', None, True
        assert refused(action_restore, capsys) == \
            "sre: --full-images goes with a save file: a saved project of the web site holds no whole image"
        host.nothing_was_made()

    def test_a_saved_project_of_the_web_site_is_restored_without_it(self, host, configure, capsys, mock_sre_args,
                                                                    monkeypatch):
        configure()
        as_root(mock_sre_args, monkeypatch)
        entry = save_to_store(mock_sre_args, capsys, host.saved)
        asked = []
        monkeypatch.setattr(restore_cmd, 'do_action_restore',
                            lambda source, **options: (asked.append(options), 'a name')[1])
        mock_sre_args.store, mock_sre_args.save_file = entry['id'], None
        action_restore()
        assert len(asked) == 1 and not asked[0].get('full_images', False)

    def test_what_do_action_restore_is_told(self, host, mock_sre_args, monkeypatch):
        asked = []
        monkeypatch.setattr(restore_cmd, 'do_action_restore',
                            lambda source, **options: (asked.append(options['full_images']), 'a name')[1])
        for wanted in (True, False):
            host.call(as_root, host.file, full_images=wanted)
            action_restore()
        assert asked == [True, False]


class TestTheImageOfAMachine:
    """The version is the file's; in user mode the repository is the lab's."""

    def said(self, machine, image, lab_image=LAB_IMAGE):
        return (f"sre: this save file was made with another image than the one of the lab for machine '{machine}' "
                f"({image}, the lab has {lab_image}): restoring it requires privileges")

    @pytest.mark.parametrize('image', [f'{REPOSITORY}:0.1', REPOSITORY, f'docker.io/{LAB_IMAGE}',
                                       f'docker.io/{REPOSITORY}:1.0', f'{REPOSITORY}@sha256:' + 'a' * 64,
                                       f'{REPOSITORY}:0.1@sha256:' + 'b' * 64])
    @pytest.mark.parametrize('caller', [as_root, *IN_USER_MODE])
    def test_another_version_of_the_image_of_the_lab(self, host, caller, image):
        """A project saved before the image of its lab changed, or on a host that has another
        one, is restored on the image it was saved from."""
        host.restore(caller, _with_machines_archive(host.file, inner(machines=machines(router=image))))
        assert host.given()['manifest'] == manifest_for({'router': (image, []), 'client': (LAB_IMAGE, [])})

    @pytest.mark.parametrize('image', ['debian:13', f'{REPOSITORY}x:1', f'other/{LAB_IMAGE.split("/")[-1]}',
                                       f'registry.example/{LAB_IMAGE}', f'{REPOSITORY.upper()}:1',
                                       'kathara_save_abc:router', f'{BUILT_AS}:router',
                                       'debian@sha256:' + 'c' * 64])
    @pytest.mark.parametrize('caller', IN_USER_MODE)
    def test_an_image_of_another_repository_is_refused_in_user_mode(self, host, capsys, caller, image):
        data = _with_machines_archive(host.file, inner(machines=machines(router=image)))
        assert host.refusal(caller, data, capsys) == self.said('router', image)
        host.nothing_was_made()

    def test_each_machine_is_looked_at(self, host, capsys):
        data = _with_machines_archive(host.file, inner(machines=machines(client='debian:13')))
        assert host.refusal(as_a_student, data, capsys) == self.said('client', 'debian:13')
        host.nothing_was_made()

    @pytest.mark.parametrize('image', ['debian:13', 'kathara_save_abc:router', 'registry.example/a/b:1'])
    def test_a_privileged_caller_restores_it(self, host, image):
        host.restore(as_root, _with_machines_archive(host.file, inner(machines=machines(router=image))))
        assert host.given()['manifest'] == manifest_for({'router': (image, []), 'client': (LAB_IMAGE, [])})

    # a lab whose machines have different images: each is compared with its own
    ROUTER_IMAGE = 'registry.example:5000/site/router:3'
    ROUTER_SAVED_FROM = 'registry.example:5000/site/router:1'
    TWO_IMAGES = {'router': {'image': ROUTER_IMAGE}, 'client': {}}

    def test_the_image_the_lab_gives_each_of_its_machines(self, host):
        host.write_lab(self.TWO_IMAGES)
        saved = machines(router=self.ROUTER_SAVED_FROM)
        host.restore(as_a_student, _with_machines_archive(host.file, inner(machines=saved)))
        assert host.given()['manifest'] == manifest_for({'router': (self.ROUTER_SAVED_FROM, []),
                                                         'client': (LAB_IMAGE, [])})

    @pytest.mark.parametrize('saved, machine, image', [
        (dict(router=LAB_IMAGE), 'router', LAB_IMAGE),
        (dict(client=ROUTER_SAVED_FROM, router=ROUTER_SAVED_FROM), 'client', ROUTER_SAVED_FROM),
        (dict(client=ROUTER_SAVED_FROM, router=LAB_IMAGE), 'client', ROUTER_SAVED_FROM)])
    def test_not_the_image_of_another_machine_of_the_lab(self, host, capsys, saved, machine, image):
        host.write_lab(self.TWO_IMAGES)
        data = _with_machines_archive(host.file, inner(machines=machines(**saved)))
        lab_image = self.ROUTER_IMAGE if machine == 'router' else LAB_IMAGE
        assert host.refusal(as_a_student, data, capsys) == self.said(machine, image, lab_image)
        host.nothing_was_made()


def plain_tar(members) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


# archives a restore cannot use, as the archive of the machines of a save file
BAD = {
    'not a tar': b'not a tar at all' * 100,
    'empty': b'',
    'compressed': gzip.compress(inner()),
    'no manifest': plain_tar([('images/router.diff.tar', b'')]),
    'a manifest that is not json': plain_tar([('manifest.json', b'{"save_mode": ')]),
    'a machine twice': plain_tar([('manifest.json', json.dumps({'save_mode': 'diff', 'machines': [
        {'name': 'router', 'original_image': LAB_IMAGE}] * 2}).encode())]),
    'an image name that is an option': inner(machines=machines(router='--privileged')),
    'an image name with a space': inner(machines=machines(router='debian:13 --privileged')),
    'an image name with a new line': inner(machines=machines(router='debian:13\nRUN id')),
    'no image': inner(machines=machines(router=None)),
    'no list of machines': inner(more_keys={'machines': {}}),
    'a member twice': inner(more_members=[('images/router.diff.tar', b'')]),
    'the manifest twice': inner(more_members=[('manifest.json', b'{}')]),
    'the files of a machine that are a directory': None,
}


class TestAnArchiveThatCannotBeUsed:
    """Told by the restore, before the new project has a name and whoever asks."""

    @pytest.mark.parametrize('what', sorted(BAD))
    @pytest.mark.parametrize('caller', [as_root, as_a_student])
    def test_refused(self, host, capsys, caller, what):
        bad = BAD[what]
        if bad is None:
            out = io.BytesIO()
            _write_machines_archive(out, machines={'client': machines()['client'], 'router': (LAB_IMAGE, [], None)})
            with tarfile.open(fileobj=io.BytesIO(out.getvalue())) as source, \
                    tarfile.open(fileobj=(bad_file := io.BytesIO()), mode='w') as target:
                for member in source:
                    target.addfile(member, source.extractfile(member))
                directory = tarfile.TarInfo('images/router.diff.tar')
                directory.type = tarfile.DIRTYPE
                target.addfile(directory)
            bad = bad_file.getvalue()
        said = host.refusal(caller, _with_machines_archive(host.file, bad), capsys, full_images=caller is as_root)
        assert said.startswith("sre: not a valid save file: "), said
        assert params.save_tmp_dir not in said
        host.nothing_was_made()
