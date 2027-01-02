"""Tests for params.py: the utility functions (pure string/datetime operations) and the layout
and site parameters (the checkout defaults, the fhs layout of the Debian package, the site
parameters file)."""
import grp
import os
import pwd
import re
import socket
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params

PARAMS_FILE = Path(__file__).parent.parent / 'src' / 'SRE' / 'params.py'
FHS_FILE = '/usr/lib/sysreseval/SRE/params.py'
IMAGES_DIR = PARAMS_FILE.parent.parent.parent / 'images'


def _set(text, **values):
    """The text with the top-level `name = ...` line of each name replaced, as debian/set-param and
    scripts/install.sh do."""
    for name, value in values.items():
        pattern = re.compile(rf'^{name} = .*$', re.M)
        assert len(pattern.findall(text)) == 1, name
        text = pattern.sub(lambda m: f'{name} = {value}', text)
    return text


# the site lines scripts/install.sh (and the sync scripts of a production host) rewrite in place:
# their shipped values, so that these tests check the derivations of params.py whatever the tree
SHIPPED_SITE_LINES = {
    'debug_mode': 'False', 'sre_uid': '1100', 'sre_gid': '1100', 'docker_gid': '988', 'admin_uids': '[]',
    'admin_gids': '[2000]', 'sre_pub_dir': '"/var/lib/sre"', 'sre_user_public_dir': 'None', 'lab_dir': 'None',
    'authorized_src_dir': 'None', 'archive_dirs': 'None', 'install_layout': '"checkout"', 'site_params_file': 'None',
    # the archive directories of the hosts that differ (a site names some of its hosts there)
    'archive_dirs_by_host': '{}',
    # the engines of the hosts (the installer asks for them; a site lists them per host)
    'container_engine': 'None', 'container_engine_by_host': '{}',
    'container_engines_allowed': 'None', 'container_engines_allowed_by_host': '{}',
    # the registry mirror and proxies of the site given to the image of the kathara-kvm engine
    # (misc0/synchro.sh writes the site's daemon.json there)
    'kvm_docker_config': 'None',
    # an image missing when a project starts taken from another store of the host
    # (misc0/synchro.sh turns it on for the site)
    'images_from_other_stores': 'False',
    # the engines whose store is never a source of those copies (the same script names one)
    'images_never_copied_from': '()',
    # the images a prune never removes (a site whose Docker daemon also serves something else)
    'images_kept_by_prune': '()',
    # the engines whose store the web agent fills when it preloads the images
    'agent_preload_engines': '("podman", "kathara")', 'agent_preload_engines_by_host': '{}',
}


def _checkout(**values):
    """The params.py text of the checkout with the site lines at their shipped values whatever the
    tree says (a test host runs with debug_mode = True and its own archive_dirs: the SRE_*
    environment and the site's values must not leak into these tests) and the top-level lines of
    *values* replaced."""
    return _set(PARAMS_FILE.read_text(), **{**SHIPPED_SITE_LINES, **values})


def _run(text, file=str(PARAMS_FILE)):
    """Execute a params.py text as a module whose __file__ is *file*; returns its namespace."""
    namespace = {'__name__': 'params_under_test', '__file__': file}
    exec(compile(text, file, 'exec'), namespace)
    return SimpleNamespace(**namespace)


class TestRunningLabName:
    def test_roundtrip(self):
        dt = datetime(2026, 3, 5, 14, 30, 0)
        name = params.get_running_lab_name('test/test1', dt, 'alice')
        assert params.get_lab_name_from_running_lab_name(name) == 'test/test1'

    def test_format(self):
        dt = datetime(2026, 1, 1, 0, 0, 0)
        name = params.get_running_lab_name('mylab', dt, 'bob')
        assert name == '20260101000000@@@mylab@@@bob'

    def test_lab_name_with_at_separator(self):
        """lab_name can contain @ (encoded slashes from path-based labs)."""
        dt = datetime(2026, 6, 1, 9, 0, 0)
        name = params.get_running_lab_name('s4@tp_ssh', dt, 'carol')
        assert params.get_lab_name_from_running_lab_name(name) == 's4@tp_ssh'

    def test_invalid_format_returns_error_sentinel(self):
        result = params.get_lab_name_from_running_lab_name('not_valid')
        assert result == 'ERROR-running_lab_name-ILLEGAL-FORMAT'

    def test_invalid_missing_username(self):
        result = params.get_lab_name_from_running_lab_name('20260101000000@@@labonly')
        assert result == 'ERROR-running_lab_name-ILLEGAL-FORMAT'

    def test_start_date_string_roundtrip(self):
        name = params.get_running_lab_name('mylab', datetime(2026, 1, 1, 0, 0, 0), 'bob')
        assert params.get_start_date_string_from_running_lab_name(name) == '20260101000000'

    @pytest.mark.parametrize('name', ['not_valid', '20260101000000@@@labonly', ''])
    def test_start_date_string_invalid_returns_empty(self, name):
        assert params.get_start_date_string_from_running_lab_name(name) == ''


class TestLabNameFromCliArg:
    def test_plain_name_encodes_slashes(self):
        # get_lab_name_from_cli_arg always encodes / as @
        result = params.get_lab_name_from_cli_arg('s4/tp_ssh', is_path=False)
        assert result == 's4@tp_ssh'

    def test_path_arg_encodes_slashes(self, tmp_path):
        """is_path=True turns the absolute path into @-separated components."""
        p = str(tmp_path / 'labs' / 'mylab')
        result = params.get_lab_name_from_cli_arg(p, is_path=True)
        assert '/' not in result
        assert '@' in result


class TestDatetimeConversion:
    def test_roundtrip(self):
        dt = datetime(2026, 6, 1, 9, 0, 0)
        assert params.string_to_datetime(params.datetime_to_string(dt)) == dt

    def test_format_is_14_digits(self):
        dt = datetime(2026, 1, 2, 3, 4, 5)
        s = params.datetime_to_string(dt)
        assert s == '20260102030405'
        assert len(s) == 14


class TestGetCurrentSrelabFile:
    def test_directory_lab(self):
        name = '20260101000000@@@s4/tp_ssh@@@user'
        result = params.get_current_srelab_file_from_running_lab_name(name)
        assert result.endswith('srelab.py')
        assert 's4/tp_ssh' in result

    def test_file_lab(self):
        name = '20260101000000@@@test/mylab.py@@@user'
        result = params.get_current_srelab_file_from_running_lab_name(name)
        assert result.endswith('mylab.py')

    def test_path_lab_absolute(self):
        """Lab names that start with / (path-encoded with @) resolve to absolute paths."""
        name = '20260101000000@@@@home@etudiant@tp@@@user'
        result = params.get_current_srelab_file_from_running_lab_name(name)
        assert result.startswith('/')


class TestGetSrelabDir:
    def test_directory_lab_returns_dir(self):
        name = '20260101000000@@@s4/tp_ssh@@@user'
        result = params.get_srelab_dir(name)
        assert result is not None
        assert 's4/tp_ssh' in result

    def test_file_lab_returns_none(self):
        name = '20260101000000@@@test/mylab.py@@@user'
        result = params.get_srelab_dir(name)
        assert result is None


class TestArchiveName:
    def test_get_date_from_archive_name(self):
        name = params.get_archive_name('20260910100000@@@em@em_EXAM_@CC-2026.py@@@etudiant',
                                       datetime(2026, 9, 10, 15, 1, 30))
        assert name == '20260910150130_20260910100000@@@em@em_EXAM_@CC-2026.py@@@etudiant.zst'
        assert params.get_date_from_archive_name(name) == datetime(2026, 9, 10, 15, 1, 30)

    def test_full_path_accepted(self):
        assert params.get_date_from_archive_name('/a/b/20260910150130_x@@@lab@@@u.zst') == datetime(2026, 9, 10, 15, 1, 30)

    @pytest.mark.parametrize('name', ['renamed.zst', '20260910150130_lab.txt',
                                      '2026091015013_x@@@lab@@@u.zst', 'x_20260910150130_lab.zst'])
    def test_non_matching_name(self, name):
        assert params.get_date_from_archive_name(name) is None

    def test_invalid_date_digits(self):
        assert params.get_date_from_archive_name('20261399000000_x@@@lab@@@u.zst') is None


class TestArchiveDirByDay:
    """An entry of archive_dirs ending with `@@@day`: a directory with one subdirectory per day."""

    @pytest.mark.parametrize('entry, expected', [
        ('/var/lib/sre/archives', ('/var/lib/sre/archives', False)),
        ('/var/lib/sre/archives@@@day', ('/var/lib/sre/archives', True)),
        ('/var/lib/sre/archives@@@day/', ('/var/lib/sre/archives', True)),
        ('~/archives@@@day', ('~/archives', True)),
        ('/srv/a@@@day/archives', ('/srv/a@@@day/archives', False)),        # not at the end
        ('/srv/archives@@@days', ('/srv/archives@@@days', False)),
        ('/srv/archives@@@DAY', ('/srv/archives@@@DAY', False)),
        ('/srv/archives/', ('/srv/archives/', False)),                      # a plain entry as it is written
        ('@@@day', ('@@@day', False)),                                      # it names no directory
        ('/', ('/', False)),
    ])
    def test_split(self, entry, expected):
        """The directory and whether it is by day; neither of the two other suffixes here."""
        where = params.split_archive_dir(entry)
        assert (where.directory, where.by_day) == expected and where[:2] == expected
        assert (where.start_day, where.by_project) == (False, False)
        assert where.structured is expected[1] and where.suffix == ('@@@day' if expected[1] else '')
        assert params.split_archive_dir(Path(entry))[1] is expected[1]

    def test_the_directory_of_an_evaluation(self):
        """The day is the one the name of the archive starts with: both come from the same date."""
        date = datetime(2026, 12, 30, 23, 59, 59)
        project = '20261229100000@@@sre@dhcp.py@@@alice'
        assert params.archive_day(date) == '2026-12-30' and params.archive_day(date.date()) == '2026-12-30'
        assert params.archive_write_dir('/srv/archives@@@day', date, project) == '/srv/archives/2026-12-30'
        assert params.archive_write_dir('/srv/archives', date, project) == '/srv/archives'
        name = params.get_archive_name(project, date)
        assert params.archive_day_of_name(name) == params.archive_day(date)
        assert re.fullmatch(params.archive_day_match_pattern, params.archive_day(date))
        assert params.archive_day(datetime(2027, 1, 2)) == '2027-01-02'      # two digits, in every locale

    @pytest.mark.parametrize('name, day', [
        ('20261230235959_20261229100000@@@sre@dhcp.py@@@alice.zst', '2026-12-30'),
        ('20261229100000@@@sre@dhcp.py@@@alice', '2026-12-29'),             # a running lab name
        ('20261230235959', '2026-12-30'), ('20261230', '2026-12-30'),
        ('', None), (None, None), ('2026123', None), ('notes.txt', None), ('2026-12-30', None),
        ('２０２６１２３０', None),                                           # digits, but not these
    ])
    def test_the_day_of_a_name(self, name, day):
        assert params.archive_day_of_name(name) == day

    def test_the_days_sort_as_the_dates(self):
        """A reader compares the names of the day directories: their order is the one of the dates."""
        dates = [datetime(2026, 1, 9), datetime(2026, 1, 10), datetime(2026, 9, 30), datetime(2026, 10, 1),
                 datetime(2026, 12, 31), datetime(2027, 1, 1)]
        days = [params.archive_day(d) for d in dates]
        assert days == sorted(days) and len(set(days)) == len(days)


class TestArchiveDirSuffixes:
    """The three suffixes of an entry of archive_dirs: `@@@day` (one subdirectory per day of
    evaluation), `@@@daystart` (per day a project started, in its place) and `@@@start` (one per
    running project), alone or combined."""

    PROJECT = '20261220140512@@@sre@dhcp.py@@@alice'        # started on the 20th
    LATER = datetime(2026, 12, 21, 0, 10, 0)                # evaluated the day after

    def test_the_suffixes(self):
        """What the sites write, and what the portal and the docs name."""
        assert params.archive_dir_by_day_suffix == '@@@day'
        assert params.archive_dir_by_start_day_suffix == '@@@daystart'
        assert params.archive_dir_by_project_suffix == '@@@start'
        assert params.archive_dir_suffixes == ('@@@day', '@@@daystart', '@@@start')
        # read from the end of an entry: none is the end of another
        for one in params.archive_dir_suffixes:
            assert not any(other != one and other.endswith(one) for other in params.archive_dir_suffixes)

    @pytest.mark.parametrize('end, by_day, start_day, by_project, suffix', [
        ('', False, False, False, ''),
        ('@@@day', True, False, False, '@@@day'),
        ('@@@daystart', True, True, False, '@@@daystart'),
        ('@@@start', False, False, True, '@@@start'),
        ('@@@day@@@start', True, False, True, '@@@day@@@start'),
        ('@@@start@@@day', True, False, True, '@@@day@@@start'),                # any order
        ('@@@daystart@@@start', True, True, True, '@@@daystart@@@start'),
        ('@@@start@@@daystart', True, True, True, '@@@daystart@@@start'),
        ('@@@day@@@daystart', True, True, False, '@@@daystart'),                # both days: the start day
        ('@@@daystart@@@day', True, True, False, '@@@daystart'),
        ('@@@day@@@daystart@@@start', True, True, True, '@@@daystart@@@start'),
        ('@@@start@@@day@@@daystart', True, True, True, '@@@daystart@@@start'),
        ('@@@day@@@day', True, False, False, '@@@day'),                         # one twice
        ('@@@start@@@start', False, False, True, '@@@start'),
    ])
    def test_every_combination(self, end, by_day, start_day, by_project, suffix):
        for directory in ('/var/lib/sre/archives', '~/archives', '/srv/a@@@start/b', 'x'):
            for slash in ('', '/'):
                where = params.split_archive_dir(directory + end + slash)
                if not end:
                    assert where == (directory + slash, False, False, False)        # as it is written
                    continue
                assert where == (directory, by_day, start_day, by_project)
                assert where == params.ArchiveDir(directory, by_day, start_day, by_project)
                assert where.suffix == suffix and where.structured is True
                # the suffixes put back on another directory give the same layout
                assert params.split_archive_dir('/elsewhere' + where.suffix)[1:] == where[1:]
                assert params.split_archive_dir(Path(directory + end)) == where
        assert params.split_archive_dir('/srv/plain').structured is False

    @pytest.mark.parametrize('entry, expected', [
        ('@@@start', ('@@@start', False, False, False)),                # a suffix alone names no directory
        ('@@@daystart', ('@@@daystart', False, False, False)),
        ('@@@day@@@start', ('@@@day', False, False, True)),             # the first one is then the name
        ('@@@start@@@day', ('@@@start', True, False, False)),
        ('@@@start@@@start', ('@@@start', False, False, True)),
        ('/@@@start', ('/', False, False, True)),
        ('/srv/archives@@@startday', ('/srv/archives@@@startday', False, False, False)),    # no such suffix
        ('/srv/archives@@@START', ('/srv/archives@@@START', False, False, False)),
        ('/srv/archives@@@starts', ('/srv/archives@@@starts', False, False, False)),
        ('/srv/archives@@start', ('/srv/archives@@start', False, False, False)),
        ('/srv/archives@@@start/2026', ('/srv/archives@@@start/2026', False, False, False)),    # not at the end
        ('/srv/archives@@@day @@@start', ('/srv/archives@@@day ', False, False, True)),
    ])
    def test_the_edges(self, entry, expected):
        assert params.split_archive_dir(entry) == expected

    @pytest.mark.parametrize('end, levels', [
        ('', []),
        ('@@@day', ['2026-12-21']),                                             # the day of the evaluation
        ('@@@daystart', ['2026-12-20']),                                        # the day the project started
        ('@@@start', [PROJECT]),
        ('@@@day@@@start', ['2026-12-21', PROJECT]),                            # the day above the project
        ('@@@start@@@day', ['2026-12-21', PROJECT]),
        ('@@@daystart@@@start', ['2026-12-20', PROJECT]),
        ('@@@start@@@daystart', ['2026-12-20', PROJECT]),
        ('@@@day@@@daystart', ['2026-12-20']),
    ])
    def test_where_an_evaluation_is_written(self, end, levels):
        entry = '/srv/archives' + end
        assert params.archive_write_levels(entry, self.LATER, self.PROJECT) == ('/srv/archives', levels)
        assert params.archive_write_dir(entry, self.LATER, self.PROJECT) == os.path.join('/srv/archives', *levels)
        assert params.archive_write_levels(Path(entry), self.LATER, self.PROJECT) == ('/srv/archives', levels)
        # the same day for both: an evaluation of the day the project started
        same = datetime(2026, 12, 20, 23, 59, 59)
        by_day = ['2026-12-20'] if 'day' in end else []
        by_project = [self.PROJECT] if '@@@start' in end else []
        assert params.archive_write_levels(entry, same, self.PROJECT) == ('/srv/archives', by_day + by_project)

    def test_a_plain_entry_is_written_as_it_is_given(self):
        assert params.archive_write_levels('/srv/archives/', self.LATER, self.PROJECT) == ('/srv/archives/', [])
        assert params.archive_write_dir('/srv/archives/', self.LATER, 'anything') == '/srv/archives/'

    def test_the_day_of_a_project_whose_name_tells_none(self):
        """The day of the evaluation: the archive is still written."""
        for name in ('1234@@@lab@@@alice', '2026122@@@lab@@@alice'):
            assert params.archive_write_levels('/a@@@daystart', self.LATER, name) == ('/a', ['2026-12-21'])
            assert params.archive_write_levels('/a@@@daystart@@@start', self.LATER, name) == ('/a', ['2026-12-21', name])

    def test_the_directory_of_a_project(self):
        """Named as the project.  What the readers take as the directory of a project is what
        the writers make: one pattern, which the name of a real project matches and the name
        of the directory of a day does not."""
        name = params.get_running_lab_name('sre@dhcp.py', datetime(2026, 12, 20, 14, 5, 12), 'alice')
        assert name == self.PROJECT and params.archive_project_dir(name) == name
        assert re.fullmatch(params.archive_project_dir_match_pattern, name)
        assert params.archive_project_dir('20261220140512@@@sre@dhcp.py@@@') == '20261220140512@@@sre@dhcp.py@@@'
        day = params.archive_day(self.LATER)
        assert not re.fullmatch(params.archive_project_dir_match_pattern, day)
        assert not re.fullmatch(params.archive_day_match_pattern, name)
        assert not re.fullmatch(params.archive_name_match_pattern, name)        # nor an archive

    @pytest.mark.parametrize('name', ['', None, '.', '..', 'a/b', 'nodate@@@lab@@@alice', '2026@@@a/b@@@alice',
                                      '../20261220140512@@@lab@@@alice', '20261220140512@@@', '@@@lab@@@alice',
                                      '20261220140512@@@lab\0@@@alice', '20261220140512'])
    def test_a_name_that_is_no_project(self, name):
        """Never a directory for it: not above the archive directory, not a name a reader skips."""
        with pytest.raises(ValueError, match='is not a running lab name'):
            params.archive_project_dir(name)
        with pytest.raises(ValueError):
            params.archive_write_levels('/a@@@start', self.LATER, name)
        with pytest.raises(ValueError):
            params.archive_write_dir('/a@@@day@@@start', self.LATER, name)
        # a plain entry, or one by day alone, does not look at the name
        assert params.archive_write_levels('/a@@@day', self.LATER, name) == ('/a', ['2026-12-21'])
        assert params.archive_write_levels('/a', self.LATER, name) == ('/a', [])


class TestSelfGradeTimestampFile:
    """The cooldown file of the self-evaluations: per lab and owner (what `sre eval` uses), the
    old per-lab file without a username."""

    def test_per_lab_and_owner(self, monkeypatch):
        monkeypatch.setattr(params, 'self_grade_timestamp_dir', '/var/lib/sre/last_self_grades')
        assert params.self_grade_timestamp_file('s4/tp_ssh', 'alice') == \
            '/var/lib/sre/last_self_grades/s4/tp_ssh@@@alice'
        assert params.self_grade_timestamp_file('s4/tp_ssh', 'bob') != \
            params.self_grade_timestamp_file('s4/tp_ssh', 'alice')

    def test_without_username(self, monkeypatch):
        monkeypatch.setattr(params, 'self_grade_timestamp_dir', '/var/lib/sre/last_self_grades')
        assert params.self_grade_timestamp_file('s4/tp_ssh') == '/var/lib/sre/last_self_grades/s4/tp_ssh'
        assert params.self_grade_timestamp_file('s4/tp_ssh', None) == '/var/lib/sre/last_self_grades/s4/tp_ssh'
        assert params.self_grade_timestamp_file('s4/tp_ssh', '') == '/var/lib/sre/last_self_grades/s4/tp_ssh'

    def test_owner_of_a_running_lab_name(self, monkeypatch):
        monkeypatch.setattr(params, 'self_grade_timestamp_dir', '/x')
        rln = '20260910100000@@@sre@dhcp.py@@@alice'
        assert params.self_grade_timestamp_file(params.get_lab_name_from_running_lab_name(rln),
                                                params.get_username_from_running_lab_name(rln)) == \
            '/x/sre@dhcp.py@@@alice'


class TestDockerImages:
    """The name of an SRE image: its own version when `docker_image_versions` gives one, else the
    default version."""

    def test_default_version(self, monkeypatch):
        monkeypatch.setattr(params, 'default_docker_image_version', '1.34')
        monkeypatch.setattr(params, 'docker_image_versions', {})
        assert params.sre_docker_image('identity13') == f'{params.sre_docker_namespace}/identity13:1.34'
        assert params.sre_docker_image() == f'{params.sre_docker_namespace}/base13:1.34'

    def test_own_version(self, monkeypatch):
        monkeypatch.setattr(params, 'default_docker_image_version', '1.34')
        monkeypatch.setattr(params, 'docker_image_versions', {'identity13': '1.35'})
        assert params.sre_docker_image('identity13') == f'{params.sre_docker_namespace}/identity13:1.35'
        assert params.sre_docker_image('init13') == f'{params.sre_docker_namespace}/init13:1.34'
        assert params.sre_docker_image() == f'{params.sre_docker_namespace}/base13:1.34'

    # The images built on base13 / init13 before they took their 13 suffix (2026-11-25), each with
    # the image of images/ that took it over (three of them merged the same day)
    SUCCESSORS_13 = {
        'routing-frr': 'netdev13', 'sdn': 'netdev13', 'ntp': 'netdev13',
        'ldap-mail': 'identity13', 'aaa': 'identity13',
        'docker': 'devops13', 'vagrant': 'devops13', 'ansible': 'devops13',
        'proxy': 'proxy13', 'monitoring': 'monitoring13', 'voip': 'voip13', 'scan': 'scan13',
    }

    def test_legacy_version(self, monkeypatch):
        """The images renamed since keep their last published tag: base, init, frr 1.33, the
        former names of the base13 / init13 children 1.35."""
        monkeypatch.setattr(params, 'default_docker_image_version', '1.36')
        monkeypatch.setattr(params, 'docker_image_versions', {})
        ns = params.sre_docker_namespace
        for legacy in ('base', 'init', 'frr'):
            assert params.sre_docker_image(legacy) == f'{ns}/{legacy}:1.33'
        for legacy, successor in self.SUCCESSORS_13.items():
            assert params.sre_docker_image(legacy) == f'{ns}/{legacy}:1.35'
            assert params.sre_docker_image(successor) == f'{ns}/{successor}:1.36'
        assert set(params.legacy_docker_image_versions) == {'base', 'init', 'frr', *self.SUCCESSORS_13}
        assert params.sre_docker_image('base12') == f'{ns}/base12:1.36'
        assert params.sre_docker_image() == f'{ns}/base13:1.36'

    def test_renamed_13_are_images_of_the_tree(self):
        """Each former name has its successor in images/."""
        if not IMAGES_DIR.is_dir():
            pytest.skip(f"no {IMAGES_DIR} in this tree")
        for name, successor in self.SUCCESSORS_13.items():
            assert (IMAGES_DIR / successor / 'Dockerfile').is_file(), name

    def test_legacy_names_are_not_images_of_the_tree(self):
        """A legacy name reused by a new image of images/ would be pinned to the old tag.  An image
        is a directory with a Dockerfile: what a renamed image leaves behind in an installed tree
        (its `cache/`, kept by the files a sync excludes) is not one."""
        if not IMAGES_DIR.is_dir():
            pytest.skip(f"no {IMAGES_DIR} in this tree")
        for name in params.legacy_docker_image_versions:
            assert not (IMAGES_DIR / name / 'Dockerfile').is_file(), name
            assert name not in params.docker_image_versions, name

    @pytest.mark.parametrize('image, short', [
        ('sysreseval/netdev13:1.35', 'netdev13'),
        ('netdev13', 'netdev13'),
        ('debian:13', 'debian'),
        ('registry:5000/sysreseval/init13:1.34', 'init13'),
        ('registry:5000/sysreseval/init13', 'init13'),
        ('ghcr.io/site/monitoring13@sha256:0123abcd', 'monitoring13'),
        ('ghcr.io/site/monitoring13:2@sha256:0123abcd', 'monitoring13'),
    ])
    def test_short_name(self, image, short):
        """The key of `image_weights`: the image without registry, namespace, tag and digest."""
        assert params.docker_image_short_name(image) == short

    def test_short_name_of_the_images_of_the_labs(self):
        assert params.docker_image_short_name(params.sre_docker_image('identity13')) == 'identity13'
        assert params.docker_image_short_name(params.default_docker_image) == 'base13'

    def test_the_weights_name_images_of_the_tree(self):
        """Every image `image_weights` names is one of images/ (a renamed image would silently
        weigh `default_machine_weight`), with a weight that is one."""
        if not IMAGES_DIR.is_dir():
            pytest.skip(f"no {IMAGES_DIR} in this tree")
        for name, weight in params.image_weights.items():
            assert (IMAGES_DIR / name / 'Dockerfile').is_file(), name
            assert not isinstance(weight, bool) and isinstance(weight, (int, float)) and weight >= 0, name
        assert params.default_machine_weight >= 0

    def test_params_follow_the_images_makefile(self):
        """`make images` copies the versions of images/Makefile into params.py: `VERSION` and the
        `VERSION_<image>` lines, each naming an image of images/."""
        if not (IMAGES_DIR / 'Makefile').is_file():
            pytest.skip(f"no {IMAGES_DIR}/Makefile in this tree")
        text = (IMAGES_DIR / 'Makefile').read_text()
        default = re.search(r'^VERSION[ \t]*[:?]?=[ \t]*(\S+)[ \t]*$', text, re.M).group(1)
        own = dict(re.findall(r'^VERSION_([^\s:?=]+)[ \t]*[:?]?=[ \t]*(\S+)[ \t]*$', text, re.M))
        assert params.default_docker_image_version == default
        assert params.docker_image_versions == own
        for name in own:
            assert (IMAGES_DIR / name / 'Dockerfile').is_file(), name


# --- layout and site parameters ---------------------------------------------------------------

class TestCheckoutDefaults:
    """A checkout: the values of before the layout parameters, every path under main_sre_dir."""

    def test_defaults(self):
        p = _run(_checkout())
        root = str(PARAMS_FILE.parent.parent.parent)
        assert p.install_layout == 'checkout' and p.main_sre_dir == root
        assert p.lab_dir == root + '/lab' and p.shipped_lab_dir == p.lab_dir and p.lib_dir == root + '/lib'
        assert p.authorized_src_dir == [root + '/lab', '/home']
        assert p.graphicdir == root + '/graphics' and p.fontdir == root + '/graphics/fonts'
        assert p.pdf_font_files[''] == root + '/graphics/fonts/DejaVuSans.ttf'
        assert p.sre_wrapper == root + '/bin/sre-wrapper' and p.sre_exe == root + '/sbin/sre'
        assert p.sysreseval_exe == root + '/bin/sysreseval'
        assert p.translations_dirs == [root + '/translations', root + '/translations']
        assert p.locale_dirs == [root + '/locale', root + '/locale']
        assert p.sre_user_public_dir == '/home/sre' and p.sre_pub_dir == '/var/lib/sre'
        assert p.archive_dirs == ['/var/lib/sre/archives'] and p.sre_projects_dir == '/var/lib/sre/projects'
        assert p.sre_uid == 1100 and p.sre_gid == 1100 and p.docker_gid == 988
        assert p.self_update_allowed is True and p.site_params_file is None
        assert p.check_project_owner is True
        assert 'make network-plugin' in p.network_plugin_hint and 'make venv' in p.kathara_hint
        # the Podman engine: the commands of a checkout
        assert f'`make podman-setup` in {root}, as root' in p.podman_setup_hint
        assert p.vde_switch_hint == f'build it with `make vde-switch` in {root}'
        assert p.cable_hint == f'build it with `make sre-cable` in {root}' and p.cable_program == root + '/bin/sre-cable'
        assert f'`make venv` in {root}' in p.kathara_missing_hint and '`make podman-setup`' in p.kathara_missing_hint
        assert p.vde_switch_program == root + '/bin/sre-vde-switch' and p.podman_dir == '/var/lib/sre/podman'
        # a start never looks for an image in the store of another engine unless the site says so
        assert p.images_from_other_stores is False
        # and when it does, the store of every engine is a source unless the site leaves one out
        assert p.images_never_copied_from == () and p.engines_never_copied_from() == ()
        left_out = _run(_checkout(images_never_copied_from='("kathara-kvm",)'))
        assert left_out.engines_never_copied_from() == ('kathara-kvm',)
        # a prune of the images keeps those of the labs and those in use, and no other
        assert p.images_kept_by_prune == ()
        # the web agent preloads the images of Podman and of Docker, those of the two the host
        # allows, and not those of the virtual machine of the kathara-kvm engine
        assert _run(_checkout(container_engine='"kathara"')).host_preload_engines('pc1') == ('kathara',)
        every = _run(_checkout(container_engines_allowed='("kathara", "podman", "kathara-kvm")'))
        assert every.host_preload_engines('pc1') == ('podman', 'kathara')
        # root is given up before the code of a lab on the hosts whose engines need none, unless
        # the site says otherwise (a host that allows Kathara is not concerned)
        assert p.root_only_at_entry is True
        # no engine named: each host says which is its own (TestTheEngineOfAHostWithoutOne)
        assert p.container_engine is None and p.container_engine_by_host == {}
        # the kathara-kvm engine: its directory, which is not in the one of the account the
        # code of a lab runs as (units of root work for it), and the commands of a checkout
        assert p.kvm_dir == '/var/lib/sre-kvm' and p.kvm_user == 'sre-kvm'
        assert _run(_checkout(sre_pub_dir='"/srv/sre"')).kvm_dir == '/srv/sre-kvm'
        assert _run(_checkout(kvm_dir='"/data/vm"')).kvm_dir == '/data/vm'
        # the state files of the web agent (root): beside the directory of the account as well,
        # where they were until 2026-12 (the name of that directory, taken over by the agent)
        assert p.agent_state_dir == '/var/lib/sre-agent' and p.agent_former_state_dir_name == 'web-agent'
        assert _run(_checkout(sre_pub_dir='"/srv/sre"')).agent_state_dir == '/srv/sre-agent'
        assert f'`make kvm-setup` then `make kvm-image` in {root}, as root' in p.kvm_setup_hint
        assert p.kvm_docker_socket == '/run/sre-kvm/docker.sock' and p.kvm_state_file == '/run/sre-kvm/state'
        assert p.kvm_observe_socket == '/run/sre-kvm/vm/observe.sock' and p.kvm_unit == 'sre-kvm.service'
        # its memory and its processors follow the host (None: half of each)
        assert (p.kvm_memory_mb, p.kvm_cpus, p.kvm_disk_gb, p.kvm_idle_seconds, p.kvm_start_timeout) == (None, None, 40, 300, 90)
        # the memory of its guest: what the machines of the labs leave it, the file cache it keeps
        assert (p.kvm_spare_mb, p.kvm_cache_mb) == (256, 512)
        # the Docker of its guest pulls straight from the registries unless a site names its mirror
        assert p.kvm_docker_config is None
        assert p.web_dir == root + '/web' and p.web_config_file == '/etc/sreweb/web.toml'
        assert p.agent_config_file == '/etc/sreweb/agent.toml'

    def test_site_values_patched_in_place_win(self):
        """scripts/install.sh replaces the lines: a literal is never overridden by the derivation."""
        text = _checkout(sre_user_public_dir='"/srv/shared"',
                         authorized_src_dir="['/opt/labs', '/home']", archive_dirs="['/srv/archives']")
        p = _run(text)
        assert p.sre_user_public_dir == '/srv/shared'
        assert p.authorized_src_dir == ['/opt/labs', '/home'] and p.archive_dirs == ['/srv/archives']

    def test_no_site_file_on_a_checkout(self, tmp_path, monkeypatch):
        """Without site_params_file, /etc/sysreseval/params.py is never read on a checkout."""
        monkeypatch.setenv('SRE_SITE_PARAMS', str(tmp_path / 'ignored.py'))
        p = _run(_checkout())
        assert p.site_params_file is None


class TestMemoryOfTheVirtualMachine:
    """`kvm_memory_of_host()`: what the virtual machine of the kathara-kvm engine may take on a
    host, the one figure the set-up of the engine and the web agent both use."""

    @staticmethod
    def meminfo(tmp_path, total_kb):
        path = tmp_path / 'meminfo'
        path.write_text(f"MemFree:         1000000 kB\nMemTotal:       {total_kb} kB\nMemAvailable:    900000 kB\n")
        return str(path)

    @pytest.mark.parametrize('total_kb, expected', [
        (16152900, 8192),       # a workstation of 16 GiB shows 15.4 of them
        (16152900 - 40000, 8192),   # ... and the same after an update of its kernel
        (16777216, 8192),       # exactly 16 GiB
        (8040000, 4096),        # 8 GiB: what the parameter was before it followed the host
        (32800000, 16384),      # 32 GiB
        (17600000, 8704),       # 17 GiB: half of an odd number
        (3900000, 2048),        # 4 GiB
        (1900000, 2048),        # never less: the guest takes about 1 GiB for itself
    ])
    def test_half_of_the_memory_of_the_host(self, tmp_path, monkeypatch, total_kb, expected):
        monkeypatch.setattr(params, 'kvm_memory_mb', None)
        assert params.kvm_memory_of_host(self.meminfo(tmp_path, total_kb)) == expected

    def test_the_parameter_when_it_is_a_number(self, tmp_path, monkeypatch):
        monkeypatch.setattr(params, 'kvm_memory_mb', 3072)
        assert params.kvm_memory_of_host(self.meminfo(tmp_path, 16152900)) == 3072
        assert params.kvm_memory_of_host('/nonexistent/meminfo') == 3072

    @pytest.mark.parametrize('value', [0, -4096, True, '4096', 4096.0])
    def test_a_value_that_is_no_number_of_mib_is_the_default(self, tmp_path, monkeypatch, value):
        """The set-up script refuses such a value; whoever asks later gets the default."""
        monkeypatch.setattr(params, 'kvm_memory_mb', value)
        assert params.kvm_memory_of_host(self.meminfo(tmp_path, 16152900)) == 8192

    @pytest.mark.parametrize('text', ['', 'MemFree: 5 kB\n', 'MemTotal:\n', 'MemTotal: much kB\n'])
    def test_a_host_whose_memory_cannot_be_read(self, tmp_path, monkeypatch, text):
        monkeypatch.setattr(params, 'kvm_memory_mb', None)
        path = tmp_path / 'meminfo'
        path.write_text(text)
        assert params.kvm_memory_of_host(str(path)) == params.kvm_memory_fallback_mb == 4096
        assert params.kvm_memory_of_host(str(tmp_path / 'none')) == 4096

    def test_on_this_host(self, monkeypatch):
        monkeypatch.setattr(params, 'kvm_memory_mb', None)
        memory = params.kvm_memory_of_host()
        assert isinstance(memory, int) and memory >= params.kvm_memory_least_mb == 2048 and memory % 512 == 0


class TestFhsLayout:
    """What debian/rules installs: install_layout = "fhs" and the ids read from the accounts."""

    @pytest.fixture
    def fhs(self, monkeypatch):
        monkeypatch.setattr(pwd, 'getpwnam', lambda name: SimpleNamespace(pw_uid=107, pw_gid=113) if name == 'sre'
                            else (_ for _ in ()).throw(KeyError(name)))
        monkeypatch.setattr(grp, 'getgrnam', lambda name: SimpleNamespace(gr_gid=992) if name == 'docker'
                            else (_ for _ in ()).throw(KeyError(name)))
        return _checkout(install_layout='"fhs"', sre_uid='None', sre_gid='None', docker_gid='None',
                         site_params_file='"/nonexistent/sysreseval/params.py"')

    def test_layout(self, fhs):
        p = _run(fhs, file=FHS_FILE)
        assert p.main_sre_dir == '/usr/lib/sysreseval' and p.lib_dir == '/usr/lib/sysreseval/lib'
        assert p.lab_dir == '/var/lib/sre/lab' and p.shipped_lab_dir == '/usr/share/sysreseval/lab'
        assert p.authorized_src_dir == ['/var/lib/sre/lab', '/usr/share/sysreseval/lab', '/home']
        assert p.graphicdir == '/usr/share/sysreseval/graphics'
        assert p.fontdir == '/usr/share/fonts/truetype/dejavu'
        assert p.pdf_mono_font_files['B'] == '/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf'
        assert p.sre_wrapper == '/usr/bin/sre-wrapper' and p.sre_exe == '/usr/sbin/sre'
        assert p.sysreseval_exe == '/usr/bin/sysreseval'
        assert p.translations_dirs == ['/usr/share/sysreseval/translations'] and p.locale_dirs == ['/usr/share/locale']
        assert p.sre_user_public_dir == '/var/lib/sre/home' and p.archive_dirs == ['/var/lib/sre/archives']
        assert p.exetests_path == '/usr/lib/sysreseval/lib/exetests.py'
        assert p.self_update_allowed is False
        assert 'sysreseval-network-plugin' in p.network_plugin_hint and 'python3-kathara' in p.kathara_hint
        # the Podman engine: the commands and the paths of the package sysreseval-podman
        assert '`sysreseval-podman-setup`, as root' in p.podman_setup_hint and 'make' not in p.podman_setup_hint
        assert p.vde_switch_hint == p.cable_hint == 'install the package sysreseval-podman'
        assert p.kathara_missing_hint.startswith('install the package sysreseval-podman (the Podman engine')
        assert 'python3-kathara and docker.io' in p.kathara_missing_hint
        assert '/etc/sysreseval/params.py' in p.kathara_missing_hint
        assert p.vde_switch_program == '/usr/lib/sysreseval/bin/sre-vde-switch'
        assert p.cable_program == '/usr/lib/sysreseval/bin/sre-cable'
        assert p.podman_dir == '/var/lib/sre/podman'
        # the kathara-kvm engine is not in the packages yet: the hint says so
        assert p.kvm_dir == '/var/lib/sre-kvm' and 'not in the packages yet' in p.kvm_setup_hint
        assert p.web_dir == '/usr/share/sysreseval/web' and p.web_config_file == '/etc/sysreseval/web.toml'
        assert p.agent_config_file == '/etc/sysreseval/agent.toml'

    def test_ids_from_the_accounts(self, fhs):
        p = _run(fhs, file=FHS_FILE)
        assert (p.sre_uid, p.sre_gid, p.docker_gid) == (107, 113, 992)

    def test_ids_fallbacks(self, fhs, monkeypatch, tmp_path):
        monkeypatch.setattr(pwd, 'getpwnam', lambda name: (_ for _ in ()).throw(KeyError(name)))
        monkeypatch.setattr(grp, 'getgrnam', lambda name: (_ for _ in ()).throw(KeyError(name)))
        p = _run(_set(fhs, docker_socket_path=f'"{tmp_path}/none"'), file=FHS_FILE)
        assert (p.sre_uid, p.sre_gid, p.docker_gid) == (1100, 1100, 1100)
        sock = tmp_path / 'docker.sock'
        sock.write_text('')
        p = _run(_set(fhs, docker_socket_path=f'"{sock}"'), file=FHS_FILE)
        assert p.docker_gid == sock.stat().st_gid

    def test_default_site_file(self, fhs):
        p = _run(fhs, file=FHS_FILE)
        assert p.site_params_file == '/nonexistent/sysreseval/params.py'
        p = _run(_set(fhs, site_params_file='None'), file=FHS_FILE)
        assert p.site_params_file == '/etc/sysreseval/params.py'

    def test_the_archive_directories_of_a_host(self, fhs, monkeypatch):
        monkeypatch.setattr(socket, 'gethostname', lambda: 'pc12.example.org')
        by_host = '{"pc12": ["/var/lib/sre/archives@@@day"], "pc13": None}'
        p = _run(_set(fhs, archive_dirs_by_host=by_host), file=FHS_FILE)
        assert p.archive_dirs == ['/var/lib/sre/archives@@@day'] and p.archive_dirs_entry_of_host() == 'pc12'
        monkeypatch.setattr(socket, 'gethostname', lambda: 'pc13')
        assert _run(_set(fhs, archive_dirs='["/srv/all"]', archive_dirs_by_host=by_host),
                    file=FHS_FILE).archive_dirs == ['/var/lib/sre/archives']


class TestTheEngineOfAHostWithoutOne:
    """`container_engine = None`, the line of the repository: the host itself says which engine is
    its own.  Podman, but for a host that runs Docker and was never prepared for Podman."""

    HOST = 'pc1.example.org'

    @pytest.fixture(params=['checkout', 'fhs'])
    def layout(self, request, tmp_path):
        """`layout(**values)` runs the params.py of a layout whose three places (the mark of a
        prepared host, the socket of Docker, its daemon) are in the directory of the test."""
        def run(**values):
            text = _checkout(**{'docker_socket_path': f'"{tmp_path}/docker.sock"', **values})
            file = str(PARAMS_FILE)
            if request.param == 'fhs':
                text = _set(text, install_layout='"fhs"', site_params_file='"/nonexistent/params.py"')
                file = FHS_FILE
            p = _run(text, file=file)
            # (the functions read the names of their module: the namespace the text ran in)
            names = p.default_container_engine.__globals__
            names['podman_setup_mark'] = str(tmp_path / 'mark')
            names['docker_daemon_programs'] = (str(tmp_path / 'dockerd'),)
            return p
        run.packages = request.param == 'fhs'
        return run

    def test_a_prepared_host_uses_podman(self, layout, tmp_path):
        (tmp_path / 'mark').write_text('')
        assert layout().host_container_engine(self.HOST) == 'podman'
        # with Docker beside it too: who prepared the host asked for Podman
        (tmp_path / 'docker.sock').write_text('')
        (tmp_path / 'dockerd').write_text('')
        p = layout()
        assert p.host_allowed_engines(self.HOST) == ('podman',) and p.host_gives_root_up(self.HOST) is True

    @pytest.mark.parametrize('there', ['docker.sock', 'dockerd'])
    def test_a_docker_host_never_prepared_keeps_kathara(self, layout, tmp_path, there):
        """An installation of before, updated.  The socket alone, or the program alone: a daemon
        that is stopped does not change the engine of its host."""
        (tmp_path / there).write_text('')
        p = layout()
        assert p.host_allowed_engines(self.HOST) == ('kathara',) and p.host_gives_root_up(self.HOST) is False

    def test_a_host_with_neither(self, layout):
        """The message of the engine then says what to do: `make podman-setup` on a checkout, the
        package sysreseval-podman with the packages (kathara_missing_hint)."""
        assert layout().host_container_engine(self.HOST) == ('kathara' if layout.packages else 'podman')

    def test_an_engine_that_is_named_is_the_one(self, layout, tmp_path):
        """A site that chose Podman never falls back to Docker, nor the other way round."""
        (tmp_path / 'docker.sock').write_text('')
        p = layout(container_engine='"podman"')
        assert p.host_container_engine(self.HOST) == 'podman' and p.host_engine_is_chosen(self.HOST) is True
        (tmp_path / 'mark').write_text('')
        p = layout(container_engine='"kathara"')
        assert p.host_container_engine(self.HOST) == 'kathara' and p.host_engine_is_chosen(self.HOST) is True

    def test_a_host_the_table_leaves_to_itself(self, layout, tmp_path):
        """`None` in container_engine_by_host means the same for one host."""
        (tmp_path / 'docker.sock').write_text('')
        p = layout(container_engine='"podman"', container_engine_by_host='{"pc1": None}')
        assert p.host_container_engine(self.HOST) == 'kathara' and p.host_engine_is_chosen(self.HOST) is False
        assert p.host_container_engine('pc2') == 'podman' and p.host_engine_is_chosen('pc2') is True

    def test_the_account_of_the_labs_cannot_change_the_answer(self, layout, tmp_path):
        """The engine decides whether root is given up before the code of a lab runs: the answer
        never comes from a directory of the account, which could rename the store of Podman."""
        (tmp_path / 'mark').write_text('')
        (tmp_path / 'docker.sock').write_text('')
        store = tmp_path / 'podman'
        store.mkdir()
        p = layout(podman_dir=f'"{store}"')
        assert p.host_gives_root_up(self.HOST) is True
        store.rename(tmp_path / 'elsewhere')
        assert p.host_gives_root_up(self.HOST) is True

    def test_the_places_looked_at(self):
        """Files only root writes: none of them under the directories of the account."""
        p = _run(_checkout())
        packages = _run(_set(_checkout(), install_layout='"fhs"', site_params_file='"/nonexistent/params.py"'),
                        file=FHS_FILE)
        assert p.podman_setup_mark == '/etc/modules-load.d/sre-podman.conf'
        assert packages.podman_setup_mark == '/usr/sbin/sysreseval-podman-setup'
        for place in (p.podman_setup_mark, packages.podman_setup_mark, *p.docker_daemon_programs):
            assert place.startswith(('/etc/', '/usr/')), place


class TestArchiveDirsByHost:
    """archive_dirs_by_host: the archive directories of the hosts that differ from archive_dirs.
    Their entry replaces it, and once params.py is imported archive_dirs is what THIS host uses."""

    @pytest.fixture(autouse=True)
    def host(self, monkeypatch):
        monkeypatch.setattr(socket, 'gethostname', lambda: 's17.example.org')

    @staticmethod
    def dirs(**values):
        return _run(_checkout(**values)).archive_dirs

    def test_no_table_by_default(self):
        p = _run(_checkout())
        assert p.archive_dirs_by_host == {} and p.archive_dirs == ['/var/lib/sre/archives']
        assert p.archive_dirs_entry_of_host() is None

    @pytest.mark.parametrize('name', ['s17.example.org', 's17'])
    def test_the_entry_of_the_host_replaces_the_directories_of_the_site(self, name):
        """Found by the name the machine gives itself, then by that name cut at its first dot."""
        p = _run(_checkout(archive_dirs='["/srv/all", "/srv/more"]',
                           archive_dirs_by_host=f'{{"{name}": ["/srv/s17@@@day"], "s16": ["/srv/s16"]}}'))
        assert p.archive_dirs == ['/srv/s17@@@day']                 # not added to those of the site
        assert p.split_archive_dir(p.archive_dirs[0]) == ('/srv/s17', True, False, False)
        assert p.archive_dirs_entry_of_host() == name
        assert not hasattr(p, '_entry') and not hasattr(p, '_d')    # (nothing left for `sre update` to merge)

    def test_the_whole_name_first(self):
        p = _run(_checkout(archive_dirs_by_host='{"s17": ["/srv/short"], "s17.example.org": ["/srv/whole"]}'))
        assert p.archive_dirs == ['/srv/whole'] and p.archive_dirs_entry_of_host() == 's17.example.org'

    def test_a_host_the_table_does_not_name(self):
        by_host = '{"s16": ["/srv/s16"], "s170": ["/srv/s170"], "example.org": ["/srv/domain"]}'
        p = _run(_checkout(archive_dirs='["/srv/all"]', archive_dirs_by_host=by_host))
        assert p.archive_dirs == ['/srv/all'] and p.archive_dirs_entry_of_host() is None
        assert self.dirs(archive_dirs_by_host=by_host) == ['/var/lib/sre/archives']     # the default of the layout

    def test_none_in_an_entry_is_the_default(self):
        """What None means in archive_dirs: the archives directory of sre_pub_dir."""
        p = _run(_checkout(archive_dirs='["/srv/all"]', archive_dirs_by_host='{"s17": None}'))
        assert p.archive_dirs == ['/var/lib/sre/archives'] and p.archive_dirs_entry_of_host() == 's17'

    def test_one_directory_without_a_list(self):
        assert self.dirs(archive_dirs_by_host='{"s17": "/srv/s17@@@day"}') == ['/srv/s17@@@day']
        assert self.dirs(archive_dirs_by_host='{"s17": Path("/srv/s17")}') == [Path('/srv/s17')]
        assert self.dirs(archive_dirs='"/srv/all"') == ['/srv/all']         # the parameter of the site too
        assert self.dirs(archive_dirs='Path("/srv/all")') == [Path('/srv/all')]

    def test_a_tuple_and_an_empty_list(self):
        assert self.dirs(archive_dirs_by_host='{"s17": ("/srv/a", Path("/srv/b"))}') == ['/srv/a', Path('/srv/b')]
        # a host that writes no archive (but those a lab asks for itself)
        assert self.dirs(archive_dirs='["/srv/all"]', archive_dirs_by_host='{"s17": []}') == []

    def test_the_parameter_of_the_site_is_left_as_it_is_written(self):
        """Only the entry of a host is made a list: a site that wrote a tuple keeps it."""
        assert self.dirs(archive_dirs='("/srv/a", "/srv/b")') == ('/srv/a', '/srv/b')

    def test_in_the_site_parameters_file(self, tmp_path):
        """The table of a Debian host is there; its default follows the sre_pub_dir of the file."""
        site = tmp_path / 'params.py'
        site.write_text('sre_pub_dir = "/srv/sre"\n'
                        'archive_dirs_by_host = {"s17": [sre_pub_dir + "/archives@@@day", "/home/a"], "s16": None}\n')
        p = _run(_checkout(site_params_file=f'"{site}"'))
        assert p.archive_dirs == ['/srv/sre/archives@@@day', '/home/a'] and p.archive_dirs_entry_of_host() == 's17'
        site.write_text('sre_pub_dir = "/srv/sre"\narchive_dirs = ["/srv/all"]\narchive_dirs_by_host = {"s17": None}\n')
        assert _run(_checkout(site_params_file=f'"{site}"')).archive_dirs == ['/srv/sre/archives']
        site.write_text('archive_dirs = ["/srv/all"]\narchive_dirs_by_host = {"s16": ["/srv/s16"]}\n')
        assert _run(_checkout(site_params_file=f'"{site}"')).archive_dirs == ['/srv/all']

    @pytest.mark.parametrize('table', ['[("s17", ["/srv/s17"])]', '"s17"', '5', 'None'])
    def test_a_table_that_is_no_dictionary(self, table):
        with pytest.raises(SystemExit) as e:
            self.dirs(archive_dirs_by_host=table)
        assert str(e.value) == (f"sre: archive_dirs_by_host = {eval(table)!r} in params.py: a dictionary is expected "
                                f"(host name -> archive directories)")

    @pytest.mark.parametrize('entry', ['5', '[5]', '["/srv/a", ""]', '[None]', '{"/srv/a": 1}', '""', '[["/srv/a"]]',
                                       'True', '{"/srv/a"}'])
    def test_an_entry_of_this_host_that_is_no_list_of_directories(self, entry):
        with pytest.raises(SystemExit) as e:
            self.dirs(archive_dirs_by_host=f'{{"s17": {entry}}}')
        assert str(e.value) == (f"sre: archive_dirs_by_host['s17'] = {eval(entry)!r} in params.py: a list of "
                                f"directories is expected")

    def test_the_message_names_the_key_of_the_table(self):
        with pytest.raises(SystemExit) as e:
            self.dirs(archive_dirs_by_host='{"s17.example.org": 5}')
        assert str(e.value).startswith("sre: archive_dirs_by_host['s17.example.org'] = 5 in params.py")

    def test_a_wrong_entry_of_another_host_is_not_looked_at(self):
        assert self.dirs(archive_dirs='["/srv/all"]', archive_dirs_by_host='{"s16": 5, "x": [""]}') == ['/srv/all']

    def test_the_entry_of_any_host(self, monkeypatch):
        """archive_dirs_entry_of_host(): the question for a host name (this host without one)."""
        monkeypatch.setattr(params, 'archive_dirs_by_host', {'s17': ['/srv/s17'], 'x01.example.org': None})
        assert params.archive_dirs_entry_of_host('s17') == 's17'
        assert params.archive_dirs_entry_of_host('s17.example.org') == 's17'
        assert params.archive_dirs_entry_of_host('x01.example.org') == 'x01.example.org'
        assert params.archive_dirs_entry_of_host('x01') is None         # a short name finds no whole one
        assert params.archive_dirs_entry_of_host('s170') is None
        assert params.archive_dirs_entry_of_host() == 's17'
        monkeypatch.setattr(params, 'archive_dirs_by_host', {})
        assert params.archive_dirs_entry_of_host() is None


class TestSiteParams:
    """The site parameters file: executed between the base and the derived parameters."""

    def _text(self, site_file):
        return _checkout(site_params_file=f'"{site_file}"')

    def test_overrides_and_derivations(self, tmp_path):
        site = tmp_path / 'params.py'
        site.write_text('admin_gids = [42]\nsre_pub_dir = "/srv/sre"\nlab_dir = "/srv/labs"\n'
                        'execute_commands_on_host = False\ncheck_project_owner = False\n')
        p = _run(self._text(site))
        assert p.admin_gids == [42] and p.execute_commands_on_host is False
        assert p.check_project_owner is False
        assert p.sre_pub_dir == '/srv/sre' and p.sre_projects_dir == '/srv/sre/projects'
        assert p.archive_dirs == ['/srv/sre/archives'] and p.save_tmp_dir == '/srv/sre/tmp'
        assert p.agent_state_dir == '/srv/sre-agent'
        assert p.lab_dir == '/srv/labs' and p.authorized_src_dir == ['/srv/labs', '/home']

    def test_missing_file_is_ignored(self, tmp_path):
        p = _run(self._text(tmp_path / 'none.py'))
        assert p.site_params_file == str(tmp_path / 'none.py') and p.admin_gids == [2000]

    def test_syntax_error_names_the_line(self, tmp_path):
        site = tmp_path / 'params.py'
        site.write_text('admin_gids = [2000]\nadmin_uids = [\n')
        with pytest.raises(SystemExit) as e:
            _run(self._text(site))
        assert str(site) in str(e.value) and ':' in str(e.value)

    def test_exception_names_the_line(self, tmp_path):
        site = tmp_path / 'params.py'
        site.write_text('admin_gids = [2000]\nadmin_uids = no_such_name\n')
        with pytest.raises(SystemExit) as e:
            _run(self._text(site))
        assert f'{site}:2: NameError' in str(e.value)

    def test_writable_by_others_is_refused(self, tmp_path):
        site = tmp_path / 'params.py'
        site.write_text('admin_gids = [42]\n')
        site.chmod(0o666)
        with pytest.raises(SystemExit) as e:
            _run(self._text(site))
        assert 'writable' in str(e.value)

    def test_env_override_in_debug_mode(self, tmp_path, monkeypatch):
        site = tmp_path / 'params.py'
        site.write_text('admin_gids = [7]\n')
        monkeypatch.setenv('SRE_SITE_PARAMS', str(site))
        monkeypatch.delenv('SRE_WRAPPER', raising=False)
        monkeypatch.delenv('SRE_PUB_DIR', raising=False)
        assert _run(_checkout()).admin_gids == [2000]      # not in debug mode
        p = _run(_checkout(debug_mode='True'))
        assert p.admin_gids == [7] and p.site_params_file == str(site)
        monkeypatch.setenv('SRE_SITE_PARAMS', '')
        p = _run(_checkout(debug_mode='True', site_params_file=f'"{site}"'))
        assert p.admin_gids == [2000] and p.site_params_file is None
