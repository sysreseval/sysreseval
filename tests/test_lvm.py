"""lib/lvm.py: the reports of LVM 2.03.31 as a grader reads them.  tests/mock_data/lvm/reports.json holds the real reports of
a machine with a RAID 1 whose disk is gone, two groups of one name and volumes that are not active."""
import json
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import lvm  # noqa: E402
from sysadmin import marked_cmd, parse_marked  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'lvm' / 'reports.json'
MIB = lvm.MIB


@pytest.fixture(scope='module')
def degraded():
    return lvm.Storage(**{kind: json.dumps(report) for kind, report in json.loads(MOCK.read_text()).items()})


def _lvs(*rows):
    """A report of lvs with these rows, the other fields as LVM writes them for a plain volume."""
    base = {"vg_name": "office", "vg_uuid": "G1", "lv_name": "docs", "lv_path": "/dev/office/docs",
            "lv_dm_path": "/dev/mapper/office-docs", "lv_size": str(100 * MIB), "lv_layout": "linear", "lv_role": "public",
            "origin": "", "pool_lv": "", "data_percent": "", "sync_percent": "", "lv_permissions": "writeable",
            "lv_active": "active", "lv_health_status": "", "lv_autoactivation": "enabled", "cache_mode": "",
            "segtype": "linear", "data_stripes": "1", "stripe_size": "0", "devices": "/dev/ubdb(0)"}
    return json.dumps({"report": [{"lv": [{**base, **row} for row in rows]}]})


VGS = json.dumps({"report": [{"vg": [{"vg_name": "office", "vg_uuid": "G1", "vg_extent_size": "4194304", "vg_size": "1",
                                      "vg_free": "0", "pv_count": "1", "vg_missing_pv_count": "0",
                                      "vg_autoactivation": "enabled"}]}]})


def _mounts(*mounts):
    return json.dumps({"filesystems": [dict(zip(("source", "target", "fstype", "options"), m)) for m in mounts]})


class TestReports:
    def test_groups(self, degraded):
        assert degraded.group('m').extent_size == 4 * MIB and degraded.group('m').missing == 0
        assert degraded.group('rr').missing == 1
        assert degraded.disks('m') == {'/dev/ubdc', '/dev/ubdd'}
        assert degraded.disks('rr') == {'/dev/ubde', lvm.MISSING}

    def test_two_groups_of_one_name_are_no_group(self, degraded):
        assert degraded.group('w') is None and degraded.volume('w', 'w') is None and degraded.disks('w') == set()
        old, new = degraded.group_on('/dev/ubdh'), degraded.group_on('/dev/ubdi')
        assert old.name == new.name == 'w' and old.uuid != new.uuid

    def test_a_disk_without_a_group(self, degraded):
        assert degraded.group_on('/dev/ubdz') is None and degraded.physical_volume('/dev/ubdz') is None

    def test_a_volume(self, degraded):
        doc = degraded.volume('m', 'doc')
        assert (doc.size, doc.segment_type, doc.active, doc.health) == (100 * MIB, 'linear', True, '')
        assert degraded.disks_of(doc) == {'/dev/ubdc'} and not doc.is_snapshot and not doc.in_sync

    def test_a_mirror_whose_disk_is_gone(self, degraded):
        d = degraded.volume('rr', 'd')
        assert d.layout == {'raid', 'raid1'} and d.health == 'partial' and d.in_sync
        assert degraded.disks_of(d) == {'/dev/ubde', lvm.MISSING}
        assert degraded.volume('rr', 'd_rimage_0').hidden

    @pytest.mark.parametrize('text', ['', None, 'x', '{', '[]', '{"report": 3}', '{"report": [{"lv": [1, null]}]}', '{"report": []}'])
    def test_what_is_no_report(self, text):
        st = lvm.Storage(pvs=text, vgs=text, lvs=text, mounts=text, fstab=text, fs=text)
        assert (st.groups, st.volumes, st.physical_volumes, st.mounts, st.fstab, st.file_systems) == ([], [], [], [], [], {})
        assert st.volume('office', 'docs') is None and st.disks('office') == set()

    def test_nothing_is_told_of_no_volume(self, degraded):
        assert degraded.disks_of(None) == set() and degraded.snapshots(None) == [] and not degraded.fills(None)
        assert not degraded.mounted(None, '/') and not degraded.in_fstab(None, '/')
        assert degraded.file_system(None).size is None


class TestVolumes:
    def test_a_volume_in_two_segments(self):
        st = lvm.Storage(vgs=VGS, lvs=_lvs({"devices": "/dev/ubdb(0)"}, {"devices": "/dev/ubdc(12)"}, {"devices": "/dev/ubdb(80)"}))
        assert len(st.volumes) == 1 and st.volumes[0].devices == ('/dev/ubdb', '/dev/ubdc')
        assert st.disks_of(st.volume('office', 'docs')) == {'/dev/ubdb', '/dev/ubdc'}

    def test_the_disks_of_a_thin_volume_are_those_of_its_pool(self):
        st = lvm.Storage(vgs=VGS, lvs=_lvs(
            {"lv_name": "site", "segtype": "thin", "pool_lv": "stock", "devices": ""},
            {"lv_name": "stock", "segtype": "thin-pool", "devices": "stock_tdata(0)"},
            {"lv_name": "[stock_tdata]", "devices": "/dev/ubdc(1)"}))
        assert st.disks_of(st.volume('office', 'site')) == {'/dev/ubdc'}

    def test_a_loop_of_devices_ends(self):
        st = lvm.Storage(vgs=VGS, lvs=_lvs({"lv_name": "a", "devices": "b(0)"}, {"lv_name": "b", "devices": "a(0)"}))
        assert st.disks_of(st.volume('office', 'a')) == set()

    def test_snapshots(self):
        st = lvm.Storage(vgs=VGS, lvs=_lvs(
            {}, {"lv_name": "old", "origin": "docs", "lv_role": "public,snapshot,thicksnapshot", "lv_permissions": "read-only"},
            {"lv_name": "thin", "origin": "docs", "lv_role": "public,snapshot,thinsnapshot"}, {"lv_name": "other"}))
        old, thin = st.snapshots(st.volume('office', 'docs'))
        assert (old.name, old.read_only, old.is_thin_snapshot) == ('old', True, False)
        assert (thin.name, thin.read_only, thin.is_thin_snapshot) == ('thin', False, True)

    def test_a_read_only_volume_turned_on_read_only(self):
        st = lvm.Storage(vgs=VGS, lvs=_lvs({"lv_permissions": "read-only-override"}))
        assert st.volumes[0].read_only


class TestFileSystems:
    LVS = _lvs({})

    def _storage(self, **kwargs):
        st = lvm.Storage(vgs=VGS, lvs=self.LVS, **kwargs)
        return st, st.volume('office', 'docs')

    @pytest.mark.parametrize('source', ['/dev/mapper/office-docs', '/dev/office/docs'])
    def test_mounted(self, source):
        st, docs = self._storage(mounts=_mounts((source, '/srv/docs', 'ext4', 'rw,relatime')))
        assert st.mounted(docs, '/srv/docs') and st.mounted(docs, '/srv/docs', 'ext4')
        assert not st.mounted(docs, '/srv/docs', 'xfs') and not st.mounted(docs, '/srv')

    def test_only_the_last_mount_of_a_directory_is_seen(self):
        st, docs = self._storage(mounts=_mounts(('/dev/office/docs', '/srv/docs', 'ext4', 'rw'), ('x', '/srv/docs', 'tmpfs', 'rw')))
        assert not st.mounted(docs, '/srv/docs')

    def test_the_mounts_are_a_tree(self):
        tree = {"filesystems": [{"source": "/dev/ubda", "target": "/", "fstype": "ext4", "options": "rw", "children": [
            {"source": "/dev/mapper/office-docs", "target": "/srv/docs", "fstype": "ext4", "options": "ro"}]}]}
        st, docs = self._storage(mounts=json.dumps(tree))
        assert st.mount_of(docs, '/srv/docs').options == {'ro'}

    @pytest.mark.parametrize('fstype, options, right', [('ext4', 'defaults', True), ('auto', 'defaults,nofail', True),
                                                        ('ext4', 'noauto', False), ('ext4', 'rw,noauto,nofail', False),
                                                        ('xfs', 'defaults', False)])
    def test_fstab(self, fstype, options, right):
        st, docs = self._storage(fstab=_mounts(('/dev/office/docs', '/srv/docs', fstype, options)))
        assert st.in_fstab(docs, '/srv/docs', 'ext4') is right

    @pytest.mark.parametrize('blocks, fills', [(25600, True), (25601, False), (25600 - 2048, True), (25600 - 2049, False)])
    def test_fills(self, blocks, fills):
        st, docs = self._storage(fs=f"/dev/office/docs ext4 4096 {blocks}\n")
        assert st.fills(docs) is fills

    def test_a_volume_without_a_file_system(self):
        st, docs = self._storage(fs="/dev/office/docs -  \n")
        assert st.file_system(docs) == lvm.FileSystem('', None) and not st.fills(docs)


class TestFiles:
    def test_settings(self):
        out = "thin_pool_autoextend_threshold=70\nthin_pool_autoextend_percent=25\n"
        assert lvm.parse_settings(out) == {'thin_pool_autoextend_threshold': '70', 'thin_pool_autoextend_percent': '25'}
        assert lvm.parse_settings('  Configuration node activation/x not found') == {} == lvm.parse_settings(None)

    def test_random_uuid(self):
        assert re.fullmatch(r'\w{6}(-\w{4}){5}-\w{6}', lvm.random_uuid())
        assert lvm.random_uuid(random.Random(1)) == lvm.random_uuid(random.Random(1)) != lvm.random_uuid(random.Random(2))


class TestScripts:
    def test_the_commands_hold_on_one_line(self):
        command = marked_cmd(lvm.report_cmds())
        assert '\n' not in command
        assert subprocess.run(['sh', '-n', '-c', command]).returncode == 0

    def test_the_sections_are_those_of_the_reader(self):
        text = "".join(f"===SRE-CMD {key}\n\n===SRE-CMD-RC {key} 0\n" for key in lvm.report_cmds())
        assert lvm.Storage.from_marked(parse_marked(text)).volumes == []

    @pytest.mark.skipif(shutil.which('awk') is None, reason='needs awk')
    def test_set_option(self, tmp_path):
        conf = tmp_path / 'lvm.conf'
        conf.write_text("devices {\n\t# global_filter = [ \"a|.*|\" ]\n\tglobal_filter = [ \"x\" ]\n}\nactivation {\n\tchecks = 0\n}\n")
        value = '[ "r|^/dev/ubde$|" ]'
        script = lvm.set_option('devices', 'global_filter', value).replace('/etc/lvm/lvm.conf', str(conf))
        for _ in range(2):
            assert subprocess.run(['sh', '-e', '-c', script]).returncode == 0
        assert conf.read_text() == ("devices {\n\tglobal_filter = " + value + "\n\t# global_filter = [ \"a|.*|\" ]\n}\n"
                                    "activation {\n\tchecks = 0\n}\n")

    @pytest.mark.parametrize('script', [lvm.wait_in_sync('a/b', 'c/d'), lvm.note_in_use(), lvm.use_again()])
    def test_scripts_parse(self, script):
        assert subprocess.run(['bash', '-n'], input=script, text=True).returncode == 0
