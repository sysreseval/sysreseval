"""Tests for export.py: lab.conf generation, file collection logic and informations.pdf."""
import base64
import io
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path

import pytest

from SRE import params
from SRE.common import InfoLab, QuestionDummy, QuestionForm, QuestionText, TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Machine, Network, NetAdapter, _FileOp, _AppendOp
from SRE.command import export as export_cmd
from SRE.command.export import _build_info_pdf, _build_lab_conf, _lab_display_name, _random_token


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class MockData(Data0):
    x: int = 0


RUNNING_LAB = '20260101000000@@@test/mylab@@@user'


class TwoMachineScheme(NetScheme0):
    def __init__(self, data):
        super().__init__(data=data, running_lab_name=RUNNING_LAB)
        self.net1 = Network(name='net1')
        self.net2 = Network(name='net2')
        self.m1 = Machine(name='m1', image='ubuntu:22.04')
        self.m2 = Machine(name='m2')
        NetAdapter(machine=self.m1, network=self.net1, interface=0)
        NetAdapter(machine=self.m2, network=self.net1, interface=0)
        NetAdapter(machine=self.m1, network=self.net2, interface=1)

    def initial(self):
        self.cmd('m1', 'echo hi')
        self.file('m1', '/etc/config', content=b'hello')
        self.append_to_file('m2', '/etc/hosts', content=b'10.0.0.2 m2\n')
        self.append_to_file('m2', '/etc/hosts', content=b'10.0.0.1 m1\n')


def make_scheme():
    return TwoMachineScheme(MockData(x=0))


# ---------------------------------------------------------------------------
# _lab_display_name
# ---------------------------------------------------------------------------

class TestActionExportResolvesTheName:
    def test_unknown_or_traversal_name_is_refused_before_loading(self, tmp_pub_dir, mock_sre_args, monkeypatch,
                                                                 capsys):
        """The raw argument used to reach set_all_variables_for_action: `../x` resolved
        `.private/srelab` under another directory.  Now resolved like the other commands."""
        monkeypatch.setattr(export_cmd, 'set_all_variables_for_action',
                            lambda **kwargs: pytest.fail('loaded without resolution'))
        mock_sre_args.running_lab = '../x'
        with pytest.raises(SystemExit) as e:
            export_cmd.action_export()
        assert e.value.code == 1 and "no running lab matches '../x'" in capsys.readouterr().err


class TestLabDisplayName:
    def test_last_path_component(self):
        assert _lab_display_name('20260101@@@test/mylab@@@user') == 'mylab'

    def test_strips_py_suffix(self):
        assert _lab_display_name('20260101@@@test/mylab.py@@@user') == 'mylab'

    def test_top_level_lab(self):
        assert _lab_display_name('20260101@@@standalone@@@user') == 'standalone'


# ---------------------------------------------------------------------------
# _build_lab_conf
# ---------------------------------------------------------------------------

def _flatten_ops(scheme, state):
    """Return flat {machine: [ops]} from compute_state_ops, in step order."""
    ops_by_step, _ = scheme.compute_state_ops(state)
    ops: dict = {}
    for step in sorted(ops_by_step):
        for machine, op_list in ops_by_step[step].items():
            ops.setdefault(machine, []).extend(op_list)
    return ops


class TestBuildLabConf:
    def _conf(self, extra_cmds=None):
        s = make_scheme()
        ops = _flatten_ops(s, 'initial')
        return s, ops, _build_lab_conf(s, ops, extra_cmds or {})

    def test_interface_lines_present(self):
        _, _, conf = self._conf()
        assert 'm1[0]="net1"' in conf
        assert 'm1[1]="net2"' in conf
        assert 'm2[0]="net1"' in conf

    def test_image_line(self):
        _, _, conf = self._conf()
        assert 'm1[image]="ubuntu:22.04"' in conf

    def test_exec_from_cmd_op(self):
        _, _, conf = self._conf()
        assert 'm1[exec]="echo hi"' in conf

    def test_file_and_append_ops_do_not_produce_exec(self):
        """_FileOp and _AppendOp are not emitted as [exec] lines."""
        _, _, conf = self._conf()
        # No exec line for /etc/config or /etc/hosts writes
        assert '/etc/config' not in conf
        assert '/etc/hosts' not in conf

    def test_extra_cmds_appended_after_regular(self):
        extra = {'m2': ['cat /tmp/x >> /etc/hosts', 'rm /tmp/x']}
        _, _, conf = self._conf(extra_cmds=extra)
        assert 'm2[exec]="cat /tmp/x >> /etc/hosts"' in conf
        assert 'm2[exec]="rm /tmp/x"' in conf

    def test_blank_line_between_machines(self):
        _, _, conf = self._conf()
        assert '\n\n' in conf

    def test_machines_sorted_alphabetically(self):
        _, _, conf = self._conf()
        m1_pos = conf.index('m1[')
        m2_pos = conf.index('m2[')
        assert m1_pos < m2_pos

    def test_escaped_double_quotes_in_exec(self):
        s = make_scheme()
        ops = _flatten_ops(s, 'initial')
        ops.setdefault('m1', []).append('echo "hello world"')
        conf = _build_lab_conf(s, ops, {})
        assert r'echo \"hello world\"' in conf


# ---------------------------------------------------------------------------
# Append temp file naming
# ---------------------------------------------------------------------------

class TestAppendTempFile:
    def _collect_append_info(self, scheme):
        """Run the _AppendOp pre-processing and return (append_files, append_cmds)."""
        import random
        random.seed(42)
        from SRE import params
        ops = _flatten_ops(scheme, params.initial_state_name)
        append_files = {}
        append_cmds = {}
        for machine, op_list in ops.items():
            for op in op_list:
                if not isinstance(op, _AppendOp):
                    continue
                rel = op.filename.lstrip('/')
                token = _random_token()
                temp_name = f"-{Path(rel).name}_{token}_temp"
                temp_rel = str(Path(rel).parent / temp_name)
                temp_abs = '/' + temp_rel
                append_files.setdefault(machine, {})[temp_rel] = op.content
                cmds = [f"cat {temp_abs} >> /{rel}"]
                if op.permissions is not None:
                    cmds.append(f"chmod {op.permissions:o} /{rel}")
                if op.owner is not None:
                    cmds.append(f"chown {op.owner} /{rel}")
                if op.mtime is not None:
                    cmds.append(f"touch -d '@{int(op.mtime)}' /{rel}")
                cmds.append(f"rm {temp_abs}")
                append_cmds.setdefault(machine, []).extend(cmds)
        return append_files, append_cmds

    def test_temp_file_same_directory_as_target(self):
        af, _ = self._collect_append_info(make_scheme())
        temp_paths = list(af.get('m2', {}).keys())
        assert len(temp_paths) == 2  # two appends to /etc/hosts
        for tp in temp_paths:
            assert tp.startswith('etc/')          # same dir as /etc/hosts

    def test_temp_file_name_starts_with_dash(self):
        af, _ = self._collect_append_info(make_scheme())
        for temp_rel in af.get('m2', {}):
            assert Path(temp_rel).name.startswith('-')

    def test_temp_file_ends_with_temp(self):
        af, _ = self._collect_append_info(make_scheme())
        for temp_rel in af.get('m2', {}):
            assert Path(temp_rel).name.endswith('_temp')

    def test_temp_file_content_matches_append(self):
        af, _ = self._collect_append_info(make_scheme())
        contents = set(af.get('m2', {}).values())
        assert b'10.0.0.2 m2\n' in contents
        assert b'10.0.0.1 m1\n' in contents

    def test_exec_cmds_cat_then_rm(self):
        _, ac = self._collect_append_info(make_scheme())
        cmds = ac.get('m2', [])
        # For each append: a cat >> line and a rm line
        cat_cmds = [c for c in cmds if c.startswith('cat ')]
        rm_cmds  = [c for c in cmds if c.startswith('rm ')]
        assert len(cat_cmds) == 2
        assert len(rm_cmds) == 2

    def test_cat_cmd_targets_correct_file(self):
        _, ac = self._collect_append_info(make_scheme())
        cmds = ac.get('m2', [])
        cat_cmds = [c for c in cmds if c.startswith('cat ')]
        for cmd in cat_cmds:
            assert '>> /etc/hosts' in cmd


# ---------------------------------------------------------------------------
# Directory file collection (machine/ and all/)
# ---------------------------------------------------------------------------

class TestDirectoryFiles:
    def _collect_dir_files(self, initial_dir, machine_names):
        """Replicate the directory-scanning logic from action_export."""
        machine_files = {}
        if initial_dir.is_dir():
            for path in sorted(initial_dir.rglob('*')):
                if not path.is_file():
                    continue
                parts = path.relative_to(initial_dir).parts
                if len(parts) < 2:
                    continue
                first, rel = parts[0], str(Path(*parts[1:]))
                if first == 'all':
                    for mname in machine_names:
                        machine_files.setdefault(mname, {})[rel] = path.read_bytes()
                else:
                    machine_files.setdefault(first, {})[rel] = path.read_bytes()
        return machine_files

    def test_machine_specific_file(self, tmp_path):
        initial = tmp_path / 'initial'
        (initial / 'm1' / 'etc').mkdir(parents=True)
        (initial / 'm1' / 'etc' / 'motd').write_bytes(b'Welcome')
        files = self._collect_dir_files(initial, ['m1', 'm2'])
        assert 'etc/motd' in files.get('m1', {})
        assert files['m1']['etc/motd'] == b'Welcome'
        assert 'etc/motd' not in files.get('m2', {})

    def test_all_dir_goes_to_all_machines(self, tmp_path):
        initial = tmp_path / 'initial'
        (initial / 'all').mkdir(parents=True)
        (initial / 'all' / 'shared.conf').write_bytes(b'shared')
        files = self._collect_dir_files(initial, ['m1', 'm2'])
        assert files['m1']['shared.conf'] == b'shared'
        assert files['m2']['shared.conf'] == b'shared'

    def test_nested_path_preserved(self, tmp_path):
        initial = tmp_path / 'initial'
        (initial / 'm1' / 'usr' / 'local' / 'bin').mkdir(parents=True)
        (initial / 'm1' / 'usr' / 'local' / 'bin' / 'script').write_bytes(b'#!/bin/sh')
        files = self._collect_dir_files(initial, ['m1'])
        assert 'usr/local/bin/script' in files.get('m1', {})

    def test_top_level_files_in_initial_ignored(self, tmp_path):
        """Files directly under initial/ (no machine dir) are skipped."""
        initial = tmp_path / 'initial'
        initial.mkdir()
        (initial / 'orphan.txt').write_bytes(b'ignored')
        files = self._collect_dir_files(initial, ['m1'])
        assert files == {}


# ---------------------------------------------------------------------------
# informations.pdf
# ---------------------------------------------------------------------------

INFORMATIONS = """
    Mise en œuvre d’un serveur… **attention** ⚠️ : `a → b`

    ```
    mount <serveur>:/export /mnt   # ─ →
    ```

    | machine | rôle → |
    |---------|--------|
    | srv     | œ      |
    """


def _write_info(running_lab_name):
    info = InfoLab(
        lab_name='test/mylab', lab_hash='abc123',
        title=TranslatedText.from_value('Mise en œuvre → NFS'),
        informations=TranslatedText.from_value(INFORMATIONS),
        export_kathara_project=True, allow_self_grade=True, machines=[],
        questions=[
            QuestionText(title='Quelle est l’adresse… ?', description='Réponse **en → gras** `x ─ y`', order=1),
            QuestionForm(title='Formulaire œ',
                         description='Adresse → @@{addr:[0-9.]+}@@ … Notes @@{notes:+40}@@', order=2,
                         # a multi-line field: a box of 40 lines, taller than a page (clamped, new page)
                         fields=[{'name': 'addr →', 'regex': '[0-9.]+'}, {'name': 'notes', 'lines': 40}]),
            QuestionDummy(title='Note …', description='ignorée', order=3),
        ],
        delay_between_self_grade=60, eval_interval_without_exam_mode=0, eval_before_exit=False,
        user_allowed_states={},
    )
    path = Path(params.info_filename(running_lab_name))
    path.parent.mkdir(parents=True)
    path.write_text(info.to_json())


class TestBuildInfoPdf:
    @pytest.mark.parametrize('with_fonts', [True, False])
    def test_non_latin1_text(self, tmp_pub_dir, tmp_path, monkeypatch, with_fonts):
        """The core fonts of fpdf raise on text outside Latin-1: `sre export` printed nothing."""
        if not with_fonts:
            monkeypatch.setattr(params, 'pdf_font_files', {'': str(tmp_path / 'missing.ttf')})
            monkeypatch.setattr(params, 'pdf_mono_font_files', {'': str(tmp_path / 'missing.ttf')})
        _write_info(RUNNING_LAB)
        assert _build_info_pdf(RUNNING_LAB).startswith(b'%PDF')

    def test_missing_info_file(self, tmp_pub_dir):
        assert _build_info_pdf(RUNNING_LAB) == b''

    def test_inline_formatting_inside_table_cells(self, tmp_pub_dir, monkeypatch):
        """fpdf2 raises on an inline tag next to other text in a table cell: `sre export` failed on
        the course of most labs (`Unsupported nested HTML tags inside <td> element: <em>`)."""
        from SRE.command import export as export_cmd
        table = ("| Command | Effect |\n|---|---|\n"
                 "| `nft list ruleset` | the *loaded* rules, **not** the file |\n"
                 "| **masquerade** | `snat` to the address of the interface |\n")
        info = InfoLab(
            lab_name='test/mylab', lab_hash='abc123',
            title=TranslatedText.from_value('Lab'),
            informations=TranslatedText.from_value("## Cheat sheet\n\n" + table),
            export_kathara_project=True, allow_self_grade=True, machines=[],
            questions=[QuestionText(title="Question", description="Fill in:\n\n" + table, order=1)],
            delay_between_self_grade=60, eval_interval_without_exam_mode=0, eval_before_exit=False,
            user_allowed_states={},
        )
        path = Path(params.info_filename(RUNNING_LAB))
        path.parent.mkdir(parents=True)
        path.write_text(info.to_json())
        written = []
        original = export_cmd.SrePDF.write_html

        def spy(self, html, *args, **kwargs):
            written.append(html)
            return original(self, html, *args, **kwargs)
        monkeypatch.setattr(export_cmd.SrePDF, 'write_html', spy)
        assert _build_info_pdf(RUNNING_LAB).startswith(b'%PDF')
        assert len(written) == 2                                   # the course and the question
        for html in written:
            assert '<td>the loaded rules, not the file</td>' in html
            assert '<td><b>masquerade</b></td>' in html and '<td><code>nft list ruleset</code></td>' in html

    def test_instructor_fragments_are_left_out(self, tmp_pub_dir, monkeypatch):
        """`sre export` of a project in instructor mode: informations.pdf is the student's document."""
        from SRE.command import export as export_cmd
        from SRE.instructor_text import has_instructor, instructor, set_instructor_context
        set_instructor_context(True)
        info = InfoLab(
            lab_name='test/mylab', lab_hash='abc123',
            title=TranslatedText.from_value('Lab'),
            informations=TranslatedText.from_value(instructor("## SECRET notes\n\n") + "Public text"),
            export_kathara_project=True, allow_self_grade=True, machines=[],
            questions=[QuestionText(title="Question" + instructor(" SECRET"),
                                    description="Public description" + instructor(" SECRET"), order=1)],
            delay_between_self_grade=60, eval_interval_without_exam_mode=0, eval_before_exit=False,
            user_allowed_states={}, instructor_mode=True,
        )
        path = Path(params.info_filename(RUNNING_LAB))
        path.parent.mkdir(parents=True)
        path.write_text(info.to_json())
        assert has_instructor(json.loads(path.read_text())['informations'])

        written = []
        for name in ('cell', 'multi_cell', 'write_html'):
            original = getattr(export_cmd.SrePDF, name)

            def spy(self, *args, _original=original, **kwargs):
                written.append(' '.join(str(arg) for arg in args))
                return _original(self, *args, **kwargs)
            monkeypatch.setattr(export_cmd.SrePDF, name, spy)
        assert _build_info_pdf(RUNNING_LAB).startswith(b'%PDF')
        text = '\n'.join(written)
        assert 'Public text' in text and 'Question' in text and 'Public description' in text
        assert 'SECRET' not in text and not has_instructor(text)

    @pytest.mark.parametrize('language, shown, hidden', [('de', 'English course', 'Cours en français'),
                                                         ('fr', 'Cours en français', 'English course')])
    def test_a_language_the_lab_lacks_falls_back_on_english(self, tmp_pub_dir, monkeypatch, language, shown,
                                                            hidden):
        """The language of the answers file (a German student) is not a language of the lab: its
        English text, not its default language (French)."""
        from SRE.command import export as export_cmd
        info = InfoLab(
            lab_name='test/mylab', lab_hash='abc123', default_language='fr',
            title=TranslatedText({'fr': 'Labo', 'en': 'Lab'}),
            informations=TranslatedText({'fr': 'Cours en français', 'en': 'English course'}),
            export_kathara_project=True, allow_self_grade=True, machines=[], questions=[],
            delay_between_self_grade=60, eval_interval_without_exam_mode=0, eval_before_exit=False,
            user_allowed_states={},
        )
        path = Path(params.info_filename(RUNNING_LAB))
        path.parent.mkdir(parents=True)
        path.write_text(info.to_json())
        answers = Path(params.answers_filename(RUNNING_LAB))
        answers.parent.mkdir(parents=True, exist_ok=True)
        answers.write_text(json.dumps({params.language_keyword: language}))
        written = []
        original = export_cmd.SrePDF.write_html

        def spy(self, html, *args, **kwargs):
            written.append(html)
            return original(self, html, *args, **kwargs)
        monkeypatch.setattr(export_cmd.SrePDF, 'write_html', spy)
        assert _build_info_pdf(RUNNING_LAB).startswith(b'%PDF')
        assert shown in ''.join(written) and hidden not in ''.join(written)


# ---------------------------------------------------------------------------
# lab.conf [ipv6] lines
# ---------------------------------------------------------------------------

import sys  # noqa: E402
import types  # noqa: E402


class TestBuildLabConfIpv6:
    def _conf(self, monkeypatch, module_attrs=None, m2_ipv6=None):
        if module_attrs is None:
            monkeypatch.delitem(sys.modules, 'srelab', raising=False)
        else:
            monkeypatch.setitem(sys.modules, 'srelab', types.SimpleNamespace(**module_attrs))
        s = make_scheme()
        s.m2.ipv6 = m2_ipv6
        return _build_lab_conf(s, _flatten_ops(s, 'initial'), {})

    def test_no_line_when_unspecified(self, monkeypatch):
        assert '[ipv6]' not in self._conf(monkeypatch)

    def test_module_option(self, monkeypatch):
        conf = self._conf(monkeypatch, {'ipv6': True})
        assert 'm1[ipv6]="true"' in conf and 'm2[ipv6]="true"' in conf

    def test_machine_override(self, monkeypatch):
        conf = self._conf(monkeypatch, {'ipv6': True}, m2_ipv6=False)
        assert 'm1[ipv6]="true"' in conf and 'm2[ipv6]="false"' in conf

    def test_machine_alone(self, monkeypatch):
        conf = self._conf(monkeypatch, m2_ipv6=True)
        assert 'm1[ipv6]' not in conf and 'm2[ipv6]="true"' in conf


# ---------------------------------------------------------------------------
# lab.conf: types of switch and VLANs
# ---------------------------------------------------------------------------

class SwitchScheme(NetScheme0):
    _machine_specs = {'pc1': {}, 'pc2': {}, 'r1': {}}
    _network_specs = {
        'lan': {'mode': 'managed', 'vlans': {'pc1': 10, 'pc2': {'vlan': 20, 'trunk': [30]}, 'r1': [20, 10]}},
        'dmz': {'mode': 'switch'},
    }
    _topology = {'lan': ['pc1', 'pc2', 'r1'], 'dmz': ['r1', 'pc1'], 'old': ['pc2', 'r1']}

    def __init__(self):
        super().__init__(data=MockData(), running_lab_name=RUNNING_LAB)


class TestBuildLabConfSwitches:
    def _conf(self, monkeypatch, scheme=None):
        monkeypatch.delitem(sys.modules, 'srelab', raising=False)
        return _build_lab_conf(scheme or SwitchScheme(), {}, {})

    def test_access_port(self, monkeypatch):
        assert 'pc1[0]="lan/vlan=10"' in self._conf(monkeypatch)

    def test_trunk_port(self, monkeypatch):
        assert 'r1[0]="lan/trunk=10,20"' in self._conf(monkeypatch)

    def test_native_vlan_and_trunk(self, monkeypatch):
        assert 'pc2[0]="lan/vlan=20/trunk=30"' in self._conf(monkeypatch)

    def test_other_interfaces_unchanged(self, monkeypatch):
        conf = self._conf(monkeypatch)
        assert 'r1[1]="dmz"' in conf and 'pc1[1]="dmz"' in conf
        assert 'pc2[1]="old"' in conf and 'r1[2]="old"' in conf

    def test_modes_of_the_networks_that_are_not_hubs(self, monkeypatch):
        conf = self._conf(monkeypatch)
        assert 'CD_MODE[lan]="managed"' in conf
        assert 'CD_MODE[dmz]="switch"' in conf
        assert 'CD_MODE[old]' not in conf
        assert conf.index('CD_MODE[dmz]') < conf.index('CD_MODE[lan]')  # sorted by name

    def test_nothing_new_with_hubs_only(self, monkeypatch):
        conf = self._conf(monkeypatch, make_scheme())
        assert 'CD_MODE' not in conf and '/vlan=' not in conf and '/trunk=' not in conf
        assert conf.endswith('\n')


# ---------------------------------------------------------------------------
# Hidden machines are not exported
# ---------------------------------------------------------------------------

class HiddenScheme(NetScheme0):
    """A client and a router the students see; a probe on their LAN and a mirror behind it they do not."""
    _machine_specs = {'pc1': {}, 'r1': {}, 'probe': {'hidden': True}, 'mirror': {'hidden': True}}
    _network_specs = {'lan': {'mode': 'switch'}, 'back': {'mode': 'switch'}}
    _topology = {'lan': ['pc1', 'r1', 'probe'], 'back': ['probe', 'mirror']}

    def __init__(self):
        super().__init__(data=MockData(), running_lab_name=RUNNING_LAB)

    def initial(self):
        self.cmd('pc1', 'echo visible')
        self.cmd('probe', 'echo secret-probe')
        self.file('r1', '/etc/router.conf', content=b'router')
        self.file('probe', '/usr/local/sbin/probe.py', content=b'secret')
        self.append_to_file('pc1', '/etc/hosts', content=b'10.0.0.1 r1\n')
        self.append_to_file('mirror', '/etc/hosts', content=b'secret\n')


def _exported(monkeypatch, capsys, scheme, srelab_dir=None):
    """The zip `sre export` prints for *scheme*: {name: content} without the leading lab directory."""
    monkeypatch.delitem(sys.modules, 'srelab', raising=False)
    monkeypatch.setattr(export_cmd, 'user_not_allowed_in_exam_mode', lambda: None)
    monkeypatch.setattr(export_cmd, 'resolve_running_lab_name', lambda name: RUNNING_LAB)
    monkeypatch.setattr(export_cmd, 'set_all_variables_for_action',
                        lambda **kwargs: (types.SimpleNamespace(), scheme))
    monkeypatch.setattr(export_cmd, '_build_schema_pdf', lambda net_scheme, **options: b'%PDF-schema')
    monkeypatch.setattr(params, 'get_srelab_dir', lambda name: srelab_dir)
    export_cmd.action_export()
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(capsys.readouterr().out))) as archive:
        return {name.removeprefix('mylab/'): archive.read(name) for name in archive.namelist()}


class TestHiddenMachines:
    """A hidden machine (a probe, the clone of a mirror) is what the students never see: `sre export`
    used to write its lab.conf lines, its commands and its files into the zip they download."""

    def test_lab_conf(self, monkeypatch):
        monkeypatch.delitem(sys.modules, 'srelab', raising=False)
        s = HiddenScheme()
        conf = _build_lab_conf(s, _flatten_ops(s, 'initial'), {})
        assert 'pc1[0]="lan"' in conf and 'r1[0]="lan"' in conf and 'pc1[exec]="echo visible"' in conf
        assert 'probe' not in conf and 'mirror' not in conf and 'secret' not in conf
        # the switch of a network a student sees is kept, a network of hidden machines only is not named
        assert 'CD_MODE[lan]="switch"' in conf and 'back' not in conf

    def test_zip(self, tmp_pub_dir, monkeypatch, capsys, tmp_path):
        initial = tmp_path / 'initial'
        for machine, name in (('all', 'motd'), ('r1', 'issue'), ('probe', 'probe.conf'), ('mirror', 'mirror.conf')):
            (initial / machine / 'etc').mkdir(parents=True)
            (initial / machine / 'etc' / name).write_bytes(b'from the state directory')
        files = _exported(monkeypatch, capsys, HiddenScheme(), srelab_dir=str(tmp_path))
        assert {name.split('/')[0] for name in files} == {'lab.conf', 'pc1', 'r1', params.pdf_schema_file}
        assert files['r1/etc/router.conf'] == b'router'
        assert files['r1/etc/issue'] == files['r1/etc/motd'] == files['pc1/etc/motd'] == b'from the state directory'
        appended = [name for name in files if name.startswith('pc1/etc/-hosts_')]
        assert len(appended) == 1 and files[appended[0]] == b'10.0.0.1 r1\n'
        conf = files['lab.conf'].decode()
        assert 'pc1[exec]="echo visible"' in conf and f'cat /{appended[0].removeprefix("pc1/")} >> /etc/hosts' in conf
        assert 'probe' not in conf and 'mirror' not in conf and 'secret' not in conf
        assert b'secret' not in b''.join(files.values())

    def test_a_lab_without_hidden_machine_is_exported_whole(self, tmp_pub_dir, monkeypatch, capsys):
        files = _exported(monkeypatch, capsys, make_scheme())
        assert {name.split('/')[0] for name in files} == {'lab.conf', 'm1', 'm2', params.pdf_schema_file}
        assert files['m1/etc/config'] == b'hello'
        assert len([name for name in files if name.startswith('m2/etc/-hosts_')]) == 2
        conf = files['lab.conf'].decode()
        assert 'm1[0]="net1"' in conf and 'm1[1]="net2"' in conf and 'm2[0]="net1"' in conf
        assert 'm1[exec]="echo hi"' in conf and conf.count('>> /etc/hosts') == 2


# ---------------------------------------------------------------------------
# _build_schema_graph: the network shapes of the schema PDF
# ---------------------------------------------------------------------------

from SRE.command.export import _build_schema_graph  # noqa: E402


class CloudScheme(NetScheme0):
    """A gateway between a coloured lan, a cloud (an icon) and a hexagon (a graphviz shape)."""

    def __init__(self, data):
        super().__init__(data=data, running_lab_name=RUNNING_LAB)
        self.lan = Network(name='lan', color='lightyellow')
        self.core = Network(name='core', shape='cloud')
        self.hexa = Network(name='hexa', shape='hexagon')
        self.gw = Machine(name='gw')
        NetAdapter(machine=self.gw, network=self.lan, interface=0)
        NetAdapter(machine=self.gw, network=self.core, interface=1)
        NetAdapter(machine=self.gw, network=self.hexa, interface=2)


def _node_attrs(g, name):
    lines = [line for line in g.body if line.startswith(f"\t{name} [")]
    assert len(lines) == 1, g.body
    return lines[0]


class TestBuildSchemaGraph:
    def _graph(self, use_icons):
        return _build_schema_graph(CloudScheme(MockData()), False, use_icons, False, None, "+30",
                                   icon=lambda path: path + ".png")

    def test_a_cloud_network_is_the_cloud_icon_when_icons_are_on(self):
        g = self._graph(use_icons=True)
        core, lan, hexa = _node_attrs(g, 'core'), _node_attrs(g, 'lan'), _node_attrs(g, 'hexa')
        assert params.cloud_icon_svg_file + ".png" in core and "shape=none" in core and "labelloc=b" in core
        assert params.switch_icon_svg_file + ".png" in lan and "fillcolor=lightyellow" in lan and "shape=box" in lan
        assert "shape=hexagon" in hexa and "image" not in hexa

    def test_without_icons_a_cloud_is_the_default_network_shape(self):
        g = self._graph(use_icons=False)
        core = _node_attrs(g, 'core')
        assert f"shape={params.default_network_shape}" in core and "image" not in core
        assert "shape=hexagon" in _node_attrs(g, 'hexa') and "image" not in _node_attrs(g, 'lan')


# ---------------------------------------------------------------------------
# A cable-hub: a hub for Kathara, a line of the schema
# ---------------------------------------------------------------------------

class CableScheme(NetScheme0):
    """Two routers joined by a cable-hub a hidden probe listens on, a client behind the first."""
    _machine_specs = {'pc1': {}, 'r1': {}, 'r2': {}, 'probe': {'hidden': True}}
    _network_specs = {'wan': {'mode': 'cable-hub', 'color': 'blue'}, 'lan': {'mode': 'switch'}}
    _topology = {'lan': ['pc1', 'r1'], 'wan': ['r1', 'r2', 'probe']}

    def __init__(self):
        super().__init__(data=MockData(), running_lab_name=RUNNING_LAB)


class TestCableHub:
    def test_lab_conf_has_a_plain_collision_domain(self, monkeypatch):
        monkeypatch.delitem(sys.modules, 'srelab', raising=False)
        conf = _build_lab_conf(CableScheme(), {}, {})
        assert 'r1[1]="wan"' in conf and 'r2[0]="wan"' in conf
        assert 'CD_MODE[lan]="switch"' in conf
        assert 'CD_MODE[wan]' not in conf and 'cable' not in conf and 'probe' not in conf

    def test_a_cable_is_a_plain_collision_domain_and_a_comment(self, monkeypatch):
        """The Kathara of who runs the export may know no such mode: it would refuse the scenario."""
        class Cables(CableScheme):
            _network_specs = {'wan': {'mode': 'cable'}, 'lan': {'mode': 'switch'}}
            _topology = {'lan': ['pc1', 'r1'], 'wan': ['r1', 'r2']}
        monkeypatch.delitem(sys.modules, 'srelab', raising=False)
        conf = _build_lab_conf(Cables(), {}, {})
        assert 'r1[1]="wan"' in conf and 'r2[0]="wan"' in conf and 'CD_MODE[lan]="switch"' in conf
        assert [line for line in conf.splitlines() if 'cable' in line] == [
            '# wan is a cable between two machines in the original lab: a hub here, where an interface does not see '
            'the other end go down']
        assert 'CD_MODE[wan]' not in conf

    def test_the_schema_draws_a_line_between_the_two_machines(self):
        g = _build_schema_graph(CableScheme(), False, False, False, None, "+30")
        assert not [line for line in g.body if line.startswith("\twan [")]
        edges = [line.strip() for line in g.body if ' -- ' in line]
        assert edges == ['pc1 -- lan [taillabel=eth0 weight=2]',
                         'r1 -- lan [taillabel=eth0 weight=2]',
                         'r1 -- r2 [label=<<B><U>wan</U></B>> color="black:blue:blue:black" headlabel=eth0 penwidth=1.5 '
                         'taillabel=eth1 weight=2]']
        assert 'probe' not in g.source

    def test_the_zip(self, tmp_pub_dir, monkeypatch, capsys):
        files = _exported(monkeypatch, capsys, CableScheme())
        assert {name.split('/')[0] for name in files} == {'lab.conf', params.pdf_schema_file}
        conf = files['lab.conf'].decode()
        assert 'CD_MODE[wan]' not in conf and 'probe' not in conf
