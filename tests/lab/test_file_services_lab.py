"""The file services lab (lab/sre/_DRAFT_misc/file-services.py) without Docker: what each instance
draws, its machines, what `initial` gives and what it leaves to do, the twelve faults of part 5, its
states, its texts (course, hints, solutions), and the real outputs of eight evaluations replayed
through the multi-pass grade() like run_tests() does (tests/mock_data/file_services/: an untouched
project, `final`, and each solve state alone on a project of its own), then changed one at a time:
an access that should be refused and is not, a firewall that lets too much through, a boot that
loops.  ws1 is the guest of a kernel of its own (lib/uml.py): what it is given is read in the scripts
that run there.
"""
import base64
import copy
import datetime
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor
from hint_helpers import has_solution

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

import ftp  # noqa: E402
import pxe  # noqa: E402
import pxe_probe  # noqa: E402
import samba  # noqa: E402
import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'file-services.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'file_services'

POINTS = {'part1': 16, 'part2': 14, 'part3': 16, 'part4': 14, 'part5': 12, 'bonus': 6}
TOTAL, BONUS = 72, 6
ELEMENTS = {
    'part1': ('p1_accounts_and_shares', 'p1_team_members', 'p1_team_closed', 'p1_team_ownership', 'p1_public_read',
              'p1_public_editor', 'p1_service'),
    'part2': ('p2_fetched', 'p2_uploaded', 'p2_mounted', 'p2_fstab', 'p2_credentials', 'p2_mount_owner'),
    'part3': ('p3_ftps_login', 'p3_jail_and_upload', 'p3_passive_range', 'p3_anonymous', 'p3_service',
              'p3_firewall_passive', 'p3_firewall_active'),
    'part4': ('p4_tftp', 'p4_services', 'p4_offer_bios', 'p4_offer_uefi', 'p4_offer_ipxe', 'p4_script',
              'p4_kernel_and_initrd'),
    'part5': ('p5_samba_repaired', 'p5_samba_protected', 'p5_ftp_repaired', 'p5_ftp_protected', 'p5_tftp_repaired',
              'p5_tftp_protected'),
    'bonus': ('bonus_smb3_only', 'bonus_signing', 'bonus_encrypted'),
}
# the machines each solve state works on: a part is done on its own machines
STATE_MACHINES = {'solve_part1': {'smb1'}, 'solve_part2': {'ws1'}, 'solve_part3': {'ftp1', 'fw1'},
                  'solve_part4': {'boot1'}, 'solve_part5': {'fix1'}, 'solve_bonus': {'vault1'}}
STATE_PART = {'solve_part1': 'part1', 'solve_part2': 'part2', 'solve_part3': 'part3', 'solve_part4': 'part4',
              'solve_part5': 'part5', 'solve_bonus': 'bonus'}
QUESTION_HASHES = ['e86b82e1209dd137', 'a64961ccaa40ddde', 'e3158596d3fcf263', 'b4987750470fd0aa',
                   '41d60b395e140e5a', 'cd8e271d236d09c4', '5a6e00b55bb06b16']
# accounts of the image that a drawn name must never be
IMAGE_ACCOUNTS = {'root', 'etudiant', 'student', 'admin', 'ftp', 'tftp', 'nobody'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('file_services_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture()
def cheap_keys(lab, monkeypatch):
    """Data.generate() without its two RSA keys: many draws in a test."""
    monkeypatch.setattr(lab, 'generate_ca_pem', lambda name: ('CA CERTIFICATE', 'CA KEY'))
    monkeypatch.setattr(lab, 'generate_server_cert_pem', lambda ca, key, name: ('CERTIFICATE', 'KEY'))


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _scheme(lab, data):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return _scheme(lab, data)


def _with(data, **fields):
    """A copy of *data* with other values for some fields."""
    other = copy.deepcopy(data)
    for name, value in fields.items():
        setattr(other, name, value)
    return other


def _state_ops(ns, name):
    """{machine: [ops]} registered by the state method *name* (the states of this lab have one step)."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    assert sorted(ns._ops) in ([], [1])
    return {machine: list(ops) for machine, ops in ns._ops.get(1, {}).items()}


def _cmds(ops, machine):
    return [str(op) for op in ops.get(machine, []) if isinstance(op, str)]


def _files(ops, machine):
    return {op.filename: op.content.decode() for op in ops.get(machine, []) if hasattr(op, 'filename')}


def _scripts(ops, machine='ws1'):
    """The bash scripts these operations run in the guest of *machine*, one after the other."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', command) for command in _cmds(ops, machine)]
    return '\n'.join(base64.b64decode(m[1]).decode() for m in found if m)


def _guest_files(script):
    """{path: (content, mode)} of what uml.write_file() writes in a script."""
    found = re.findall(r'^echo ([A-Za-z0-9+/=]+) \| base64 -d > (\S+)\nchmod (\d+) ', script, re.M)
    return {path: (base64.b64decode(content).decode(), int(mode, 8)) for content, path, mode in found}


def _simulate(lab, data, outputs):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code)."""
    grade = lab.Grade(net_scheme=_scheme(lab, data))
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


def _en(text):
    return text.resolve('en') if hasattr(text, 'resolve') else str(text)


def _fr(text):
    return text.resolve('fr') if hasattr(text, 'resolve') else str(text)


# what is not prose in a text: the fences, then the code spans
_CODE_RE = re.compile(r'```.*?```|`[^`]*`', re.S)
# some of the commonest English words, none of which the French of this lab uses
_ENGLISH_RE = re.compile(r'\b(?:the|and|with|which|this|that|are|is|of|to|for|when|from)\b')


def _english_left(french):
    """The lines of a French text that read as English, outside its code."""
    return [line.strip() for line in _CODE_RE.sub(' ', french).splitlines() if _ENGLISH_RE.search(line)]


# ---------------------------------------------------------------------------
# the module
# ---------------------------------------------------------------------------


class TestModule:
    def test_english_first_with_its_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _en(lab.title) == 'File services: Samba, FTP and TFTP / PXE'
        assert _fr(lab.title) == 'Services de fichiers : Samba, FTP et TFTP / PXE'

    def test_every_engine(self, lab):
        """mount.cifs needs the root of a kernel: ws1 has its own, so the lab refuses no engine."""
        assert not hasattr(lab, 'container_engines')

    def test_attributes(self, lab):
        assert lab.allow_user_states                                             # restart_ws1
        assert lab.allow_self_grade and lab.no_mark_on_self_grade and lab.eval_before_exit
        assert not lab.shared_path and not lab.export_kathara_project
        assert not getattr(lab, 'allow_save_restore', False) and not hasattr(lab, 'hint_penalties')
        assert not hasattr(lab, 'Flavor')

    def test_every_question_has_its_own_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        assert re.findall(r'hash="([0-9a-f]{16})"', text) == QUESTION_HASHES and len(calls) == len(QUESTION_HASHES)
        assert 'question_form(' not in text and 'question_text(' not in text        # nothing is typed


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_dict() == data.to_dict()
        assert again.ips.ftp1 == data.ips.ftp1 and again.nas_volumes == data.nas_volumes

    def test_ten_accounts_and_their_passwords(self, lab, data):
        users = [data.member1, data.member2, data.outsider, data.nas_user, data.local_user, data.ftp_user,
                 data.fix_smb_user, data.fix_smb_other, data.fix_ftp_user, data.vault_user]
        assert len(set(users)) == 10 and set(users) <= set(lab.USERS)
        assert not set(lab.USERS) & IMAGE_ACCOUNTS and not set(lab.GROUPS) & IMAGE_ACCOUNTS
        assert set(data.passwords) == set(users) - {data.local_user}        # the local account never logs in
        for value in data.passwords.values():
            assert re.fullmatch(r'[A-Z][a-z]+-[0-9]{4}', value)             # nothing a shell or a URL would read

    def test_networks_and_addresses(self, lab, data):
        nets = [data.nets.office, data.nets.dmz, data.nets.bootnet]
        assert all(net.prefixlen == 24 and net.is_private for net in nets)
        assert not any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])
        on = {'office': ('smb1', 'nas', 'fix1', 'vault1', 'ws1', 'probe', 'fw1_office'), 'dmz': ('fw1_dmz', 'ftp1'),
              'bootnet': ('boot1', 'ws1_boot', 'probe_boot')}
        for net, names in on.items():
            addresses = [getattr(data.ips, name) for name in names]
            assert len({a.ip for a in addresses}) == len(names)
            assert all(a.network == getattr(data.nets, net) for a in addresses)
        # the dynamic range of the boot network holds no address of a machine
        hosts = {int(getattr(data.ips, name).ip) & 0xff for name in on['bootnet']}
        assert not hosts & set(range(data.dhcp_first, data.dhcp_last + 1)) and data.dhcp_last < 255

    def test_the_passive_range(self, lab, data):
        assert 40000 <= data.pasv_min < data.pasv_max < 65000
        assert data.pasv_max - data.pasv_min in (9, 19, 49)
        assert lab.SSH_PORT not in range(data.pasv_min, data.pasv_max + 1)

    def test_the_certificate_is_for_the_drawn_name(self, data):
        from cryptography import x509
        certificate = x509.load_pem_x509_certificate(data.ftp_cert.encode())
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert names.get_values_for_type(x509.DNSName) == [data.ftp_name]
        authority = x509.load_pem_x509_certificate(data.ca_cert.encode())
        assert certificate.issuer == authority.subject
        assert 'File services lab CA' in authority.subject.rfc4514_string()
        assert 'PRIVATE KEY' in data.ftp_key and 'PRIVATE KEY' in data.ca_key

    def test_the_volumes_of_the_nas(self, lab, data):
        names, comments, tokens = zip(*data.nas_volumes)
        assert len(set(names)) == len(set(comments)) == len(set(tokens)) == 3
        assert lab.wanted_volume(data) == data.nas_volumes[data.nas_wanted]
        shares = set(names) | {data.nas_inbox, data.nas_work}
        assert len(shares) == 5

    def test_the_values_differ_from_an_instance_to_another(self, lab, cheap_keys):
        """Rule 16: what a student types comes from the draw, not from the neighbour's screen."""
        draws = [lab.Data.generate() for _ in range(60)]
        for name in ('seed', 'team_group', 'team_share', 'public_share', 'member1', 'create_mask', 'nas_user',
                     'nas_wanted', 'nas_file', 'nas_inbox', 'nas_upload', 'nas_work', 'mount_point', 'local_user',
                     'local_uid', 'file_mode', 'ftp_user', 'ftp_name', 'ftp_upload_dir', 'ftp_anon_file',
                     'pasv_min', 'pasv_max', 'tftp_root', 'bios_file', 'efi_file', 'http_path', 'script_name',
                     'kernel_name', 'boot_token', 'dhcp_first', 'fix_share', 'fix_smb_user', 'fix_ftp_user',
                     'fix_tftp_root', 'fix_tftp_file', 'vault_share', 'vault_user'):
            assert len({getattr(d, name) for d in draws}) > 1, name
        assert len({str(d.nets.office) for d in draws}) > 1 and len({str(d.ips.boot1) for d in draws}) > 1

    def test_every_fault_is_drawn(self, lab, cheap_keys):
        draws = [lab.Data.generate() for _ in range(300)]
        assert {d.smb_fault for d in draws} == set(lab.SMB_FAULTS)
        assert {d.ftp_fault for d in draws} == set(lab.FTP_FAULTS)
        assert {d.tftp_fault for d in draws} == set(lab.TFTP_FAULTS)
        assert len(lab.SMB_FAULTS) == len(lab.FTP_FAULTS) == len(lab.TFTP_FAULTS) == 4

    def test_the_names_and_texts_of_the_grader(self, lab, data):
        assert lab.nonce(data, 'p1-team') == lab.nonce(data, 'p1-team') != lab.nonce(data, 'p1-team2')
        assert re.fullmatch(r'[0-9a-f]{16}', lab.nonce(data, 'x'))
        assert lab.nonce(_with(data, seed=data.seed + 1), 'x') != lab.nonce(data, 'x')
        assert re.fullmatch(r'sre-check-[0-9a-f]{8}\.txt', lab.check_name(data, 'x'))
        assert lab.check_name(data, 'x', '.d').endswith('.d')

    def test_the_stand_in_boot_files_differ(self, lab, data):
        kernel = pxe.boot_file_sha256(data.seed, data.kernel_name, lab.KERNEL_SIZE)
        initrd = pxe.boot_file_sha256(data.seed, data.initrd_name, lab.INITRD_SIZE)
        firmware = pxe.boot_file_sha256(data.seed, data.fix_tftp_file, lab.FIX_TFTP_SIZE)
        assert len({kernel, initrd, firmware}) == 3
        assert kernel != pxe.boot_file_sha256(data.seed + 1, data.kernel_name, lab.KERNEL_SIZE)


# ---------------------------------------------------------------------------
# machines
# ---------------------------------------------------------------------------


class TestScheme:
    def test_machines_and_networks(self, lab):
        specs = lab.NetScheme._machine_specs
        assert set(specs) == {'smb1', 'nas', 'ws1', 'ftp1', 'fw1', 'boot1', 'fix1', 'vault1', 'probe'}
        assert lab.NetScheme._topology == {
            'office': {'smb1': 0, 'nas': 0, 'fix1': 0, 'vault1': 0, 'ws1': 0, 'probe': 0, 'fw1': 0},
            'dmz': {'fw1': 1, 'ftp1': 0},
            'bootnet': {'boot1': 0, 'ws1': 1, 'probe': 1}}
        assert not set(lab.NetScheme._topology) & set(specs)          # a network never has the name of a machine
        assert all(spec['image'] == lab.IMAGE for name, spec in specs.items() if name != 'ws1')
        assert params.docker_image_short_name(lab.IMAGE) == 'identity13'
        assert params.docker_image_short_name(specs['ws1']['image']) == 'storage13'

    def test_who_runs_systemd_and_who_is_privileged(self, lab):
        specs = lab.NetScheme._machine_specs
        for name in lab.SERVERS:
            assert specs[name]['privileged'] and specs[name]['entrypoint'] == '/sbin/init', name
        for name in ('ws1', 'fw1', 'probe'):
            assert not specs[name].get('privileged') and 'entrypoint' not in specs[name], name

    def test_ws1_is_a_guest(self, lab, data, ns):
        """The terminal of a student opens in the guest, which takes over the two interfaces."""
        assert {key: value for key, value in lab.NetScheme._machine_specs['ws1'].items() if key != 'color'} == uml.GUEST_MACHINE
        config = json.loads(_files(_state_ops(ns, 'initial'), 'ws1')[uml.CONF_PATH])
        assert config['nets'] == lab.WS1_NETS == ['eth0', 'eth1'] and not config['disks']
        assert {f"eth{index['ws1']}" for index in lab.NetScheme._topology.values() if 'ws1' in index} == set(lab.WS1_NETS)

    def test_what_a_student_cannot_open(self, lab):
        specs = lab.NetScheme._machine_specs
        assert specs['probe']['hidden'] and specs['probe']['allow_connection'] is False
        assert specs['nas']['allow_connection'] is False and not specs['nas'].get('hidden')   # its smb.conf is part 1
        assert all(spec.get('allow_connection', True) for name, spec in specs.items() if name not in ('probe', 'nas'))

    def test_weight(self, lab, ns):
        specs = lab.NetScheme._machine_specs
        assert set(lab.SERVER_WEIGHTS) == set(lab.SERVERS)
        assert all(specs[name]['weight'] == weight for name, weight in lab.SERVER_WEIGHTS.items())
        assert all(specs[name]['weight'] == 1 for name in ('fw1', 'probe')) and specs['ws1']['weight'] == uml.GUEST_WEIGHT
        assert ns.get_weight() == sum(lab.SERVER_WEIGHTS.values()) + 2 + uml.GUEST_WEIGHT == 128

    def test_the_boot_interface_is_the_one_on_bootnet(self, lab):
        index = lab.NetScheme._topology['bootnet']
        assert f"eth{index['ws1']}" == f"eth{index['probe']}" == lab.BOOT_IFACE
        assert index['boot1'] == 0                                    # INTERFACESv4="eth0" of the DHCP server


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------

# what `initial` writes on fix1 for each fault: a command or a line of a file, and where
FAULT_MARKS = {
    'unix_permissions': ('cmd', 'chown root:root {share}; chmod 755 {share}'),
    'read_only': (samba.SMB_CONF, 'read only = yes'),
    'account_disabled': ('cmd', 'smbpasswd -d {smb_user} '),
    'valid_users': (samba.SMB_CONF, 'valid users = {typo}\n'),
    'shell': ('cmd', 'usermod -s /usr/sbin/nologin {ftp_user}'),
    'ftpusers': ('cmd', 'echo {ftp_user} >> /etc/ftpusers'),
    'writable_root': ('cmd', 'chmod u+w {home}'),
    'write_disabled': (ftp.VSFTPD_CONF, 'write_enable=NO\n'),
    'directory': (pxe.TFTPD_DEFAULT, 'TFTP_DIRECTORY="/srv/tftp"\n'),
    'unreadable': ('cmd', 'chmod 600 {path}'),
    'port': (pxe.TFTPD_DEFAULT, 'TFTP_ADDRESS=":6969"\n'),
    'user': (pxe.TFTPD_DEFAULT, 'TFTP_USERNAME="tftpd"\n'),
}


def _fault_present(lab, d, ops, fault):
    where, needle = FAULT_MARKS[fault]
    needle = needle.format(share=lab.fix_share_dir(d), smb_user=d.fix_smb_user, typo=lab.typo(d.fix_smb_user),
                           ftp_user=d.fix_ftp_user, home=lab.fix_ftp_home(d), path=lab.fix_tftp_path(d))
    if where == 'cmd':
        return any(needle in command for command in _cmds(ops, 'fix1'))
    return needle in _files(ops, 'fix1')[where]


class TestStates:
    def test_names_and_who_may_apply_them(self, lab):
        mine = set(lab.NetScheme.get_state_methods()) - set(params.lifecycle_state_names)
        assert mine == set(STATE_MACHINES) | {'final', 'restart_ws1'}
        assert set(lab.NetScheme.get_user_allowed_states()) == {'restart_ws1'}
        for state in sorted(mine):
            assert _en(getattr(lab.NetScheme, state)._sre_state_description), state

    def test_the_states_are_described_in_french(self, lab):
        description = lab.NetScheme.solve_part3._sre_state_description
        assert _en(description) == 'Part 3: solution (vsftpd on ftp1, the firewall of fw1)'
        assert _fr(description) == 'Partie 3 : solution (vsftpd sur ftp1, le pare-feu de fw1)'
        for state in sorted(set(STATE_MACHINES) | {'final', 'restart_ws1'}):
            description = getattr(lab.NetScheme, state)._sre_state_description
            assert _fr(description) != _en(description) and not _english_left(_fr(description)), state

    @pytest.mark.parametrize('state', sorted(STATE_MACHINES))
    def test_a_solve_state_works_on_its_own_machines(self, ns, state):
        assert set(_state_ops(ns, state)) == STATE_MACHINES[state]

    def test_final_is_every_solve_state(self, ns):
        final = _state_ops(ns, 'final')
        together = {}
        for state in ('solve_part1', 'solve_part2', 'solve_part3', 'solve_part4', 'solve_part5', 'solve_bonus'):
            for machine, ops in _state_ops(ns, state).items():
                together.setdefault(machine, []).extend(ops)
        assert set(final) == set(together)
        for machine in final:
            assert _cmds(final, machine) == _cmds(together, machine)
            assert _files(final, machine) == _files(together, machine)

    def test_a_command_is_one_line(self, lab, ns):
        """A command is cut at its newlines on its way to a machine."""
        for state in lab.NetScheme.get_state_methods():
            for machine, ops in _state_ops(ns, state).items():
                assert not [c for c in _cmds({machine: ops}, machine) if '\n' in c], (state, machine)

    def test_initial_leaves_each_part_to_do(self, lab, data, ns):
        """What is given never solves a part: the machine of a part starts without its configuration."""
        ops = _state_ops(ns, 'initial')
        assert samba.SMB_CONF not in _files(ops, 'smb1')
        assert not any('smbpasswd' in c or 'useradd' in c or 'groupadd' in c for c in _cmds(ops, 'smb1'))
        assert lab.credentials_file(data) not in _guest_files(_scripts(ops))
        assert not re.search(r'^(?!echo ).*(?:fstab|mount |smbclient)', _scripts(ops), re.M)
        assert data.passwords[data.nas_user] not in _scripts(ops)
        assert ftp.VSFTPD_CONF not in _files(ops, 'ftp1')
        assert not any('systemctl' in c and 'vsftpd' in c for c in _cmds(ops, 'ftp1'))
        assert pxe.TFTPD_DEFAULT not in _files(ops, 'boot1')
        assert not any('tftpd-hpa' in c or 'nginx' in c for c in _cmds(ops, 'boot1'))
        given = _files(ops, 'boot1')[lab.DHCPD_CONF]
        assert 'next-server' not in given and 'filename' not in given and 'range ' in given
        assert not any(lab.VAULT_HARDENING[key] in _files(ops, 'vault1')[samba.SMB_CONF]
                       for key in ('server signing', 'server smb encrypt'))

    def test_the_given_firewall_and_the_solved_one(self, lab, data, ns):
        given = _files(_state_ops(ns, 'initial'), 'fw1')[lab.NFT_CONF]
        solved = _files(_state_ops(ns, 'solve_part3'), 'fw1')[lab.NFT_CONF]
        assert given == lab.fw_ruleset(data) and solved == lab.fw_ruleset(data, solved=True)
        for text in (given, solved):
            assert 'flush ruleset' not in text                  # the machine holds a table of the engine too
            assert 'policy drop' in text and 'tcp dport 21' in text and 'established,related' in text
        assert f'{data.pasv_min}-{data.pasv_max}' not in given and 'ct helper' not in given
        assert f'{data.pasv_min}-{data.pasv_max}' in solved and 'ct helper' in solved
        assert 'sport 20' not in solved                        # the helper, never a rule by source port

    def test_what_the_given_servers_hold(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        nas = samba.parse_smb_conf(_files(ops, 'nas')[samba.SMB_CONF])
        assert set(nas) == {'global', data.nas_inbox, data.nas_work} | {name for name, _, _ in data.nas_volumes}
        for name, comment, token in data.nas_volumes:
            assert nas[name]['comment'] == comment and samba.smb_bool(nas[name].get('read only', 'yes'))
            assert _files(ops, 'nas')[f'{lab.nas_dir(name)}/{data.nas_file}'] == token + '\n'
        files = _files(ops, 'ftp1')
        assert files[lab.FTP_CERT] == data.ftp_cert and files[lab.FTP_KEY] == data.ftp_key
        assert files[f'{lab.ftp_home(data)}/{lab.FTP_WELCOME}'] == data.ftp_welcome_token + '\n'
        assert files[f'{lab.ANON_ROOT}/{data.ftp_anon_file}'] == data.ftp_anon_token + '\n'
        key, = [op for op in ops['ftp1'] if getattr(op, 'filename', None) == lab.FTP_KEY]
        assert key.permissions == 0o600

    def test_the_test_tools(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        script, probe = _scripts(ops), _files(ops, 'probe')
        ws1 = {path: content for path, (content, _) in _guest_files(script).items()}
        assert {pxe.PXE_PROBE_PATH, pxe.DHCP_PROBE_PATH, samba.SMB_PROBE_PATH, lab.CA_ON_PROBE} <= set(probe)
        assert pxe.PXE_TEST_COMMAND not in probe and samba.SMB_PROBE_PATH not in ws1
        assert f'--iface {lab.BOOT_IFACE} ' in ws1[pxe.PXE_TEST_COMMAND] and ws1[lab.CA_ON_WS] == data.ca_cert
        hosts = ws1['/etc/hosts']
        for name in ('smb1', 'nas', 'fix1', 'vault1', 'ftp1', 'boot1'):
            assert re.search(rf'^{re.escape(str(getattr(data.ips, name).ip))} {name}\b', hosts, re.M), name
        assert f'{data.ips.ftp1.ip} ftp1 {data.ftp_name}\n' in hosts      # the name of the certificate
        assert hosts.startswith('127.0.0.1 localhost\n127.0.1.1 ws1\n') and hosts.count('localhost') == 1
        for path, content, mode in pxe.pxe_probe_files(lab.BOOT_IFACE):
            assert _guest_files(script)[path] == (content, mode) and mode == 0o755, path
        assert f'useradd -m -u {data.local_uid} -g {data.local_uid} -s /bin/bash {data.local_user}\n' in script
        assert 'PRIVATE KEY' not in ''.join(probe.values()) + ''.join(ws1.values())

    def test_the_addresses_of_ws1(self, lab, data, ns):
        """The guest has both, and the route to the network behind the firewall."""
        files = _guest_files(_scripts(_state_ops(ns, 'initial')))
        office, boot = (files[f'/etc/systemd/network/20-{iface}.network'][0] for iface in lab.WS1_NETS)
        assert f'Address={data.ips.ws1}\n' in office and f'Address={data.ips.ws1_boot}\n' in boot
        assert f'Destination={data.nets.dmz}\n' in office and f'Gateway={data.ips.fw1_office.ip}\n' in office
        assert 'Gateway' not in boot

    def test_ws1_starts_again_as_at_the_beginning(self, ns):
        """The state of the students: ws1 alone, a system disk of its own again, then what `initial` gave it."""
        again, first = _state_ops(ns, 'restart_ws1'), _state_ops(ns, 'initial')
        assert set(again) == {'ws1'} and _scripts(again) == _scripts(first)
        assert f'{uml.TOOL_PATH} reset' in _cmds(again, 'ws1') and f'{uml.TOOL_PATH} reset' not in _cmds(first, 'ws1')

    def test_the_commands_of_a_machine_fit_in_one_environment_string(self, lab, ns):
        """exetests hands the commands of a batch over in one variable: 128 KiB at most (MAX_ARG_STRLEN)."""
        for state in lab.NetScheme.get_state_methods():
            for machine, ops in _state_ops(ns, state).items():
                assert sum(len(c.encode()) + 16 for c in _cmds({machine: ops}, machine)) < 100 * 1024, (state, machine)

    @pytest.mark.skipif(not shutil.which('bash'), reason='no bash')
    def test_the_scripts_of_ws1_are_bash(self, lab, data):
        for script in (lab.given_ws1(data), lab.solve_ws1(data)):
            done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
            assert (done.returncode, done.stderr) == (0, '')

    @pytest.mark.skipif(not shutil.which('sed'), reason='no sed')
    def test_the_solution_of_ws1_twice_leaves_one_line(self, lab, data, tmp_path):
        """solve_part2 on an fstab that has a wrong line for the mount point: that line alone is replaced."""
        fstab = tmp_path / 'fstab'
        fstab.write_text(f'/dev/ubda / ext4 defaults 0 1\n//nas/x {data.mount_point} cifs guest 0 0\n')
        lines = [line for line in lab.solve_ws1(data).splitlines() if '/etc/fstab' in line]
        assert len(lines) == 2
        script = '\n'.join(lines).replace('/etc/fstab', str(fstab)).replace('sed -i ', "sed -i.old ")
        for _ in range(2):
            subprocess.run(['sh', '-ec', script], check=True)
            assert fstab.read_text() == '/dev/ubda / ext4 defaults 0 1\n' + lab.fstab_line(data).strip() + '\n'

    def test_no_secret_of_the_authority_reaches_a_machine(self, data, ns):
        for state in ('initial', 'final'):
            for machine, ops in _state_ops(ns, state).items():
                assert data.ca_key not in ''.join(_files({machine: ops}, machine).values()), (state, machine)
                guest = _guest_files(_scripts({machine: ops}, machine))
                assert not any('PRIVATE KEY' in content for content, _ in guest.values()), (state, machine)

    @pytest.mark.parametrize('family, field', [('SMB_FAULTS', 'smb_fault'), ('FTP_FAULTS', 'ftp_fault'),
                                               ('TFTP_FAULTS', 'tftp_fault')])
    def test_one_fault_of_each_family_and_only_that_one(self, lab, data, tmp_pub_dir, family, field):
        faults = getattr(lab, family)
        for drawn in faults:
            d = _with(data, **{field: drawn})
            ops = _state_ops(_scheme(lab, d), 'initial')
            assert {fault for fault in faults if _fault_present(lab, d, ops, fault)} == {drawn}

    def test_the_repair_is_the_same_whatever_the_fault(self, lab, data, tmp_pub_dir):
        """solve_part5 puts the three services back as they should be: it reads no fault."""
        expected = None
        for smb, ftp_fault, tftp in zip(lab.SMB_FAULTS, lab.FTP_FAULTS, lab.TFTP_FAULTS):
            d = _with(data, smb_fault=smb, ftp_fault=ftp_fault, tftp_fault=tftp)
            ops = _state_ops(_scheme(lab, d), 'solve_part5')
            seen = (_cmds(ops, 'fix1'), _files(ops, 'fix1'))
            expected = expected or seen
            assert seen == expected
            assert not any(_fault_present(lab, d, ops, fault) for fault in FAULT_MARKS)
        commands, files = expected
        assert files == {samba.SMB_CONF: lab.fix_smb_conf(data), ftp.VSFTPD_CONF: lab.fix_vsftpd_conf(data),
                         pxe.TFTPD_DEFAULT: lab.fix_tftpd_default(data)}
        joined = '\n'.join(commands)
        for repair in (f'chmod 770 {lab.fix_share_dir(data)}', f'smbpasswd -e {data.fix_smb_user}',
                       f'usermod -s /bin/bash {data.fix_ftp_user}', f"sed -i '/^{data.fix_ftp_user}$/d' /etc/ftpusers",
                       f'chmod a-w {lab.fix_ftp_home(data)}', f'chmod 644 {lab.fix_tftp_path(data)}'):
            assert repair in joined, repair

    def test_the_solutions_written_are_what_the_states_do(self, lab, data, ns):
        """The files of the solution texts are those of the solve states."""
        part1 = _files(_state_ops(ns, 'solve_part1'), 'smb1')[samba.SMB_CONF]
        assert samba.parse_smb_conf(part1)[data.team_share] == lab.smb1_shares(data)[data.team_share]
        assert lab.smb1_blocks(data) in lab.smb1_solution(data)
        part3 = _state_ops(ns, 'solve_part3')
        assert _files(part3, 'ftp1')[ftp.VSFTPD_CONF] in lab.ftp1_solution(data)
        assert _files(part3, 'fw1')[lab.NFT_CONF] in lab.fw1_solution(data)
        part4 = _files(_state_ops(ns, 'solve_part4'), 'boot1')
        for content in part4.values():
            assert content in lab.boot1_solution(data)
        assert lab.fstab_line(data).strip() in lab.ws1_solution(data)
        part2 = _scripts(_state_ops(ns, 'solve_part2'))
        assert lab.fstab_line(data).strip() in part2
        content, mode = _guest_files(part2)[lab.credentials_file(data)]
        assert content == samba.render_credentials(data.nas_user, data.passwords[data.nas_user]) and mode == 0o600


# ---------------------------------------------------------------------------
# what a student writes, read back by the readers of the grader
# ---------------------------------------------------------------------------


class TestSolutionsReadBack:
    def test_the_team_share(self, lab, data):
        shares = lab.smb1_shares(data)
        team, public = shares[data.team_share], shares[data.public_share]
        assert team['valid users'] == f'@{data.team_group}' and team['force group'] == data.team_group
        assert (team['create mask'], team['directory mask']) == (data.create_mask, data.directory_mask)
        assert samba.smb_bool(public['guest ok']) and public['write list'] == data.member1
        assert (data.create_mask, data.directory_mask) in lab.TEAM_MASKS

    def test_the_fstab_line(self, lab, data):
        entry, = samba.parse_fstab(lab.fstab_line(data))
        assert samba.unc_parts(entry.source) == (str(data.ips.nas.ip), data.nas_work)
        assert entry.target == data.mount_point and entry.fstype == 'cifs'
        assert samba.mount_credentials(entry) == lab.credentials_file(data) and not samba.mount_has_password(entry)
        assert entry.options['uid'] == entry.options['gid'] == data.local_user
        assert (entry.options['file_mode'], entry.options['dir_mode']) == (data.file_mode, data.dir_mode)
        assert data.passwords[data.nas_user] not in lab.fstab_line(data)

    def test_vsftpd(self, lab, data):
        conf = ftp.parse_vsftpd_conf(lab.vsftpd_conf(data))
        for option in ('ssl_enable', 'force_local_logins_ssl', 'force_local_data_ssl', 'chroot_local_user',
                       'local_enable', 'write_enable', 'anonymous_enable', 'listen'):
            assert ftp.vsftpd_enabled(conf, option), option
        assert not ftp.vsftpd_enabled(conf, 'anon_upload_enable') and not ftp.vsftpd_enabled(conf, 'allow_anon_ssl')
        assert (int(conf['pasv_min_port']), int(conf['pasv_max_port'])) == (data.pasv_min, data.pasv_max)
        assert conf['rsa_cert_file'] == lab.FTP_CERT and conf['rsa_private_key_file'] == lab.FTP_KEY
        assert ' ' not in lab.vsftpd_key_lines(data).replace('\n', '')
        assert set(ftp.parse_vsftpd_conf(lab.vsftpd_key_lines(data))) == set(lab.vsftpd_options(data))

    def test_the_boot_server(self, lab, data):
        conf = lab.dhcpd_conf(data, solved=True)
        assert pxe.ARCH_DECLARATION in conf and f'next-server {data.ips.boot1.ip};' in conf
        for name in (data.bios_file, data.efi_file, lab.script_url(data)):
            assert f'filename "{name}";' in conf
        assert lab.script_url(data) == f'http://{data.ips.boot1.ip}/{data.http_path}/{data.script_name}'
        assert lab.http_dir(data) == f'{lab.WEB_ROOT}/{data.http_path}'
        script = pxe_probe.parse_ipxe_script(lab.ipxe_script(data), lab.script_url(data))
        assert script['shebang'] and script['boot'] and script['unsupported'] == []
        assert script['kernel'] == f'http://{data.ips.boot1.ip}/{data.http_path}/{data.kernel_name}'
        assert script['kernel_args'].split() == [lab.CONSOLE_ARGUMENT, f'lab={data.boot_token}']
        assert script['initrds'] == [f'http://{data.ips.boot1.ip}/{data.http_path}/{data.initrd_name}']
        assert pxe.parse_tftpd_default(pxe.render_tftpd_default(data.tftp_root))['TFTP_DIRECTORY'] == data.tftp_root

    def test_the_hardened_server(self, lab, data):
        plain = samba.parse_smb_conf(lab.vault_conf(data))
        hard = samba.parse_smb_conf(lab.vault_conf(data, hardened=True))
        assert plain[data.vault_share] == hard[data.vault_share]
        assert {key: hard['global'][key] for key in lab.VAULT_HARDENING} == lab.VAULT_HARDENING
        assert not set(lab.VAULT_HARDENING) & set(plain['global'])
        for key, value in lab.VAULT_HARDENING.items():
            assert f'{key} = {value}' in lab.VAULT_SOLUTION and f'{key} = {value}' in lab.VAULT_LINES

    @pytest.mark.parametrize('mode, text', [('0640', 'rw-r-----'), ('0770', 'rwxrwx---'), ('0600', 'rw-------'),
                                            ('0755', 'rwxr-xr-x')])
    def test_modes_in_letters(self, lab, mode, text):
        assert lab.symbolic(mode) == text


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


def _instructor_mode():
    """The project of the tests becomes one in instructor mode: its texts keep the solutions."""
    marker = Path(params.instructor_mode_marker_filename(_running_name()))
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()


@pytest.fixture()
def questions(lab, data, tmp_pub_dir):
    """The questions as an instructor reads them: hints and solutions included."""
    _instructor_mode()
    return _simulate(lab, data, _nothing).get_questions_ordered()


class TestTexts:
    def test_the_course_is_the_same_for_every_instance(self, lab, data, tmp_pub_dir, cheap_keys):
        other = lab.Data.generate()
        other.compute_post_generate()
        first, second = _scheme(lab, data).informations, _scheme(lab, other).informations
        assert _en(first) == _en(second) and len(_en(first)) > 20000
        text = _en(first)
        for value in (str(data.ips.smb1.ip), data.team_share, data.ftp_name, data.boot_token, data.fix_share,
                      str(data.pasv_min), data.passwords[data.member1]):
            assert value not in text, value

    def test_the_sections_of_the_course(self, lab, data, tmp_pub_dir):
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        tags = ('overview', 'smb-server', 'smb-access', 'smb-client', 'cifs-mount', 'smb-security', 'ftp-protocol',
                'vsftpd', 'ftps', 'ftp-firewall', 'tftp', 'pxe', 'ipxe', 'troubleshooting')
        assert [tag for tag in numbering.targets('en') if tag in tags] == list(tags)       # in this order
        html = markdown_to_html(_en(text))
        assert '@@' not in html

    def test_the_questions(self, questions):
        assert [q.question_hash for q in questions] == QUESTION_HASHES
        assert [_en(q.title).split('.')[0] for q in questions[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI']
        assert [_en(q.title).startswith('VI. Bonus: ') for q in questions] == [False] * 6 + [True]
        assert not any(getattr(q, 'fields', None) for q in questions)

    def test_every_part_has_three_free_hints(self, questions):
        assert hint_levels(_en(questions[0].description)) == []
        for q in questions[1:]:
            text = _en(q.description)
            assert hint_levels(text) == [1, 2, 3], _en(q.title)
            for level in (1, 2, 3):
                assert text.count(f'**Hint {level}.**') == 1, (_en(q.title), level)

    def test_the_french_hints_have_their_label(self, questions):
        assert hint_levels(_fr(questions[0].description)) == []
        for q in questions[1:]:
            text = _fr(q.description)
            assert hint_levels(text) == [1, 2, 3], _en(q.title)
            for level in (1, 2, 3):
                assert text.count(f'**Indice {level}.**') == 1, (_en(q.title), level)
            assert '**Hint ' not in text, _en(q.title)

    def test_no_english_is_left_in_the_french_of_a_question(self, questions):
        """The French of each question as an instructor reads it (the task, the three hints, the solution):
        another text than the English one, and outside its code no line that reads as English."""
        for q in questions:
            assert _fr(q.title) != _en(q.title), _en(q.title)
            assert _fr(q.description) != _en(q.description), _en(q.title)
            assert _english_left(_fr(q.title)) == [] and _english_left(_fr(q.description)) == [], _en(q.title)
        french = [_fr(q.title) for q in questions]
        assert [title.split('.')[0] for title in french[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI']
        assert _english_left(_en(questions[1].description)) != []         # the check does see English

    def test_the_french_course(self, lab, data, tmp_pub_dir):
        """The course in French: the same sections in the same order, and no English left outside its code."""
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert list(numbering.targets('fr')) == list(numbering.targets('en'))
        french = _fr(text)
        assert french != _en(text) and len(french) > 20000
        assert _english_left(french) == []
        assert '@@' not in markdown_to_html(french)

    def test_a_student_is_shown_the_levels_taken_only(self, questions):
        for q in questions[1:]:
            text = _en(q.description)
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert hint_levels(shown) == list(range(1, taken + 1))
                assert not has_solution(shown)
                assert [f'**Hint {n}.**' in shown for n in (1, 2, 3)] == [n <= taken for n in (1, 2, 3)]

    def test_every_question_has_its_solution(self, questions):
        for q in questions:
            assert has_solution(_en(q.description)), _en(q.title)

    def test_the_project_of_a_student_holds_no_solution(self, lab, data, tmp_pub_dir):
        """Without the instructor mode the solutions are not in the texts at all; the hints are, for
        the reader to filter by the levels taken."""
        for q in _simulate(lab, data, _nothing).get_questions_ordered():
            text = _en(q.description)
            assert not has_solution(text), _en(q.title)
            assert 'Solution.' not in text
            assert hint_levels(text) == ([] if q.question_hash == QUESTION_HASHES[0] else [1, 2, 3])

    def test_the_texts_are_drawn_with_their_references_resolved(self, lab, data, questions, tmp_pub_dir):
        _, numbering = resolve_informations(_scheme(lab, data).informations)
        marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
        for q in questions:
            description = _en(resolve_text(q.description, numbering))         # an unknown tag raises
            html = markdown_to_html(description, hints=None)
            assert '@@ref' not in html and not any(mark in html for mark in marks), _en(q.title)
            assert HINT_CLASS not in markdown_to_html(description)            # no level taken
            if q is not questions[0]:
                assert html.count(f'class="{HINT_CLASS}"') >= 3

    def test_the_session_question_names_every_machine(self, lab, data, questions):
        text = strip_instructor(_en(questions[0].description))
        for name in ('smb1', 'nas', 'ws1', 'fw1', 'ftp1', 'boot1', 'fix1', 'vault1'):
            assert f'`{name}`' in text, name
        assert 'probe' not in text
        for address in (data.ips.smb1.ip, data.ips.ftp1.ip, data.ips.boot1.ip, data.nets.bootnet):
            assert str(address) in text

    def test_a_task_gives_what_the_student_must_type(self, lab, data, questions):
        """The values of the instance are in the task itself, before any hint."""
        tasks = [strip_instructor(_en(q.description)) for q in questions]
        for value in (data.team_group, data.team_share, data.public_share, data.member1, data.outsider,
                      data.passwords[data.member1], data.create_mask, data.directory_mask):
            assert value in tasks[1], value
        for value in (data.nas_user, data.passwords[data.nas_user], lab.wanted_volume(data)[1], data.nas_inbox,
                      data.nas_upload, data.nas_work, data.mount_point, data.local_user, data.file_mode):
            assert value in tasks[2], value
        assert lab.wanted_volume(data)[0] not in tasks[2]              # the share is found by its comment
        assert lab.wanted_volume(data)[2] not in ''.join(tasks)       # and its token is read in the file
        for value in (data.ftp_user, data.ftp_name, str(data.pasv_min), str(data.pasv_max), data.ftp_upload_dir,
                      lab.FTP_CERT, lab.FTP_KEY):
            assert value in tasks[3], value
        for value in (data.tftp_root, data.bios_file, data.efi_file, data.script_name, data.kernel_name,
                      data.initrd_name, data.boot_token, lab.BOOT_FILES_DIR):
            assert value in tasks[4], value
        for value in (data.fix_share, data.fix_smb_user, data.fix_ftp_user, data.fix_tftp_file):
            assert value in tasks[5], value
        assert data.vault_share in tasks[6] and data.vault_user in tasks[6]

    def test_part_5_tells_symptoms_and_the_last_hint_the_cause(self, lab, data, tmp_pub_dir):
        """Up to the second hint the text is the same whatever was drawn: only the third names the fault."""
        _instructor_mode()
        seen = {}
        for smb, ftp_fault, tftp in zip(lab.SMB_FAULTS, lab.FTP_FAULTS, lab.TFTP_FAULTS):
            d = _with(data, smb_fault=smb, ftp_fault=ftp_fault, tftp_fault=tftp)
            text = _en(_simulate(lab, d, _nothing).get_questions_ordered()[5].description)
            seen[smb] = (keep_fragments(text, instructor=False, hints=2),
                         keep_fragments(text, instructor=False, hints=3),
                         keep_fragments(text, instructor=True, hints=0))
            for part in (lab.smb_fault_text(d), lab.ftp_fault_text(d), lab.tftp_fault_text(d)):
                assert _en(part).strip() not in seen[smb][0]
                assert _en(part).strip() in seen[smb][1] and _en(part).strip() in seen[smb][2]
        assert len({before for before, _, _ in seen.values()}) == 1
        assert len({after for _, after, _ in seen.values()}) == 4
        assert len({solution for _, _, solution in seen.values()}) == 4

    @pytest.mark.parametrize('field, text_of, needles', [
        ('smb_fault', 'smb_fault_text', {
            'unix_permissions': ('chown {smb_user} {share}', 'chmod 770 {share}'),
            'read_only': ("sed -i 's/read only = yes/read only = no/' /etc/samba/smb.conf", 'systemctl restart smbd'),
            'account_disabled': ('smbpasswd -e {smb_user}', 'pdbedit -L -v {smb_user}'),
            'valid_users': ("s/valid users = {typo}/valid users = {smb_user}/", 'systemctl restart smbd')}),
        ('ftp_fault', 'ftp_fault_text', {
            'shell': ('usermod -s /bin/bash {ftp_user}', 'pam_shells'),
            'ftpusers': ("sed -i '/^{ftp_user}$/d' /etc/ftpusers", 'pam_listfile'),
            'writable_root': ('chmod a-w {home}', 'writable root inside chroot()'),
            'write_disabled': ("s/^write_enable=NO/write_enable=YES/", 'systemctl restart vsftpd')}),
        ('tftp_fault', 'tftp_fault_text', {
            'directory': ('TFTP_DIRECTORY="{root}"', 'systemctl restart tftpd-hpa'),
            'unreadable': ('chmod 644 {path}',),
            'port': ('TFTP_ADDRESS=":69"', 'UDP port 6969'),
            'user': ('TFTP_USERNAME="tftp"', 'getent passwd tftpd')})])
    def test_the_repair_of_each_fault(self, lab, data, field, text_of, needles):
        assert set(needles) == set(FAULT_MARKS) & set(getattr(lab, field.upper() + 'S'))
        values = dict(share=lab.fix_share_dir(data), smb_user=data.fix_smb_user, typo=lab.typo(data.fix_smb_user),
                      ftp_user=data.fix_ftp_user, home=lab.fix_ftp_home(data), root=data.fix_tftp_root,
                      path=lab.fix_tftp_path(data))
        for fault, wanted in needles.items():
            text = _en(getattr(lab, text_of)(_with(data, **{field: fault})))
            assert text.count('```') == 2, fault                     # one block of commands to run as written
            for needle in wanted:
                assert needle.format(**values) in text, (fault, needle)

    def test_a_typo_is_not_the_name(self, lab):
        for name in lab.USERS:
            assert lab.typo(name) != name and lab.typo(name) not in lab.USERS


# ---------------------------------------------------------------------------
# grading without any machine
# ---------------------------------------------------------------------------


class TestGrading:
    def test_nothing_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        assert _totals(grade) == (0, 0)
        grades = _grades(grade)
        assert set(grades) == {title for titles in ELEMENTS.values() for title in titles}
        for part, titles in ELEMENTS.items():
            assert sum(grades[title][1] for title in titles) == POINTS[part], part
        elements = grade.get_grade_list()
        assert sum(e.max_grade for e in elements if not e.bonus) == TOTAL
        assert sum(e.max_grade for e in elements if e.bonus) == BONUS
        assert {str(e.title) for e in elements if e.bonus} == set(ELEMENTS['bonus'])

    def test_the_parts_of_the_elements(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        by_part = {}
        for element in grade.get_grade_list():
            by_part.setdefault(str(element.grade_part), []).append(str(element.title))
        assert {part: tuple(titles) for part, titles in by_part.items()} == ELEMENTS

    def test_the_tests_registered(self, lab, data, tmp_pub_dir):
        tests = _simulate(lab, data, _nothing).get_tests()
        commands = [(machine, step, key[0]) for (machine, step), cmds in tests.items() for key in cmds]
        assert len(commands) == 63 and {step for _, step, _ in commands} == {1, 2, 3}
        assert not [c for _, _, c in commands if '\n' in c]              # cut at its newlines otherwise
        assert {machine for machine, _, _ in commands} == {'smb1', 'nas', 'ws1', 'ftp1', 'boot1', 'fix1', 'probe'}
        # the last step only removes what the evaluation wrote
        assert all(c.startswith('rm -') or ' rm -rf ' in c for _, step, c in commands if step == 3)
        assert not [c for machine, _, c in commands if machine in ('fw1', 'vault1')]   # graded from outside
        # ws1 is read in its guest, which a test may have to start again
        assert len([c for machine, _, c in commands if machine == 'ws1']) == 5
        for (machine, _), cmds in tests.items():
            if machine == 'ws1':
                assert all(c.startswith(f'{uml.TOOL_PATH} run ') and t == uml.TEST_TIMEOUT for c, t in cmds)

    def test_the_tests_depend_on_the_data_only(self, lab, data, tmp_pub_dir, cheap_keys):
        def commands(d):
            return {(m, s): set(c) for (m, s), c in _simulate(lab, d, _nothing).get_tests().items()}

        assert commands(data) == commands(copy.deepcopy(data))
        other = lab.Data.generate()
        other.compute_post_generate()
        assert commands(other) != commands(data)

    def test_garbage_everywhere_gives_nothing(self, lab, data, tmp_pub_dir):
        for output in (('Traceback (most recent call last):\n', 1), ('{}', 0), ('[]', 0), ('0', 0),
                       ('@@SRE-SMB-EXIT@@ 0\n@@SRE-FTP-EXIT@@ 0\n@@SRE-TFTP-EXIT@@ 0\n', 0)):
            assert _totals(_simulate(lab, data, lambda m, c, s: output)) == (0, 0), output


# ---------------------------------------------------------------------------
# replay of real evaluations
# ---------------------------------------------------------------------------


def _replay(lab, kind):
    """The outputs the grader read on a test host (tests/mock_data/file_services/<kind>.json, taken from the
    evaluation archives: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "total"})."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"        # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))

    def output(machine, command, step):
        out, code = captured['outputs'][f"{machine} {step}"][command]
        return out, code

    return data, output, captured


def _changed(output, machine, needle, change, count=1):
    """*output* with the answer to the commands of *machine* holding *needle* passed through *change*;
    the returned list holds the commands met (the test checks their number)."""
    met = []

    def outputs(m, command, step):
        out, code = output(m, command, step)
        if m == machine and needle in command:
            met.append(command)
            out = change(out)
        return out, code

    return outputs, met


class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'untouched')
        grade = _simulate(lab, data, output)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])
        assert all(got == 0 for got, _ in _grades(grade).values())

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (TOTAL, BONUS) == tuple(captured['total'])

    @pytest.mark.parametrize('state', sorted(STATE_PART))
    def test_a_part_alone(self, lab, tmp_pub_dir, state):
        """Each solve state on a project of its own: its part in full, nothing of the others."""
        data, output, captured = _replay(lab, state)
        grades = _grades(_simulate(lab, data, output))
        part = STATE_PART[state]
        for name, titles in ELEMENTS.items():
            for title in titles:
                got, best = grades[title]
                assert got == (best if name == part else 0), (state, title)
        expected = (0, BONUS) if part == 'bonus' else (POINTS[part], 0)
        assert tuple(captured['total']) == expected

    def test_the_captures_cover_the_faults(self, lab):
        """Every fault was met live, untouched (its symptom gives nothing)."""
        drawn = {field: set() for field in ('smb_fault', 'ftp_fault', 'tftp_fault')}
        for kind in ['untouched', 'solve_bonus'] + [f'solve_part{n}' for n in (1, 2, 3, 4)]:
            data, _, _ = _replay(lab, kind)
            for field in drawn:
                drawn[field].add(getattr(data, field))
        assert drawn['smb_fault'] == set(lab.SMB_FAULTS) and drawn['tftp_fault'] == set(lab.TFTP_FAULTS)
        assert drawn['ftp_fault'] == set(lab.FTP_FAULTS)

    # ---- one thing changed in the outputs of `final` ----

    def _final_with(self, lab, machine, needle, change, count=1):
        data, output, _ = _replay(lab, 'final')
        outputs, met = _changed(output, machine, needle(data) if callable(needle) else needle, change)
        grade = _simulate(lab, data, outputs)
        assert len(set(met)) == count, met
        return _lost(grade)

    def test_an_outsider_who_gets_in(self, lab, tmp_pub_dir):
        lost = self._final_with(
            lab, 'probe', lambda d: samba.smb_session_cmd(d.ips.smb1.ip, d.team_share, d.outsider,
                                                          d.passwords[d.outsider]),
            lambda out: '  .   D  0  Thu Dec 24 18:00:00 2026\n@@SRE-SMB-EXIT@@ 0\n')
        assert lost == {'p1_team_closed'}

    def test_a_guest_who_writes_the_public_share(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        name = lab.check_name(data, 'p1-guest')
        outputs, met = _changed(output, 'probe', f'put {lab.UPLOAD_TMP} {name}',
                                lambda out: f'putting file {lab.UPLOAD_TMP} as \\{name} (1.0 kb/s) (average 1.0 kb/s)\n'
                                            '@@SRE-SMB-EXIT@@ 0\n')
        assert _lost(_simulate(lab, data, outputs)) == {'p1_public_editor'} and len(set(met)) == 1

    def test_a_file_made_with_another_group(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        outputs, met = _changed(output, 'smb1', lab.check_name(data, 'p1-team'),
                                lambda out: out.replace(f' {data.team_group} ', f' {data.member1} '))
        assert _lost(_simulate(lab, data, outputs)) == {'p1_team_ownership'} and met

    def test_a_mount_of_root(self, lab, tmp_pub_dir):
        """Mounted without uid= / gid=: the share is there, its files are root's."""
        lost = self._final_with(lab, 'ws1', 'findmnt ', lambda out: re.sub(r'uid=\d+,forceuid,gid=\d+,forcegid',
                                                                           'uid=0,noforceuid,gid=0,noforcegid', out))
        assert lost == {'p2_mount_owner'}

    def test_a_password_in_the_fstab(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        outputs, met = _changed(output, 'ws1', 'cat /etc/fstab',
                                lambda out: out.replace(f'credentials={lab.credentials_file(data)}',
                                                        f'username={data.nas_user},password=x'))
        assert _lost(_simulate(lab, data, outputs)) == {'p2_fstab', 'p2_credentials'} and len(set(met)) == 1

    def test_a_credentials_file_everybody_reads(self, lab, tmp_pub_dir):
        lost = self._final_with(lab, 'ws1', 'awk -v t=', lambda out: out.replace('STAT root root 600', 'STAT root root 644'))
        assert lost == {'p2_credentials'}

    def test_a_login_in_clear_that_is_accepted(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        command = ftp.ftp_curl_cmd(data.ips.ftp1.ip, lab.FTP_WELCOME, head=True, user=data.ftp_user,
                                   password=data.passwords[data.ftp_user])
        outputs, met = _changed(output, 'probe', command, lambda out: (
            '< 220 (vsFTPd 3.0.5)\n> USER x\n< 331 Please specify the password.\n> PASS x\n< 230 Login successful.\n'
            '@@SRE-FTP-EXIT@@ 0\n@@SRE-FTP-BODY@@\n'))
        assert _lost(_simulate(lab, data, outputs)) == {'p3_ftps_login'} and len(set(met)) == 1

    def test_a_passive_port_outside_the_range(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')

        def outputs(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'probe' and ' -l ' in command and '--ssl-reqd' not in command:
                out, n = re.subn(r'\(\|\|\|\d+\|\)', f'(|||{data.pasv_max + 1}|)', out)
                assert n == 1
            return out, code

        assert _lost(_simulate(lab, data, outputs)) == {'p3_passive_range'}

    def test_a_firewall_that_accepts_by_source_port(self, lab, tmp_pub_dir):
        lost = self._final_with(lab, 'ftp1', ftp.VERDICT_MARK, lambda out: out.replace('dropped', 'refused'))
        assert lost == {'p3_firewall_active'}

    def test_a_firewall_open_beyond_the_range(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        seen = []

        def outputs(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'probe' and str(data.pasv_max + 7) in command and 'curl' not in command:
                seen.append(out)
                out = output(machine, command, step)[0].replace('124', '1')        # refused: it went through
            return out, code

        lost = _lost(_simulate(lab, data, outputs))
        assert seen and lost == {'p3_firewall_passive'}

    def test_ipxe_given_the_boot_program_again(self, lab, tmp_pub_dir):
        """dhcpd.conf without the test of the user class: iPXE would load itself for ever."""
        data, output, _ = _replay(lab, 'final')

        def loop(out):
            document = json.loads(out)
            ipxe = document['clients']['ipxe']
            ipxe.update(filename=data.bios_file, loop=True, kernel=None, initrds=[], boot=False, kernel_args='')
            return json.dumps(document)

        outputs, met = _changed(output, 'probe', pxe.PXE_PROBE_PATH, loop)
        assert _lost(_simulate(lab, data, outputs)) == {'p4_offer_ipxe', 'p4_script', 'p4_kernel_and_initrd'}
        assert len(set(met)) == 1

    def test_a_kernel_line_without_the_token(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        outputs, _ = _changed(output, 'probe', pxe.PXE_PROBE_PATH,
                              lambda out: out.replace(f'lab={data.boot_token}', 'lab=other'))
        assert _lost(_simulate(lab, data, outputs)) == {'p4_script'}

    def test_a_uefi_machine_given_the_bios_program(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')

        def same_file(out):
            document = json.loads(out)
            for kind in ('uefi', 'uefi-bc'):
                document['clients'][kind]['filename'] = data.bios_file
            return json.dumps(document)

        outputs, _ = _changed(output, 'probe', pxe.PXE_PROBE_PATH, same_file)
        assert _lost(_simulate(lab, data, outputs)) == {'p4_offer_uefi'}

    def test_a_tftp_server_that_gives_any_file(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        sha = 'a' * 64

        def outputs(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'probe' and command == pxe.tftp_fetch_cmd(data.ips.boot1.ip, lab.OUTSIDE_FILE):
                out = f'{pxe.TFTP_EXIT_MARK} 0\nFILE {sha} 1200\n'
            return out, code

        assert _lost(_simulate(lab, data, outputs)) == {'p4_tftp'}

    def test_a_repair_that_opens_the_share_to_another_account(self, lab, tmp_pub_dir):
        lost = self._final_with(
            lab, 'probe', lambda d: samba.smb_session_cmd(d.ips.fix1.ip, d.fix_share, d.fix_smb_other,
                                                          d.passwords[d.fix_smb_other]),
            lambda out: '  .   D  0  Thu Dec 24 18:00:00 2026\n@@SRE-SMB-EXIT@@ 0\n')
        assert lost == {'p5_samba_protected'}

    def test_a_repair_by_chmod_777(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        outputs, met = _changed(output, 'fix1', f'stat -c %a {lab.fix_share_dir(data)}', lambda out: '777\n')
        assert _lost(_simulate(lab, data, outputs)) == {'p5_samba_protected'} and len(set(met)) == 1

    def test_a_tftp_server_run_as_root(self, lab, tmp_pub_dir):
        """It gives the file only root reads."""
        data, output, _ = _replay(lab, 'final')
        secret = lab.check_name(data, 'p5-secret', '.key')
        outputs, met = _changed(output, 'probe', secret,
                                lambda out: f'{pxe.TFTP_EXIT_MARK} 0\nFILE {"b" * 64} 17\n')
        assert _lost(_simulate(lab, data, outputs)) == {'p5_tftp_protected'} and len(set(met)) == 1

    def test_a_guard_alone_gives_nothing(self, lab, tmp_pub_dir):
        """Untouched, the refusals of fix1 are all there: they only count with the repair."""
        data, output, _ = _replay(lab, 'untouched')
        grades = _grades(_simulate(lab, data, output))
        assert all(grades[title][0] == 0 for title in ELEMENTS['part5'])

    def test_a_session_in_clear_on_the_hardened_server(self, lab, tmp_pub_dir):
        def clear(out):
            document = json.loads(out)
            document.update(transform=0, text_seen=True, name_seen=True)
            return json.dumps(document)

        assert self._final_with(lab, 'probe', '--capture', clear) == {'bonus_encrypted'}

    def test_a_server_that_still_takes_smb2(self, lab, tmp_pub_dir):
        def accepted(out):
            document = json.loads(out)
            document.update(ok=True, status='0x00000000', dialect='0210', error=None)
            return json.dumps(document)

        assert self._final_with(lab, 'probe', '--dialects 0202,0210', accepted) == {'bonus_smb3_only'}
