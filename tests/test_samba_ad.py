"""lib/samba_ad.py and lib/ad_probe.py without a domain: the files and commands written, the outputs read (recorded
on Debian 13, Samba 4.22, sssd 2.10, adcli 0.9.2), and the probe with stand-ins of its LDAP connection."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import ad_probe  # noqa: E402
import samba  # noqa: E402
import samba_ad  # noqa: E402

DOMAIN = 'ad.example.org'
BASE = 'DC=ad,DC=example,DC=org'


class FakeScheme:
    """What a state registers."""

    def __init__(self):
        self.files, self.cmds = {}, []

    def file(self, machine, filename, content, permissions=0o644, owner='root:root', step=1):
        self.files[(machine, filename)] = (content, permissions, step)

    def cmd(self, machine, command, step=1, **kwargs):
        self.cmds.append((machine, command, step))


class FakeGrade:
    """The tests a grade registers, each answered by the same output."""

    def __init__(self, output='', code=0):
        self.output, self.code, self.tests = output, code, []

    def test(self, machine, command, step=1, timeout=10, allow_error=False, **kwargs):
        self.tests.append((machine, command, step, timeout, allow_error))
        return self.output, self.code


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------


class TestFiles:
    def test_hosts_with_a_domain(self):
        text = samba_ad.render_hosts('dc', '192.0.2.10', DOMAIN, [('192.0.2.11', 'old.ad.example.org old')])
        assert text == ('127.0.0.1 localhost\n192.0.2.10 dc.ad.example.org dc\n192.0.2.11 old.ad.example.org old\n')

    def test_hosts_as_an_installer_writes_them(self):
        assert samba_ad.render_hosts('dc') == '127.0.0.1 localhost\n127.0.1.1 dc\n'

    def test_resolv_conf(self):
        assert samba_ad.render_resolv_conf(['192.0.2.10', '192.0.2.11'], DOMAIN) == (
            'search ad.example.org\nnameserver 192.0.2.10\nnameserver 192.0.2.11\n')
        assert samba_ad.render_resolv_conf(['192.0.2.10']) == 'nameserver 192.0.2.10\n'

    def test_the_kerberos_client_of_the_grader_uses_no_dns(self):
        text = samba_ad.render_probe_krb5_conf({DOMAIN: '192.0.2.10', 'corp.example.net': '192.0.2.20'})
        assert 'dns_lookup_kdc = false' in text and 'rdns = false' in text
        assert 'default_realm = AD.EXAMPLE.ORG\n' in text
        assert '    AD.EXAMPLE.ORG = {\n        kdc = 192.0.2.10\n    }\n' in text
        assert '    CORP.EXAMPLE.NET = {\n        kdc = 192.0.2.20\n    }\n' in text
        assert '    .corp.example.net = CORP.EXAMPLE.NET\n' in text

    def test_the_smb_conf_of_a_member(self):
        conf = samba.parse_smb_conf(samba_ad.render_member_smb_conf(
            DOMAIN, 'EXAMPLE', 500000, 599999, {'ledger': {'path': '/srv/share/ledger', 'read only': 'yes'}}))
        assert set(conf) == {'global', 'ledger'}
        assert conf['global']['realm'] == 'AD.EXAMPLE.ORG' and conf['global']['workgroup'] == 'EXAMPLE'
        assert conf['global']['security'] == 'ads'
        assert conf['global']['idmap config EXAMPLE : backend'.lower()] == 'rid'
        assert conf['global']['idmap config EXAMPLE : range'.lower()] == '500000-599999'
        assert conf['ledger']['path'] == '/srv/share/ledger'

    def test_the_resolver_of_a_site(self):
        text = samba_ad.render_site_resolver({DOMAIN: ['192.0.2.10', '192.0.2.11']},
                                             [('printer.example.net', '203.0.113.7')], [('192.0.2.10', 'dc.' + DOMAIN)])
        assert '    local-data: "printer.example.net. 300 IN A 203.0.113.7"\n' in text
        assert '    local-data-ptr: "192.0.2.10 300 dc.ad.example.org"\n' in text
        assert text.endswith('forward-zone:\n    name: "ad.example.org."\n    forward-no-cache: yes\n'
                             '    forward-addr: 192.0.2.10\n    forward-addr: 192.0.2.11\n')
        # anything else is answered at once, without Internet, and the zone of the domain is not
        assert '    local-zone: "." static\n' in text and '    local-zone: "ad.example.org." transparent\n' in text


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


class TestCommands:
    def test_provision(self):
        assert samba_ad.provision_command(DOMAIN, 'EXAMPLE', 'Blue-Canary-77', '192.0.2.53') == (
            "samba-tool domain provision --realm=AD.EXAMPLE.ORG --domain=EXAMPLE --server-role=dc "
            "--dns-backend=SAMBA_INTERNAL --adminpass=Blue-Canary-77 --option='dns forwarder = 192.0.2.53'")

    def test_every_command_is_one_line(self):
        for command in (samba_ad.provision_command(DOMAIN, 'EXAMPLE', 'P w', '192.0.2.53'), samba_ad.dc_ready_cmd('P'),
                        samba_ad.nsswitch_cmd('sss'), samba_ad.sssd_restart_cmd(), samba_ad.one_worker_cmd(),
                        samba_ad.testjoin_cmd(), samba_ad.testjoin_cmd(DOMAIN), samba_ad.probe_cmd('policy', 'x'),
                        samba_ad.ticket_session_cmd('zoe@A.B', 'P', 'srv9.a.b', 'ledger', ('ls',))):
            assert '\n' not in command

    @staticmethod
    def _edited(tmp_path, command, text):
        """*text* after the sed *command*, whose last word is the file (GNU sed)."""
        sed = shutil.which('gsed') or shutil.which('sed')
        if 'GNU' not in subprocess.run([sed, '--version'], capture_output=True, text=True).stdout:
            pytest.skip('needs GNU sed')
        path = tmp_path / 'file'
        path.write_text(text)
        head, _, _ = command.rpartition(' ')
        subprocess.run(['sh', '-c', head.replace('sed', sed, 1) + f' {path}'], check=True)
        return path.read_text()

    def test_nsswitch_twice(self, tmp_path):
        text = 'passwd:         files systemd\ngroup:          files systemd\nshadow:         files\n'
        once = self._edited(tmp_path, samba_ad.nsswitch_cmd('sss'), text)
        assert once == ('passwd:         files systemd sss\ngroup:          files systemd sss\nshadow:         files\n')
        assert self._edited(tmp_path, samba_ad.nsswitch_cmd('sss'), once) == once

    def test_one_worker(self, tmp_path):
        text = self._edited(tmp_path, samba_ad.one_worker_cmd(), '# Global parameters\n[global]\n\trealm = A.B\n[sysvol]\n')
        assert text == '# Global parameters\n[global]\n\tprefork children = 1\n\trealm = A.B\n[sysvol]\n'

    def test_the_readiness_is_the_one_of_this_controller(self):
        """A second controller must not be told ready because the first one answers for the domain."""
        command = samba_ad.dc_ready_cmd('Blue-Canary-77', seconds=30)
        assert 'ldapsearch -x -H ldap://127.0.0.1 ' in command and 'seq 60' in command
        assert command.index('ldapsearch') < command.index('kinit Administrator')

    def test_a_session_with_a_ticket_alone(self):
        command = samba_ad.ticket_session_cmd('zoe@AD.EXAMPLE.ORG', 'Blue-Canary-77', 'srv9.ad.example.org', 'ledger',
                                              ('put /tmp/a a.txt',), upload=('/tmp/a', 'text'))
        session = command[command.index('smbclient'):]
        assert '--use-kerberos=required' in session and 'Blue-Canary-77' not in session
        assert 'KRB5CCNAME=FILE:/tmp/.sre-smb kinit zoe@AD.EXAMPLE.ORG' in command
        assert command.startswith('rm -f /tmp/.sre-smb; ') and command.endswith('; rm -f /tmp/.sre-smb')


# ---------------------------------------------------------------------------
# the probe as the lab uses it
# ---------------------------------------------------------------------------


class TestInstall:
    def test_the_probe_and_its_specifications(self):
        ns = FakeScheme()
        samba_ad.install_ad_probe(ns, 'probe')
        spec = {**samba_ad.connection('192.0.2.10', DOMAIN, 'EXAMPLE', 'Blue-Canary-77'),
                'search': {'zoe': samba_ad.by_name('zoe', 'mail')}}
        samba_ad.write_spec(ns, 'probe', 'company', spec, step=2)
        script, mode, _ = ns.files[('probe', '/usr/local/sbin/sre-ad-probe')]
        assert mode == 0o755 and script.startswith('#!/usr/bin/env python3')
        content, mode, step = ns.files[('probe', '/etc/sre-ad/company.json')]
        assert mode == 0o600 and step == 2 and json.loads(content) == spec      # a password: root alone reads it
        assert spec['search'] == {'zoe': {'filter': '(sAMAccountName=zoe)', 'attributes': ['mail']}}
        assert samba_ad.probe_cmd('directory', 'company') == (
            '/usr/local/sbin/sre-ad-probe directory /etc/sre-ad/company.json 2>/dev/null')

    def test_populate_leaves_nothing_on_the_controller(self):
        ns = FakeScheme()
        samba_ad.populate(ns, 'hq', {'server': '127.0.0.1'})
        machine, command, _ = ns.cmds[-1]
        assert machine == 'hq' and command.startswith('/usr/local/sbin/sre-ad-probe populate ')
        assert command.endswith('; rm -rf /usr/local/sbin/sre-ad-probe /etc/sre-ad')


# recorded on a real domain
DIRECTORY = json.dumps({
    'connected': True, 'error': '', 'netbios': 'EXAMPLE',
    'policy': {'lockOutObservationWindow': -9000000000, 'lockoutDuration': -9000000000, 'lockoutThreshold': 4,
               'maxPwdAge': -36288000000000, 'minPwdLength': 9, 'pwdProperties': 1},
    'roles': {role: 'DC5B' for role in samba_ad.ROLES},
    'root': {'defaultNamingContext': BASE, 'dnsHostName': 'dc5b.ad.example.org'},
    'objects': {
        'zoe': [{'dn': f'CN=Zoe Martin,OU=Sales,OU=Paris,{BASE}', 'givenName': ['Zoe'],
                 'memberOf': [f'CN=accounting,CN=Users,{BASE}'], 'userAccountControl': ['512']}],
        'group': [{'dn': f'CN=accounting,CN=Users,{BASE}', 'name': ['accounting']}],
        'other': [{'dn': f'CN=auditing,CN=Users,{BASE}', 'name': ['auditing']}],
        'gone': []}})


class TestDirectoryFacts:
    def test_what_is_read(self):
        facts = samba_ad.parse_directory(DIRECTORY + '\n')
        assert facts.connected and facts.netbios == 'EXAMPLE' and facts.host_name == 'dc5b.ad.example.org'
        assert facts.value('zoe', 'givenName') == 'Zoe' and facts.number('zoe', 'userAccountControl') == 512
        assert facts.value('zoe', 'mail') == '' and facts.number('zoe', 'mail') is None
        assert facts.entry('gone') == {} == facts.entry('never asked')
        assert samba_ad.minutes(facts.policy['lockoutDuration']) == 15

    def test_where_an_object_is(self):
        facts = samba_ad.parse_directory(DIRECTORY)
        assert facts.inside('zoe', f'ou=sales, ou=paris,{BASE.lower()}')
        assert not facts.inside('zoe', f'OU=Paris,{BASE}')          # directly in it, not below it
        assert not facts.inside('gone', f'OU=Paris,{BASE}') and not facts.inside('gone', '')

    def test_members(self):
        facts = samba_ad.parse_directory(DIRECTORY)
        assert facts.member_of('zoe', 'group') and not facts.member_of('zoe', 'other')
        assert not facts.member_of('zoe', 'gone') and not facts.member_of('gone', 'group')

    def test_the_seven_roles(self):
        facts = samba_ad.parse_directory(DIRECTORY)
        assert len(samba_ad.ROLES) == 7 == len(ad_probe.ROLE_OBJECTS) and set(samba_ad.ROLES) == set(ad_probe.ROLE_OBJECTS)
        assert facts.holds_every_role('dc5b') and not facts.holds_every_role('dc5a')
        for role in samba_ad.ROLES:
            less = json.loads(DIRECTORY)
            less['roles'][role] = 'DC5A'
            assert not samba_ad.parse_directory(json.dumps(less)).holds_every_role('dc5b'), role
        assert not samba_ad.DirectoryFacts().holds_every_role('dc5b')

    @pytest.mark.parametrize('output', [None, '', 'Traceback (most recent call last):\n', '[]', '{}', '{"connected": 1}',
                                        '{"connected": true, "objects": [], "root": 3, "policy": null, "roles": "x"}',
                                        '{"objects": {"zoe": "x", "group": [3]}}', '{"objects": {"zoe": [{"mail": "x"}]}}',
                                        '{broken}'])
    def test_anything_else_is_nothing(self, output):
        facts = samba_ad.parse_directory(output)
        assert facts.netbios == '' and facts.policy == {} and facts.naming_context == ''
        assert facts.value('zoe', 'mail') == '' and facts.values('zoe', 'mail') == [] and facts.entry('group') == {}
        assert not facts.member_of('zoe', 'group') and not facts.holds_every_role('dc1')


class TestPolicyFacts:
    RECORDED = ('{"connected": true, "error": "", "group_lengths": {"15": "short", "16": "accepted"}, "group_policy": '
                '"CN=buyers-policy,CN=Password Settings Container,CN=System,DC=ad,DC=example,DC=org", "lengths": '
                '{"8": "short", "9": "accepted"}, "locked_after": 4}\n')

    def test_the_measures(self):
        facts = samba_ad.parse_policy(self.RECORDED)
        assert facts.minimum(9) and not facts.minimum(8) and not facts.minimum(10)
        assert facts.group_minimum(16) and not facts.group_minimum(15)
        assert facts.locked_after == 4 and facts.group_policy.startswith('CN=buyers-policy,')

    @pytest.mark.parametrize('below, at', [('accepted', 'accepted'), ('short', 'short'), ('refused', 'accepted'),
                                           ('short', 'refused'), (None, None)])
    def test_a_minimum_is_both_answers(self, below, at):
        facts = samba_ad.PolicyFacts(lengths={'8': below, '9': at})
        assert not facts.minimum(9)

    def test_nothing_measured(self):
        facts = samba_ad.parse_policy('{"connected": false, "error": "LdbError: timed out"}')
        assert not facts.connected and facts.locked_after is None and facts.group_policy == '' and not facts.minimum(9)


class TestReplicationFacts:
    def test_both_ways(self):
        way = {'pulled': True, 'read': True, 'written': True}
        facts = samba_ad.parse_replication(json.dumps({'first_to_second': way, 'second_to_first': {**way, 'read': False}}))
        assert facts.first_to_second and not facts.second_to_first
        assert samba_ad.parse_replication('') == samba_ad.ReplicationFacts(False, False) == samba_ad.ReplicationFacts()

    def test_nothing_read_is_not_a_connection(self):
        assert not samba_ad.DirectoryFacts().connected and not samba_ad.PolicyFacts().connected


class TestGraders:
    def test_one_test_each(self):
        for read, command in ((samba_ad.ad_directory, 'directory'), (samba_ad.ad_policy, 'policy'),
                              (samba_ad.ad_replication, 'replication')):
            grade = FakeGrade('')
            read(grade, 'probe', 'spec', step=2)
            (machine, line, step, timeout, allow_error), = grade.tests
            assert (machine, step, allow_error) == ('probe', 2, True) and timeout >= 30
            assert line == samba_ad.probe_cmd(command, 'spec')

    def test_a_ticket(self):
        grade = FakeGrade('Password for zoe@AD.EXAMPLE.ORG: \n===RC 0\n')
        assert samba_ad.ticket(grade, 'probe', 'zoe', DOMAIN, 'Blue-Canary-77', 'one')['ok']
        assert 'kinit zoe@AD.EXAMPLE.ORG' in grade.tests[0][1] and '/tmp/.sre-cc-one' in grade.tests[0][1]
        assert not samba_ad.ticket(FakeGrade(''), 'probe', 'zoe', DOMAIN, 'x', 'one')['ok']

    def test_a_session(self):
        grade = FakeGrade('tree connect failed: NT_STATUS_ACCESS_DENIED\n@@SRE-SMB-EXIT@@ 1\n')
        session = samba_ad.ticket_session(grade, 'probe', 'zoe@AD.EXAMPLE.ORG', 'x', 'srv9.ad.example.org', 'ledger')
        assert session.tree_refused and not session.connected and len(grade.tests) == 1


# ---------------------------------------------------------------------------
# names, members, keytabs
# ---------------------------------------------------------------------------


class TestNames:
    def test_distinguished_names(self):
        assert samba_ad.same_dn('CN=a, OU=B,DC=c', 'cn=A,ou=b,dc=C') and not samba_ad.same_dn('CN=a', 'CN=b')
        assert not samba_ad.same_dn('', '')                         # two absences are not the same object
        assert samba_ad.parent_dn('CN=Martin\\, Zoe,OU=Sales,DC=c') == 'OU=Sales,DC=c'
        assert samba_ad.parent_dn('') == ''

    @pytest.mark.parametrize('name', ['zoe', 'Zoe', 'EXAMPLE\\zoe', 'zoe@ad.example.org'])
    def test_one_account_three_names(self, name):
        assert samba_ad.short_name(name) == 'zoe'

    def test_minutes(self):
        assert samba_ad.minutes(-18000000000) == 30 and samba_ad.minutes(0) == 0 and samba_ad.minutes(None) is None


class TestMembers:
    @pytest.mark.parametrize('output, valid', [
        ('Sucessfully validated join to domain ad.example.org\n', True),        # the spelling of adcli 0.9.2
        ('Successfully validated join to domain ad.example.org\n', True),
        ('Join is OK\n', True),
        ("adcli: couldn't connect to ad.example.org domain: Couldn't authenticate as machine account: PC7: "
         "Client's credentials have been revoked\n", False),
        ("adcli: couldn't connect to ad.example.org domain: Couldn't authenticate as machine account: PC7: "
         "Preauthentication failed\n", False),
        ('Join to domain is not valid: NT code 0xfffffff6\n', False), ('', False), (None, False)])
    def test_testjoin(self, output, valid):
        assert samba_ad.parse_testjoin(output) is valid

    def test_testjoin_command(self):
        assert samba_ad.testjoin_cmd(DOMAIN) == 'timeout 15 adcli testjoin -D ad.example.org 2>&1'
        assert samba_ad.testjoin_cmd() == 'timeout 15 net ads testjoin 2>&1'

    def test_id_of_a_domain_account(self):
        found = samba_ad.parse_domain_id('uid=341105(david) gid=340513(domain users) groups=340513(domain users),'
                                         '341105(david),341113(curators),3001(BUILTIN\\users)\n')
        assert (found.uid, found.user) == (341105, 'david')
        assert found.groups == ('domain users', 'david', 'curators', 'BUILTIN\\users')

    @pytest.mark.parametrize('output', ['', None, "id: 'zoe': no such user\n", "id: ‘zoe@ad.example.org’: no such user\n"])
    def test_id_of_nobody(self, output):
        assert samba_ad.parse_domain_id(output) == samba_ad.DomainId(-1, '', ())

    def test_the_keys_of_a_keytab(self):
        text = ('Keytab name: FILE:/etc/apache2/http.keytab\nKVNO Principal\n---- ' + '-' * 70 + '\n'
                '   1 HTTP/www.ad.example.org@AD.EXAMPLE.ORG (aes256-cts-hmac-sha1-96) \n'
                '   1 HTTP/www.ad.example.org@AD.EXAMPLE.ORG (DEPRECATED:arcfour-hmac) \n')
        assert samba_ad.parse_keytab_keys(text) == [('HTTP/www.ad.example.org', 'aes256-cts-hmac-sha1-96'),
                                                    ('HTTP/www.ad.example.org', 'DEPRECATED:arcfour-hmac')]
        assert samba_ad.parse_keytab_keys('klist: Key table file \'/x\' not found while starting keytab scan') == []
        assert samba_ad.parse_keytab_keys(None) == []


# ---------------------------------------------------------------------------
# the probe itself
# ---------------------------------------------------------------------------


class FakeDirectory:
    """A controller with a password policy, as ad_probe.Directory shows it."""
    minimum, group_minimum, threshold = 9, 16, 4
    log = []

    def __init__(self, server, domain, netbios, user, password):
        type(self).log.append(('connect', server, user))
        if password == ad_probe.WRONG_PASSWORD:
            world['failures'] += 1
            raise RuntimeError('NT_STATUS_LOGON_FAILURE')
        if server == '192.0.2.99':
            raise RuntimeError('Failed to connect: ' + 'x' * 400)
        self.server, self.base, self.db = server, ad_probe.base_dn(domain), self

    # samba.samdb.SamDB
    def newuser(self, name, password, **kwargs):
        world['users'][name] = kwargs

    def newgroup(self, name):
        world['groups'][name] = set()

    def create_ou(self, dn):
        world['units'].append(dn)

    def add_remove_group_members(self, group, members, add_members_operation):
        (world['groups'][group].update if add_members_operation else world['groups'][group].difference_update)(members)

    # ad_probe.Directory
    def account(self, name, attributes=()):
        if name in world['groups']:
            return {'dn': name}
        if name not in world['users']:
            return {}
        inside = any(name in members for members in world['groups'].values())
        return {'msDS-ResultantPSO': ['CN=strong'] if inside else [''],
                'lockoutTime': ['1'] if self.threshold and world['failures'] >= self.threshold else ['0']}

    def set_password(self, name, password):
        least = self.group_minimum if any(name in m for m in world['groups'].values()) else self.minimum
        world['passwords'].append(password)
        return 'accepted' if len(password) >= least else 'short'

    def remove(self, name):
        world['users'].pop(name, None)

    def write(self, dn, attribute, value):
        if self.server in world['read_only']:
            raise RuntimeError('LDAP_REFERRAL')
        world['written'][(self.server, dn, attribute)] = value

    def read(self, dn, attributes=()):
        return {a: [world['written'][(self.server, dn, a)]] for a in attributes if (self.server, dn, a) in world['written']}


world = {}


@pytest.fixture()
def fake(monkeypatch):
    world.clear()
    world.update(users={}, groups={}, units=[], passwords=[], failures=0, written={}, read_only=set(), pulls=[])
    FakeDirectory.log = []
    monkeypatch.setattr(ad_probe, 'Directory', FakeDirectory)

    def pull(spec, destination, source):
        world['pulls'].append((destination, source))
        servers = {spec[label]['name']: spec[label]['address'] for label in ('first', 'second')}
        for (server, dn, attribute), value in list(world['written'].items()):
            if server == servers[source]:
                world['written'][(servers[destination], dn, attribute)] = value
        return True

    monkeypatch.setattr(ad_probe, 'pull', pull)
    return world


CONNECTION = {'server': '192.0.2.10', 'domain': DOMAIN, 'netbios': 'EXAMPLE', 'user': 'Administrator',
              'password': 'Blue-Canary-77'}


class TestProbe:
    def test_pure_functions(self):
        assert ad_probe.base_dn('ad.example.org.') == BASE
        assert ad_probe.server_of_role(f'CN=NTDS Settings,CN=DC5B,CN=Servers,CN=Sites,CN=Configuration,{BASE}') == 'DC5B'
        assert ad_probe.server_of_role('') == ad_probe.server_of_role(None) == ad_probe.server_of_role('CN=x,CN=y') == ''
        for length in (7, 9, 16, 40):
            made = ad_probe.password_of_length(length)
            assert len(made) == length and made.startswith('Aa1-')      # the complexity never refuses it
        assert ad_probe.password_of_length(20) != ad_probe.password_of_length(20)
        # the two messages of Samba 4.22
        assert ad_probe.refusal('0000052D: Constraint violation - check_password_restrictions: the password is too '
                                'short. It should be equal to or longer than 9 characters!') == 'short'
        assert ad_probe.refusal('the password does not meet the complexity criteria!') == 'refused'

    def test_the_policy_is_measured_and_nothing_stays(self, fake):
        fake['groups']['buyers'] = {'zoe'}
        spec = {**CONNECTION, 'check_user': 'sre-check-1', 'lengths': [8, 9], 'group': 'buyers', 'group_lengths': [15, 16],
                'most_failures': 8}
        assert ad_probe.policy(spec) == {
            'connected': True, 'error': '', 'lengths': {'8': 'short', '9': 'accepted'}, 'group_policy': 'CN=strong',
            'group_lengths': {'15': 'short', '16': 'accepted'}, 'locked_after': 4}
        assert fake['users'] == {} and fake['groups'] == {'buyers': {'zoe'}}

    def test_a_policy_that_never_locks(self, fake, monkeypatch):
        monkeypatch.setattr(FakeDirectory, 'threshold', 0)
        facts = ad_probe.policy({**CONNECTION, 'check_user': 'sre-check-1', 'lengths': [8], 'group': 'nobody',
                                 'most_failures': 5})
        assert facts['locked_after'] is None and fake['failures'] == 5      # bounded
        assert facts['group_policy'] == '' and facts['group_lengths'] == {}  # a group that is not there

    def test_the_account_is_removed_after_a_failure(self, fake, monkeypatch):
        monkeypatch.setattr(ad_probe, 'lengths', lambda *a: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            ad_probe.policy({**CONNECTION, 'check_user': 'sre-check-1'})
        assert fake['users'] == {}

    REPLICATION = {**CONNECTION, 'object': f'CN=zoe,{BASE}', 'first': {'name': 'dc5a', 'address': '192.0.2.10'},
                   'second': {'name': 'dc5b', 'address': '192.0.2.11'}}

    def test_replication_both_ways(self, fake):
        facts = ad_probe.replication(self.REPLICATION)
        assert facts['connected'] and facts['first_to_second']['read'] and facts['second_to_first']['read']
        assert fake['pulls'] == [('dc5b', 'dc5a'), ('dc5a', 'dc5b')]            # destination, source

    def test_a_controller_that_does_not_answer(self, fake):
        spec = {**self.REPLICATION, 'second': {'name': 'dc5b', 'address': '192.0.2.99'}}
        facts = ad_probe.replication(spec)
        assert not facts['connected'] and facts['controllers'] == {'first': True, 'second': False}
        nothing = {'written': False, 'pulled': False, 'read': False}
        assert facts['first_to_second'] == facts['second_to_first'] == nothing and fake['pulls'] == []
        assert facts['error'].startswith('RuntimeError: Failed to connect')

    def test_a_value_that_does_not_arrive(self, fake, monkeypatch):
        monkeypatch.setattr(ad_probe, 'pull', lambda *a: False)
        facts = ad_probe.replication(self.REPLICATION)
        assert facts['first_to_second'] == {'written': True, 'pulled': False, 'read': False}

    def test_a_refused_write(self, fake):
        fake['read_only'].add('192.0.2.11')
        facts = ad_probe.replication(self.REPLICATION)
        assert facts['first_to_second']['read'] and not facts['second_to_first']['written']

    @pytest.mark.parametrize('outcome, pulled', [(0, True), (255, False), (OSError(), False),
                                                 (subprocess.TimeoutExpired('samba-tool', 20), False)])
    def test_the_replication_asked_to_a_controller(self, monkeypatch, outcome, pulled):
        seen = []

        def run(command, **kwargs):
            seen.append(command)
            if isinstance(outcome, Exception):
                raise outcome
            return subprocess.CompletedProcess(command, outcome)

        monkeypatch.setattr(ad_probe.subprocess, 'run', run)
        assert ad_probe.pull(CONNECTION, 'dc5b.' + DOMAIN, 'dc5a.' + DOMAIN) is pulled
        assert seen == [['samba-tool', 'drs', 'replicate', 'dc5b.ad.example.org', 'dc5a.ad.example.org', BASE,
                         '-U', 'EXAMPLE\\Administrator', '--password=Blue-Canary-77']]

    def test_the_directory_read(self, fake, monkeypatch):
        """The document of `directory` goes through the reader of the grader."""
        settings = 'CN=NTDS Settings,CN=DC5B,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,' + BASE
        wanted = samba_ad.by_name('zoe', 'mail')

        def read(self, dn, attributes=()):
            return {'': {'defaultNamingContext': [BASE], 'dnsHostName': ['dc5b.ad.example.org']},
                    BASE: {'minPwdLength': ['9'], 'lockoutDuration': ['-9000000000'],
                           'fSMORoleOwner': [settings]}}.get(
                        dn, {'fSMORoleOwner': [settings]})

        def search(self, base=None, scope=None, expression='', attributes=()):
            if base == 'CN=Partitions,CN=Configuration,' + BASE:
                assert expression == f'(&(nETBIOSName=*)(nCName={BASE}))'
                return [{'dn': 'x', 'nETBIOSName': ['EXAMPLE']}]
            return [{'dn': f'CN=zoe,CN=Users,{BASE}', 'mail': ['zoe@example.org']}] if expression == wanted['filter'] else []

        monkeypatch.setattr(FakeDirectory, 'read', read)
        monkeypatch.setattr(FakeDirectory, 'search', search, raising=False)
        facts = samba_ad.parse_directory(json.dumps(ad_probe.directory(
            {**CONNECTION, 'search': {'zoe': wanted, 'gone': samba_ad.by_name('nobody')}})))
        assert facts.connected and facts.netbios == 'EXAMPLE' and facts.naming_context == BASE
        assert facts.policy == {'minPwdLength': 9, 'lockoutDuration': -9000000000} and facts.holds_every_role('dc5b')
        assert facts.value('zoe', 'mail') == 'zoe@example.org' and facts.entry('gone') == {}

    def test_populate(self, fake):
        done = ad_probe.populate({**CONNECTION, 'units': ['OU=Paris', 'OU=Sales,OU=Paris'],
                           'users': [{'name': 'zoe', 'password': 'x', 'unit': 'OU=Paris', 'given': 'Zoe'}, {'name': 'yann',
                                                                                                        'password': 'y'}],
                           'groups': {'accounting': ['zoe'], 'empty': []}})
        assert done == {'connected': True, 'error': ''}
        assert fake['units'] == [f'OU=Paris,{BASE}', f'OU=Sales,OU=Paris,{BASE}']
        assert fake['users'] == {'zoe': {'userou': 'OU=Paris', 'givenname': 'Zoe', 'surname': None},
                                 'yann': {'userou': None, 'givenname': None, 'surname': None}}
        assert fake['groups'] == {'accounting': {'zoe'}, 'empty': set()}

    def _main(self, tmp_path, capsys, command, spec):
        path = tmp_path / 'spec.json'
        path.write_text(json.dumps(spec))
        status = ad_probe.main(['sre-ad-probe', command, str(path)])
        return status, capsys.readouterr().out

    def test_one_line_and_never_a_password(self, fake, tmp_path, capsys):
        fake['groups']['buyers'] = set()
        for command, spec in (('policy', {**CONNECTION, 'check_user': 'c', 'lengths': [8, 9], 'group': 'buyers',
                                          'group_lengths': [15, 16]}), ('replication', self.REPLICATION)):
            status, out = self._main(tmp_path, capsys, command, spec)
            assert status == 0 and out.count('\n') == 1 and json.loads(out)['connected'] is True
            assert 'Blue-Canary-77' not in out and not any(p in out for p in fake['passwords'])

    def test_a_failure_is_a_document_too(self, fake, tmp_path, capsys):
        status, out = self._main(tmp_path, capsys, 'policy', {**CONNECTION, 'server': '192.0.2.99', 'check_user': 'c'})
        facts = json.loads(out)
        assert status == 0 and facts['connected'] is False and facts['error'].startswith('RuntimeError: Failed to connect')
        assert len(facts['error']) <= 200

    def test_usage(self, capsys):
        assert ad_probe.main(['sre-ad-probe']) == 2 and ad_probe.main(['sre-ad-probe', 'format', 'x']) == 2

    def test_the_facts_of_an_entry(self):
        class Message(dict):
            dn = f'CN=zoe,{BASE}'
        assert ad_probe.message_facts(Message(dn=[b'x'], mail=[b'zoe@example.org'], sn=['Müller'.encode()])) == {
            'dn': f'CN=zoe,{BASE}', 'mail': ['zoe@example.org'], 'sn': ['Müller']}
