"""Tests of sreweb.config: the TOML configuration of sre-web and sre-agent, and the ``import``
key merging other files into the main one."""
import errno
import ipaddress
import os
import re

import pytest
from pathlib import Path

import shipped_examples
from SRE import sizes
from sreweb import config
from sreweb.config import (ConfigError, parse_duration, parse_listen, parse_size, parse_base_path, web_config_from_dict,
                           load_web_config, agent_config_from_dict, load_agent_config, DEFAULT_TIMEOUTS, read_config,
                           merge_config, import_paths, LimitsConfig, HOST_ANSWER_DEFAULT)

ROOT = Path(__file__).resolve().parent.parent
SECRET = 's' * 32
HOST = {'name': 'a01', 'url': 'http://10.0.0.11:8451', 'token': 't' * 32, 'max_projects': 10}


class TestDurations:
    @pytest.mark.parametrize('value, seconds', [('90', 90), ('90s', 90), ('30m', 1800), ('2h', 7200), ('1d', 86400),
                                                ('1.5h', 5400), (0, 0), (12.5, 12.5), ('0', 0), (' 10 m ', 600)])
    def test_parse(self, value, seconds):
        assert parse_duration(value) == seconds

    @pytest.mark.parametrize('value', ['', 'abc', '1w', '-5', -1, True])
    def test_bad(self, value):
        with pytest.raises(ConfigError):
            parse_duration(value, 'k')


class TestListen:
    def test_parse(self):
        assert parse_listen('127.0.0.1:8450') == ('127.0.0.1', 8450)
        assert parse_listen('[::1]:8451') == ('::1', 8451)
        assert parse_listen(':8450') == ('0.0.0.0', 8450)
        assert parse_listen('host.example.org:80') == ('host.example.org', 80)

    @pytest.mark.parametrize('value', ['8450', '[::1]', '[::1]8450', 'host:', 'host:abc', 'host:70000', 'host:0'])
    def test_bad(self, value):
        with pytest.raises(ConfigError):
            parse_listen(value)


class TestBasePath:
    """``base_path``: the sub-path the site is served under."""

    @pytest.mark.parametrize('value, path', [('', ''), ('/', ''), ('/sre', '/sre'), ('/sre/', '/sre'), (' /sre ', '/sre'),
                                             ('/apps/sre-2.0', '/apps/sre-2.0'), ('/my-sre-server/', '/my-sre-server'),
                                             ('/a_b/~c', '/a_b/~c')])
    def test_parse(self, value, path):
        assert parse_base_path(value) == path

    @pytest.mark.parametrize('value', ['sre', 'sre/', '/a//b', '/a b', '/a/../b', '/./a', '/a?b', '/a#b', '/a%20b',
                                       '/é', 'https://example.org/sre', '/a"b', 3, None, ['/sre']])
    def test_bad(self, value):
        with pytest.raises(ConfigError, match='base_path'):
            parse_base_path(value)

    def test_default_is_the_root(self):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]})
        assert (cfg.base_path, cfg.cookie_path, cfg.public_base) == ('', '/', '')
        # without a sub-path public_url is what it always was: its trailing slash dropped, unchecked
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'public_url': 'https://sre.example.org/'})
        assert (cfg.cookie_path, cfg.public_base) == ('/', 'https://sre.example.org')
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'public_url': 'https://example.org/old'})
        assert (cfg.base_path, cfg.public_base) == ('', 'https://example.org/old')

    @pytest.mark.parametrize('public_url', ['https://example.org', 'https://example.org/', 'https://example.org/sre',
                                            'https://example.org/sre/'])
    def test_public_url_with_or_without_the_sub_path(self, public_url):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'base_path': '/sre/', 'public_url': public_url})
        assert (cfg.base_path, cfg.cookie_path) == ('/sre', '/sre')
        assert cfg.public_base == 'https://example.org/sre'

    def test_without_public_url(self):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'base_path': '/sre'})
        assert (cfg.base_path, cfg.public_base) == ('/sre', '')

    @pytest.mark.parametrize('data, fragment', [
        ({'base_path': 'sre'}, 'base_path'),
        ({'base_path': 7}, 'base_path'),
        ({'base_path': '/sre', 'public_url': 'https://example.org/other'}, 'must be the same'),
        ({'base_path': '/sre', 'public_url': 'https://example.org/sre/more'}, 'must be the same'),
        ({'base_path': '/sre', 'public_url': 'example.org'}, 'public_url'),
        ({'base_path': '/sre', 'public_url': 'ftp://example.org'}, 'public_url'),
        ({'base_path': '/sre', 'public_url': 5}, 'public_url'),
    ])
    def test_refused(self, data, fragment):
        with pytest.raises(ConfigError, match=fragment):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], **data})


class TestWebConfig:
    def test_minimal_anonymous(self):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]})
        assert cfg.listen == ('127.0.0.1', 8450) and cfg.auth.mode == config.AUTH_ANONYMOUS
        assert cfg.pool.idle_timeout_anonymous == 7200 and cfg.pool.idle_timeout_authenticated == 86400
        assert cfg.hosts[0].name == 'a01' and cfg.hosts[0].max_projects == 10
        assert cfg.languages == ['en', 'fr', 'de'] and cfg.limits.eval_interval == 10
        assert cfg.trusted_proxies == [] and cfg.auth.proxy.header_login == 'X-Remote-User'

    def test_full(self):
        cfg = web_config_from_dict({
            'listen': '[::]:8000', 'public_url': 'https://sre.example.org', 'secret': SECRET,
            'trusted_proxies': ['127.0.0.1'], 'languages': ['fr', 'en'],
            'auth': {'mode': 'ldap', 'administrators': ['root.prof', ' admin2 '],
                     'ldap': {'uri': 'ldaps://ldap.example.org',
                              'bind_dn_template': 'uid={login},ou=people,dc=example,dc=org',
                              'instructor_groups': ['cn=teachers,ou=groups,dc=example,dc=org'],
                              'instructor_filter': '(memberOf=cn=profs,ou=groups,dc=example,dc=org)',
                              'group_search_base': 'ou=groups,dc=example,dc=org',
                              'instructor_group_filter': '(&(cn=teachers)(member={dn}))',
                              'administrator_groups': ['cn=sre-admins,ou=groups,dc=example,dc=org'],
                              'administrator_group_filter': '(&(cn=sre-admins)(memberUid={login}))',
                              'attr_group': ' departmentNumber ', 'timeout': '5s'},
                     'proxy': {'instructor_header': 'X-Remote-Gid', 'instructor_values': ['2000'],
                               'administrator_groups': ['cn=sre-admins,ou=groups,dc=example,dc=org'],
                               'header_group': 'X-Remote-Group', 'ldap_roles': True, 'ldap_roles_ttl': '5m'}},
            'pool': {'idle_timeout_anonymous': '1h', 'idle_timeout_authenticated': 0, 'poll_interval': 3},
            'limits': {'eval_interval': '20s', 'max_answer_bytes': 100},
            'hosts': [HOST, dict(HOST, name='h01', url='http://10.0.0.12:8451')],
        })
        assert cfg.listen == ('::', 8000) and cfg.auth.mode == 'ldap' and cfg.auth.ldap.timeout == 5
        assert cfg.auth.ldap.instructor_groups == ['cn=teachers,ou=groups,dc=example,dc=org']
        assert cfg.auth.ldap.instructor_filter == '(memberOf=cn=profs,ou=groups,dc=example,dc=org)'
        assert cfg.auth.ldap.group_search_base == 'ou=groups,dc=example,dc=org'
        assert cfg.auth.ldap.instructor_group_filter == '(&(cn=teachers)(member={dn}))'
        assert cfg.auth.administrators == ['root.prof', 'admin2']
        assert cfg.auth.ldap.administrator_groups == ['cn=sre-admins,ou=groups,dc=example,dc=org']
        assert cfg.auth.ldap.administrator_group_filter == '(&(cn=sre-admins)(memberUid={login}))'
        assert cfg.auth.ldap.administrator_tests and not config.LdapConfig().administrator_tests
        assert cfg.auth.proxy.administrator_groups == ['cn=sre-admins,ou=groups,dc=example,dc=org']
        assert web_config_from_dict({'secret': SECRET, 'hosts': [HOST]}).auth.administrators == []
        assert (cfg.auth.proxy.instructor_header, cfg.auth.proxy.instructor_values) == ('X-Remote-Gid', ['2000'])
        assert cfg.auth.proxy.ldap_roles is True and cfg.auth.proxy.ldap_roles_ttl == 300
        assert cfg.auth.ldap.attr_group == 'departmentNumber' and cfg.auth.proxy.header_group == 'X-Remote-Group'
        assert cfg.groups_configured
        assert cfg.trusted_proxies == [ipaddress.ip_network('127.0.0.1/32')]
        assert cfg.pool.idle_timeout_anonymous == 3600 and cfg.pool.idle_timeout_authenticated == 0
        assert cfg.pool.poll_interval == 3 and cfg.limits.eval_interval == 20 and cfg.limits.max_answer_bytes == 100
        assert [h.name for h in cfg.hosts] == ['a01', 'h01']

    @pytest.mark.parametrize('data, fragment', [
        ({'hosts': [HOST]}, 'secret'),
        ({'secret': 'short', 'hosts': [HOST]}, 'secret'),
        ({'secret': SECRET, 'hosts': [HOST], 'typo': 1}, 'typo'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'mode': 'oauth'}}, 'auth.mode'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'mode': 'ldap'}}, 'uri'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldap://x'}}}, 'bind_dn_template'),
        ({'secret': SECRET, 'hosts': [HOST], 'pool': {'idle_timeout_anonymous': 'soon'}}, 'idle_timeout_anonymous'),
        ({'secret': SECRET, 'hosts': [HOST], 'pool': {'follow_local_sessions': 'yes'}}, 'follow_local_sessions'),
        ({'secret': SECRET, 'hosts': [dict(HOST, token='')]}, 'token'),
        ({'secret': SECRET, 'hosts': [HOST, HOST]}, 'unique'),
        ({'secret': SECRET, 'hosts': [dict(HOST, max_projects=0)]}, 'max_projects'),
        ({'secret': SECRET, 'hosts': [dict(HOST, instructors_only='yes')]}, 'instructors_only'),
        ({'secret': SECRET, 'hosts': [dict(HOST, power=1)]}, 'power'),
        ({'secret': SECRET, 'hosts': [dict(HOST, enabled='no')]}, 'enabled'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='1')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=True)]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=1.5)]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=10000)]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=-10000)]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='1:')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=':1')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='a:b')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='1:2:3')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=' 1:2')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='1.5:2')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='10000:0')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority='0:-10000')]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, priority=[1, 2])]}, 'priority'),
        ({'secret': SECRET, 'hosts': [dict(HOST, total_usable_capacity=0)]}, 'total_usable_capacity'),
        ({'secret': SECRET, 'hosts': [dict(HOST, total_usable_capacity=101)]}, 'total_usable_capacity'),
        ({'secret': SECRET, 'hosts': [dict(HOST, total_usable_capacity=-5)]}, 'total_usable_capacity'),
        ({'secret': SECRET, 'hosts': [dict(HOST, total_usable_capacity=True)]}, 'total_usable_capacity'),
        ({'secret': SECRET, 'hosts': [dict(HOST, total_usable_capacity=50.5)]}, 'total_usable_capacity'),
        ({'secret': SECRET, 'hosts': [dict(HOST, total_usable_capacity='50')]}, 'total_usable_capacity'),
        ({'secret': SECRET, 'hosts': [HOST], 'tls_cert': '/c.pem'}, 'tls'),
        ({'secret': SECRET, 'hosts': [HOST], 'listen': 'nowhere'}, 'listen'),
        ({'secret': SECRET, 'hosts': 'a01'}, 'hosts'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'mode': 'proxy'}}, 'trusted_proxies'),
        ({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1'],
          'auth': {'mode': 'proxy', 'proxy': {'header_login': ' '}}}, 'header_login'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'groups_separator': ''}}}, 'groups_separator'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'typo': 1}}}, 'typo'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'logout_url': 'javascript:x'}}}, 'logout_url'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'instructor_groups': 'cn=x'}}}, 'instructor_groups'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'instructor_groups': 'cn=x'}}}, 'ldap.instructor_groups'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'instructor_filter': 'gidNumber=2000'}}}, 'instructor_filter'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'group_filter': 'member={dn}'}}}, 'group_filter'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'instructor_group_filter': '(cn=teachers)'}}}, '{login}'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'administrators': 'root'}}, 'administrators'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'administrators': ['ok', '']}}, 'administrators'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'administrators': [3]}}, 'administrators'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'administrator_groups': 'cn=x'}}}, 'administrator_groups'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'administrator_group_filter': 'cn=x',
                                                               'group_search_base': 'ou=g'}}}, 'administrator_group_filter'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'administrator_group_filter': '(cn=admins)',
                                                               'group_search_base': 'ou=g'}}}, '{login}'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'administrator_group_filter':
                                                               '(&(cn=admins)(memberUid={login}))'}}}, 'group_search_base'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'administrator_groups': 'cn=x'}}}, 'administrator_groups'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'instructor_values': '2000'}}}, 'instructor_values'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'instructor_values': ['2000']}}}, 'instructor_header'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'instructor_header': 'X-Remote-Gid'}}}, 'instructor_values'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'ldap_roles_ttl': 'soon'}}}, 'ldap_roles_ttl'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'attr_group': 3}}}, 'attr_group'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'attr_group': '(cn)'}}}, 'attr_group'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'header_group': 'X Remote'}}}, 'header_group'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'header_group': ['X-Remote-Group']}}}, 'header_group'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'attr_login': '(x)'}}}, 'attr_login'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'attr_group_members': ''}}}, 'attr_group_members'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'attr_group_name': 3}}}, 'attr_group_name'),
        ({'secret': SECRET, 'hosts': [HOST], 'auth': {'ldap': {'groups_filter': 'objectClass=x'}}}, 'groups_filter'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'table': 'bad-name'}}, 'groups.table'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'table': 'g' * 57}}, 'groups.table'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'directory_ttl': 0}}, 'directory_ttl'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'directory_ttl': 'soon'}}, 'directory_ttl'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'refresh_interval': -1}}, 'refresh_interval'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'refresh_interval': 'soon'}}, 'refresh_interval'),
        ({'secret': SECRET, 'hosts': [HOST], 'groups': {'typo': 1}}, 'typo'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'lead': 'soon'}}, 'exams.lead'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'lead': -1}}, 'lead'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'pre_start': '-5m'}}, 'pre_start'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'eval_interval': 0}}, 'eval_interval'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'close_after': -1}}, 'close_after'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'host_lead': -1}}, 'host_lead'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'host_release': 'later'}}, 'exams.host_release'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'table': 'bad-name'}}, 'exams.table'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'keep': -1}}, 'keep'),
        ({'secret': SECRET, 'hosts': [HOST], 'exams': {'typo': 1}}, 'typo'),
        ({'secret': SECRET, 'hosts': [HOST], 'bbb': {'url': 'https://bbb.example.org/'}}, 'secret'),
        ({'secret': SECRET, 'hosts': [HOST], 'bbb': {'typo': 1}}, 'typo'),
        ({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1'],
          'auth': {'mode': 'proxy', 'proxy': {'ldap_roles': True}}}, 'ldap_roles'),
        ({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1'],
          'auth': {'mode': 'proxy', 'proxy': {'ldap_roles': True}, 'ldap': {'uri': 'ldap://x'}}}, 'search_base'),
        ({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['10.0.0.300']}, '10.0.0.300'),
        ({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': '127.0.0.1'}, 'trusted_proxies'),
    ])
    def test_refused(self, data, fragment):
        with pytest.raises(ConfigError, match=fragment):
            web_config_from_dict(data)

    def test_proxy_mode(self):
        proxy = {'header_login': 'Remote-User', 'instructor_groups': ['cn=teachers,ou=groups,dc=example,dc=org'],
                 'logout_url': '/apache-logout'}
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1', '10.0.0.0/24'],
                                    'auth': {'mode': 'proxy', 'proxy': proxy}})
        assert cfg.auth.mode == config.AUTH_PROXY
        assert cfg.trusted_proxies == [ipaddress.ip_network('127.0.0.1/32'), ipaddress.ip_network('10.0.0.0/24')]
        assert config.client_allowed('10.0.0.7', cfg.trusted_proxies) and config.client_allowed('::ffff:127.0.0.1', cfg.trusted_proxies)
        assert not config.client_allowed('10.0.1.7', cfg.trusted_proxies) and not config.client_allowed('::1', cfg.trusted_proxies)
        p = cfg.auth.proxy
        assert p.header_login == 'Remote-User' and p.header_fullname == 'X-Remote-Name'
        assert p.header_email == 'X-Remote-Email' and p.header_groups == 'X-Remote-Groups' and p.groups_separator == ';'
        assert p.instructor_groups == ['cn=teachers,ou=groups,dc=example,dc=org'] and p.logout_url == '/apache-logout'
        assert (p.instructor_header, p.instructor_values, p.ldap_roles, p.ldap_roles_ttl) == ('', [], False, 600)
        # the defaults of the LDAP tests are the site's: a primary group / a posixGroup of gid 2000
        assert cfg.auth.ldap.instructor_filter == '(gidNumber=2000)'
        assert cfg.auth.ldap.instructor_group_filter == '(&(objectClass=posixGroup)(gidNumber=2000)(memberUid={login}))'
        # the section is read in every mode: a typo must not wait for the switch to proxy mode
        anonymous = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'auth': {'proxy': {'logout_url': 'https://x/out'}}})
        assert anonymous.auth.mode == config.AUTH_ANONYMOUS and anonymous.auth.proxy.logout_url == 'https://x/out'

    @pytest.mark.parametrize('auth, expected', [
        ({'mode': 'anonymous', 'ldap': {'attr_group': 'departmentNumber'}, 'proxy': {'header_group': 'X-Remote-Group'}}, False),
        ({'mode': 'ldap', 'ldap': {'uri': 'ldaps://x', 'search_base': 'ou=people', 'attr_group': 'departmentNumber'}}, True),
        ({'mode': 'ldap', 'ldap': {'uri': 'ldaps://x', 'search_base': 'ou=people'}}, False),
        ({'mode': 'proxy', 'proxy': {'header_group': 'X-Remote-Group'}}, True),
        ({'mode': 'proxy', 'ldap': {'attr_group': 'departmentNumber'}}, False),       # no lookup without ldap_roles
        ({'mode': 'proxy', 'proxy': {'ldap_roles': True}, 'ldap': {'uri': 'ldaps://x', 'search_base': 'ou=people',
                                                                   'attr_group': 'departmentNumber'}}, True),
        ({'mode': 'proxy', 'proxy': {'ldap_roles': True}, 'ldap': {'uri': 'ldaps://x', 'search_base': 'ou=people'}}, False),
        ({'mode': 'proxy', 'proxy': {'ldap_groups': True}, 'ldap': {'uri': 'ldaps://x', 'search_base': 'ou=people',
                                                                    'attr_group': 'departmentNumber'}}, True),
    ])
    def test_groups_configured(self, auth, expected):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1'], 'auth': auth})
        assert cfg.groups_configured is expected

    def test_ldap_groups_needs_the_directory_and_attr_group(self):
        base = {'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1']}
        directory = {'uri': 'ldaps://x', 'search_base': 'ou=people'}
        with pytest.raises(ConfigError, match='auth.ldap.uri is required with auth.proxy.ldap_groups'):
            web_config_from_dict({**base, 'auth': {'mode': 'proxy', 'proxy': {'ldap_groups': True}}})
        with pytest.raises(ConfigError, match='attr_group is required with auth.proxy.ldap_groups'):
            web_config_from_dict({**base, 'auth': {'mode': 'proxy', 'proxy': {'ldap_groups': True}, 'ldap': directory}})
        with pytest.raises(ConfigError, match='ldap_groups must be true or false'):
            web_config_from_dict({**base, 'auth': {'mode': 'proxy', 'proxy': {'ldap_groups': 'yes'}}})
        cfg = web_config_from_dict({**base, 'auth': {'mode': 'proxy', 'proxy': {'ldap_groups': True},
                                                     'ldap': {**directory, 'attr_group': 'departmentNumber'}}})
        assert cfg.auth.proxy.ldap_groups and cfg.directory_lookups and cfg.groups_configured
        # the lookups of the Watch page in the other modes: LDAP mode with attr_group only
        assert not web_config_from_dict({**base, 'auth': {'mode': 'proxy', 'proxy': {'header_group': 'X-Remote-Group'}}}).directory_lookups
        assert web_config_from_dict({**base, 'auth': {'mode': 'ldap', 'ldap': {**directory, 'attr_group': 'departmentNumber'}}}).directory_lookups
        assert not web_config_from_dict({**base, 'auth': {'mode': 'ldap', 'ldap': directory}}).directory_lookups
        assert not web_config_from_dict({**base, 'auth': {'mode': 'anonymous'}}).directory_lookups

    def test_groups_section_and_the_directory_listing(self):
        """[groups] (the Groups page) and the keys of [auth.ldap] listing the directory: the login
        attribute inferred from a simple search_filter, the sources of the user groups."""
        base = {'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1']}
        cfg = web_config_from_dict(base)
        assert (cfg.groups.table, cfg.groups.members_table, cfg.groups.directory_ttl) == ('user_groups', 'user_groups_members', 600)
        assert cfg.groups.refresh_interval == 10
        assert cfg.auth.ldap.login_attribute == 'uid'            # of the default search_filter "(uid={login})"
        assert (cfg.auth.ldap.attr_login, cfg.auth.ldap.groups_filter) == ('', '(objectClass=posixGroup)')
        assert (cfg.auth.ldap.attr_group_name, cfg.auth.ldap.attr_group_members) == ('cn', 'memberUid')
        assert not cfg.group_directory and 'uri and search_base' in cfg.group_directory_reason and not cfg.group_sources
        cfg = web_config_from_dict({**base, 'groups': {'table': 'grp', 'directory_ttl': '5m', 'refresh_interval': '30s'},
                                    'auth': {'mode': 'proxy',
                                             'ldap': {'uri': 'ldaps://x', 'search_base': 'ou=people',
                                                      'search_filter': '(supannAliasLogin={login})',
                                                      'attr_group_members': ' member ', 'attr_group_name': 'cn',
                                                      'groups_filter': '(objectClass=groupOfNames)'}}})
        assert (cfg.groups.table, cfg.groups.members_table, cfg.groups.directory_ttl) == ('grp', 'grp_members', 300)
        assert cfg.groups.refresh_interval == 30
        assert cfg.auth.ldap.login_attribute == 'supannAliasLogin' and cfg.auth.ldap.attr_group_members == 'member'
        assert cfg.auth.ldap.groups_filter == '(objectClass=groupOfNames)'
        assert cfg.group_directory and cfg.group_directory_reason is None and cfg.group_sources

    def test_exams(self):
        """[exams] (the Exams page): the defaults of a new exam, the tables, the retention."""
        base = {'secret': SECRET, 'hosts': [HOST]}
        cfg = web_config_from_dict(base)
        exams = cfg.exams
        assert (exams.lead, exams.pre_start, exams.eval_interval, exams.close_after) == (600, 300, 60, 3600)
        assert (exams.host_lead, exams.host_release) == (600, 600)     # the machines of an exam
        assert (exams.table, exams.members_table, exams.keep) == ('exams', 'exams_members', 0)
        assert not cfg.exams_available                    # no database: the exams cannot be stored
        cfg = web_config_from_dict({**base, 'exams': {'lead': '15m', 'pre_start': 120, 'eval_interval': '2m',
                                                      'close_after': 0, 'table': 'ex', 'keep': 30},
                                    'access_log': {'database': {'host': 'db', 'user': 'u', 'password': 'p',
                                                                'name': 'sre'}}})
        exams = cfg.exams
        assert (exams.lead, exams.pre_start, exams.eval_interval, exams.close_after) == (900, 120, 120, 0)
        assert (exams.table, exams.members_table, exams.keep) == ('ex', 'ex_members', 30)
        assert cfg.exams_available
        assert not cfg.groups_configured        # the Group column still needs a department source
        # a search filter that does not name the login attribute alone needs attr_login
        ldap = {'uri': 'ldaps://x', 'search_base': 'ou=people', 'search_filter': '(|(uid={login})(mail={login}))'}
        cfg = web_config_from_dict({**base, 'auth': {'ldap': ldap}})
        assert cfg.auth.ldap.login_attribute == '' and not cfg.group_directory and 'attr_login' in cfg.group_directory_reason
        cfg = web_config_from_dict({**base, 'auth': {'ldap': {**ldap, 'attr_login': ' uid '}}})
        assert cfg.auth.ldap.login_attribute == 'uid' and cfg.group_directory
        # the database alone is a source of groups (the custom ones), no directory groups filter = no directory groups
        cfg = web_config_from_dict({**base, 'access_log': {'database': {'host': 'db', 'user': 'u', 'name': 'sre'}},
                                    'auth': {'ldap': {'groups_filter': ''}}})
        assert not cfg.group_directory and cfg.group_sources and cfg.auth.ldap.groups_filter == ''

    def test_site(self, tmp_path):
        logo = tmp_path / 'logo.jpg'
        logo.write_bytes(b'\xff\xd8\xff')
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'languages': ['fr', 'en'],
                                    'site': {'logo': str(logo), 'name': {'fr': 'IUT de Démo', 'en': 'Demo Institute'},
                                             'url': 'https://www.example.org/'}})
        assert cfg.site.logo == str(logo) and cfg.site.url == 'https://www.example.org/'
        assert cfg.site.name_for('en', cfg.languages) == 'Demo Institute'
        assert cfg.site.name_for('fr', cfg.languages) == 'IUT de Démo'
        assert cfg.site.name_for('de', cfg.languages) == 'IUT de Démo'      # the first configured language
        assert cfg.site.name_for('de', ['de']) == 'IUT de Démo'            # neither: the first one given
        plain = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'site': {'name': 'Demo', 'url': '/about'}})
        assert plain.site.name_for('fr', plain.languages) == 'Demo' and plain.site.logo == '' and plain.site.url == '/about'
        none = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]})
        assert none.site.name_for('fr', none.languages) == '' and none.site.logo == '' and none.site.url == ''
        empty = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'site': {'name': {}}})
        assert empty.site.name_for('fr', empty.languages) == ''

    @pytest.mark.parametrize('site, fragment', [
        ({'logo': 'logo.jpg'}, 'absolute'),
        ({'logo': '/nonexistent/logo.jpg'}, 'readable'),
        ({'logo': 3}, 'logo'),
        ({'name': 3}, 'name'),
        ({'name': {'fr': 3}}, 'name'),
        ({'url': 'javascript:x'}, 'url'),
        ({'url': 3}, 'url'),
        ({'typo': 1}, 'typo'),
        ('x', 'table'),
    ])
    def test_site_refused(self, site, fragment):
        with pytest.raises(ConfigError, match=fragment):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'site': site})

    def test_bbb(self):
        """[bbb] (the Webconf button): off without url and secret; the URL of the server in its
        three spellings; the welcome message by language; the durations; the client settings."""
        base = {'secret': SECRET, 'hosts': [HOST], 'languages': ['fr', 'en']}
        cfg = web_config_from_dict(base)
        assert not cfg.bbb.enabled and not cfg.webconf_available
        assert cfg.bbb.api_url == '' and cfg.bbb.origin == '' and cfg.bbb.checksum == 'sha1'
        assert (cfg.bbb.record, cfg.bbb.mute_on_start, cfg.bbb.duration, cfg.bbb.max_participants) == (False, False, 0, 0)
        assert cfg.bbb.poll_interval == 10 and cfg.bbb.userdata == {} and cfg.bbb.duration_minutes == 0
        for url in ('https://bbb.example.org', 'https://bbb.example.org/', 'https://bbb.example.org/bigbluebutton/',
                    'https://bbb.example.org/bigbluebutton', 'https://bbb.example.org/bigbluebutton/api/',
                    ' https://bbb.example.org/bigbluebutton/api '):
            cfg = web_config_from_dict({**base, 'bbb': {'url': url, 'secret': 'sekret'}})
            assert cfg.bbb.enabled and cfg.webconf_available
            assert cfg.bbb.api_url == 'https://bbb.example.org/bigbluebutton/api/', url
            assert cfg.bbb.origin == 'https://bbb.example.org', url
        cfg = web_config_from_dict({**base, 'bbb': {'url': 'http://bbb.lan:8080/prefix/', 'secret': 's'}})
        assert cfg.bbb.api_url == 'http://bbb.lan:8080/prefix/bigbluebutton/api/' and cfg.bbb.origin == 'http://bbb.lan:8080'
        cfg = web_config_from_dict({**base, 'bbb': {
            'url': 'https://bbb.example.org/', 'secret': 'sekret', 'checksum': 'sha256',
            'welcome': {'fr': 'Bienvenue', 'en': 'Welcome'}, 'record': True, 'mute_on_start': True,
            'duration': '2h', 'max_participants': 30, 'poll_interval': '5s',
            'userdata': {'bbb_skip_check_audio': True, 'bbb_listen_only_mode': False, 'bbb_client_title': 'SRE',
                         'bbb_shortcuts': 3}}})
        bbb = cfg.bbb
        assert bbb.checksum == 'sha256' and bbb.record and bbb.mute_on_start
        assert bbb.duration == 7200 and bbb.duration_minutes == 120 and bbb.max_participants == 30 and bbb.poll_interval == 5
        assert bbb.welcome_for('en', cfg.languages) == 'Welcome' and bbb.welcome_for('fr', cfg.languages) == 'Bienvenue'
        assert bbb.welcome_for('de', cfg.languages) == 'Bienvenue'       # the first configured language
        assert bbb.userdata == {'bbb_skip_check_audio': True, 'bbb_listen_only_mode': False, 'bbb_client_title': 'SRE',
                                'bbb_shortcuts': 3}
        plain = web_config_from_dict({**base, 'bbb': {'url': 'https://x.org', 'secret': 's', 'welcome': 'Hello',
                                                      'duration': 90}})
        assert plain.bbb.welcome_for('fr', plain.languages) == 'Hello' and plain.bbb.duration_minutes == 2
        assert web_config_from_dict({**base, 'bbb': {'url': 'https://x.org', 'secret': 's', 'welcome': {}}}) \
            .bbb.welcome_for('fr', ['fr']) == ''

    def test_bbb_private_rooms(self):
        """The private conversations (Talk privately on a student's project): on with [bbb]
        unless ``private_rooms = false``; ``[bbb.private_userdata]`` is their own client settings."""
        base = {'secret': SECRET, 'hosts': [HOST]}
        off = web_config_from_dict(base)
        assert off.bbb.private_rooms and off.bbb.private_userdata == {} and not off.webconf_private    # no [bbb]
        cfg = web_config_from_dict({**base, 'bbb': {'url': 'https://x.org', 'secret': 's'}})
        assert cfg.webconf_available and cfg.webconf_private
        cfg = web_config_from_dict({**base, 'bbb': {
            'url': 'https://x.org', 'secret': 's', 'private_rooms': False, 'userdata': {'bbb_skip_check_audio': True},
            'private_userdata': {'bbb_auto_join_audio': False, 'bbb_client_title': 'Private'}}})
        assert cfg.webconf_available and not cfg.webconf_private
        assert cfg.bbb.userdata == {'bbb_skip_check_audio': True}
        assert cfg.bbb.private_userdata == {'bbb_auto_join_audio': False, 'bbb_client_title': 'Private'}

    @pytest.mark.parametrize('bbb, fragment', [
        ({'url': 'https://x.org'}, 'go together'),
        ({'secret': 's'}, 'go together'),
        ({'url': 'ftp://x.org', 'secret': 's'}, 'url'),
        ({'url': 'https://', 'secret': 's'}, 'url'),
        ({'url': 3, 'secret': 's'}, 'url'),
        ({'url': 'https://x.org', 'secret': 3}, 'secret'),
        ({'url': 'https://x.org', 'secret': 's', 'checksum': 'md5'}, 'checksum'),
        ({'url': 'https://x.org', 'secret': 's', 'welcome': 3}, 'welcome'),
        ({'url': 'https://x.org', 'secret': 's', 'welcome': {'fr': 3}}, 'welcome'),
        ({'url': 'https://x.org', 'secret': 's', 'record': 'yes'}, 'record'),
        ({'url': 'https://x.org', 'secret': 's', 'mute_on_start': 1}, 'mute_on_start'),
        ({'url': 'https://x.org', 'secret': 's', 'duration': -1}, 'duration'),
        ({'url': 'https://x.org', 'secret': 's', 'duration': 'soon'}, 'duration'),
        ({'url': 'https://x.org', 'secret': 's', 'max_participants': -1}, 'max_participants'),
        ({'url': 'https://x.org', 'secret': 's', 'max_participants': True}, 'max_participants'),
        ({'url': 'https://x.org', 'secret': 's', 'poll_interval': 0}, 'poll_interval'),
        ({'url': 'https://x.org', 'secret': 's', 'poll_interval': 'soon'}, 'poll_interval'),
        ({'url': 'https://x.org', 'secret': 's', 'userdata': 'x'}, 'table'),
        ({'url': 'https://x.org', 'secret': 's', 'userdata': {'Bad-Key': 1}}, 'Bad-Key'),
        ({'url': 'https://x.org', 'secret': 's', 'userdata': {'bbb_x': [1]}}, 'bbb_x'),
        ({'url': 'https://x.org', 'secret': 's', 'userdata': {'bbb_x': 1.5}}, 'bbb_x'),
        ({'url': 'https://x.org', 'secret': 's', 'private_rooms': 'yes'}, 'private_rooms'),
        ({'url': 'https://x.org', 'secret': 's', 'private_userdata': 'x'}, 'private_userdata. must be a table'),
        ({'url': 'https://x.org', 'secret': 's', 'private_userdata': {'Bad-Key': 1}}, 'private_userdata.*Bad-Key'),
        ({'url': 'https://x.org', 'secret': 's', 'private_userdata': {'bbb_x': [1]}}, 'private_userdata.*bbb_x'),
        ({'typo': 1}, 'typo'),
        ('x', 'table'),
    ])
    def test_bbb_refused(self, bbb, fragment):
        with pytest.raises(ConfigError, match=fragment):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'bbb': bbb})

    def test_site_logo_must_be_an_image(self, tmp_path):
        text = tmp_path / 'logo.txt'
        text.write_text('x')
        with pytest.raises(ConfigError, match='image'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'site': {'logo': str(text)}})
        for suffix in ('.png', '.svg', '.jpeg', '.webp', '.gif'):
            image = tmp_path / ('logo' + suffix)
            image.write_bytes(b'x')
            assert web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'site': {'logo': str(image)}}).site.logo == str(image)

    def test_hosts_wake_and_power(self):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [
            dict(HOST, mac='AA-BB-CC-DD-EE-01', power=True),
            dict(HOST, name='b', wake_command='ipmitool -H {name} power on'),
            dict(HOST, name='c', enabled=False), dict(HOST, name='d', instructors_only=True),
            dict(HOST, name='e', priority=-3), dict(HOST, name='f', priority=9999),
            dict(HOST, name='g', priority='1:5'), dict(HOST, name='h', priority='-9999:-2'),
            dict(HOST, name='i', priority='0:0')]})
        a, b, c, d = cfg.hosts[:4]
        assert a.mac == 'aa:bb:cc:dd:ee:01' and a.power and a.can_wake and a.enabled and not a.instructors_only
        assert b.wake_command.startswith('ipmitool') and b.can_wake and not b.power
        assert not c.enabled and not c.can_wake
        assert d.instructors_only and d.enabled
        # group:order, 0:0 when the key is left out; one integer (the priority of before the
        # groups) is that order in group 0
        assert [h.priority for h in cfg.hosts] == [(0, 0), (0, 0), (0, 0), (0, 0), (0, -3), (0, 9999), (1, 5),
                                                   (-9999, -2), (0, 0)]
        assert [str(h.priority) for h in cfg.hosts[4:8]] == ['0:-3', '0:9999', '1:5', '-9999:-2']
        g = cfg.hosts[6]
        assert isinstance(g.priority, config.Priority) and (g.priority.group, g.priority.order) == (1, 5)
        # the lowest first: the group, then the order
        assert [h.name for h in sorted(cfg.hosts, key=lambda h: h.priority)] == ['h', 'e', 'a01', 'b', 'c', 'd', 'i',
                                                                                  'f', 'g']
        # a host as an entry of [[hosts]] (what the state file of the pool keeps) reads back the same
        assert config.host_entry(g)['priority'] == '1:5'
        assert config.host_config_from_dict(config.host_entry(g), 'host') == g
        with pytest.raises(ConfigError, match='MAC'):
            web_config_from_dict({'secret': SECRET, 'hosts': [dict(HOST, mac='zz')]})
        with pytest.raises(ConfigError, match='host name'):
            web_config_from_dict({'secret': SECRET, 'hosts': [dict(HOST, name='a b')]})

    def test_hosts_usable_capacity(self):
        """``total_usable_capacity``: the share of a host its projects may fill, a percentage,
        an integer from 1 to 100; the whole host when the key is left out."""
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [
            HOST, dict(HOST, name='b', total_usable_capacity=1), dict(HOST, name='c', total_usable_capacity=50),
            dict(HOST, name='d', total_usable_capacity=100)]})
        assert [h.total_usable_capacity for h in cfg.hosts] == [100, 1, 50, 100]
        # a host as an entry of [[hosts]] (what the state file of the pool keeps) reads back the same
        c = cfg.hosts[2]
        assert config.host_entry(c)[config.USABLE_CAPACITY_KEY] == 50
        assert config.host_config_from_dict(config.host_entry(c), 'host') == c
        assert config.check_usable_capacity(100, 'x') == 100 == config.DEFAULT_USABLE_CAPACITY
        assert config.check_usable_capacity(1, 'x') == 1
        for bad in (0, 101, -5, True, False, 50.5, '50', None, [50]):
            with pytest.raises(ConfigError, match='x must be a percentage, an integer from 1 to 100'):
                config.check_usable_capacity(bad, 'x')

    def test_the_most_read_of_an_answer_of_a_host(self, tmp_path):
        """``[limits] max_host_answer``: 16 MiB by default, a size, 0 = no limit; under 1 MiB
        every list of a host would be refused, so that is one (a typo must not empty the pages)."""
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]})
        assert cfg.limits.max_host_answer == 16 << 20 == LimitsConfig().max_host_answer == HOST_ANSWER_DEFAULT
        assert cfg.limits.max_answer_bytes == 1 << 20              # what a browser may send: another limit

        def limit_of(value):
            return web_config_from_dict({'secret': SECRET, 'hosts': [HOST],
                                         'limits': {'max_host_answer': value}}).limits.max_host_answer
        assert [limit_of(value) for value in ('16M', '1M', '64M', '1G', 1048576, '1048576', 0, '0', '1.5M')] == \
            [16 << 20, 1 << 20, 64 << 20, 1 << 30, 1 << 20, 1 << 20, 0, 0, 3 << 19]
        for bad in ('1000K', 1048575, '1', 1, '512K', 100):
            with pytest.raises(ConfigError, match=r"limits.max_host_answer must be a size of 1048576 bytes \('1M'\) "
                                                  r"or more, or 0 \(no limit\)"):
                limit_of(bad)
        for bad in (-1, '-1M', True, 1.5, None, ['16M'], 'much', '16 M', '16MB'):
            with pytest.raises(ConfigError, match='limits.max_host_answer'):
                limit_of(bad)
        # the example file: the key is there, commented out, and reads as written once it is not
        text = shipped_examples.usable('web.toml')
        example = shipped_examples.usable_file(tmp_path / 'example', 'web.toml')
        assert load_web_config(example).limits.max_host_answer == HOST_ANSWER_DEFAULT
        line = '# max_host_answer = "16M"\n'
        section = text.index('\n[limits]\n')
        assert text.count(line) == 1 and section < text.index(line) and '\n[' not in text[section + 1:text.index(line)]
        copy = tmp_path / 'web.toml'
        copy.write_text(text.replace(line, 'max_host_answer = "64M"\n'), encoding='utf-8')
        assert load_web_config(str(copy)).limits.max_host_answer == 64 << 20

    def test_pool_policy_and_admin(self):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST],
                                    'pool': {'spare_projects': 3, 'min_hosts_up': 2, 'active_hours': '08:30-19:00',
                                             'wake_timeout': '2m', 'wake_interval': 10, 'idle_host_timeout': '30m',
                                             'wol_broadcast': '10.0.0.255', 'follow_local_sessions': False,
                                             'labs_cache_ttl': '2m', 'max_preloads': 4},
                                    'admin': {'token': 'a' * 32, 'listen_any': True, 'state_file': '/x/pool.json'}})
        p = cfg.pool
        assert (p.spare_projects, p.min_hosts_up, p.active_hours) == (3, 2, '08:30-19:00')
        assert (p.wake_timeout, p.wake_interval, p.idle_host_timeout, p.wol_broadcast) == (120, 10, 1800, '10.0.0.255')
        assert p.follow_local_sessions is False and p.labs_cache_ttl == 120 and p.max_preloads == 4
        with pytest.raises(ConfigError, match='labs_cache_ttl'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'labs_cache_ttl': -1}})
        # the hosts the lab list is taken from: none named by default (any host of the pool)
        assert cfg.pool.labs_hosts == []
        named = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'labs_hosts': ['a01', 'later']}})
        assert named.pool.labs_hosts == ['a01', 'later']        # a host may be added by hand later: not checked here
        for bad in ('a01', ['a01', 3], [''], [['a01']], {'a01': True}, 1, True):
            with pytest.raises(ConfigError, match='labs_hosts must be a list of host names'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'labs_hosts': bad}})
        # the hosts whose re-evaluations replace the evaluations of the others: none by default
        assert cfg.archives.update_hosts == []
        named = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'archives': {'update_hosts': ['a01', 'later']}})
        assert named.archives.update_hosts == ['a01', 'later']  # not compared with the pool here either
        for bad in ('a01', ['a01', 3], [''], [['a01']], {'a01': True}, 1, True):
            with pytest.raises(ConfigError, match='archives.update_hosts must be a list of host names'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'archives': {'update_hosts': bad}})
        # the hosts that build the reports of the Archives page: none named by default (any host)
        assert cfg.archives.report_hosts == []
        named = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'archives': {'report_hosts': ['a01', 'later']}})
        assert named.archives.report_hosts == ['a01', 'later'] and named.archives.update_hosts == []
        for bad in ('a01', ['a01', 3], [''], [['a01']], {'a01': True}, 1, True):
            with pytest.raises(ConfigError, match='archives.report_hosts must be a list of host names'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'archives': {'report_hosts': bad}})
        # the hosts preloading the Docker images at the same time: 2 by default, 0 = none
        assert web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'max_preloads': 0}}).pool.max_preloads == 0
        for bad in (-1, True, '2', 1.5):
            with pytest.raises(ConfigError, match='max_preloads'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'max_preloads': bad}})
        assert cfg.admin.token == 'a' * 32 and cfg.admin.listen_any and cfg.admin.state_file == '/x/pool.json'
        defaults = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]})
        assert defaults.pool.spare_projects == 5 and defaults.pool.min_hosts_up == 1 and defaults.pool.idle_host_timeout == 0
        assert defaults.pool.follow_local_sessions is True and defaults.pool.labs_cache_ttl == 60
        assert defaults.pool.max_preloads == 2
        assert defaults.admin.token == '' and not defaults.admin.listen_any
        with pytest.raises(ConfigError, match='active_hours'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'active_hours': '8-20'}})
        with pytest.raises(ConfigError, match='admin.token'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'admin': {'token': 'short'}})

    def test_placement_and_project_memory(self):
        """``project_memory_mb`` (0 = the memory is not checked); ``placement``, a key of 0.18
        that is no longer used, is still read with its two values (a web.toml written then
        loads), and ``pack`` is answered by a warning naming what gives that rule now."""
        defaults = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]}).pool
        assert defaults.project_memory_mb == 0 and config.placement_warning(defaults) == ''
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST],
                                    'pool': {'placement': 'pack', 'project_memory_mb': 2048}}).pool
        assert cfg.project_memory_mb == 2048
        warning = config.placement_warning(cfg)
        assert 'placement = "pack" is no longer used' in warning and 'its own group' in warning
        spread = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'placement': 'spread'}}).pool
        assert config.placement_warning(spread) == ''
        for bad in ('Pack', 'fill', '', 1):
            with pytest.raises(ConfigError, match='placement'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'placement': bad}})
        for bad in (-1, True, '2G', 1.5):
            with pytest.raises(ConfigError, match='project_memory_mb'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'project_memory_mb': bad}})

    def test_load_of_a_host(self):
        """The keys of the load of a host in memory and processors: the memory kept free, the
        share of the processors the projects may use, what a unit of weight stands for."""
        defaults = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]}).pool
        assert (defaults.memory_reserve_mb, defaults.cpu_target, defaults.weight_memory_mb, defaults.weight_cpu) == \
            (1024, 0.7, 5.0, 0.001)
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {
            'memory_reserve_mb': 0, 'cpu_target': 1, 'weight_memory_mb': 24, 'weight_cpu': 0.02}}).pool
        assert (cfg.memory_reserve_mb, cfg.cpu_target, cfg.weight_memory_mb, cfg.weight_cpu) == (0, 1, 24, 0.02)
        # what the guest of a virtual machine (the kathara-kvm engine) needs for itself: 721 MiB
        # measured with no machine of a lab, and the 256 MiB its machines must leave it
        assert defaults.vm_memory_reserve_mb == 1024
        assert web_config_from_dict({'secret': SECRET, 'hosts': [HOST],
                                     'pool': {'vm_memory_reserve_mb': 0}}).pool.vm_memory_reserve_mb == 0
        for key, values in (('memory_reserve_mb', (-1, True, '1G', 1.5)),
                            ('vm_memory_reserve_mb', (-1, True, '1G', 1.5)),
                            ('cpu_target', (0, -0.5, 1.01, True, '70%', float('nan'))),
                            ('weight_memory_mb', (0, -1, True, '16', float('inf'))),
                            ('weight_cpu', (0, -0.01, True, 'x', float('nan')))):
            for bad in values:
                with pytest.raises(ConfigError, match=key):
                    web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {key: bad}})

    def test_capacity(self):
        """``capacity``: what tells how much a host holds, its number of projects (the default:
        nothing changes for a web.toml of before) or its memory and its processors."""
        assert web_config_from_dict({'secret': SECRET, 'hosts': [HOST]}).pool.capacity == 'projects'
        assert config.CAPACITY_MODES == ('projects', 'resources')
        for mode in config.CAPACITY_MODES:
            cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'capacity': mode}})
            assert cfg.pool.capacity == mode
        for bad in ('Resources', 'memory', '', 1, True, None):
            with pytest.raises(ConfigError, match='capacity must be one of projects, resources'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'capacity': bad}})

    def test_sharing(self):
        """``[sharing]``: whether the students may share their running projects; without the
        key nothing is shareable until an instructor allows a project (a web.toml of before
        gives the site of before), and the anonymous pseudonyms never share."""
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST]})
        assert (cfg.sharing.allowed, cfg.sharing.request_timeout, cfg.sharing.max_participants) == \
            ('no-by-default', 120.0, 4)
        assert config.SHARING_MODES == ('no-by-default', 'yes-by-default')
        assert cfg.auth.mode == 'anonymous' and not cfg.sharing_available
        ldap = {'mode': 'ldap', 'ldap': {'uri': 'ldaps://ldap.example', 'search_base': 'ou=people,dc=x'}}
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'auth': ldap,
                                    'sharing': {'allowed': 'yes-by-default', 'request_timeout': '45s',
                                                'max_participants': 2}})
        assert (cfg.sharing.allowed, cfg.sharing.request_timeout, cfg.sharing.max_participants) == \
            ('yes-by-default', 45.0, 2)
        assert cfg.sharing_available
        for bad in ('yes', 'no', 'Yes-by-default', '', True, None, 1):
            with pytest.raises(ConfigError, match='sharing.allowed must be one of no-by-default, yes-by-default'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'sharing': {'allowed': bad}})
        for bad in (0, -1, True, 1.5, 'many'):
            with pytest.raises(ConfigError, match='sharing.max_participants must be an integer, 1 or more'):
                web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'sharing': {'max_participants': bad}})
        with pytest.raises(ConfigError, match='request_timeout must be a positive duration'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'sharing': {'request_timeout': 0}})
        with pytest.raises(ConfigError, match='sharing'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'sharing': {'enabled': True}})   # unknown key

    def test_active_hours(self):
        from sreweb.config import parse_active_hours, in_active_hours
        assert parse_active_hours('') is None and in_active_hours(None, 0)
        day = parse_active_hours('07:00-20:00')
        assert day == (420, 1200) and in_active_hours(day, 420) and in_active_hours(day, 1199)
        assert not in_active_hours(day, 1200) and not in_active_hours(day, 60)
        night = parse_active_hours('22:00-06:00')
        assert in_active_hours(night, 23 * 60) and in_active_hours(night, 60) and not in_active_hours(night, 12 * 60)

    def test_pool_tls(self):
        cfg = web_config_from_dict({'secret': SECRET, 'hosts': [HOST],
                                    'pool': {'ca': '/x/ca.crt', 'client_cert': '/x/p.crt', 'client_key': '/x/p.key'}})
        assert cfg.pool.ca == '/x/ca.crt' and cfg.pool.client_cert == '/x/p.crt' and cfg.pool.client_key == '/x/p.key'
        with pytest.raises(ConfigError, match='client_cert'):
            web_config_from_dict({'secret': SECRET, 'hosts': [HOST], 'pool': {'client_cert': '/x/p.crt'}})

    def test_load_file(self, tmp_path):
        f = tmp_path / 'web.toml'
        f.write_text(f'secret = "{SECRET}"\n[[hosts]]\nname = "a01"\nurl = "http://a01:8451"\ntoken = "{"t" * 32}"\n')
        assert load_web_config(f).hosts[0].url == 'http://a01:8451'
        with pytest.raises(ConfigError, match='no such file'):
            load_web_config(tmp_path / 'missing.toml')
        f.write_text('secret = \n')
        with pytest.raises(ConfigError):
            load_web_config(f)


class TestAgentConfig:
    def test_defaults_of_the_host(self):
        cfg = agent_config_from_dict({'token': 't' * 32}, sre_exe='/opt/sre/sbin/sre', state_dir='/var/lib/sre/web-agent')
        assert cfg.listen == ('127.0.0.1', 8451) and cfg.sre_exe == '/opt/sre/sbin/sre'
        assert cfg.state_dir == '/var/lib/sre/web-agent' and cfg.timeouts == DEFAULT_TIMEOUTS
        assert cfg.max_idle == 86400 and cfg.terminals_per_project == 16 and cfg.terminals_per_device == 4
        assert cfg.terminals_linger == 7200           # two hours for a page to come back to its terminals

    def test_values(self):
        cfg = agent_config_from_dict({'token': 't' * 32, 'listen': '10.0.0.11:8451', 'sre_exe': '/usr/sbin/sre',
                                      'max_idle': '2h', 'timeouts': {'start': '15m', 'eval': 30},
                                      'terminals_linger': '10m'},
                                     sre_exe='/x', state_dir='/y')
        assert cfg.sre_exe == '/usr/sbin/sre' and cfg.max_idle == 7200 and cfg.terminals_linger == 600
        zero = agent_config_from_dict({'token': 't' * 32, 'terminals_linger': 0}, sre_exe='/x', state_dir='/y')
        assert zero.terminals_linger == 0             # a session ends with its last browser, as before
        assert cfg.timeouts['start'] == 900 and cfg.timeouts['eval'] == 30 and cfg.timeouts['stop'] == 300

    def test_occupancy_and_power(self):
        cfg = agent_config_from_dict({'token': 't' * 32, 'occupied_check': 'sessions', 'allow_power_off': True,
                                      'power_off_command': '/bin/true', 'close_projects_on_stop': 'always',
                                      'shutdown_timeout': '2m', 'restart_command': 'systemctl restart x'},
                                     sre_exe='/x', state_dir='/y')
        assert cfg.occupied_check == 'sessions' and cfg.allow_power_off and cfg.power_off_command == '/bin/true'
        assert cfg.close_projects_on_stop == 'always' and cfg.shutdown_timeout == 120
        assert cfg.restart_command == 'systemctl restart x'
        d = agent_config_from_dict({'token': 't' * 32}, sre_exe='/x', state_dir='/y')
        assert d.occupied_check == 'both' and not d.allow_power_off and d.close_projects_on_stop == 'shutdown'
        assert d.restart_command == ''      # the agent's own unit, from /proc/self/cgroup
        for bad in ({'occupied_check': 'sometimes'}, {'close_projects_on_stop': 'maybe'}):
            with pytest.raises(ConfigError):
                agent_config_from_dict({'token': 't' * 32, **bad}, sre_exe='/x', state_dir='/y')

    def test_local_drain(self):
        """``allow_local_drain``: whether the host may ask for its own drain (`sre set-drain`)."""
        assert agent_config_from_dict({'token': 't' * 32}, sre_exe='/x', state_dir='/y').allow_local_drain is False
        cfg = agent_config_from_dict({'token': 't' * 32, 'allow_local_drain': True}, sre_exe='/x', state_dir='/y')
        assert cfg.allow_local_drain is True
        for bad in ('true', 'false', 1, 0, []):
            with pytest.raises(ConfigError, match='allow_local_drain must be true or false'):
                agent_config_from_dict({'token': 't' * 32, 'allow_local_drain': bad}, sre_exe='/x', state_dir='/y')

    def test_power_off_when_disabled(self):
        """``allow_power_off_when_disabled``: a drain powers the host off even while the portal
        has it disabled; off by default, and accepted without ``allow_power_off``."""
        assert agent_config_from_dict({'token': 't' * 32}, sre_exe='/x',
                                      state_dir='/y').allow_power_off_when_disabled is False
        cfg = agent_config_from_dict({'token': 't' * 32, 'allow_power_off_when_disabled': True},
                                     sre_exe='/x', state_dir='/y')
        assert cfg.allow_power_off_when_disabled is True and cfg.allow_power_off is False
        for bad in ('true', 'false', 1, 0, []):
            with pytest.raises(ConfigError, match='allow_power_off_when_disabled must be true or false'):
                agent_config_from_dict({'token': 't' * 32, 'allow_power_off_when_disabled': bad},
                                       sre_exe='/x', state_dir='/y')

    def test_tls_and_allowed_clients(self):
        import ipaddress
        cfg = agent_config_from_dict({'token': 't' * 32, 'tls_cert': '/x/a.crt', 'tls_key': '/x/a.key',
                                      'tls_ca': '/x/ca.crt', 'allowed_clients': ['10.0.0.5', '10.0.1.0/24', '::1']},
                                     sre_exe='/x', state_dir='/y')
        assert cfg.tls_ca == '/x/ca.crt'
        assert cfg.allowed_clients == [ipaddress.ip_network('10.0.0.5/32'), ipaddress.ip_network('10.0.1.0/24'),
                                       ipaddress.ip_network('::1/128')]
        assert agent_config_from_dict({'token': 't' * 32}, sre_exe='/x', state_dir='/y').allowed_clients == []

    @pytest.mark.parametrize('data, fragment', [
        ({}, 'token'),
        ({'token': 't' * 32, 'tls_ca': '/x/ca.crt'}, 'tls_ca'),
        ({'token': 't' * 32, 'allowed_clients': ['10.0.0.300']}, '10.0.0.300'),
        ({'token': 't' * 32, 'allowed_clients': '10.0.0.1'}, 'allowed_clients'),
        ({'token': 't' * 32, 'timeouts': {'bogus': 1}}, 'bogus'),
        ({'token': 't' * 32, 'terminals_per_device': 0}, 'terminals_per_device'),
        ({'token': 't' * 32, 'terminals_linger': 'soon'}, 'terminals_linger'),
        ({'token': 't' * 32, 'terminals_linger': -1}, 'terminals_linger'),
        ({'token': 't' * 32, 'poll_interval': 0}, 'poll_interval'),
        ({'token': 't' * 32, 'nope': 1}, 'nope'),
    ])
    def test_refused(self, data, fragment):
        with pytest.raises(ConfigError, match=fragment):
            agent_config_from_dict(data, sre_exe='/x', state_dir='/y')

    def test_local_projects_of_a_user_who_logged_out(self):
        """``close_local_projects_on_logout`` (off by default: nothing changes) and its delay,
        five minutes by default and never under one."""
        def cfg(**keys):
            return agent_config_from_dict({'token': 't' * 32, **keys}, sre_exe='/x', state_dir='/y')
        assert cfg().close_local_projects_on_logout is False and cfg().local_logout_delay == 300
        on = cfg(close_local_projects_on_logout=True, local_logout_delay='10m')
        assert on.close_local_projects_on_logout is True and on.local_logout_delay == 600
        assert cfg(local_logout_delay=90).local_logout_delay == 90
        assert cfg(local_logout_delay='1m').local_logout_delay == config.LOCAL_LOGOUT_MIN_DELAY == 60
        for bad in ('true', 'false', 1, 0, []):
            with pytest.raises(ConfigError, match='close_local_projects_on_logout must be true or false'):
                cfg(close_local_projects_on_logout=bad)
        # the delay is checked whether the option is on or not
        for bad in (59, 0, '30s', '59'):
            for on in (True, False):
                with pytest.raises(ConfigError, match='local_logout_delay must be at least 60 seconds'):
                    cfg(close_local_projects_on_logout=on, local_logout_delay=bad)
        for bad in (True, 'soon', -5, [300]):
            with pytest.raises(ConfigError, match='local_logout_delay'):
                cfg(local_logout_delay=bad)

    def test_the_example_file_and_its_commented_keys(self, tmp_path):
        """scripts/etc/agent.toml loads as it ships, its token set (the option off), and again
        with the two keys of the local logout taken out of their comment."""
        example = shipped_examples.usable('agent.toml')
        f = tmp_path / 'agent.toml'
        f.write_text(example)
        shipped = load_agent_config(f, sre_exe='/x', state_dir='/y')
        assert shipped.close_local_projects_on_logout is False and shipped.local_logout_delay == 300
        lines = ['# close_local_projects_on_logout = false', '# local_logout_delay = "5m"']
        assert all(example.count(line + '\n') == 1 for line in lines)
        f.write_text(example.replace(lines[0], 'close_local_projects_on_logout = true')
                     .replace(lines[1], lines[1][2:]))
        enabled = load_agent_config(f, sre_exe='/x', state_dir='/y')
        assert enabled.close_local_projects_on_logout is True and enabled.local_logout_delay == 300

    def test_load_file(self, tmp_path):
        f = tmp_path / 'agent.toml'
        f.write_text(f'token = "{"t" * 32}"\n[timeouts]\nstart = "20m"\n')
        assert load_agent_config(f, sre_exe='/x', state_dir='/y').timeouts['start'] == 1200

    def test_display_defaults_and_values(self):
        d = agent_config_from_dict({'token': 't' * 32}, sre_exe='/x', state_dir='/y').display
        assert d.enabled is False and d.user == 'sreweb-x11' and d.xvnc_command == 'Xvnc'
        assert d.window_manager_command == 'openbox' and d.geometry == '1280x800' and d.depth == 24
        assert (d.first_display, d.last_display, d.frame_rate) == (10, 99, 30)
        assert d.runtime_dir == '/run/sre-agent' and d.start_timeout == 10.0
        d = agent_config_from_dict({'token': 't' * 32, 'display': {
            'enabled': True, 'user': '', 'xvnc_command': '/usr/bin/Xvnc -verbose 2', 'window_manager_command': '',
            'geometry': '1920x1080', 'depth': 16, 'frame_rate': 60, 'first_display': 1, 'last_display': 1,
            'runtime_dir': '/tmp/run', 'start_timeout': '15s'}}, sre_exe='/x', state_dir='/y').display
        assert d.enabled is True and d.user == '' and d.xvnc_command == '/usr/bin/Xvnc -verbose 2'
        assert d.window_manager_command == '' and d.geometry == '1920x1080' and d.depth == 16
        assert (d.first_display, d.last_display, d.frame_rate, d.start_timeout) == (1, 1, 60, 15.0)
        with pytest.raises(ValueError, match=r'\[display\] must be a table'):
            agent_config_from_dict({'token': 't' * 32, 'display': 1}, sre_exe='/x', state_dir='/y')

    @pytest.mark.parametrize('display, fragment', [
        ({'foo': 1}, 'unknown key'),
        ({'first_display': 50, 'last_display': 49}, 'last_display'),
        ({'first_display': 0}, 'first_display'),
        ({'last_display': 1000}, 'last_display'),
        ({'first_display': '10'}, 'first_display must be an integer'),
        ({'depth': True}, 'depth must be an integer'),
        ({'geometry': '1280'}, 'geometry'),
        ({'geometry': '12x34'}, 'geometry'),
        ({'depth': 8}, 'depth'),
        ({'frame_rate': 0}, 'frame_rate'),
        ({'enabled': True, 'xvnc_command': ' '}, 'xvnc_command'),
        ({'user': 'Bad User'}, 'user'),
        ({'runtime_dir': 'run'}, 'runtime_dir'),
        ({'start_timeout': 0}, 'start_timeout'),
        ({'start_timeout': 'soon'}, 'start_timeout'),
        ({'enabled': 'yes'}, 'enabled'),
    ])
    def test_display_refused(self, display, fragment):
        with pytest.raises(ValueError, match=fragment):
            agent_config_from_dict({'token': 't' * 32, 'display': display}, sre_exe='/x', state_dir='/y')

    def test_preload_defaults_and_values(self):
        """``[preload]``: off unless asked, the lab directories of the installation by default,
        its own timeout (not one of ``[timeouts]``, which a restart of the agent waits for)."""
        cfg = agent_config_from_dict({'token': 't' * 32}, sre_exe='/x', state_dir='/y')
        assert cfg.preload.at_start is False and cfg.preload.paths == [] and cfg.preload.timeout == 7200.0
        assert cfg.preload.from_other_stores is False       # the images are downloaded, as before
        assert cfg.preload.uid_ranges == 0                   # and no uid range is prepared
        assert cfg.preload.min_free_space == 10 * 1024 ** 3  # none is loaded when the disk is nearly full
        assert cfg.preload.prune is False                    # and no image is ever removed
        assert agent_config_from_dict({'token': 't' * 32, 'preload': {'prune': True}},
                                      sre_exe='/x', state_dir='/y').preload.prune is True
        for bad in ('yes', 1, 0, 'true', None, ['x']):
            with pytest.raises(ConfigError, match='preload.prune must be true or false'):
                agent_config_from_dict({'token': 't' * 32, 'preload': {'prune': bad}}, sre_exe='/x', state_dir='/y')
        assert 'preload' not in cfg.timeouts and 'preload-images' not in cfg.timeouts
        p = agent_config_from_dict({'token': 't' * 32, 'preload': {
            'at_start': True, 'paths': ['/opt/sre/lab', '/srv/labs/x.py'], 'timeout': '45m'}},
            sre_exe='/x', state_dir='/y').preload
        assert p.at_start is True and p.paths == ['/opt/sre/lab', '/srv/labs/x.py'] and p.timeout == 2700.0
        assert agent_config_from_dict({'token': 't' * 32, 'preload': {'from_other_stores': True}},
                                      sre_exe='/x', state_dir='/y').preload.from_other_stores is True
        assert agent_config_from_dict({'token': 't' * 32, 'preload': {'uid_ranges': 8}},
                                      sre_exe='/x', state_dir='/y').preload.uid_ranges == 8
        for asked, size in (('25G', 25 << 30), ('0', 0), (0, 0), (5_000_000, 5_000_000)):
            assert agent_config_from_dict({'token': 't' * 32, 'preload': {'min_free_space': asked}},
                                          sre_exe='/x', state_dir='/y').preload.min_free_space == size
        with pytest.raises(ValueError, match=r'\[preload\] must be a table'):
            agent_config_from_dict({'token': 't' * 32, 'preload': True}, sre_exe='/x', state_dir='/y')

    @pytest.mark.parametrize('preload, fragment', [
        ({'foo': 1}, 'unknown key'),
        ({'at_start': 'yes'}, 'at_start'),
        ({'from_other_stores': 'yes'}, 'from_other_stores'),
        ({'from_other_stores': 1}, 'from_other_stores'),
        ({'uid_ranges': -1}, 'uid_ranges'),
        ({'uid_ranges': True}, 'uid_ranges'),
        ({'uid_ranges': '4'}, 'uid_ranges'),
        ({'uid_ranges': 2.5}, 'uid_ranges'),
        ({'min_free_space': 'much'}, 'preload.min_free_space: bad size'),
        ({'min_free_space': -1}, 'preload.min_free_space: bad size'),
        ({'min_free_space': True}, 'preload.min_free_space: a size is expected'),
        ({'min_free_space': 2.5}, 'preload.min_free_space: a size is expected'),
        ({'min_free_space': ['10G']}, 'preload.min_free_space: a size is expected'),
        ({'paths': '/opt/sre/lab'}, 'paths'),
        ({'paths': ['lab']}, 'paths'),
        ({'paths': [1]}, 'paths'),
        ({'timeout': 0}, 'timeout'),
        ({'timeout': 'long'}, 'timeout'),
    ])
    def test_preload_refused(self, preload, fragment):
        with pytest.raises(ValueError, match=fragment):
            agent_config_from_dict({'token': 't' * 32, 'preload': preload}, sre_exe='/x', state_dir='/y')


class TestSizes:
    """``"10G"`` of agent.toml and of `sre preload-images --min-free-space`: the front-end, whose
    portal runs without the package `SRE`, has its own reader, and both read the same."""

    @pytest.mark.parametrize('text, size', [('0', 0), ('10G', 10 << 30), ('10g', 10 << 30), ('500M', 500 << 20),
                                            ('1.5K', 1536), ('2T', 2 << 40), ('4096', 4096), (' 1G ', 1 << 30)])
    def test_read(self, text, size):
        assert parse_size(text) == sizes.parse_size(text) == size

    @pytest.mark.parametrize('text', ['', 'G', '10GB', '10 Go', '-1', '-1G', '1e3', 'ten', '10,5G', '\u0663G'])
    def test_refused(self, text):
        with pytest.raises(ConfigError, match="bad size"):
            parse_size(text)
        with pytest.raises(ValueError, match="not a size"):
            sizes.parse_size(text)

    @pytest.mark.parametrize('size, text', [(10 << 30, '10 GiB'), (int(4.21 * (1 << 30)), '4.2 GiB'),
                                            (512 << 20, '512 MiB'), (0, '0 MiB')])
    def test_written(self, size, text):
        assert sizes.size_text(size) == text


def _host(name: str) -> str:
    return f'[[hosts]]\nname = "{name}"\nurl = "http://{name}:8451"\ntoken = "{"t" * 32}"\n'


@pytest.fixture
def write(tmp_path):
    def _write(name, text, binary=False):
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        (p.write_bytes if binary else p.write_text)(text)
        return p
    return _write


def _tree(write, main_extra='', import_line='import = ["web.d"]'):
    """web.toml importing web.d/: one file per host, the secrets apart, a README ignored."""
    main = write('web.toml', f'secret = "{SECRET}"\n{import_line}\n{main_extra}[pool]\npoll_interval = 3\n')
    write('web.d/10-a01.toml', _host('a01'))
    write('web.d/20-h01.toml', _host('h01') + '[pool]\nspare_projects = 2\n')
    write('web.d/README', 'not toml\n')
    write('web.d/secrets.toml', f'[admin]\ntoken = "{"a" * 32}"\n')
    return main


class TestImports:
    def test_directory(self, write):
        cfg = load_web_config(_tree(write))
        assert [h.name for h in cfg.hosts] == ['a01', 'h01']                    # by name, README ignored
        assert cfg.pool.poll_interval == 3 and cfg.pool.spare_projects == 2       # the [pool] tables merged
        assert cfg.admin.token == 'a' * 32 and cfg.secret == SECRET
        assert 'import' not in read_config(_tree(write))

    def test_string_and_single_file(self, write):
        main = _tree(write, main_extra=_host('m1'), import_line='import = "web.d/secrets.toml"')
        cfg = load_web_config(main)
        assert [h.name for h in cfg.hosts] == ['m1'] and cfg.admin.token == 'a' * 32

    def test_glob(self, write):
        main = _tree(write, import_line='import = ["web.d/1*.toml"]')
        assert [h.name for h in load_web_config(main).hosts] == ['a01']
        main = _tree(write, import_line='import = ["web.d/none-*.toml"]')     # matching nothing is fine
        assert load_web_config(main).hosts == []

    def test_absolute_path(self, write, tmp_path):
        main = _tree(write, import_line=f'import = ["{tmp_path / "web.d" / "20-h01.toml"}"]')
        assert [h.name for h in load_web_config(main).hosts] == ['h01']

    def test_trailing_slash_and_duplicates(self, write):
        main = _tree(write, import_line='import = ["web.d/", "web.d/10-a01.toml"]')
        assert [h.name for h in load_web_config(main).hosts] == ['a01', 'h01']

    def test_main_file_hosts_come_first(self, write):
        main = _tree(write, main_extra=_host('m1'))
        assert [h.name for h in load_web_config(main).hosts] == ['m1', 'a01', 'h01']

    @pytest.mark.parametrize('main_extra, imported, fragment', [
        ('', f'secret = "{SECRET}"\n', r'secret is also given in .*web\.toml'),
        ('', '[pool]\npoll_interval = 5\n', r'pool\.poll_interval is also given in .*web\.toml'),
        ('trusted_proxies = ["127.0.0.1"]\n', 'trusted_proxies = ["::1"]\n', 'trusted_proxies is also given'),
        ('', 'pool = 1\n', r'30-more\.toml: pool is also given'),
    ])
    def test_conflicts(self, write, main_extra, imported, fragment):
        main = _tree(write, main_extra=main_extra)
        write('web.d/30-more.toml', imported)
        with pytest.raises(ConfigError, match=fragment):
            load_web_config(main)

    def test_conflict_between_two_imported_files(self, write):
        main = write('web.toml', 'import = ["web.d"]\n')
        write('web.d/10-a01.toml', f'secret = "{SECRET}"\n')
        write('web.d/20-h01.toml', f'secret = "{SECRET}"\n')
        with pytest.raises(ConfigError, match=r'20-h01\.toml: secret is also given in .*10-a01\.toml'):
            load_web_config(main)

    def test_nested_import_refused(self, write):
        main = _tree(write)
        write('web.d/30-nested.toml', 'import = []\n')
        with pytest.raises(ConfigError, match=r'30-nested\.toml: import is not allowed in an imported file'):
            load_web_config(main)

    def test_missing_file(self, write):
        main = _tree(write, import_line='import = ["nope.toml"]')
        with pytest.raises(ConfigError, match=r'nope\.toml: no such file'):
            load_web_config(main)

    @pytest.mark.parametrize('value', ['1', 'true', '["a", 2]', '[""]', '{}'])
    def test_bad_import_value(self, write, value):
        main = _tree(write, import_line=f'import = {value}')
        with pytest.raises(ConfigError, match='import must be a path or a list of paths'):
            load_web_config(main)

    def test_self_import(self, write):
        main = _tree(write, import_line='import = ["."]')
        with pytest.raises(ConfigError, match='import names the file itself'):
            load_web_config(main)

    def test_unreadable(self, write, tmp_path):
        main = _tree(write)
        (tmp_path / 'web.d' / '30-dir.toml').mkdir()
        with pytest.raises(ConfigError, match=r'30-dir\.toml: is a directory'):
            load_web_config(main)
        (tmp_path / 'web.d' / '30-dir.toml').rmdir()
        bad = write('web.d/40-bad.toml', b'\xff\xfe', binary=True)
        with pytest.raises(ConfigError, match=r'40-bad\.toml: '):
            load_web_config(main)
        if os.geteuid() != 0:
            bad.chmod(0)
            # the text of the libc: in the language of the host when the process has its locale
            with pytest.raises(ConfigError, match=r'40-bad\.toml: ' + re.escape(os.strerror(errno.EACCES))):
                load_web_config(main)
            bad.chmod(0o600)

    def test_validation_names_main_file(self, write):
        main = _tree(write)
        write('web.d/30-typo.toml', 'typo = 1\n')
        with pytest.raises(ConfigError, match='typo') as e:
            load_web_config(main)
        assert str(e.value).startswith(str(main))

    def test_agent_import(self, write):
        main = write('agent.toml', f'token = "{"t" * 32}"\nimport = ["agent.d"]\n')
        write('agent.d/timeouts.toml', '[timeouts]\nstart = "20m"\n')
        assert load_agent_config(main, sre_exe='/x', state_dir='/y').timeouts['start'] == 1200
        write('agent.d/more.toml', '[timeouts]\nstart = "10m"\n')       # read first (by name)
        with pytest.raises(ConfigError, match=r'timeouts\.toml: timeouts\.start is also given in .*more\.toml'):
            load_agent_config(main, sre_exe='/x', state_dir='/y')

    def test_merge_config_unit(self):
        origins = {}
        first = {'auth': {'mode': 'ldap'}, 'hosts': [], 'secret': 's'}
        base = merge_config({}, first, origins, 'a')
        merged = merge_config(base, {'auth': {'ldap': {'uri': 'ldaps://x'}}, 'hosts': [{'name': 'h'}], 'listen': ':1'},
                              origins, 'b')
        assert merged == {'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldaps://x'}}, 'hosts': [{'name': 'h'}],
                          'secret': 's', 'listen': ':1'}
        assert origins['auth.mode'] == 'a' and origins['auth.ldap.uri'] == 'b' and origins['listen'] == 'b'
        assert base == first == {'auth': {'mode': 'ldap'}, 'hosts': [], 'secret': 's'}     # not mutated
        assert merge_config({'hosts': [{'name': 'h'}]}, {'hosts': []}, {}, 'c') == {'hosts': [{'name': 'h'}]}
        with pytest.raises(ConfigError, match=r'^b: auth\.mode is also given in a$'):
            merge_config(base, {'auth': {'mode': 'proxy'}}, origins, 'b')
        with pytest.raises(ConfigError, match=r'^b: secret is also given in a$'):
            merge_config(base, {'secret': 'x'}, origins, 'b')
        with pytest.raises(ConfigError, match=r'^b: auth is also given in a$'):
            merge_config(base, {'auth': 1}, origins, 'b')
        with pytest.raises(ConfigError, match=r'^b: hosts is also given in a$'):
            merge_config(base, {'hosts': ['h']}, origins, 'b')                 # a plain array, not tables

    def test_import_paths_unit(self, write, tmp_path):
        _tree(write)
        d = str(tmp_path)

        def names(paths):
            return [os.path.relpath(p, d) for p in paths]

        assert names(import_paths(['web.d'], d)) == ['web.d/10-a01.toml', 'web.d/20-h01.toml', 'web.d/secrets.toml']
        assert names(import_paths(['web.d/', 'web.d/10-a01.toml', 'web.toml'], d)) == \
            ['web.d/10-a01.toml', 'web.d/20-h01.toml', 'web.d/secrets.toml', 'web.toml']
        assert names(import_paths(['web.d/2*.toml', 'web.d/none-*'], d)) == ['web.d/20-h01.toml']
        absolute = str(tmp_path / 'web.d' / 'secrets.toml')
        assert import_paths([absolute], '/elsewhere') == [absolute]
        assert names(import_paths(['missing.toml'], d)) == ['missing.toml']
        assert import_paths([], d) == []


class TestLdapConnection:
    """The connection keys of ``[auth.ldap]``: the directory is reached over TLS (``ldaps://`` or
    ``start_tls``) with the server certificate verified, unless ``allow_cleartext`` says so; checked
    whenever a uri is given, in every mode (the Groups page lists the directory too)."""

    BASE = {'secret': SECRET, 'hosts': [HOST], 'trusted_proxies': ['127.0.0.1']}

    def ldap(self, **ldap):
        return web_config_from_dict({**self.BASE, 'auth': {'mode': 'ldap', 'ldap': {'search_base': 'ou=people', **ldap}}}).auth.ldap

    def test_tls_forms_accepted(self, tmp_path):
        ca = tmp_path / 'ldap-ca.pem'
        ca.write_text('-----BEGIN CERTIFICATE-----\n')
        cfg = self.ldap(uri='ldaps://ldap.example.org')
        assert cfg.uses_tls and not cfg.start_tls and cfg.tls_ca == '' and cfg.allow_cleartext is False
        cfg = self.ldap(uri='ldap://ldap.example.org', start_tls=True, tls_ca=str(ca))
        assert cfg.uses_tls and cfg.start_tls and cfg.tls_ca == str(ca)
        cfg = self.ldap(uri='ldap://ldap.example.org', allow_cleartext=True)
        assert not cfg.uses_tls and cfg.allow_cleartext
        assert self.ldap(uri='LDAPS://ldap.example.org:636/').uses_tls
        # no directory at all: nothing to check
        assert not web_config_from_dict({**self.BASE, 'auth': {'ldap': {'allow_cleartext': True}}}).auth.ldap.uri

    @pytest.mark.parametrize('ldap, fragment', [
        ({'uri': 'ldap://ldap.example.org'}, 'in clear'),
        ({'uri': 'ldap.example.org'}, 'ldap:// or ldaps://'),
        ({'uri': 'ldapi:///'}, 'ldap:// or ldaps://'),
        ({'uri': 'ldaps://ldap.example.org', 'start_tls': True}, 'start_tls applies to an ldap:// uri'),
        ({'uri': 'ldaps://ldap.example.org', 'start_tls': 'yes'}, 'start_tls must be true or false'),
        ({'uri': 'ldap://ldap.example.org', 'allow_cleartext': 1}, 'allow_cleartext must be true or false'),
        ({'uri': 'ldaps://ldap.example.org', 'tls_ca': 'relative/ca.pem'}, 'absolute path'),
        ({'uri': 'ldaps://ldap.example.org', 'tls_ca': '/nonexistent/ldap-ca.pem'}, 'not a readable file'),
        ({'uri': 'ldaps://ldap.example.org', 'tls_ca': 3}, 'tls_ca must be the absolute path'),
        ({'uri': 3}, 'uri must be a string'),
    ])
    def test_refused(self, ldap, fragment):
        with pytest.raises(ConfigError, match=fragment):
            self.ldap(**ldap)

    def test_checked_in_every_mode(self):
        """A proxy-mode site whose Groups page lists the directory, or that runs ldap_groups: the
        same rule (the roles and the groups would come from an unauthenticated connection)."""
        for auth in ({'mode': 'proxy', 'ldap': {'uri': 'ldap://x', 'search_base': 'ou=people'}},
                     {'mode': 'proxy', 'proxy': {'ldap_groups': True},
                      'ldap': {'uri': 'ldap://x', 'search_base': 'ou=people', 'attr_group': 'departmentNumber'}},
                     {'mode': 'anonymous', 'ldap': {'uri': 'ldap://x', 'search_base': 'ou=people'}}):
            with pytest.raises(ConfigError, match='in clear'):
                web_config_from_dict({**self.BASE, 'auth': auth})
            auth['ldap']['allow_cleartext'] = True
            assert web_config_from_dict({**self.BASE, 'auth': auth}).auth.ldap.allow_cleartext

    def test_login_attribute_from_the_template(self):
        """The login attribute (the login of the identity in LDAP mode, the people of the Groups
        page): attr_login, else a simple search_filter, else the RDN of bind_dn_template."""
        assert self.ldap(uri='ldaps://ldap.example.org', search_filter='(&(objectClass=person)(uid={login}))').login_attribute == ''
        template = {'uri': 'ldaps://ldap.example.org', 'bind_dn_template': 'uid={login},ou=people,dc=x'}
        assert web_config_from_dict({**self.BASE, 'auth': {'mode': 'ldap', 'ldap': template}}).auth.ldap.login_attribute == 'uid'
        assert web_config_from_dict({**self.BASE, 'auth': {'mode': 'ldap', 'ldap': {**template, 'attr_login': 'supannAliasLogin'}}}
                                    ).auth.ldap.login_attribute == 'supannAliasLogin'
        assert web_config_from_dict({**self.BASE, 'auth': {'mode': 'ldap', 'ldap': {**template, 'search_filter': '(cn={login})'}}}
                                    ).auth.ldap.login_attribute == 'cn'


EXAMPLE_VALUES = ['change-me-to-a-long-random-string', 'change-me-to-another-long-random-string', 'change-me',
                  'CHANGE-ME-TO-A-LONG-RANDOM-STRING', '  change-me-to-a-long-random-string  ',
                  'Change-Me-0123456789abcdef0123456789']
REFUSED = (' is the value of the example file, which everybody can read: put a random one, for instance the output '
           'of: openssl rand -hex 32')
AGENT_DEFAULTS = {'sre_exe': '/x', 'state_dir': '/y'}


class TestTheExampleSecrets:
    """The secrets of scripts/etc/web.toml and scripts/etc/agent.toml are public: no reader of a
    configuration takes one, and says which key to change without writing the value."""

    @pytest.mark.parametrize('value', EXAMPLE_VALUES)
    def test_the_four_keys(self, value):
        refused = {
            'web.toml: secret': lambda: web_config_from_dict({'secret': value, 'hosts': [HOST]}),
            'web.toml: admin.token': lambda: web_config_from_dict({'secret': SECRET, 'admin': {'token': value}}),
            'web.toml: hosts[1]: the token of the host b02': lambda: web_config_from_dict(
                {'secret': SECRET, 'hosts': [HOST, {**HOST, 'name': 'b02', 'token': value}]}),
            'agent.toml: token': lambda: agent_config_from_dict({'token': value}, **AGENT_DEFAULTS),
        }
        for where, load in refused.items():
            with pytest.raises(ConfigError) as e:
                load()
            assert str(e.value) == where + REFUSED      # the file and the key; the value is not in it

    def test_the_message_never_holds_the_value(self):
        assert 'change' not in REFUSED.lower()

    @pytest.mark.parametrize('value', ['x' * 16 + 'change-me', 'do-not-change-me-0123456789', 'changeme-0123456789abcdef',
                                       'change_me_0123456789abcdef', 'k4' * 24])
    def test_a_secret_that_only_resembles_one(self, value):
        """Only a value that starts with the word of the examples is one of them."""
        cfg = web_config_from_dict({'secret': value, 'admin': {'token': value}, 'hosts': [{**HOST, 'token': value}]})
        assert (cfg.secret, cfg.admin.token, cfg.hosts[0].token) == (value, value, value)
        assert agent_config_from_dict({'token': value}, **AGENT_DEFAULTS).token == value

    def test_no_administration_token_is_no_example(self):
        assert web_config_from_dict({'secret': SECRET}).admin.token == ''

    def test_the_rule(self):
        for value in EXAMPLE_VALUES + [config.EXAMPLE_SECRET_PREFIX]:
            assert config.is_example_secret(value) is True, value
        for value in ('', 'x', SECRET, ' -change-me', None, 7, True, b'change-me', ['change-me']):
            assert config.is_example_secret(value) is False, value
        assert config.EXAMPLE_SECRET_PREFIX == 'change-me'
        assert config.check_not_example(SECRET, 'f: k') is None and config.check_not_example('', 'f: k') is None
        with pytest.raises(ConfigError, match='^f: k is the value of the example file'):
            config.check_not_example('change-me', 'f: k')

    def test_a_value_an_imported_file_gives(self, write):
        main = write('web.toml', 'import = ["web.d"]\n')
        write('web.d/10-a01.toml', _host('a01'))
        write('web.d/secrets.toml', 'secret = "change-me-to-a-long-random-string"\n')
        with pytest.raises(ConfigError) as e:
            load_web_config(main)
        assert str(e.value) == f"{main}: secret" + REFUSED
        write('web.d/secrets.toml', f'secret = "{SECRET}"\n[admin]\ntoken = "change-me-to-another-long-random-string"\n')
        with pytest.raises(ConfigError) as e:
            load_web_config(main)
        assert str(e.value) == f"{main}: admin.token" + REFUSED
        write('web.d/secrets.toml', f'secret = "{SECRET}"\n')
        write('web.d/20-b02.toml', _host('b02').replace('t' * 32, 'change-me-to-a-long-random-string'))
        with pytest.raises(ConfigError) as e:
            load_web_config(main)
        assert str(e.value) == f"{main}: hosts[1]: the token of the host b02" + REFUSED
        agent = write('agent.toml', 'import = ["agent.d"]\n')
        write('agent.d/host.toml', 'listen = "10.0.128.1:8451"\ntoken = "change-me-to-a-long-random-string"\n')
        with pytest.raises(ConfigError) as e:
            load_agent_config(agent, **AGENT_DEFAULTS)
        assert str(e.value) == f"{agent}: token" + REFUSED

    def test_the_example_of_the_portal_as_it_ships(self, tmp_path):
        """scripts/etc/web.toml is refused as it is, and as long as one of its three example
        values is left: each of them is named; with the three replaced it is read."""
        text = shipped_examples.shipped('web.toml')
        lines = {'secret': '\nsecret = "change-me-to-a-long-random-string"\n',
                 'admin.token': '\ntoken = "change-me-to-another-long-random-string"\n',
                 'hosts[0]: the token of the host a01': '\ntoken = "change-me-to-a-long-random-string"\n'}
        assert all(text.count(line) == 1 for line in lines.values())
        f = tmp_path / 'web.toml'

        def result(left):
            """What the loader says of the example with only the keys *left* as they ship."""
            changed = text
            for key, line in lines.items():
                if key not in left:
                    changed = changed.replace(line, line.replace('change-me', 'set-here'))
            f.write_text(changed, encoding='utf-8')
            try:
                return load_web_config(str(f))
            except ConfigError as e:
                return str(e)

        for key in lines:
            assert result([key]) == f"{f}: {key}" + REFUSED
        assert result(list(lines)).endswith(REFUSED)
        cfg = result([])
        assert [host.name for host in cfg.hosts] == ['a01'] and cfg.listen == ('127.0.0.1', 8450)
        # what the tests read is that file, its example values replaced
        assert load_web_config(shipped_examples.usable_file(tmp_path / 'usable', 'web.toml')).hosts[0].name == 'a01'

    def test_the_example_of_the_agent_as_it_ships(self, tmp_path):
        """scripts/etc/agent.toml is refused as it is; its token set, it is read, and it listens
        on the loopback alone."""
        text = shipped_examples.shipped('agent.toml')
        f = tmp_path / 'agent.toml'
        f.write_text(text, encoding='utf-8')
        with pytest.raises(ConfigError) as e:
            load_agent_config(f, **AGENT_DEFAULTS)
        assert str(e.value) == f"{f}: token" + REFUSED
        cfg = load_agent_config(shipped_examples.usable_file(tmp_path / 'usable', 'agent.toml'), **AGENT_DEFAULTS)
        assert cfg.listen == ('127.0.0.1', 8451) and cfg.token == shipped_examples.SECRETS[shipped_examples.COOKIE_AND_AGENT]
        active = [line for line in text.split('\n') if line.startswith('listen')]
        assert active == ['listen = "127.0.0.1:8451"']

    def test_the_portal_does_not_start_on_its_example(self, tmp_path, monkeypatch, capsys):
        """``sre-web`` itself on the example file: one line that names the key, status 1, and
        neither a portal nor a server is made."""
        pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")
        pytest.importorskip('aiohttp_jinja2',
                            reason="aiohttp_jinja2 is not installed: the web front-end needs it: run `make venv`")
        import logging
        from sreweb.portal import __main__ as portal_main
        f = tmp_path / 'web.toml'
        f.write_text(shipped_examples.shipped('web.toml'), encoding='utf-8')
        made = []
        monkeypatch.setattr(portal_main, 'Portal', lambda *a, **kw: made.append('portal'))
        monkeypatch.setattr(portal_main.web, 'run_app', lambda app, **kw: made.append('served'))
        monkeypatch.setattr(logging, 'basicConfig', lambda **kw: None)      # the logging of the test run is kept
        assert portal_main.main(['--config', str(f), '--web-dir', str(tmp_path)]) == 1
        assert capsys.readouterr().err == f"sre-web: {f}: admin.token" + REFUSED + '\n'
        assert made == []


class TestTheFileOfTheAgentToken:
    """What the agent of a host asks of its configuration at its start (the security review of
    2026-12-31, finding D13): the file that gives ``token`` is one the other users of the host
    neither read nor write.  The agent's own tests are in test_agent_main.py."""

    def test_the_file_each_key_comes_from(self, write):
        main = _tree(write)
        origins = {}
        assert read_config(main, origins) == read_config(main)
        directory = main.parent / 'web.d'
        assert origins['secret'] == str(main) and origins['pool.poll_interval'] == str(main)
        assert origins['admin.token'] == str(directory / 'secrets.toml')
        assert origins['pool.spare_projects'] == str(directory / '20-h01.toml')
        assert origins['hosts'] == str(directory / '10-a01.toml') and 'import' not in origins

    @pytest.mark.parametrize('mode, open_', [(0o600, False), (0o640, False), (0o660, False), (0o400, False),
                                             (0o601, False), (0o750, False), (0o644, True), (0o604, True),
                                             (0o602, True), (0o606, True), (0o666, True), (0o777, True)])
    def test_open_to_others(self, tmp_path, mode, open_):
        f = tmp_path / 'agent.toml'
        f.write_text('')
        f.chmod(mode)
        assert config.open_to_others(f) == (mode if open_ else None)
        link = tmp_path / 'link.toml'       # a link: the file it names
        link.symlink_to(f)
        assert config.open_to_others(str(link)) == (mode if open_ else None)

    def test_a_file_that_cannot_be_looked_at(self, tmp_path):
        with pytest.raises(ConfigError) as e:
            config.open_to_others(tmp_path / 'nothing.toml')
        assert str(e.value).startswith(f"{tmp_path / 'nothing.toml'}: ")

    def test_the_loader_asks_only_when_told(self, write):
        main = write('agent.toml', f'token = "{"t" * 32}"\n')
        main.chmod(0o644)
        # the tools, the guided set-up and the generator of the hosts read a file as before
        assert load_agent_config(main, **AGENT_DEFAULTS).token == 't' * 32
        with pytest.raises(ConfigError) as e:
            load_agent_config(main, **AGENT_DEFAULTS, closed_token=True)
        assert str(e.value) == (f"{main}: the token is in a file that other users of this host can read (mode 644): "
                                f"chmod 600 {main}, and put a new token if somebody may have read it")
        assert 't' * 32 not in str(e.value)
        main.chmod(0o602)
        with pytest.raises(ConfigError, match=r'can change \(mode 602\): chmod 600 '):
            load_agent_config(main, **AGENT_DEFAULTS, closed_token=True)
        main.chmod(0o640)
        assert load_agent_config(main, **AGENT_DEFAULTS, closed_token=True).token == 't' * 32

    def test_the_file_that_gives_the_token_and_no_other(self, write):
        main = write('agent.toml', 'import = ["agent.d"]\n')
        write('agent.d/10-timeouts.toml', '[timeouts]\nstart = "20m"\n')
        own = write('agent.d/20-token.toml', f'token = "{"t" * 32}"\n')
        main.chmod(0o644)
        (main.parent / 'agent.d' / '10-timeouts.toml').chmod(0o666)
        own.chmod(0o600)
        cfg = load_agent_config(main, **AGENT_DEFAULTS, closed_token=True)
        assert cfg.token == 't' * 32 and cfg.timeouts['start'] == 1200
        own.chmod(0o644)
        with pytest.raises(ConfigError) as e:
            load_agent_config(main, **AGENT_DEFAULTS, closed_token=True)
        assert str(e.value).startswith(f"{own}: the token is in a file that other users of this host can read (mode 644)")

    def test_the_content_is_told_before_the_mode(self, write):
        main = write('agent.toml', 'token = "short"\n')
        main.chmod(0o644)
        with pytest.raises(ConfigError, match='token must have at least'):
            load_agent_config(main, **AGENT_DEFAULTS, closed_token=True)
