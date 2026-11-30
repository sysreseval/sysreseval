"""lib/debpkg.py: packages built in the machines of the packages lab, a signed flat repository, the
parsers of dpkg / apt outputs.  The command chain (dpkg-deb, apt-ftparchive, gpg, apt with Signed-By,
remove / purge) was run for real in a base13 1.38 test container on s12 (2026-11-29)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))

import debpkg as p  # noqa: E402


@pytest.fixture
def tools():
    return p.DebPackage('corp-tools', '1.2', {'/usr/bin/corp-tools': '#!/bin/sh\necho t\n', '/etc/corp-tools.conf': 'x\n'},
                        depends=('corp-common (>= 1.0)', 'curl'), conffiles=('/etc/corp-tools.conf',),
                        executables=('/usr/bin/corp-tools',))


class TestPackage:
    def test_control(self, tools):
        control = tools.control()
        assert control.startswith('Package: corp-tools\nVersion: 1.2\n')
        assert 'Architecture: all\n' in control and 'Depends: corp-common (>= 1.0), curl\n' in control
        assert control.endswith('\n') and tools.filename == 'corp-tools_1.2_all.deb'
        assert 'Depends' not in p.DebPackage('x', '1').control()

    def test_entries(self, tools):
        entries = {e['path']: e for e in p.package_entries(tools, '/var/tmp/b/')}
        root = '/var/tmp/b/corp-tools_1.2'
        assert entries[f'{root}/DEBIAN']['kind'] == 'dir' and entries[f'{root}/DEBIAN']['mode'] == 0o755
        assert entries[f'{root}/DEBIAN/conffiles']['content'] == '/etc/corp-tools.conf\n'
        assert entries[f'{root}/usr/bin/corp-tools']['mode'] == 0o755
        assert entries[f'{root}/etc/corp-tools.conf']['mode'] == 0o644
        assert f'{root}/DEBIAN/conffiles' not in {e['path'] for e in p.package_entries(p.DebPackage('x', '1'), '/b')}

    def test_commands(self, tools):
        cmd = p.build_cmd(tools, '/var/tmp/b', '/root/pkgs')
        assert cmd == ('mkdir -p /root/pkgs && dpkg-deb --build --root-owner-group /var/tmp/b/corp-tools_1.2 '
                       '/root/pkgs/corp-tools_1.2_all.deb >/dev/null')
        repo = p.repository_cmds('/var/www/html/debian', '/var/www/html/repo-key.asc')
        assert len(repo) == 3 and all('\n' not in c for c in repo)
        assert '--quick-gen-key' in repo[0] and 'apt-ftparchive packages . > Packages' in repo[1]
        assert '--clearsign -o InRelease Release' in repo[2] and '/var/www/html/repo-key.asc' in repo[2]


class TestParsers:
    def test_dpkg_query(self):
        out = "corp-common\t1.0\tii \ncorp-tools:amd64\t1.2\trc \ncorp-agent\t2.0\thi \n"
        states = p.parse_dpkg_query(out)
        assert states['corp-common'] == p.PackageState('1.0', 'ii') and states['corp-common'].installed
        assert states['corp-tools'].status == 'rc' and not states['corp-tools'].installed
        assert states['corp-agent'].installed
        assert p.parse_dpkg_query('') == {} and p.parse_dpkg_query(None) == {}
        assert "dpkg-query -W -f='${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n' a b" in p.dpkg_query_cmd(['a', 'b'])

    def test_marks(self):
        assert p.parse_apt_marks('corp-common\nlibc6:amd64\n\nbad line\n') == {'corp-common', 'libc6'}

    def test_sources(self):
        text = ("Types: deb\nURIs: http://mirror/debian/\nSuites: ./\nSigned-By: /etc/apt/keyrings/corp.asc\n\n"
                "# a comment\ndeb [signed-by=/etc/apt/keyrings/corp.gpg arch=amd64] http://mirror/debian/ ./\n"
                "deb [trusted=yes] http://other/debian ./\n"
                "Types: deb\nURIs: https://packages.smallstep.com/stable/debian\nSuites: debs\nComponents: main\n"
                "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n")
        sources = p.parse_sources(text)
        assert len(sources) == 4
        assert sources[0].uris == ('http://mirror/debian/',) and sources[0].suites == ('./',)
        assert sources[0].options['signed-by'] == '/etc/apt/keyrings/corp.asc'
        assert sources[1].options == {'signed-by': '/etc/apt/keyrings/corp.gpg', 'arch': 'amd64'}
        assert p.is_trusted_without_check(sources[2]) and not p.is_trusted_without_check(sources[0])
        assert 'BEGIN PGP' in sources[3].options['signed-by']
