"""The Debian packaging (debian/, packaging/, scripts/build-deb.sh) stays consistent with the code:
the dependencies of control, the files of the install list, the version of the changelog."""
import ast
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params

ROOT = Path(__file__).parent.parent
DEBIAN = ROOT / 'debian'
CONTROL = (DEBIAN / 'control').read_text()

# top-level modules imported by src/ (src/tools excepted: optional cloud clients) → Debian packages
IMPORT_TO_PACKAGE = {
    'Kathara': 'python3-kathara', 'PySide6': 'python3-pyside6.qtcore', 'cryptography': 'python3-cryptography',
    'docker': 'python3-docker', 'fpdf': 'python3-fpdf', 'graphviz': 'python3-graphviz',
    'markdown': 'python3-markdown', 'msgpack': 'python3-msgpack', 'netaddr': 'python3-netaddr',
    'odf': 'python3-odf', 'urllib3': 'python3-urllib3', 'zstandard': 'python3-zstandard',
    'aiohttp': 'python3-aiohttp', 'aiohttp_jinja2': 'python3-aiohttp-jinja2', 'jinja2': 'python3-jinja2',
    'ldap3': 'python3-ldap3', 'pymysql': 'python3-pymysql', 'yarl': 'python3-yarl',
}
LOCAL_MODULES = {'SRE', 'sysreseval', 'sreweb'} | {p.stem for p in (ROOT / 'lib').glob('*.py')}
# the Python code of each binary package: what src/ holds, minus the web front-end (sysreseval-web
# ships src/sreweb: its agent subpackage imports SRE, which sysreseval-agent depends on)
PACKAGE_SOURCES = {'sysreseval': ('src', ('tools', 'sreweb')), 'sysreseval-web': ('src/sreweb', ())}


def _imported_modules(subtree='src', excluded=('tools', 'sreweb')):
    found = set()
    for path in (ROOT / subtree).rglob('*.py'):
        if set(excluded) & set(path.relative_to(ROOT / subtree).parts):
            continue
        for m in re.finditer(r'^(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)', path.read_text(), re.M):
            found.add(m.group(1))
    return found - set(sys.stdlib_module_names) - LOCAL_MODULES


def _pyside6_modules(subtree: str) -> set:
    """The PySide6 submodules (QtCore, QtTest…) imported by the Python files of a subtree."""
    found = set()
    for path in (ROOT / subtree).rglob('*.py'):
        found |= set(re.findall(r'from PySide6\.(Qt\w+) import', path.read_text()))
    return found


def _stanza(package: str) -> str:
    return CONTROL.split(f'Package: {package}\n', 1)[1].split('\nPackage: ', 1)[0]


class TestControl:
    @pytest.mark.parametrize('package', sorted(PACKAGE_SOURCES))
    def test_every_third_party_import_has_a_package(self, package):
        subtree, excluded = PACKAGE_SOURCES[package]
        modules = _imported_modules(subtree, excluded)
        unknown = modules - set(IMPORT_TO_PACKAGE)
        assert not unknown, f"imports without a Debian package in tests/test_packaging.py: {sorted(unknown)}"
        stanza = _stanza(package)
        for module in modules:
            assert IMPORT_TO_PACKAGE[module] in stanza, (package, module)

    def test_pyside6_modules(self):
        """Debian ships one package per Qt module (python3-pyside6.qtcore, .qttest…) where pip's
        PySide6 has them all: a new `from PySide6.QtX` passes `make tests` in the venv and breaks
        the package build, whose unit tests only have the `<!nocheck>` Build-Depends (QtTest of
        tests/test_gui_form_question.py: no packages for 0.17.0 and 0.18.0).  The modules of src/
        are runtime dependencies of sysreseval; those of src/ and tests/ are Build-Depends."""
        source = CONTROL.split('\nPackage: ', 1)[0]
        runtime = _pyside6_modules('src')
        for qt in runtime:
            assert f'python3-pyside6.{qt.lower()},' in _stanza('sysreseval'), qt
        for qt in runtime | _pyside6_modules('tests'):
            assert f'python3-pyside6.{qt.lower()} <!nocheck>' in source, qt

    def test_what_the_tests_import_is_a_build_dependency(self):
        """The unit tests of the package build only have the `<!nocheck>` Build-Depends, where the
        venv of a checkout has every pip package, some only because another one needs them (PyYAML
        comes with kathara).  A test file that imports such a module at module level passes
        `make tests` and ends the collection of the whole suite in the build (`import yaml` of
        tests/test_forgejo.py: no packages for 0.25.0).  A module Debian does not package is
        asked for in the test that needs it, with pytest.importorskip()."""
        source = CONTROL.split('\nPackage: ', 1)[0]
        packages = {**IMPORT_TO_PACKAGE, 'pytest': 'python3-pytest', 'yaml': 'python3-yaml',
                    'yarl': 'python3-aiohttp'}          # yarl: a dependency of aiohttp
        of_the_tree = LOCAL_MODULES | {'tests'} | {      # the test helpers, the scripts and tools tests load
            p.stem for d in ('tests', 'scripts', 'src') for p in (ROOT / d).rglob('*.py')}
        imported = {}
        for path in sorted((ROOT / 'tests').rglob('*.py')):
            for node in ast.parse(path.read_text()).body:       # module level only
                names = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                         else [node.module] if isinstance(node, ast.ImportFrom) and not node.level
                         else [])
                for name in names:
                    imported.setdefault(name.split('.')[0], path.relative_to(ROOT).as_posix())
        for module in set(imported) - set(sys.stdlib_module_names) - of_the_tree:
            assert module in packages, f"{imported[module]} imports {module}: which Debian package?"
            assert re.search(rf'^\s*{re.escape(packages[module])}\b[^,\n]*<!nocheck>', source, re.M), \
                f"{imported[module]} imports {module}: {packages[module]} <!nocheck> is not a Build-Depends"

    def test_kathara_requirements_are_mapped(self):
        """packaging/kathara: the requirements kept by the patch all exist as python3-* packages."""
        patch = (ROOT / 'packaging' / 'kathara' / 'debian' / 'patches' / '01-debian-dependencies.patch').read_text()
        kept = re.findall(r'^[ +]\s+"([a-z0-9]+)["<>=]', patch, re.M)       # context and added lines
        assert set(kept) == {'binaryornot', 'docker', 'requests', 'pyroute2', 'rich', 'fs', 'chardet'}
        removed = re.findall(r'^-\s+"([a-z0-9-]+)', patch, re.M)
        assert {'kubernetes', 'setuptools', 'libtmux', 'appscript', 'pypiwin32', 'windows-curses'} <= set(removed)


SBIN_LAUNCHERS = {'sre': 'sysreseval', 'sre-web': 'sysreseval-web', 'sre-web-tool': 'sysreseval-web',
                  'sre-agent': 'sysreseval-agent', 'sre-podman': 'sysreseval-podman'}


class TestFiles:
    @pytest.mark.parametrize('install', sorted(p.name for p in DEBIAN.glob('*.install')))
    def test_install_sources_exist(self, install):
        for line in (DEBIAN / install).read_text().splitlines():
            src = line.split()[0]
            if src.startswith('debian/build/'):
                continue        # built by debian/rules
            matches = list(ROOT.glob(src)) if '*' in src else [ROOT / src]
            assert matches and all(m.exists() for m in matches), src

    def test_launchers_name_existing_scripts(self):
        for launcher in (DEBIAN / 'launchers').iterdir():
            text = launcher.read_text()
            target = re.search(r'/usr/lib/sysreseval/(\S+\.py)', text).group(1)
            assert (ROOT / 'src' / target).is_file(), launcher.name
            package = SBIN_LAUNCHERS.get(launcher.name, 'sysreseval')
            bindir = 'sbin' if launcher.name in SBIN_LAUNCHERS else 'bin'
            assert f'[usr/{bindir}/{launcher.name}]' in (DEBIAN / f'{package}.lintian-overrides').read_text(), \
                launcher.name
            install = (DEBIAN / f'{package}.install').read_text()
            assert f'debian/launchers/{launcher.name} usr/{bindir}/' in install, launcher.name

    def test_units_of_the_web_packages(self):
        """Neither enabled nor started by the package, and restarted by an upgrade when they run.
        Seen on a Debian 13 host: with `--no-enable --no-start` alone, debhelper (13.24) stops
        the unit in the preinst of an upgrade and has nothing start it again; the agent stayed
        down until the next boot.  `--restart-after-upgrade` makes it a try-restart in the
        postinst instead (a unit that does not run stays stopped), and no stop before."""
        rules = (DEBIAN / 'rules').read_text()
        for package, unit in (('sysreseval-web', 'sysreseval-web'), ('sysreseval-agent', 'sysreseval-agent')):
            text = (DEBIAN / f'{package}.{unit}.service').read_text()
            assert f'ExecStart=/usr/sbin/{unit.replace("sysreseval-", "sre-")}' in text
            assert f'\tdh_installsystemd -p {package} --name={unit} --no-enable --no-start --restart-after-upgrade\n' in rules
        # the preload of the images is a one-shot unit: an upgrade must not run it again
        assert '\tdh_installsystemd -p sysreseval --name=sysreseval-preload-images --no-enable --no-start\n' in rules
        assert 'Depends: ${misc:Depends},\n         sysreseval (>= ${source:Version}),' in _stanza('sysreseval-agent')

    def test_agent_units_stop_before_the_network_file_systems(self):
        """When the machine halts the agent closes the web projects by running sre: in both
        layouts its unit is ordered after remote-fs.target (stopped before the unmounts), and the
        checkout one, which runs from /opt/sre, keeps that mount until it has stopped.  Without
        the ordering systemd tried to unmount /opt/sre while the agent was closing a project:
        the unmount failed (busy), the network went down with the NFS mount still there and the
        machine never powered off (seen on the pool hosts, reproduced on z07 on 2026-11-11)."""
        checkout = (ROOT / 'scripts' / 'etc' / 'sre-agent.service').read_text()
        packaged = (DEBIAN / 'sysreseval-agent.sysreseval-agent.service').read_text()
        for text in (checkout, packaged):
            after = re.search(r'^After=(.*)$', text, re.M).group(1).split()
            assert {'network-online.target', 'docker.service', 'remote-fs.target'} <= set(after)
        assert re.search(r'^RequiresMountsFor=/opt/sre$', checkout, re.M)

    def test_wipe_at_shutdown_unit(self):
        """`sre wipe` when the machine halts: an ExecStop of a unit that stays active, stopped
        after the agents and before Docker and the unmounts; ordering only, since a Requires
        would wipe the projects at every restart of Docker."""
        text = (ROOT / 'scripts' / 'etc' / 'sre-wipe-at-shutdown.service').read_text()
        directives = dict(line.split('=', 1) for line in text.splitlines() if '=' in line and not line.startswith('#'))
        assert directives['Type'] == 'oneshot' and directives['RemainAfterExit'] == 'yes'
        assert directives['ExecStop'] == '/opt/sre/sbin/sre wipe'
        assert {'docker.service', 'remote-fs.target'} <= set(directives['After'].split())
        assert set(directives['Before'].split()) == {'sre-agent.service', 'sysreseval-agent.service'}
        assert directives['RequiresMountsFor'] == '/opt/sre'
        assert not {'Requires', 'BindsTo', 'PartOf'} & set(directives)
        install = (ROOT / 'scripts' / 'install.sh').read_text()
        assert 'install_templated "$ETC_DIR/sre-wipe-at-shutdown.service"' in install

    def test_sudoers_rule_names_the_fhs_paths(self):
        text = (DEBIAN / 'sysreseval.sudoers').read_text()
        assert 'Defaults!/usr/sbin/sre env_keep' in text and 'NOPASSWD: /usr/sbin/sre --user *' in text

    def test_set_param_rewrites_a_line(self, tmp_path):
        f = tmp_path / 'params.py'
        f.write_text('a = 1\ninstall_layout = "checkout"   # comment\nb = 2\n')
        subprocess.run([str(DEBIAN / 'set-param'), str(f), 'install_layout', '"fhs"'], check=True)
        assert f.read_text() == 'a = 1\ninstall_layout = "fhs"\nb = 2\n'
        assert subprocess.run([str(DEBIAN / 'set-param'), str(f), 'missing', '1'], capture_output=True).returncode == 1

    def test_set_param_lines_exist_in_params(self):
        text = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        for name in re.findall(r'debian/set-param \$\(PARAMS\) (\w+)', (DEBIAN / 'rules').read_text()):
            assert len(re.findall(rf'^{name} = ', text, re.M)) == 1, name

    def test_changelog_has_an_entry_for_sre_version(self):
        """A bump of params.sre_version comes with a changelog entry (scripts/build-deb.sh adds the
        entry of the build on top, so any entry counts)."""
        versions = re.findall(r'^sysreseval \(([^)]+)\)', (DEBIAN / 'changelog').read_text(), re.M)
        assert params.sre_version in {v.rsplit('-', 1)[0] for v in versions}, versions

    def test_kathara_pin(self):
        text = (ROOT / 'packaging' / 'kathara' / 'pin.sh').read_text()
        assert re.search(r'^KATHARA_COMMIT=[0-9a-f]{40}$', text, re.M)
        assert re.search(r'^KATHARA_DATE=\d{8}', text, re.M)
        changelog = (ROOT / 'packaging' / 'kathara' / 'debian' / 'changelog').read_text()
        sha = re.search(r'^KATHARA_COMMIT=([0-9a-f]{7})', text, re.M).group(1)
        date = re.search(r'^KATHARA_DATE=(\d{8})', text, re.M).group(1)
        assert changelog.startswith(f'kathara (3.8.3+git{date}.{sha}-1)')

    @pytest.mark.parametrize('script', ['scripts/build-deb.sh', 'scripts/network-plugin.sh', 'scripts/podman-setup.sh',
                                        'scripts/vde-switch-build.sh', 'scripts/install.sh', 'scripts/install-web.sh',
                                        'scripts/kvm-setup.sh', 'scripts/kvm-vm.sh', 'scripts/kvm-image-build.sh',
                                        'scripts/etc/kvm-guest/sre-kvm-boot', 'scripts/etc/kvm-guest/sre-kvm-clean',
                                        'scripts/etc/kvm-guest/sre-kvm-provision',
                                        'scripts/release.sh',
                                        'scripts/apt-repo.sh', 'debian/sysreseval.postinst', 'debian/sysreseval-agent.postinst',
                                        'debian/sysreseval.postrm', 'debian/sysreseval-podman.postinst',
                                        'debian/sysreseval-podman.postrm', 'debian/set-param'])
    def test_shell_syntax(self, script):
        subprocess.run(['bash', '-n', str(ROOT / script)], check=True)

    def test_the_nginx_example_passes_the_host_with_its_port(self):
        """The portal compares the Origin of a WebSocket or a POST with the Host it gets: nginx's
        $host drops the port, so behind the example a site on another port than 443 refused every
        terminal ("bad origin": found through an ssh tunnel, 2026-12-08).  The Apache example
        keeps the header as it came."""
        directives = [line.split('#')[0].split() for line in
                      (ROOT / 'scripts/etc/sre-web-nginx.conf').read_text().splitlines()]
        assert ['proxy_set_header', 'Host', '$http_host;'] in directives
        assert not [d for d in directives if d[:2] == ['proxy_set_header', 'Host'] and d[2] != '$http_host;']
        assert 'ProxyPreserveHost On' in (ROOT / 'scripts/etc/sre-web-apache.conf').read_text()


class TestNetworkPlugin:
    """The published network plugin is asked for by its digest: for the tag, the registry mirror of a
    site gave the former build after a new one was published, and the script said it was installed.
    A plugin is the build of this version of SRE when its KATHARA_PLUGIN_VERSION is the
    PLUGIN_VERSION of the script, which is params.network_plugin_version (what `sre status` and the
    Pool page compare with)."""
    SCRIPT = ROOT / 'scripts' / 'network-plugin.sh'
    DIGESTS = dict(re.findall(r'^DIGEST_(AMD64|ARM64)=(sha256:[0-9a-f]{64})$', SCRIPT.read_text(), re.M))
    VERSION = re.search(r'^PLUGIN_VERSION=([0-9]+)$', SCRIPT.read_text(), re.M).group(1)

    def _run(self, tmp_path, machine, **environment):
        """The script on a *machine*, with a Docker that accepts everything (and whose ``version``
        prints DOCKER, the version of its API and its own): its result and what it asked Docker."""
        programs = tmp_path / 'bin'
        programs.mkdir()
        log = tmp_path / 'docker.log'
        for name, text in (('uname', f'echo {machine}'),
                           ('docker', f'echo "$*" >> {shlex.quote(str(log))}\n'
                                      '[ "$1" != version ] || { [ -n "$DOCKER" ] && echo "$DOCKER"; exit; }\n'
                                      '[ "$1 $2" != "plugin inspect" ] || '
                                      'echo "[KATHARA_SWITCH_MODES=$MODES${VERSION:+ KATHARA_PLUGIN_VERSION=$VERSION}]"')):
            (programs / name).write_text(f'#!/bin/sh\n{text}\n')
            (programs / name).chmod(0o755)
        kept = {name: value for name, value in os.environ.items() if not name.startswith('NETWORK_PLUGIN_')}
        result = subprocess.run(['bash', str(self.SCRIPT)], capture_output=True, text=True,
                                env={**kept, 'PATH': f"{programs}:{os.environ['PATH']}", 'FORCE': '1', 'BUILD': '',
                                     'MODES': 'hub,switch,managed,cable', 'VERSION': self.VERSION,
                                     'DOCKER': '1.57 29.10.2', **environment})
        return result, log.read_text()

    def _installed(self, tmp_path, machine, **environment):
        """What the script asks Docker to install on a *machine*, with a Docker that accepts everything."""
        result, asked = self._run(tmp_path, machine, **environment)
        assert result.returncode == 0, result.stderr
        if not environment.get('FORCE', '1'):
            return result.stdout, asked
        installs = [line for line in asked.splitlines() if line.startswith('plugin install ')]
        assert len(installs) == 1 and f'installed from {installs[0].split()[-1]} (build {self.VERSION}):' in result.stdout
        return installs[0]

    @pytest.mark.parametrize('machine, arch', [('x86_64', 'amd64'), ('aarch64', 'arm64'), ('arm64', 'arm64')])
    def test_the_published_plugin_is_installed_by_its_digest(self, tmp_path, machine, arch):
        assert self._installed(tmp_path, machine) == (
            f'plugin install --grant-all-permissions --alias kathara/katharanp_vde:{arch} '
            f'sysreseval/katharanp_vde@{self.DIGESTS[arch.upper()]}')

    def test_the_makefile_names_the_published_image(self, tmp_path):
        """It always passes NETWORK_PLUGIN_IMAGE: another name than the script's would be taken by its tag."""
        image = re.search(r'^NETWORK_PLUGIN_IMAGE \?= (\S+)$', (ROOT / 'Makefile').read_text(), re.M).group(1)
        assert self._installed(tmp_path, 'x86_64', NETWORK_PLUGIN_IMAGE=image).endswith('@' + self.DIGESTS['AMD64'])

    def test_another_image_is_taken_by_its_tag(self, tmp_path):
        assert self._installed(tmp_path, 'x86_64', NETWORK_PLUGIN_IMAGE='example/plugin').endswith(' example/plugin:amd64')

    def test_the_build_of_this_version_is_left_alone(self, tmp_path):
        said, asked = self._installed(tmp_path, 'x86_64', FORCE='')
        assert said == (f"Network plugin kathara/katharanp_vde:amd64 is already the build {self.VERSION}, "
                        "with the switch types and the cable\n")
        assert 'plugin install' not in asked and 'plugin rm' not in asked

    @pytest.mark.parametrize('version', ['', '2', '30', f'{int(VERSION) + 1}'])
    def test_another_build_that_has_the_cable_is_replaced(self, tmp_path, version):
        """The build of 2026-12-15 has the cable and no version: before the number the script left
        it there.  Another version is another build (a later one too: this SRE pins its own)."""
        programs = tmp_path / 'bin'
        programs.mkdir()
        log, installed = tmp_path / 'docker.log', tmp_path / 'installed'
        for name, text in (('uname', 'echo x86_64'),
                           ('docker', f'echo "$*" >> {shlex.quote(str(log))}\n'
                                      f'[ "$1 $2" != "plugin install" ] || touch {shlex.quote(str(installed))}\n'
                                      '[ "$1 $2" != "plugin inspect" ] || { '
                                      f'version={shlex.quote(version)}; [ ! -e {shlex.quote(str(installed))} ] '
                                      f'|| version={self.VERSION}; '
                                      'echo "[KATHARA_SWITCH_MODES=hub,switch,managed,cable'
                                      '${version:+ KATHARA_PLUGIN_VERSION=$version}]"; }')):
            (programs / name).write_text(f'#!/bin/sh\n{text}\n')
            (programs / name).chmod(0o755)
        kept = {name: value for name, value in os.environ.items() if not name.startswith('NETWORK_PLUGIN_')}
        result = subprocess.run(['bash', str(self.SCRIPT)], capture_output=True, text=True,
                                env={**kept, 'PATH': f"{programs}:{os.environ['PATH']}", 'FORCE': '', 'BUILD': ''})
        assert result.returncode == 0, result.stderr
        assert 'plugin rm -f' in log.read_text() and installed.exists()
        assert f"installed from sysreseval/katharanp_vde@{self.DIGESTS['AMD64']} (build {self.VERSION})" \
            in result.stdout

    def test_a_published_build_without_the_version_is_not_taken(self, tmp_path):
        """A digest of a build before the number written by mistake: the script builds from the
        sources instead of saying the plugin is installed."""
        result, asked = self._run(tmp_path, 'x86_64', FORCE='', VERSION='',
                                  NETWORK_PLUGIN_REPO=str(tmp_path / 'no-repository'))
        assert 'plugin install ' in asked
        assert 'installed' not in result.stdout and 'No usable plugin published' in result.stdout
        assert result.returncode != 0      # the build from the sources of a repository that is not there

    def test_the_plugin_of_before_the_cable_is_replaced(self, tmp_path):
        """It has the switch types: without FORCE the script used to leave it there."""
        programs = tmp_path / 'bin'
        programs.mkdir()
        log, installed = tmp_path / 'docker.log', tmp_path / 'installed'
        for name, text in (('uname', 'echo x86_64'),
                           ('docker', f'echo "$*" >> {shlex.quote(str(log))}\n'
                                      f'[ "$1 $2" != "plugin install" ] || touch {shlex.quote(str(installed))}\n'
                                      '[ "$1 $2" != "plugin inspect" ] || { modes=hub,switch,managed; '
                                      f'[ ! -e {shlex.quote(str(installed))} ] || modes="$modes,cable KATHARA_PLUGIN_VERSION={self.VERSION}"; '
                                      'echo "[KATHARA_SWITCH_MODES=$modes LOG=x]"; }')):
            (programs / name).write_text(f'#!/bin/sh\n{text}\n')
            (programs / name).chmod(0o755)
        kept = {name: value for name, value in os.environ.items() if not name.startswith('NETWORK_PLUGIN_')}
        result = subprocess.run(['bash', str(self.SCRIPT)], capture_output=True, text=True,
                                env={**kept, 'PATH': f"{programs}:{os.environ['PATH']}", 'FORCE': '', 'BUILD': ''})
        assert result.returncode == 0, result.stderr
        assert 'plugin rm -f' in log.read_text() and installed.exists()
        assert result.stdout.endswith(f'(build {self.VERSION}): hub, switch, managed switch and cable\n')

    @pytest.mark.parametrize('force', ['1', ''], ids=['installed', 'already there'])
    @pytest.mark.parametrize('docker, old', [
        ('1.45 26.1.5+dfsg1', '26.1.5+dfsg1'), ('1.47 27.5.1', '27.5.1'), ('1.48 28.0.0', None), ('1.100 60.0', None),
        ('2.0 70.0', None), ('', None), ('unknown', None), ('1.x 26.1.5', None)])
    def test_a_docker_too_old_for_the_cables_is_told(self, tmp_path, force, docker, old):
        """The plugin is installed all the same: the switches work with any Docker."""
        result, asked = self._run(tmp_path, 'x86_64', FORCE=force, DOCKER=docker)
        assert result.returncode == 0 and ('plugin install' in asked) is bool(force)
        assert 'hub, switch, managed switch and cable' in result.stdout or 'is already the build' in result.stdout
        if old is None:
            assert result.stderr == ''
        else:
            assert result.stderr.startswith(f"WARNING: Docker {old} is too old for the cables of this plugin, which need "
                                            "Docker 28 or later.\n")
            assert 'each cable is a hub' in result.stderr and 'docker-ce' in result.stderr and 'Podman' in result.stderr

    def test_a_docker_too_old_is_told_after_a_build_too(self, tmp_path):
        """The published plugin cannot be had: the one built from the sources has the same limit."""
        programs, built = tmp_path / 'bin', tmp_path / 'built'
        programs.mkdir()
        for name, text in (('uname', 'echo x86_64'), ('git', 'for last; do :; done; mkdir -p "$last"'),
                           ('make', f'touch {shlex.quote(str(built))}'), ('script', f'touch {shlex.quote(str(built))}'),
                           ('docker', '[ "$1" != version ] || { echo "1.45 26.1.5+dfsg1"; exit; }\n'
                                      '[ "$1 $2" != "plugin install" ] || exit 1\n'
                                      f'[ "$1 $2" != "plugin inspect" ] || [ ! -e {shlex.quote(str(built))} ] || '
                                      f'echo "[KATHARA_SWITCH_MODES=hub,cable KATHARA_PLUGIN_VERSION={self.VERSION}]"')):
            (programs / name).write_text(f'#!/bin/sh\n{text}\n')
            (programs / name).chmod(0o755)
        kept = {name: value for name, value in os.environ.items() if not name.startswith('NETWORK_PLUGIN_')}
        result = subprocess.run(['bash', str(self.SCRIPT)], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                env={**kept, 'PATH': f"{programs}:{os.environ['PATH']}", 'FORCE': '', 'BUILD': '',
                                     'NETWORK_PLUGIN_DIR': str(tmp_path / 'sources')})
        assert result.returncode == 0, result.stderr
        assert f'built and installed (build {self.VERSION})' in result.stdout
        assert result.stderr.startswith("WARNING: Docker 26.1.5+dfsg1 is too old for the cables of this plugin")

    def test_the_first_docker_that_makes_cables_is_the_one_of_sre(self):
        text, install = self.SCRIPT.read_text(), (ROOT / 'scripts' / 'install.sh').read_text()
        assert re.findall(r'^CABLE_DOCKER=(\S+)$', text, re.M) == re.findall(r'^CABLE_DOCKER=(\S+)$', install, re.M) \
            == [params.cable_docker_version]
        assert params.cable_docker_api == (1, int(re.search(r'^CABLE_DOCKER_API=([0-9]+)$', text, re.M).group(1)))

    def test_the_section_the_warnings_name_is_in_the_guide(self):
        title = f"Docker {params.cable_docker_version} or later for the cables"
        guide = (ROOT / 'docs' / 'sphinx' / 'installation.md').read_text()
        assert re.search(rf'^#+ {title}$', guide, re.M)
        for script in (self.SCRIPT, ROOT / 'scripts' / 'install.sh'):
            said = re.sub(r'"\n *echo "  ', ' ', script.read_text().replace('" >&2\n', '"\n'))
            assert title.replace(params.cable_docker_version, '$CABLE_DOCKER') in said, script.name

    def test_each_architecture_has_its_own_digest(self):
        assert len(set(self.DIGESTS.values())) == 2

    def test_the_virtual_machine_gets_the_same_plugin(self):
        provision = (ROOT / 'scripts/etc/kvm-guest/sre-kvm-provision').read_text()
        assert re.findall(r'sysreseval/katharanp_vde\S*', provision) == [f"sysreseval/katharanp_vde@{self.DIGESTS['AMD64']}"]
        assert re.findall(r'KATHARA_PLUGIN_VERSION=([0-9]+)', provision) == [self.VERSION]

    def test_the_version_is_the_one_sre_compares_with(self):
        assert int(self.VERSION) == params.network_plugin_version


class TestVirtualMachineOfTheKvmEngine:
    """The kathara-kvm engine on a host: three scripts of a checkout (not packaged yet) and the
    files put in the image of its virtual machine.  What they do is checked on a real host
    (`make kvm-tests`); here, that they hold together."""
    SETUP = (ROOT / 'scripts' / 'kvm-setup.sh').read_text()
    VM = (ROOT / 'scripts' / 'kvm-vm.sh').read_text()
    BUILD = (ROOT / 'scripts' / 'kvm-image-build.sh').read_text()
    GUEST = ROOT / 'scripts' / 'etc' / 'kvm-guest'

    @pytest.mark.parametrize('script', ['kvm-setup.sh', 'kvm-image-build.sh'])
    def test_help(self, script):
        result = subprocess.run([str(ROOT / 'scripts' / script), '--help'], capture_output=True, text=True)
        assert result.returncode == 0 and result.stdout.rstrip().endswith(f"usage: {script}")
        assert 'kathara-kvm' in result.stdout and 'set -e' not in result.stdout

    def test_the_scripts_are_run_by_their_path(self):
        for script in ('scripts/kvm-setup.sh', 'scripts/kvm-vm.sh', 'scripts/kvm-image-build.sh',
                       'scripts/etc/kvm-guest/sre-kvm-boot', 'scripts/etc/kvm-guest/sre-kvm-clean',
                       'scripts/etc/kvm-guest/sre-kvm-provision'):
            assert os.access(ROOT / script, os.X_OK), script

    def test_the_units_run_what_the_helper_knows(self):
        """Each `kvm-vm.sh <word>` a unit of the set-up runs is a case of that script."""
        asked = set(re.findall(r'\$vm ([a-z-]+)', self.SETUP))
        known = set(re.findall(r'^([a-z-]+)\)$', self.VM, re.M))
        assert asked == {'prepare', 'release', 'files', 'net', 'run', 'state', 'stop', 'ended', 'wait-socket',
                         'part-failed'}
        assert asked <= known and 'modules' in known, asked - known
        assert '"$VM" modules' in self.BUILD and '"$VM" release' in self.BUILD

    def test_the_units_that_stop_projects_stop_before_the_relay_too(self):
        """The web agent and the wipe at shutdown are ordered after the virtual machine, its
        socket AND its relay: at a shutdown systemd stops them first.  Without the relay in the
        list it was stopped at the same instant as the agent (a real reboot: the project of the
        machine was never closed, and `sre wipe` waited seven minutes for a daemon nothing
        served any more)."""
        assert "'After=sre-kvm-docker.socket sre-kvm-relay.service sre-kvm.service'" in self.SETUP
        assert self.SETUP.count('10-sre-kvm.conf') == 1
        assert ': "${KVM_ORDERED_UNITS=sre-agent.service sysreseval-agent.service sre-wipe-at-shutdown.service}"' in self.SETUP

    def test_the_account_of_the_machine_must_enter_the_shared_directory(self):
        """It serves that directory to the guest, and a home directory as `useradd` makes it
        (`/home/sre` of an account created by hand) is closed to the other accounts: said by
        the set-up, not by a virtual machine that cannot start its file daemon."""
        assert 'runuser -u "$user" -- test -r "$shared" -a -x "$shared"' in self.SETUP
        assert 'cannot enter $shared (sre_user_public_dir of params.py)' in self.SETUP and 'chmod 755 $shared' in self.SETUP

    def test_the_unit_that_gives_a_cloned_host_its_own_secret(self):
        """Hosts cloned from one master image would share the secret of the relays, which a
        privileged machine of a lab can read in its own virtual machine.  The unit of
        scripts/etc runs the set-up at boot when the secret is missing; the set-up then makes
        a new one and the configuration disk with it (its content changes, so its sum).  It is
        ordered before the agents only: never before the socket of the engine (a socket starts
        before every service, an ordering cycle)."""
        text = (ROOT / 'scripts' / 'etc' / 'sre-kvm-secret.service').read_text()
        directives = dict(line.split('=', 1) for line in text.splitlines() if '=' in line and not line.startswith('#'))
        assert directives['ConditionPathExists'] == '!/var/lib/sre-kvm/token'     # the default kvm_dir
        assert directives['ExecStart'] == '/opt/sre/scripts/kvm-setup.sh'
        assert (ROOT / 'scripts' / 'kvm-setup.sh').is_file()
        assert directives['Type'] == 'oneshot' and directives['User'] == 'root'
        assert {'network-online.target', 'remote-fs.target'} <= set(directives['After'].split())
        assert directives['RequiresMountsFor'] == '/opt/sre'
        assert set(directives['Before'].split()) == {'sre-agent.service', 'sysreseval-agent.service'}
        assert directives['WantedBy'] == 'multi-user.target'
        assert not {'Requires', 'BindsTo', 'PartOf'} & set(directives)
        # what the unit relies on in the set-up: a secret made when missing, on the disk the guest reads
        assert 'if ! as_account test -s "$dir/token"; then' in self.SETUP
        assert "printf 'SRE_KVM_TOKEN=%s" in self.SETUP
        assert '[ "$(as_account cat "$dir/config.sum" 2>/dev/null)" != "$sum" ]' in self.SETUP

    def test_what_the_helper_reads_is_written_by_the_setup(self):
        read = set(re.findall(r'\$\{?(KVM_[A-Z_]+)', self.VM)) | set(re.findall(r'\$\{?(KVM_[A-Z_]+)', self.BUILD))
        written = set(re.findall(r'"(KVM_[A-Z_]+)=', self.SETUP))
        assert read - {'KVM_IMAGE_TIMEOUT', 'KVM_DOCKER_CONFIG'} <= written, read - written

    def test_the_units_of_the_host(self):
        units = set(re.findall(r'\$UNIT_DIR/(sre-kvm[a-z-]*\.(?:socket|service))', self.SETUP))
        assert units == {'sre-kvm-docker.socket', 'sre-kvm-relay.service', 'sre-kvm-prepare.service',
                         'sre-kvm-files.service', 'sre-kvm-net.service', 'sre-kvm.service', 'sre-kvm-display.service',
                         'sre-kvm-ports.service'}
        # the relay only wants the machine (a machine that cannot start must not keep the socket
        # from being served), ends with it, and neither has a start limit
        assert "'Wants=sre-kvm.service' 'After=sre-kvm.service' 'StartLimitIntervalSec=0'" in self.SETUP
        assert "'TriggerLimitIntervalSec=0'" in self.SETUP and '--state $state' in self.SETUP
        assert self.SETUP.count("'StopWhenUnneeded=yes'") == 4
        # where the web agent measures the machine: a socket of the relay itself (never one of
        # systemd, whose first connection would start the machine), in the directory the helper
        # makes for the sockets of the machine, which is the account's alone
        assert '--observe unix:$observe"' in self.SETUP and 'observe="$(param kvm_observe_socket)"' in self.SETUP
        assert 'RUN="$(dirname "$KVM_STATE")/vm"' in self.VM and 'install -d -m 0700 -o "$KVM_USER" -g "$KVM_USER" "$RUN"' in self.VM
        assert os.path.dirname(params.kvm_observe_socket) == os.path.dirname(params.kvm_state_file) + '/vm'
        assert self.SETUP.count('ListenStream=') == 1
        # the socket of the daemon: the account of the commands of SRE, nobody else (reached by
        # the uid, whatever group the commands work with on the host)
        assert "'SocketMode=0600' \"SocketUser=$lab_user\"" in self.SETUP and 'SocketGroup' not in self.SETUP
        assert 'lab_user="$(param sre_user)"' in self.SETUP
        # ...and a socket that listened before the set-up was run again (a machine may be
        # running: its unit is not started again) is given to the account where it is
        live = self.SETUP.split('systemctl is-active --quiet sre-kvm-docker.socket || systemctl start', 1)[1]
        assert 'chown "$lab_user:root" "$socket"\n    chmod 0600 "$socket"' in live

    def _subordinate_first(self, tmp_path, passwd=(), group=(), unlisted=(), first=None, end=165536, step=16384):
        """`subordinate_first` of the set-up, cut out of the script, run under bash with a
        stand-in for `getent`: *passwd* and *group* are what the host lists (`name:x:id`),
        *unlisted* accounts a directory answers for one by one but does not list.  *step*: the
        ID_PROBE_STEP of the run (None: the script's; larger by default, each lookup of the
        stand-in being two processes).  Returns (status, the first id or the error, the number of
        lookups of one id)."""
        functions = re.search(r'^ids_taken\(\) \{\n.*?^subordinate_first\(\) \{\n.*?^\}\n', self.SETUP, re.M | re.S).group(0)
        programs, state = tmp_path / 'bin', tmp_path / 'state'
        programs.mkdir(parents=True)
        state.mkdir()
        for tool in ('awk', 'sort', 'cut', 'head', 'cat'):
            (programs / tool).symlink_to(shutil.which(tool))
        (state / 'passwd').write_text(''.join(f"{line}\n" for line in passwd))
        (state / 'group').write_text(''.join(f"{line}\n" for line in group))
        # one lookup is one process: a table of the accounts by database, id and name
        cases = ''.join(f"    {db}:{line.split(':')[2]}|{db}:{line.split(':')[0]}) echo '{line}';;\n"
                        for db, lines in (('passwd', passwd + tuple(unlisted)), ('group', group)) for line in lines)
        (programs / 'getent').write_text(
            '#!/bin/sh\n'
            f'if [ -z "${{2:-}}" ]; then cat {state}/$1; exit 0; fi\n'
            f'echo "$1 $2" >> {state}/lookups\n'
            f'case "$1:$2" in\n{cases}    *) exit 2;;\nesac\n')
        (programs / 'getent').chmod(0o755)
        sizes = re.search(r'^RANGE_SIZE=.*$', self.SETUP, re.M).group(0) + '\n' + \
            (re.search(r'^ID_PROBE_STEP=\S+', self.SETUP, re.M).group(0) if step is None else f'ID_PROBE_STEP={step}') + '\n'
        script = tmp_path / 'subid.sh'
        script.write_text(f'set -e\nfail() {{ echo "ERROR: $*" >&2; exit 1; }}\nhighest_end() {{ echo {end}; }}\n{sizes}'
                          f'{functions}first="$(subordinate_first)" || exit 1\necho "$first"\n')
        environment = {'PATH': str(programs), 'LANG': 'C'}
        if first is not None:
            environment['KVM_SUBID_FIRST'] = str(first)
        result = subprocess.run([shutil.which('bash'), str(script)], capture_output=True, text=True, env=environment)
        lookups = (state / 'lookups').read_text().count('\n') if (state / 'lookups').exists() else 0
        return result.returncode, (result.stdout.strip() or result.stderr.strip()), lookups

    LDAP = ('user1:x:1000:1000', 'tiutor1:x:216782:2000', 'tiutor4:x:220274:2000')

    def test_the_range_of_the_virtual_machine_holds_no_account_of_the_host(self, tmp_path):
        """Seen on a workstation (s16): its LDAP accounts went up to uid 220274 and the range the
        set-up picked started at 196608, only its two ends being checked.  Now the whole range is
        compared with what the host lists, and the next free one is taken."""
        assert self._subordinate_first(tmp_path / 'ldap', passwd=self.LDAP)[:2] == (0, '262144')
        # nothing above the ranges given already: the first one above them
        assert self._subordinate_first(tmp_path / 'free', passwd=('user1:x:1000:1000',))[:2] == (0, '196608')
        # a group counts as much as an account
        assert self._subordinate_first(tmp_path / 'group', group=('labs:x:230000:',))[:2] == (0, '262144')
        # several ranges in a row taken
        assert self._subordinate_first(tmp_path / 'two', passwd=('a:x:200000:1', 'b:x:300000:1'))[:2] == (0, '327680')

    def test_a_directory_that_does_not_list_its_accounts(self, tmp_path):
        """sssd without enumerate: the accounts are found one by one only.  The range is asked at
        its two ends and every ID_PROBE_STEP ids, a few lookups in all."""
        step = int(re.search(r'^ID_PROBE_STEP=(\d+)', self.SETUP, re.M).group(1))
        for uid in (196608, 196608 + 7 * step, 262143):
            status, first, lookups = self._subordinate_first(tmp_path / str(uid), unlisted=(f'u:x:{uid}:1',), step=None)
            assert (status, first) == (0, '262144'), uid
        status, first, lookups = self._subordinate_first(tmp_path / 'none', unlisted=('u:x:5000:1',), step=None)
        assert (status, first) == (0, '196608') and lookups <= 2 * (65536 // step + 2)

    def test_a_first_id_given_by_the_administrator(self, tmp_path):
        status, said, _ = self._subordinate_first(tmp_path / 'taken', passwd=self.LDAP, first=196608)
        assert status == 1 and said == ("ERROR: KVM_SUBID_FIRST = 196608: the range 196608-262143 holds the id 220274 of the "
                                        "account tiutor4 of this host: choose another KVM_SUBID_FIRST")
        assert self._subordinate_first(tmp_path / 'free', passwd=self.LDAP, first=40000000)[:2] == (0, '40000000')
        status, said, _ = self._subordinate_first(tmp_path / 'inside', first=100000)
        assert status == 1 and 'is inside an existing range of subordinate ids' in said

    def test_a_range_given_before_the_check_is_said(self):
        """An older set-up may have given a range that holds an account: said, with how to give
        another one, never changed by the script (the machine runs with it)."""
        check = self.SETUP.split('# a range given before this check', 1)[1].split('\n# ----', 1)[0]
        assert 'taken="$(ids_taken "$base" $((base + RANGE_SIZE - 1)) | head -n 1)"' in check
        assert 'note "the subordinate ids of $user' in check and 'usermod --del-subuids' in check and 'fail' not in check

    def test_the_relay_of_the_published_ports(self):
        """It runs with the machine, as its account and without any capability (a port below the
        first port an account may listen on is refused by the engine), and writes what it serves
        where the engine reads it: the runtime directory of its unit, open to read."""
        unit = self.SETUP.split('write_if_changed "$UNIT_DIR/sre-kvm-ports.service"', 1)[1].split('&& changed=yes', 1)[0]
        assert "'PartOf=sre-kvm.service' 'After=sre-kvm.service'" in unit and '"User=$user"' in unit
        assert '"RuntimeDirectory=${ports_dir#/run/}" \'RuntimeDirectoryMode=0755\'' in unit
        assert ('ports-host --api vsock:$KVM_CID:$API_PORT --connect vsock:$KVM_CID:$PORTS_PORT --token $dir/token '
                '--status $ports_file"') in unit
        assert 'Capabilit' not in unit and 'Capabilit' not in self.SETUP
        assert "'Wants=sre-kvm-display.service sre-kvm-ports.service'" in self.SETUP
        assert 'ports_file="$(param kvm_ports_file)"' in self.SETUP
        assert re.fullmatch(r'/run/[^/]+/[^/]+', params.kvm_ports_file)
        # the guest side listens on the port the set-up names, and an older configuration disk
        # that names none gets the same one
        port = re.search(r'^PORTS_PORT=(\d+)', self.SETUP, re.M).group(1)
        assert f'"${{SRE_KVM_PORTS_PORT:-{port}}}"' in (self.GUEST / 'sre-kvm-boot').read_text()
        guest = (self.GUEST / 'sre-kvm-ports.service').read_text()
        assert 'ports-guest --listen vsock:${SRE_KVM_PORTS_PORT} --token /etc/sre-kvm/token' in guest

    def test_the_network_of_the_machine_does_not_lead_to_the_loopback_of_the_host(self):
        assert 'exec passt --foreground' in self.VM and '--no-map-gw' in self.VM
        # ...but the guest must resolve names on a host whose resolver is on the loopback
        # (systemd-resolved): passt carries the DNS queries sent to one address, and only those
        assert '--dns-forward "$KVM_GUEST_DNS" --dns "$KVM_GUEST_DNS" --dns-host "$resolver"' in self.VM
        assert ': "${KVM_GUEST_DNS:=${KVM_GUEST_GATEWAY%.*}.3}"' in self.SETUP
        assert '-netdev user' not in self.VM, "QEMU's own network maps the gateway to the loopback of the host"

    def test_the_socket_of_passt_is_where_its_apparmor_profile_lets_it_be(self):
        """Debian's profile of passt allows a socket under /tmp or in a home directory only (seen
        on a host with AppArmor on: `apparmor="DENIED" operation="mknod" profile="passt"
        name="/run/sre-kvm/vm/net.sock"`), and has no site file."""
        assert 'NET_DIR_PATTERN="/tmp/sre-kvm.' in self.VM and 'mktemp -d "$NET_DIR_PATTERN"' in self.VM
        assert '--socket "$(readlink "$RUN/net")/net.sock"' in self.VM
        assert 'addr.path=$RUN/net/net.sock' in self.VM and 'wait-socket $run_dir/vm/net/net.sock' in self.SETUP
        assert '--socket "$RUN/' not in self.VM

    def test_a_part_that_cannot_start_says_so(self):
        """The file daemon and the network are started before the machine: when one fails the
        machine never starts, and nothing else would tell why nor stop the other parts."""
        for part in ('files', 'net'):
            assert f'"ExecStopPost=+$vm part-failed {part}"' in self.SETUP
        failed = self.VM.split('\npart-failed)\n')[1].split('\nended)\n')[0]
        assert 'state failed "$what"' in failed and 'systemctl --no-block stop sre-kvm-prepare.service' in failed
        assert '"${SERVICE_RESULT:-success}" != success' in failed
        # only for a machine that is being started (a part that dies under a running machine
        # must not take the projects down; and the first reason stays), and the wait for a
        # socket does not outlive the program that makes it
        assert '= starting ]; then' in failed and failed.index('= starting ]') < failed.index('state failed')
        waiting = self.VM.split('\nwait-socket)\n')[1].split('\n    ;;\n')[0]
        assert '! kill -0 "$MAINPID"' in waiting

    @pytest.mark.parametrize('resolv, resolver', [
        ('nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n', '127.0.0.53'),
        ('domain example.org\nnameserver 10.0.0.1\nnameserver 10.0.0.2\n', '10.0.0.1'),
        ('# nameserver 9.9.9.9\nnameserver fd17::3\nnameserver 192.0.2.7\n', '192.0.2.7'),
        ('nameserver fd17::3\n', ''), ('', ''),
    ])
    def test_the_resolver_of_the_host_named_to_passt(self, tmp_path, resolv, resolver):
        """The first IPv4 name server of the host's resolv.conf (the machine has IPv4 only)."""
        program = re.search(r'resolver="\$\(awk \'(.*?)\' /etc/resolv.conf', self.VM).group(1)
        (tmp_path / 'resolv.conf').write_text(resolv)
        found = subprocess.run(['awk', program, str(tmp_path / 'resolv.conf')], capture_output=True, text=True, check=True)
        assert found.stdout.strip() == resolver

    def test_the_files_of_the_guest(self):
        shipped = sorted(path.name for path in self.GUEST.iterdir())
        assert shipped == ['sre-kvm-api.service', 'sre-kvm-boot', 'sre-kvm-boot.service', 'sre-kvm-clean',
                           'sre-kvm-clean.service', 'sre-kvm-clock', 'sre-kvm-clock.service',
                           'sre-kvm-display.service', 'sre-kvm-memory',
                           'sre-kvm-memory.service', 'sre-kvm-ports.service', 'sre-kvm-provision']
        for name in shipped:        # each one checked, and put in the image, by the build
            assert name in self.BUILD.split('# ---- is there anything to do?')[0], name
            assert name in self.BUILD.split("echo 'write_files:'")[1], name
            if not name.endswith('.service'):       # (its name is also in the one of its unit)
                assert f'put "$GUEST/{name}" /usr/local/sbin/{name} 0755\n' in self.BUILD, name
        provision = (self.GUEST / 'sre-kvm-provision').read_text()
        for unit in (name for name in shipped if name.endswith('.service')):
            assert unit in provision, f"{unit} is not enabled in the image"
        assert 'put "$RELAY" /usr/local/sbin/sre-kvm-relay' in self.BUILD
        for unit in ('sre-kvm-api.service', 'sre-kvm-display.service', 'sre-kvm-ports.service'):
            assert '/usr/local/sbin/sre-kvm-relay' in (self.GUEST / unit).read_text()

    def test_no_ordering_cycle_in_the_guest(self):
        """A service ordered before a socket unit comes before every service: systemd then drops
        the socket of Docker (seen on the first image)."""
        boot = (self.GUEST / 'sre-kvm-boot.service').read_text()
        before = re.search(r'^Before=(.*)$', boot, re.M).group(1).split()
        assert before == ['docker.service', 'containerd.service']

    def test_the_clock_of_the_guest_is_right_before_the_host_is_served(self):
        unit = (self.GUEST / 'sre-kvm-clock.service').read_text()
        assert 'sre-kvm-api.service' in re.search(r'^Before=(.*)$', unit, re.M).group(1).split()
        runs = re.findall(r'^(ExecStart(?:Pre)?)=(.*)$', unit, re.M)
        assert runs == [('ExecStartPre', '-/sbin/modprobe ptp_kvm'),
                        ('ExecStartPre', '-/usr/bin/python3 /usr/local/sbin/sre-kvm-clock --once'),
                        ('ExecStart', '/usr/bin/python3 -u /usr/local/sbin/sre-kvm-clock')]

    def test_the_guest_is_told_the_same_things_by_both_sides(self):
        """The configuration disk the set-up writes and the boot script that reads it."""
        boot = (self.GUEST / 'sre-kvm-boot').read_text()
        written = set(re.findall(r'(SRE_KVM_[A-Z_]+)=%s', self.SETUP))
        read = set(re.findall(r'\$\{?(SRE_KVM_[A-Z_]+)', boot))
        assert written == read == {'SRE_KVM_TOKEN', 'SRE_KVM_SHARED', 'SRE_KVM_HOST_IP', 'SRE_KVM_API_PORT',
                                   'SRE_KVM_DISPLAY_PORT', 'SRE_KVM_DISPLAY_PORTS', 'SRE_KVM_SPARE_MB',
                                   'SRE_KVM_CACHE_MB', 'SRE_KVM_PORTS_PORT'}
        for serial in ('sredata', 'sreconf'):
            assert f'serial={serial}' in self.VM and f'virtio-{serial}' in boot
        assert 'tag=srehome' in self.VM and 'virtiofs srehome' in boot

    def test_one_network_card_for_the_build_and_for_the_machine(self):
        """The guest's network configuration, written at the build, names the card by its address."""
        mac = re.search(r'^NIC_MAC=(\S+)', self.BUILD, re.M).group(1)
        assert f'mac={mac}' in self.VM

    def test_the_image_is_pinned(self):
        assert re.search(r'^DEBIAN_SHA512=[0-9a-f]{128}$', self.BUILD, re.M)
        assert 'sha512sum' in self.BUILD and 'curl -fsSL' in self.BUILD

    # ---- the registry mirror and the proxies of a site (kvm_docker_config) -------------------
    # x02's /etc/docker/daemon.json: the Docker daemons of that site pull through its proxy, and
    # a daemon that goes straight to Docker Hub there gets the certificate of the site
    SITE_DAEMON_JSON = {
        "insecure-registries": ["docker-proxy.example.org"],
        "registry-mirrors": ["https://docker-proxy.example.org"],
        "proxies": {"http-proxy": "http://docker-proxy.example.org",
                    "https-proxy": "https://docker-proxy.example.org",
                    "no-proxy": "*.example.org,10.0.0.0/16,127.0.0.0/8"},
    }

    def _registry_settings(self, tmp_path, content=None, name='daemon.json'):
        """`registry_settings FILE` of the build, cut out of the script and run under bash with
        this Python: (status, stdout, stderr).  *content*: a dict written as JSON, a string as it
        is, None for no file."""
        function = re.search(r'^registry_settings\(\) \{\n.*?^\}\n', self.BUILD, re.M | re.S).group(0)
        path = tmp_path / name
        if content is not None:
            path.write_text(content if isinstance(content, str) else json.dumps(content, indent=4))
        script = tmp_path / 'registry.sh'
        script.write_text(f'set -eu\nPYTHON={shlex.quote(sys.executable)}\n{function}registry_settings "$1"\n')
        result = subprocess.run([shutil.which('bash'), str(script), str(path)], capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def test_the_registry_settings_of_a_site(self, tmp_path):
        status, out, err = self._registry_settings(tmp_path, self.SITE_DAEMON_JSON)
        assert (status, err) == (0, '')
        assert json.loads(out) == self.SITE_DAEMON_JSON
        # the form the guest strips nothing from: one JSON object, sorted keys
        assert out == json.dumps(self.SITE_DAEMON_JSON, indent=2, sort_keys=True) + '\n'

    def test_the_other_keys_of_a_daemon_json_are_left_out(self, tmp_path):
        """The guest sets its own bridge, store and slice: a host's whole daemon.json would fight
        with them.  What is left out is said."""
        content = {**self.SITE_DAEMON_JSON, 'bip': '172.18.0.1/16', 'data-root': '/srv/docker', 'log-driver': 'journald'}
        status, out, err = self._registry_settings(tmp_path, content)
        assert status == 0 and json.loads(out) == self.SITE_DAEMON_JSON
        assert err.strip() == f"NOTE: left out of {tmp_path / 'daemon.json'} (the virtual machine sets its own): bip, data-root, log-driver"
        # one key alone is enough
        (tmp_path / 'one').mkdir()
        status, out, _ = self._registry_settings(tmp_path / 'one', {'registry-mirrors': ['https://mirror.example.org']})
        assert status == 0 and json.loads(out) == {'registry-mirrors': ['https://mirror.example.org']}

    @pytest.mark.parametrize('content, reason', [
        (None, 'No such file or directory'),
        ('{"registry-mirrors": [', 'not JSON'),
        ('["https://mirror.example.org"]', 'not a JSON object'),
        ({'bip': '172.18.0.1/16', 'log-driver': 'journald'}, 'none of insecure-registries, proxies, registry-mirrors'),
        ({'registry-mirrors': 'https://mirror.example.org'}, 'registry-mirrors: a list of names is expected'),
        ({'insecure-registries': ['']}, 'insecure-registries: a list of names is expected'),
        ({'proxies': 'http://proxy.example.org'}, 'proxies: an object of strings is expected'),
        ({'proxies': {'ftp-proxy': 'http://proxy.example.org'}}, 'proxies: an object of strings is expected, whose keys are among http-proxy'),
        ({'proxies': {'http-proxy': 3128}}, 'proxies: an object of strings is expected'),
    ])
    def test_a_daemon_json_that_cannot_be_taken(self, tmp_path, content, reason):
        status, out, err = self._registry_settings(tmp_path, content)
        assert status == 1 and out == ''
        assert err.startswith(f"{tmp_path / 'daemon.json'}: ") and reason in err, err

    def _setting(self, tmp_path, environment, parameter):
        """The block of the build that chooses the file, cut out of the script and run with
        stand-ins for `param` (*parameter*: what params.py prints) and `registry_settings`: the
        file it read, or the error."""
        block = self.BUILD.split('# the registry settings of the site given to the Docker of the image', 1)[1]
        block = block.split('\n# ---- is there anything to do?', 1)[0]
        script = tmp_path / 'setting.sh'
        script.write_text('set -eu\nfail() { echo "ERROR: $*" >&2; exit 1; }\n'
                          f'param() {{ [ "$1" = kvm_docker_config ] && echo {shlex.quote(parameter)}; }}\n'
                          'registry_settings() { echo "{\\"from\\": \\"$1\\"}"; }\n'
                          f'{block}\necho "registry=$registry"\n')
        result = subprocess.run([shutil.which('bash'), str(script)], capture_output=True, text=True,
                                env={'PATH': os.environ['PATH'], **environment})
        return result.stdout.strip() if result.returncode == 0 else result.stderr.strip()

    def test_the_setting_comes_from_params_unless_the_environment_names_one(self, tmp_path):
        """kvm_docker_config keeps the setting for every build of the image; KVM_DOCKER_CONFIG
        changes it for one build, and set empty builds without any."""
        assert self._setting(tmp_path, {}, 'None') == 'registry='
        assert self._setting(tmp_path, {}, '/etc/docker/daemon.json') == 'registry={"from": "/etc/docker/daemon.json"}'
        assert self._setting(tmp_path, {'KVM_DOCKER_CONFIG': '/srv/site.json'}, '/etc/docker/daemon.json') \
            == 'registry={"from": "/srv/site.json"}'
        assert self._setting(tmp_path, {'KVM_DOCKER_CONFIG': ''}, '/etc/docker/daemon.json') == 'registry='
        assert self._setting(tmp_path, {'KVM_DOCKER_CONFIG': '/srv/site.json'}, 'None') == 'registry={"from": "/srv/site.json"}'
        assert 'docker_config="$(param kvm_docker_config)"' in self.BUILD

    def test_the_registry_settings_go_into_the_image(self):
        """Put in the guest only when there are any, closed (the address of a proxy may hold a
        password), and part of the recipe: an image built with other settings is built again."""
        user_data = self.BUILD.split("echo 'write_files:'")[1].split("echo 'runcmd:'")[0]
        assert ('    if [ -n "$registry" ]; then\n        printf \'%s\\n\' "$registry" > "$seed/docker-registry.json"\n'
                '        put "$seed/docker-registry.json" /etc/sre-kvm/docker-registry.json 0600\n    fi\n') in user_data
        recipe = self.BUILD.split('recipe="$(', 1)[1].split('| sha256sum', 1)[0]
        assert '[ -z "$registry" ] || printf \'%s\\n\' "$registry"' in recipe
        # chosen before the recipe is computed
        assert self.BUILD.index('registry="$(registry_settings "$docker_config")"') < self.BUILD.index('recipe="$(')
        # where the guest reads them, before Docker starts (the plugin of the build is pulled through them)
        boot = (self.GUEST / 'sre-kvm-boot').read_text()
        assert 'registry=/etc/sre-kvm/docker-registry.json' in boot
        assert (self.GUEST / 'sre-kvm-provision').read_text().index('/usr/local/sbin/sre-kvm-boot') \
            < (self.GUEST / 'sre-kvm-provision').read_text().index('docker plugin install')

    def _boot_daemon_json(self, tmp_path, registry=None):
        """The part of sre-kvm-boot that writes the daemon.json of the guest, cut out of the script
        and run under sh, `python3` being this Python: (daemon.json as text, what the boot line says)."""
        part = re.search(r"^printf '\{\\n  \"features\".*?^fi\n", (self.GUEST / 'sre-kvm-boot').read_text(), re.M | re.S).group(0)
        programs = tmp_path / 'bin'
        programs.mkdir()
        (programs / 'python3').symlink_to(sys.executable)
        daemon_json, registry_file = tmp_path / 'daemon.json', tmp_path / 'docker-registry.json'
        if registry is not None:
            registry_file.write_text(registry if isinstance(registry, str) else json.dumps(registry, indent=2, sort_keys=True) + '\n')
        script = tmp_path / 'boot.sh'
        script.write_text(f'set -u\nbridge=172.17.0.1\ndaemon_json={shlex.quote(str(daemon_json))}\n'
                          f'registry={shlex.quote(str(registry_file))}\n{part}echo "registry: $registry_said"\n')
        result = subprocess.run(['sh', str(script)], capture_output=True, text=True,
                                env={'PATH': f"{programs}:{os.environ['PATH']}"})
        assert result.returncode == 0, result.stderr
        assert sorted(path.name for path in tmp_path.iterdir()) \
            == sorted(['bin', 'boot.sh', 'daemon.json'] + (['docker-registry.json'] if registry is not None else []))
        return daemon_json.read_text(), result.stdout.strip()

    GUEST_DAEMON_JSON = {"features": {"containerd-snapshotter": False}, "bip": "172.17.0.1/16",
                         "cgroup-parent": "srelabs.slice"}

    def test_the_daemon_json_of_the_guest_without_registry_settings(self, tmp_path):
        """An image built without them: the file of before, byte for byte."""
        text, said = self._boot_daemon_json(tmp_path)
        assert text == ('{\n  "features": {"containerd-snapshotter": false},\n  "bip": "172.17.0.1/16",\n'
                        '  "cgroup-parent": "srelabs.slice"\n}\n')
        assert said == 'registry: none'

    def test_the_daemon_json_of_the_guest_with_the_settings_of_a_site(self, tmp_path):
        text, said = self._boot_daemon_json(tmp_path, self.SITE_DAEMON_JSON)
        assert json.loads(text) == {**self.SITE_DAEMON_JSON, **self.GUEST_DAEMON_JSON}
        assert said == 'registry: the settings of the build (insecure-registries, proxies, registry-mirrors)'
        # the keys of the guest win (the build gives none of them; a file changed by hand might)
        (tmp_path / 'hand').mkdir()
        text, said = self._boot_daemon_json(tmp_path / 'hand', {'bip': '10.9.0.1/16', 'registry-mirrors': ['https://m']})
        assert json.loads(text) == {**self.GUEST_DAEMON_JSON, 'registry-mirrors': ['https://m']}
        assert said == 'registry: the settings of the build (registry-mirrors)'

    def test_registry_settings_the_guest_cannot_read(self, tmp_path):
        """Docker still starts, with the daemon.json of before, and the console says why it may
        not pull."""
        text, said = self._boot_daemon_json(tmp_path, '{"registry-mirrors": [')
        assert json.loads(text) == self.GUEST_DAEMON_JSON
        assert said == 'registry: the settings of the build could not be given to Docker'

    def test_the_memory_of_the_machine_is_one_figure(self):
        """The set-up gives the machine what `kvm_memory_of_host()` says, and the web agent tells
        the portal the same: a parameter left to follow the host is computed in one place."""
        assert 'print(params.kvm_memory_of_host())' in self.SETUP
        assert 'memory="$(param kvm_memory_mb)"' not in self.SETUP
        assert '"KVM_MEMORY_MB=$memory"' in self.SETUP
        agent = (ROOT / 'src' / 'sreweb' / 'agent' / 'app.py').read_text()
        assert 'params.kvm_memory_of_host()' in agent and 'params.kvm_memory_mb' not in agent

    def test_the_makefile(self):
        makefile = (ROOT / 'Makefile').read_text()
        assert 'kvm-setup:\n\t@$(ROOT_DIR)/scripts/kvm-setup.sh' in makefile
        assert 'kvm-image:\n\t@FORCE="$(FORCE)" $(ROOT_DIR)/scripts/kvm-image-build.sh' in makefile
        assert 'kvm-tests:' in makefile and 'tests/test_kvm_lifecycle.py' in makefile


class TestTheDockerDaemonOutOfReachOfTheAccount:
    """Who asks a Docker daemon that runs as root is root.  On a host none of whose engines
    needs root, `sre` gives root up before the code of a lab runs: the commands work there with
    the own group of the account, and the two set-up scripts take the account out of the groups
    that open the socket of the daemon, restart a user manager that started with such a group,
    and end by saying whether anything that runs as the account still reaches the daemon."""
    SCRIPTS = ('podman-setup.sh', 'kvm-setup.sh')
    START, END = '# >>> the Docker daemon and the account', '# <<< the Docker daemon and the account\n'

    def block_of(self, script: str) -> str:
        text = (ROOT / 'scripts' / script).read_text()
        assert text.count(self.START) == 1 and text.count(self.END) == 1
        return self.START + text.split(self.START, 1)[1].split(self.END, 1)[0] + self.END

    def test_the_two_scripts_have_the_same_lines(self):
        assert self.block_of('podman-setup.sh') == self.block_of('kvm-setup.sh')

    @pytest.fixture
    def host(self, tmp_path):
        """A host with a Docker daemon whose socket is `root:docker 660`, the account `sre`
        (1100, its own group 1100) a member of `docker` (988), and stand-ins for what the lines
        ask the system: `host(calls, **settings)` runs them and gives the lines printed."""
        here = os.getcwd()
        os.chdir(tmp_path)      # (bound by a relative name: the path of a test directory is too long for a socket)
        try:
            listener = socket.socket(socket.AF_UNIX)
            listener.bind('docker.sock')
        finally:
            os.chdir(here)
        (tmp_path / 'groups').write_text('1100 988\n')
        (tmp_path / 'pids').write_text('')
        (tmp_path / 'log').write_text('')
        python = tmp_path / 'python'        # stands for the scan of /proc: the processes that have the group
        python.write_text(f'#!/bin/sh\ncat {tmp_path}/pids\n')
        python.chmod(0o755)
        stand_ins = '\n'.join([
            f'T={tmp_path}',
            'getent() { case "$2" in docker|988) echo "docker:x:988:sre";; sre|1100) echo "sre:x:1100:";; *) return 2;; esac; }',
            'id() { case "$1" in -G) cat "$T/groups";; -Gn) sed -e s/1100/sre/ -e s/988/docker/ "$T/groups";; esac; }',
            'stat() { echo 988; }',
            'gpasswd() { echo "gpasswd $*" >> "$T/log"; [ ! -e "$T/from-a-directory" ] || return 3; echo 1100 > "$T/groups"; }',
            'setpriv() { echo "setpriv $*" >> "$T/log"',
            '    case "$*" in',
            '        *"systemctl --user list-units"*) cat "$T/units" 2>/dev/null;;',
            '        *--init-groups*) grep -q 988 "$T/groups";;',
            '        *"--regid 988 --clear-groups test -w"*) return 0;;',
            '        *) return 1;;',
            '    esac; }',
            'systemctl() { echo "systemctl $*" >> "$T/log"',
            '    case "$1" in show) cat "$T/manager" 2>/dev/null;; restart) : > "$T/pids"; : > "$T/manager";; esac; }',
            'param() { case "$1" in sre_gid) echo "${DECLARED_GID:-1100}";; esac; }',
            'fail() { echo "ERROR: $*"; exit 1; }', 'note() { echo "NOTE: $*"; }', 'say() { echo "say: $*"; }',
            f'lab_user=sre; lab_uid=1100; lab_gid=1100; docker_socket={tmp_path}/docker.sock; docker_group_name=docker',
            f'SRC={ROOT}/src; PYTHON={python}', ''])

        def run(calls: str, gives_root_up=True, cli_gid=1100, **environment):
            script = (f'set -e\n{stand_ins}gives_root_up={gives_root_up}; cli_gid={cli_gid}\n'
                      f'{self.block_of("podman-setup.sh")}{calls}\n')
            result = subprocess.run(['bash', '-c', script], capture_output=True, text=True,
                                    env=dict(os.environ, **{name: str(value) for name, value in environment.items()}))
            assert result.stderr == '', result.stderr
            run.status = result.returncode
            return result.stdout.splitlines()
        run.directory = tmp_path
        run.log = lambda: (tmp_path / 'log').read_text().splitlines()
        yield run
        listener.close()

    ALL = 'check_the_group_of_the_account\nleave_the_groups_of_docker\nrestart_the_manager_that_has_docker\n' \
          'tell_whether_docker_is_within_reach yes'

    @staticmethod
    def said(lines, start):
        return [line for line in lines if line.startswith(start)]

    def test_the_account_leaves_the_group_and_its_user_manager_is_restarted(self, host):
        (host.directory / 'manager').write_text('500\n')
        (host.directory / 'pids').write_text('500 512\n')       # its user manager and a unit of it
        lines = host(self.ALL)
        assert host.status == 0
        assert 'gpasswd -d sre docker' in host.log() and 'systemctl restart user@1100.service' in host.log()
        assert self.said(lines, 'sre taken out of the group docker: ') and 'SRE_KEEP_DOCKER_GROUP=yes' in lines[0]
        assert self.said(lines, 'user manager of sre restarted: ')
        assert self.said(lines, 'NOTE: ') == []
        assert lines[-1].startswith('say: nothing that runs as sre reaches the Docker daemon of this host')
        # asked with what a lab runs as (the account, the group of the commands, no other group),
        # then with what a session of the account starts with
        socket_ = f'{host.directory}/docker.sock'
        asked = [line for line in host.log() if 'test -w' in line]
        assert asked == [f'setpriv --reuid sre --regid 1100 --clear-groups test -w {socket_}',
                         f'setpriv --reuid sre --regid 1100 --init-groups test -w {socket_}']

    def test_a_second_run_changes_nothing(self, host):
        host(self.ALL)
        (host.directory / 'log').write_text('')
        lines = host(self.ALL)
        assert [line for line in lines if not line.startswith('say: ')] == []
        assert not [line for line in host.log() if line.startswith(('gpasswd', 'systemctl restart'))]

    def test_a_user_manager_that_runs_projects_is_left_and_named(self, host):
        (host.directory / 'manager').write_text('500\n')
        (host.directory / 'pids').write_text('500 512\n')
        (host.directory / 'units').write_text('srelab-abc-sw-0.service loaded active running\n')
        lines = host(self.ALL)
        assert 'gpasswd -d sre docker' in host.log() and 'systemctl restart user@1100.service' not in host.log()
        notes = self.said(lines, 'NOTE: ')
        assert len(notes) == 1 and '2 process(es) of sre' in notes[0] and '(pids: 500 512)' in notes[0]
        assert 'user@1100.service' in notes[0] and 'the next boot' in notes[0]

    def test_the_variable_keeps_the_account_in_the_group_and_the_cost_is_said(self, host):
        (host.directory / 'manager').write_text('500\n')
        (host.directory / 'pids').write_text('500\n')
        lines = host(self.ALL, SRE_KEEP_DOCKER_GROUP='yes')
        assert not [line for line in host.log() if line.startswith(('gpasswd', 'systemctl restart'))]
        assert (host.directory / 'groups').read_text() == '1100 988\n'
        notes = self.said(lines, 'NOTE: ')
        assert 'sre reaches the Docker daemon of this host' in notes[0] and 'with its groups (docker)' in notes[0]
        assert 'protects nothing on this host' in notes[0]
        assert notes[1] == ('NOTE: That is what SRE_KEEP_DOCKER_GROUP=yes asks for: without it this script takes '
                            'sre out of that group.')

    @pytest.mark.parametrize('allowed, noted', [('no', True), ('yes', False)])
    def test_a_host_one_of_whose_engines_needs_root_keeps_everything(self, host, allowed, noted):
        """The account reaches the daemon there by design (the Kathara engine), and so it does
        while params.py does not give the host its engines yet: the script is made to be run
        before, and then says to run it again."""
        calls = self.ALL.replace('within_reach yes', f'within_reach {allowed}')
        lines = host(calls, gives_root_up=False, cli_gid=988)
        assert not [line for line in host.log() if line.startswith(('gpasswd', 'systemctl restart', 'setpriv'))]
        notes = self.said(lines, 'NOTE: ')
        assert len(notes) == (1 if noted else 0)
        if noted:
            assert 'sre is a member of the group docker' in notes[0] and 'run this script again' in notes[0]
            assert 'sre status' in notes[0]

    def test_a_membership_that_does_not_come_from_the_group_file(self, host):
        """A directory of the site: `gpasswd` cannot remove it, and the script says what is so."""
        (host.directory / 'from-a-directory').write_text('')
        lines = host(self.ALL)
        assert host.status == 0 and 'gpasswd -d sre docker' in host.log()
        notes = self.said(lines, 'NOTE: ')
        assert 'with its groups (docker)' in notes[0]
        assert notes[1].startswith('NOTE: That membership does not come from /etc/group')
        assert not self.said(lines, 'sre taken out')

    def test_a_socket_open_to_the_group_of_the_commands(self, host):
        """A site whose `sre_gid` is the group of Docker, or a socket open to everybody."""
        (host.directory / 'groups').write_text('988\n')
        lines = host(self.ALL.replace('check_the_group_of_the_account\n', ''), cli_gid=988)
        notes = self.said(lines, 'NOTE: ')
        assert len(notes) == 1 and 'answers what sre runs a lab as (sre, group docker)' in notes[0]
        assert 'root_only_at_entry of params.py' in notes[0] and 'neither to that group nor to everybody' in notes[0]

    def test_no_docker_daemon(self, host):
        (host.directory / 'docker.sock').unlink()
        (host.directory / 'groups').write_text('1100\n')
        lines = host(self.ALL)
        assert lines == ['say: no Docker daemon on this host (' + str(host.directory / 'docker.sock') + ')']
        assert not [line for line in host.log() if 'test -w' in line]

    def test_the_group_params_declares_is_the_one_of_the_account(self, host):
        """The commands work with `sre_gid` on such a host, and `newuidmap` makes the user
        namespace of Podman for the primary group of the account only."""
        lines = host('check_the_group_of_the_account\necho after', DECLARED_GID=1200)
        assert host.status == 1 and len(lines) == 1
        assert lines[0].startswith('ERROR: sre_gid = 1200 in params.py, and the primary group of sre on this host is 1100 (sre)')
        lines = host('check_the_group_of_the_account\necho after', gives_root_up=False, cli_gid=988, DECLARED_GID=1200)
        assert host.status == 0 and lines[0].startswith('NOTE: sre_gid = 1200 in params.py') and lines[1] == 'after'

    @pytest.mark.parametrize('script', SCRIPTS)
    def test_where_the_scripts_do_it(self, script):
        source = (ROOT / 'scripts' / script).read_text()
        outside = source.replace(self.block_of(script), '')
        assert 'cli_gid="$(param_call host_account_gid)"' in outside
        assert 'gives_root_up="$(param_call host_gives_root_up)"' in outside
        assert 'docker_socket="$(param docker_socket_path)"; docker_group_name="$(param docker_group)"' in outside
        assert 'param docker_gid' not in source
        calls = [outside.index(call) for call in ('check_the_group_of_the_account', 'leave_the_groups_of_docker',
                                                  'restart_the_manager_that_has_docker',
                                                  'tell_whether_docker_is_within_reach "$engine_allowed"')]
        assert calls == sorted(calls)
        if script == 'podman-setup.sh':
            # out of the group before its user manager is started for the first time, and one
            # restart for the controllers and for the group (the drop-in is written by then)
            assert outside.index('leave_the_groups_of_docker') < outside.index('10-sre-podman.conf" \\\n')
            assert outside.index('Delegate=$CONTROLLERS') < outside.index('restart_the_manager_that_has_docker') \
                < outside.index('run loginctl enable-linger "$user"')
            assert outside.index('tell_whether_docker_is_within_reach') < outside.index('echo "The Podman engine is ready')
        assert hasattr(params, 'host_account_gid') and hasattr(params, 'host_gives_root_up')
        for name in ('docker_socket_path', 'docker_group', 'sre_gid', 'sre_user', 'root_only_at_entry'):
            assert hasattr(params, name), name

    @pytest.mark.parametrize('script', SCRIPTS)
    def test_a_function_of_params_is_asked(self, script):
        """`param` prints an attribute: the group of the commands is the answer of a function,
        which depends on the engines of the host."""
        source = (ROOT / 'scripts' / script).read_text()
        function = re.search(r'^param_call\(\) \{.*?^\}\n', source, re.M | re.S).group(0)
        calls = 'param_call host_account_gid; param_call host_gives_root_up; param_call no_such_function'
        result = subprocess.run(['bash', '-c', f'fail() {{ echo "ERROR: $*"; exit 1; }}\nPYTHON={sys.executable}\n'
                                               f'SRC={ROOT}/src\n{function}{calls}\n'], capture_output=True, text=True)
        lines = result.stdout.splitlines()
        assert lines[0].isdigit() and lines[1] in ('True', 'False')
        assert lines[2] == f'ERROR: cannot ask no_such_function() of {ROOT}/src/SRE/params.py' and result.returncode == 1

    def test_the_package_adds_the_account_to_the_group_only_where_the_commands_need_it(self, tmp_path):
        postinst = (DEBIAN / 'sysreseval.postinst').read_text()
        function = re.search(r'^gives_root_up\(\) \{.*?^\}\n', postinst, re.M | re.S).group(0)
        assert 'params.host_gives_root_up()' in function and '/usr/lib/sysreseval' in function
        adding = re.search(r'^ *if getent group docker >/dev/null && ! gives_root_up; then\n.*?\n *fi\n', postinst, re.M | re.S).group(0)
        assert postinst.count('adduser --quiet "$SRE_USER" docker') == 1
        for answer, added in (('True', False), ('False', True), ('', True)):     # '': params.py cannot be asked
            script = (f'getent() {{ return 0; }}\nadduser() {{ echo "adduser $*"; }}\n'
                      f'python3() {{ echo "{answer}"; [ -n "{answer}" ]; }}\nSRE_USER=sre\n{function}{adding}')
            result = subprocess.run(['sh', '-c', script], capture_output=True, text=True)
            assert result.returncode == 0 and result.stderr == ''
            assert result.stdout == ('adduser --quiet sre docker\n' if added else ''), answer


ONLY_ROOT_CHANGES = re.compile(r'^# only_root_changes DIRECTORY: .*?^only_root_changes\(\) \{\n.*?^\}\n', re.M | re.S)


class TestRootInTheDirectoriesOfAnAccount:
    """`/var/lib/sre` is the `sre` account's, the one the code of a lab runs as: a name there is
    whatever the account made of it, a link to a file of root as well.  The scripts that run as
    root name no path in a directory of an account: what is in it is made by the account
    itself, and the directory of the virtual machine lies where nobody but root can put
    another one in its place."""
    PODMAN = (ROOT / 'scripts' / 'podman-setup.sh').read_text()
    KVM = (ROOT / 'scripts' / 'kvm-setup.sh').read_text()
    VM = (ROOT / 'scripts' / 'kvm-vm.sh').read_text()
    POSTINST = (DEBIAN / 'sysreseval.postinst').read_text()

    def directory_step(self) -> str:
        return self.PODMAN.split('# ---- the directory of the engine ---', 1)[1].split('\naccount_environment=(', 1)[0]

    def run_directory_step(self, tmp_path, refused=''):
        """The step of the Podman set-up, the account standing for itself (`setpriv` runs the
        command; with *refused*, a command the account cannot do)."""
        prelude = '\n'.join([
            'set -e', 'verbose=', 'say() { :; }', 'run() { echo "root: $*"; "$@"; }',
            'fail() { echo "ERROR: $*"; exit 1; }', 'step() { :; }',
            f'user=sre; uid=1100; gid=1100; dir={tmp_path}/podman',
            'setpriv() { while [ "$1" != LANG=C.UTF-8 ]; do shift; done; shift',
            f'    case "$*" in {refused or "nothing-refused"}) return 1;; esac',
            '    case "$1" in stat) echo ext2;; *) "$@";; esac; }', ''])
        step = '# ---- the directory of the engine ---' + self.directory_step()
        result = subprocess.run(['bash', '-c', prelude + step], capture_output=True, text=True)
        return result.returncode, result.stdout.splitlines()

    def test_the_directory_of_podman_is_made_by_the_account(self, tmp_path):
        conf = tmp_path / 'podman' / 'config' / 'containers' / 'containers.conf'
        status, lines = self.run_directory_step(tmp_path)
        assert status == 0 and lines == [f'written: {conf}']
        for made in ('podman', 'podman/config', 'podman/config/containers', 'podman/data'):
            assert (tmp_path / made).stat().st_mode & 0o777 == 0o700, made
        assert conf.read_text().splitlines()[1:] == ['[containers]', 'keyring = false', '', '[engine]', 'exit_command_delay = 1']
        assert conf.stat().st_mode & 0o777 == 0o644
        conf.write_text('the administrator\'s\n')
        assert self.run_directory_step(tmp_path) == (0, []) and conf.read_text() == 'the administrator\'s\n'

    def test_a_link_where_the_configuration_goes_is_left(self, tmp_path):
        """A name of that directory may be a link the account made: nothing is written through
        it (root would have made the file it names, anywhere, and given it to the account)."""
        status, _ = self.run_directory_step(tmp_path)
        conf = tmp_path / 'podman' / 'config' / 'containers' / 'containers.conf'
        conf.unlink()
        conf.symlink_to(tmp_path / 'a-file-of-root')
        assert self.run_directory_step(tmp_path) == (0, [])
        assert not (tmp_path / 'a-file-of-root').exists() and conf.is_symlink()

    def test_the_installer_gives_the_two_directories_not_what_they_hold(self, tmp_path):
        """The installer of a checkout run again on a host in use: a project keeps its owner,
        and the files of the store of the Podman engine the subordinate ids they have.  Given
        to the account with the rest (`chown -R`, as the script did), they left every machine
        of a project without its system: no project started any more (s17, 2026-12-03)."""
        install = (ROOT / 'scripts' / 'install.sh').read_text()
        block = install.split('# >>> the directories of the account\n', 1)[1].split('# <<< the directories of the account', 1)[0]
        pub, home = tmp_path / 'pub', tmp_path / 'home'
        (pub / 'podman' / 'data').mkdir(parents=True)
        prelude = (f'set -e\nchown() {{ echo "chown $*"; }}\n'
                   f'sre_pub_dir={shlex.quote(str(pub))}\nsre_user_public_dir={shlex.quote(str(home))}\n')
        result = subprocess.run(['bash', '-c', prelude + block], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == [f'chown sre:sre {home} {pub}']
        assert home.is_dir() and home.stat().st_mode & 0o777 == 0o755
        # and no other line of the script gives or opens a whole tree of those directories
        code = [line for line in install.splitlines() if not line.lstrip().startswith('#')]
        assert not [line for line in code
                    if re.search(r'\bch(own|mod|grp)\b.* (-R|--recursive)\b.*\$\{?sre_(pub|user_public)_dir', line)]

    def test_the_package_ships_nothing_in_the_directory_of_the_account(self):
        """dpkg makes what a package ships as root: a directory below `/var/lib/sre` would be
        root's, and the postinst, which has the account make its directories only when they are
        missing (root gives nothing there by its name), leaves it as it is.  `lab/` was shipped
        that way in 0.21.2: root's, the account could not put the link of the shipped labs in it,
        and on a fresh install no lab of the package was listed (the installation test of
        `release.yml` failed on both dists)."""
        postinst = (DEBIAN / 'sysreseval.postinst').read_text()
        state_dir = re.search(r'^STATE_DIR=(/\S+)$', postinst, re.M).group(1).strip('/') + '/'
        assert state_dir == 'var/lib/sre/'
        shipped = [f'{listing.name}: {line}'
                   for pattern in ('*.dirs', '*.install') for listing in sorted(DEBIAN.glob(pattern))
                   for line in listing.read_text().splitlines()
                   if line.strip() and not line.lstrip().startswith('#')
                   and any((word.strip('/') + '/').startswith(state_dir) for word in line.split())]
        assert shipped == []
        assert 'as_sre install -d -m "$m" "$d"' in postinst and 'as_sre ln -s "$SHIPPED_LABS" "$STATE_DIR/lab/sre"' in postinst

    def test_root_names_no_path_of_the_directory_of_podman(self):
        step = self.directory_step()
        code = '\n'.join(line for line in step.splitlines() if not line.lstrip().startswith('#'))
        assert 'chown' not in code and '> "$conf"' not in code and '-o "$uid" -g "$gid" "$dir/' not in code
        named = [line.strip() for line in code.splitlines() if re.search(r'"\$(?:dir|conf)[/"]', line)]
        by_root = [line for line in named
                   if not re.match(r'(?:if !? ?|\|\| |filesystem="\$\()?as_account |printf .* \| as_account |'
                                   r'(?:say|fail|echo|case|step|conf=|only_root_changes|\|\| fail|\[ ! -L) ?', line)
                   and 'nfs*' not in line]
        # the one path root names: the directory itself, where the account cannot make it, in a
        # place nobody but root can change, and never through a link
        assert by_root == ['run install -d -m 700 -o "$uid" -g "$gid" "$dir"']
        assert step.index('only_root_changes "$(dirname "$dir")"') < step.index('[ ! -L "$dir" ]') \
            < step.index(by_root[0])

    def test_a_directory_the_account_cannot_make(self, tmp_path):
        """Root makes it only in a place that is root's alone: not here (a directory of the test)."""
        status, lines = self.run_directory_step(tmp_path, refused=f'"install -d -m 700 {tmp_path}/podman"')
        assert status == 1 and len(lines) == 1 and lines[0].startswith(f'ERROR: podman_dir = {tmp_path}/podman: sre cannot make it')
        assert not (tmp_path / 'podman').exists()

    def test_one_way_to_tell_a_place_that_is_roots_alone(self):
        functions = [ONLY_ROOT_CHANGES.search(script).group(0) for script in (self.PODMAN, self.KVM, self.VM)]
        assert functions[0] == functions[1] == functions[2]

    @pytest.mark.skipif(sys.platform != 'linux', reason="GNU stat and realpath")
    def test_a_place_that_is_roots_alone(self, tmp_path):
        function = ONLY_ROOT_CHANGES.search(self.VM).group(0)
        (tmp_path / 'closed').mkdir(mode=0o700)
        (tmp_path / 'link').symlink_to('/usr')

        def answer(directory):
            return subprocess.run(['bash', '-c', f'{function}only_root_changes "$1"', 'bash', str(directory)]).returncode
        assert answer('/usr') == 0 and answer('/') == 0
        assert answer('/tmp') == 1                          # everybody writes there
        assert answer(tmp_path / 'closed') == 1             # not root's, or below a directory that is not
        assert answer(tmp_path / 'link') == 1               # a path through a directory that is not root's
        assert answer(tmp_path / 'absent') == 1

    def test_the_directory_of_the_virtual_machine_is_where_only_root_decides(self):
        """Units that run as root work for it; the default of before lay in the directory of
        the account the code of a lab runs as."""
        assert params.kvm_dir == params.sre_pub_dir + '-kvm'
        assert not (params.kvm_dir + '/').startswith(params.sre_pub_dir + '/')
        section = self.KVM.split('# ---- the directory of the machine, its secret', 1)[1].split('# ---- what the units read', 1)[0]
        refusal = section.index('if ! only_root_changes "$(dirname "$dir")"; then')
        assert refusal < section.index('install -d -m 0700 -o "$user" -g "$user" "$dir"')
        assert 'old_dir="$(param sre_pub_dir)/kvm"' in section and 'mv $old_dir $dir' in section
        assert '[ -d "$dir" ] && [ ! -L "$dir" ] || fail' in section
        # the machine is prepared by a unit of root at each start: asked again there
        prepare = self.VM.split('\nprepare)\n', 1)[1].split('\n    ;;\n', 1)[0]
        assert prepare.index('only_root_changes "$(dirname "$KVM_DIR")"') < prepare.index('load_modules')
        assert 'refuse image "the directory of the virtual machine ($KVM_DIR) is not a directory in a place that is root\'s alone' in prepare

    def test_what_is_in_the_directory_of_the_machine_is_made_by_its_account(self):
        section = self.KVM.split('# ---- the directory of the machine, its secret', 1)[1].split('# ---- what the units read', 1)[0]
        code = '\n'.join(line for line in section.splitlines() if not line.lstrip().startswith('#'))
        code = re.sub(r' \\\n\s*', ' ', code)       # a command on two lines is one command
        assert 'as_account() { setpriv --reuid "$user" --regid "$user" --clear-groups "$@"; }' in code
        named = [line.strip() for line in code.splitlines() if '"$dir/' in line or '$staging' in line]
        assert named and all('as_account ' in line or line.startswith(('fail ', 'echo ', '|| fail ', 'staging=""', "trap '[ -z"))
                             for line in named), named
        assert '> "$dir/' not in code and 'chown "$user:$user" "$dir/' not in code
        # kvm-vm.sh: the disks by the account, root naming no file of the directory
        prepare = self.VM.split('\nprepare)\n', 1)[1].split('\n    ;;\n', 1)[0]
        assert 'if ! as_account "$0" disks; then' in prepare and 'from_image' not in prepare
        assert 'as_account ln -sfn "$net_dir" "$RUN/net"' in prepare
        assert 'chown "$KVM_USER:$KVM_USER" "$KVM_DIR' not in self.VM
        ended = self.VM.split('\nended)\n', 1)[1].split('\n    ;;\n', 1)[0]
        assert 'as_account tail -n 1 "$KVM_DIR/qemu.err"' in ended

    def vm(self, tmp_path, *arguments, **settings):
        values = dict(KVM_DIR=tmp_path / 'kvm', KVM_USER='nobody', KVM_STATE=tmp_path / 'run' / 'state', KVM_DISK_GB=1)
        values.update(settings)
        (tmp_path / 'host.env').write_text(''.join(f'{name}={value}\n' for name, value in values.items()))
        return subprocess.run(['bash', str(ROOT / 'scripts' / 'kvm-vm.sh'), *arguments], capture_output=True, text=True,
                              env=dict(os.environ, SRE_KVM_CONF=str(tmp_path / 'host.env')))

    @pytest.mark.skipif(sys.platform != 'linux', reason="GNU cp and truncate")
    def test_the_disks_are_made_by_the_account_of_the_machine(self, tmp_path):
        image = tmp_path / 'kvm' / 'image'
        image.mkdir(parents=True)
        (image / 'system.qcow2').write_bytes(b'system' * 100)
        (image / 'data-seed.img').write_bytes(b'data' * 100)
        (image / 'stamp').write_text('abc 2026-12-03 debian-13\n')
        (tmp_path / 'a-file-of-root').write_text('kept\n')
        (tmp_path / 'kvm' / 'system.qcow2.tmp').symlink_to(tmp_path / 'a-file-of-root')
        result = self.vm(tmp_path, 'disks')
        if os.geteuid() == 0:
            assert result.returncode == 1 and 'disks runs as the account of the machine' in result.stderr
            return
        assert result.returncode == 0, result.stderr
        assert result.stdout == 'the disks of this host are made from the image abc 2026-12-03 debian-13\n'
        assert (tmp_path / 'kvm' / 'system.qcow2').read_bytes() == b'system' * 100
        assert (tmp_path / 'kvm' / 'data.img').stat().st_size == 1 << 30
        for disk in ('system.qcow2', 'data.img'):
            assert (tmp_path / 'kvm' / disk).stat().st_mode & 0o777 == 0o600
        assert (tmp_path / 'kvm' / 'disks.stamp').read_text() == 'abc 2026-12-03 debian-13\n'
        assert (tmp_path / 'a-file-of-root').read_text() == 'kept\n'       # nothing written through the link
        again = self.vm(tmp_path, 'disks')
        assert (again.returncode, again.stdout) == (0, '')

    @pytest.mark.parametrize('made, removed', [('/tmp/sre-kvm.Ab12Cd34', True), ('/tmp/sre-kvm.x/../../etc', False),
                                               ('/tmp/sre-kvm.x/y', False), ('/etc', False), ('', False)])
    def test_only_the_directory_prepare_made_is_removed(self, tmp_path, made, removed):
        """`release` (root) removes the directory of /tmp `prepare` made for the network of the
        run: by the name root kept, never by what a link of the account's directory says."""
        function = re.search(r'^remove_net_dir\(\) \{.*?^\}\n', self.VM, re.M | re.S).group(0)
        kept = tmp_path / 'net-dir'
        kept.write_text(made + '\n')
        script = f'rm() {{ echo "rm $*"; }}\nNET_DIR_MADE={kept}\n{function}remove_net_dir\n'
        result = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
        assert result.stdout.splitlines() == ([f'rm -rf {made}'] if removed else []) + [f'rm -f {kept}']
        release = self.VM.split('\nrelease)\n', 1)[1].split('\n    ;;\n', 1)[0]
        assert 'remove_net_dir' in release and 'readlink' not in release
        assert 'NET_DIR_MADE="$(dirname "$KVM_STATE")/net-dir"' in self.VM
        assert 'printf \'%s\\n\' "$net_dir" > "$NET_DIR_MADE"' in self.VM

    def test_the_package_makes_the_directories_of_the_account_as_the_account(self, tmp_path):
        """`lab` and `home` of /var/lib/sre, and the link of the shipped labs: made by sre when
        they are missing; an upgrade gives nothing and opens nothing there by its name."""
        code = '\n'.join(line for line in self.POSTINST.splitlines() if not line.lstrip().startswith('#'))
        assert 'chown "$SRE_USER:$SRE_GROUP" "$d"' not in code and 'chmod "$m" "$d"' not in code
        assert 'chown "$SRE_USER:$SRE_GROUP" "$STATE_DIR"\n' in code
        function = re.search(r'^as_sre\(\) \{.*?^\}\n', self.POSTINST, re.M | re.S).group(0)
        assert 'setpriv --reuid "$SRE_USER" --regid "$SRE_GROUP" --clear-groups "$@"' in function
        made = re.search(r'^ *for spec in "\$STATE_DIR/lab:0750" "\$STATE_DIR/home:0755"; do\n.*?^ *done\n.*?^ *fi\n',
                         self.POSTINST, re.M | re.S).group(0)
        state, shipped = tmp_path / 'sre', tmp_path / 'shipped'
        state.mkdir()
        shipped.mkdir()
        script = (f'set -e\nsetpriv() {{ shift 5; "$@"; }}\nchown() {{ echo "chown $*"; }}\nchmod() {{ echo "chmod $*"; }}\n'
                  f'SRE_USER=sre; SRE_GROUP=sre; STATE_DIR={state}; SHIPPED_LABS={shipped}\n{function}{made}')

        def configure():
            result = subprocess.run(['sh', '-c', script], capture_output=True, text=True)
            assert (result.returncode, result.stdout, result.stderr) == (0, '', '')
        configure()
        assert (state / 'lab').stat().st_mode & 0o777 == 0o750 and (state / 'home').stat().st_mode & 0o777 == 0o755
        assert os.readlink(state / 'lab' / 'sre') == str(shipped)
        # an upgrade, the account having put links in their places meanwhile
        (state / 'lab' / 'sre').unlink()
        (state / 'lab').rmdir()
        (state / 'home').rmdir()
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir(mode=0o700)
        (state / 'lab').symlink_to(elsewhere)
        (state / 'home').symlink_to(tmp_path / 'nowhere')
        configure()
        assert elsewhere.stat().st_mode & 0o777 == 0o700 and not (tmp_path / 'nowhere').exists()
        assert (state / 'home').is_symlink()


class TestTheUidRangesOfTheAccount:
    """The Podman engine runs no project in the first uid range of the account (the ids the
    files of the images have in its store): the set-up gives one range more than the projects."""
    SETUP = (ROOT / 'scripts' / 'podman-setup.sh').read_text()

    def test_one_range_more_than_the_projects(self):
        assert 'count=$(( (ranges + 1) * RANGE_SIZE ))' in self.SETUP
        assert 'the first one is left to the images' in self.SETUP

    def test_an_account_given_fewer_ids_is_told_and_not_refused(self):
        """What passed the set-up before still passes it: one project fewer, said in a note."""
        assert 'needed=$((ranges * RANGE_SIZE))' in self.SETUP
        at = self.SETUP.index('if [ "$2" -lt $(( (ranges + 1) * RANGE_SIZE )) ] && [ "$ranges" -gt 1 ]; then')
        block = self.SETUP[at:self.SETUP.index('\n        fi\n', at)]
        assert 'note "' in block and 'fail' not in block
        assert '$((ranges - 1)) project(s) run at a time on this host, not $ranges' in block


class TestHostWithoutDocker:
    """A host may run the Podman engine and have no Docker at all: the units start there, the
    package sysreseval-podman brings what the engine needs without bringing Docker, and the
    setup script works from a checkout and from the package."""
    SETUP = (ROOT / 'scripts' / 'podman-setup.sh').read_text()
    RULES = (DEBIAN / 'rules').read_text()

    @pytest.mark.parametrize('unit', ['scripts/etc/sre-agent.service', 'debian/sysreseval-agent.sysreseval-agent.service',
                                      'debian/sysreseval.sysreseval-preload-images.service'])
    def test_units_want_docker_and_do_not_require_it(self, unit):
        """Requires= would keep the unit from starting where docker.service does not exist; the
        order after Docker stays for the hosts that have it."""
        text = (ROOT / unit).read_text()
        lines = [line for line in text.splitlines() if not line.startswith('#')]
        assert 'Wants=docker.service' in lines
        assert not any(line.startswith(('Requires=', 'BindsTo=')) and 'docker' in line for line in lines)
        assert 'docker.service' in re.search(r'^After=(.*)$', text, re.M).group(1).split()

    @pytest.mark.parametrize('unit', ['scripts/etc/sre-agent.service', 'debian/sysreseval-agent.sysreseval-agent.service'])
    def test_the_socket_of_docker_is_optional_for_the_agent(self, unit):
        """A path of ReadWritePaths= that does not exist stops the start of the unit, unless it
        has a leading dash."""
        paths = re.search(r'^ReadWritePaths=(.*)$', (ROOT / unit).read_text(), re.M).group(1).split()
        assert '-/var/run/docker.sock' in paths and '/var/run/docker.sock' not in paths

    @pytest.mark.parametrize('unit', ['scripts/etc/sre-agent.service', 'debian/sysreseval-agent.sysreseval-agent.service'])
    def test_the_state_directory_of_the_agent_is_made_for_root_alone(self, unit):
        """``StateDirectory=`` makes ``/var/lib/<name>`` before the agent starts: the directory
        of ``params.agent_state_dir``, closed to everybody else, and never one under
        ``/var/lib/sre``, which belongs to the account the code of a lab runs as."""
        lines = [line for line in (ROOT / unit).read_text().splitlines() if not line.startswith('#')]
        assert 'StateDirectory=sre-agent' in lines and 'StateDirectoryMode=0700' in lines
        text = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        assert re.search(r'^sre_pub_dir = "/var/lib/sre"', text, re.M)
        assert re.search(r'^agent_state_dir = sre_pub_dir \+ "-agent"', text, re.M)

    def test_docker_and_kathara_are_alternatives_to_podman(self):
        """A plain `apt install sysreseval` brings sysreseval-podman (the first alternative) and no
        Docker; a host that has the packages of Docker, or names them, gets no Podman, at an
        upgrade either.  podman, which sysreseval-podman depends on, is an alternative too: the
        groups are then satisfied without the package that depends on this one (no cycle for
        dpkg); a host that had it before gets sysreseval-podman as a recommended package."""
        stanza = _stanza('sysreseval')
        for line in ('sysreseval-podman | docker.io | docker-ce | podman,',
                     'sysreseval-podman | docker-cli | docker-ce-cli | podman,',
                     'sysreseval-podman | python3-docker | podman,', 'sysreseval-podman | python3-kathara | podman,'):
            assert f'\n         {line}\n' in stanza, line
        assert '\nRecommends: sysreseval-podman | docker.io | docker-ce,\n' in stanza
        assert 'sysreseval-podman' not in re.search(r'^Suggests: .*$', stanza, re.M).group(0)
        # the unfavourable order is the one the installation test uses
        scenario = (ROOT / 'scripts' / 'build-deb.sh').read_text().split('test_podman_main() {', 1)[1]
        assert scenario.index('sysreseval_*.deb') < scenario.index('sysreseval-podman_*.deb')

    def test_the_podman_package(self):
        stanza = _stanza('sysreseval-podman')
        assert stanza.startswith('Architecture: any\n')        # it ships a compiled program
        depends = [d.strip() for d in stanza.split('Depends:', 1)[1].split('\nDescription:', 1)[0].split(',')]
        assert {'podman', 'uidmap', 'vdeplug', 'passt', 'catatonit', 'dbus-user-session',
                'sysreseval (= ${binary:Version})', '${shlibs:Depends}'} <= set(depends)
        assert not any('docker' in d or 'kathara' in d for d in depends)

    def test_the_switch_is_built_from_the_vendored_archive(self):
        """A package build has no network: scripts/build-deb.sh fetches the archive on the host
        and puts it in the sources, debian/rules builds from it (still checked against the
        SHA-256 pinned in the build script of the switch)."""
        build_deb = (ROOT / 'scripts' / 'build-deb.sh').read_text()
        assert 'scripts/vde-switch-build.sh" --fetch "$sources/vde-2.tar.gz"' in build_deb
        assert 'arcname=f"{prefix}/vendor/vde-2.tar.gz"' in build_deb
        assert 'VDE_ARCHIVE = vendor/vde-2.tar.gz' in self.RULES
        assert 'VDE_ARCHIVE=$(CURDIR)/$(VDE_ARCHIVE)' in self.RULES and 'scripts/vde-switch-build.sh' in self.RULES
        assert re.search(r'^\s+cmake,$', CONTROL.split('\nPackage: ', 1)[0], re.M)
        script = (ROOT / 'scripts' / 'vde-switch-build.sh').read_text()
        assert 'checked "$VDE_ARCHIVE"' in script and re.search(r'VDE_SHA256:=[0-9a-f]{64}\}', script)

    def test_the_package_puts_the_files_where_the_code_expects_them(self):
        assert (DEBIAN / 'sysreseval-podman.install').read_text() == ('debian/build/sre-vde-switch usr/lib/sysreseval/bin/\n'
                                                                  'debian/build/sre-cable usr/lib/sysreseval/bin/\n'
                                                                  'debian/launchers/sre-podman usr/sbin/\n')
        assert 'scripts/podman-setup.sh $(PODMAN)/usr/sbin/sysreseval-podman-setup' in self.RULES
        assert 'scripts/etc/sre-podman.conf $(PODMAN)/usr/lib/sysctl.d/60-sysreseval-podman.conf' in self.RULES
        # the setup script reads the sysctl file of the package, the parameters name its command
        assert 'keys_conf=/usr/lib/sysctl.d/60-sysreseval-podman.conf' in self.SETUP
        # the kernel modules a rootless machine cannot load (BBR): the same file in both layouts
        assert ('scripts/etc/sre-podman-modules.conf $(PODMAN)/usr/lib/modules-load.d/sysreseval-podman.conf'
                in self.RULES)
        assert 'modules_conf=/usr/lib/modules-load.d/sysreseval-podman.conf' in self.SETUP
        assert 'modules_source="$ROOT/scripts/etc/sre-podman-modules.conf"' in self.SETUP
        modules = (ROOT / 'scripts' / 'etc' / 'sre-podman-modules.conf').read_text()
        assert [line for line in modules.splitlines() if not line.startswith('#')] == ['tcp_bbr']
        source = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        assert '`sysreseval-podman-setup`' in source and 'vde_switch_program = main_sre_dir + "/bin/sre-vde-switch"' in source
        assert 'cable_program = main_sre_dir + "/bin/sre-cable"' in source
        assert '[usr/sbin/sysreseval-podman-setup]' in (DEBIAN / 'sysreseval-podman.lintian-overrides').read_text()

    def test_the_cable_is_compiled_from_one_source(self):
        """On a checkout by `make sre-cable`, in the package by debian/rules; never in the sources."""
        source = 'src/sre-cable/sre-cable.c'
        assert (ROOT / source).is_file()
        recipe = (ROOT / 'Makefile').read_text().split('\nsre-cable:\n', 1)[1].split('\n\n', 1)[0]
        assert source in recipe and recipe.rstrip().endswith('${ROOT_DIR}/bin/sre-cable')
        assert f'-o $(BUILD)/sre-cable {source}' in self.RULES
        assert '\nbin/sre-cable\n' in (ROOT / '.gitignore').read_text()
        assert '|bin/sre-cable)' in (DEBIAN / 'source' / 'options').read_text()
        assert 'cable="$(param cable_program)"' in self.SETUP and '$(param cable_hint)' in self.SETUP

    def test_the_mark_of_a_prepared_host_is_what_the_setup_writes(self):
        """`container_engine = None`: params.py tells a host prepared for Podman by one file
        (podman_setup_mark), by its path in each layout."""
        source = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        packages, checkout = re.search(r'^podman_setup_mark = \("([^"]*)" if install_layout == "fhs"\n'
                                       r'\s+else "([^"]*)"\)$', source, re.M).groups()
        assert f' $(PODMAN){packages}\n' in self.RULES
        assert f'\n    modules_conf={checkout}\n' in self.SETUP
        # written whatever the host has, once Podman has answered there
        write = self.SETUP.index('"$modules_source" "$modules_conf"')
        assert self.SETUP.index(' podman info') < write

    # ---- a Docker host whose engine becomes Podman

    def _engine_change(self, tmp_path, *, chosen=False, engine='kathara', allowed="('kathara',)", projects=(),
                       after='podman') -> subprocess.CompletedProcess:
        """The two blocks of the setup script about the engine of the host, with stand-ins for what
        params.py answers and for the set-up between the two; `again` in place of the exec."""
        first = self.SETUP.split('\nengine_changes=\n', 1)[1].split('\n# ---- what must be installed', 1)[0]
        second = self.SETUP.split('\nif [ -n "$engine_changes" ]; then\n', 1)[1].split('\nfi\n', 1)[0]
        assert 'exec "$BASH" "$0" ${verbose:+--verbose}' in second
        (tmp_path / 'projects').mkdir()
        for name in projects:
            (tmp_path / 'projects' / name).mkdir()
        answers = {'host_engine_is_chosen': str(chosen), 'host_container_engine': engine, 'host_allowed_engines': allowed}
        cases = ''.join(f'        {name}) echo {shlex.quote(value)};;\n' for name, value in answers.items())
        script = (f'set -e\nverbose=\nparams_file=/the/params.py\nmodules_conf=/the/mark\n'
                  f'say() {{ :; }}\nfail() {{ echo "ERROR: $*" >&2; exit 1; }}\n'
                  f'param() {{ echo {shlex.quote(str(tmp_path / "projects"))}; }}\n'
                  f'param_call() {{\n    if [ -n "$prepared" ] && [ "$1" = host_container_engine ]; then echo {after}; return; fi\n'
                  f'    case "$1" in\n{cases}    esac\n}}\nprepared=\nengine_changes=\n{first}\n'
                  'prepared=1\necho set-up\nif [ -n "$engine_changes" ]; then\n'
                  + second.replace('exec "$BASH" "$0" ${verbose:+--verbose}', 'echo again') + '\nfi\n')
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True)

    def test_a_docker_host_is_set_up_twice_when_its_engine_changes(self, tmp_path):
        """The group of the commands and the membership in the docker group follow from the
        engine, which the first pass found to be Kathara."""
        result = self._engine_change(tmp_path)
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines()[0] == 'set-up' and result.stdout.splitlines()[-1] == 'again'
        assert 'The engine of this host is now Podman' in result.stdout and '/the/params.py' in result.stdout

    @pytest.mark.parametrize('host', [dict(chosen=True), dict(engine='podman', allowed="('podman',)"),
                                      dict(chosen=True, engine='podman', allowed="('podman', 'kathara')")])
    def test_a_host_whose_engine_stays_is_set_up_once(self, tmp_path, host):
        result = self._engine_change(tmp_path, projects=['20270102090000@@@sre@dhcp.py@@@alice'], **host)
        assert (result.returncode, result.stdout) == (0, 'set-up\n'), result.stderr

    def test_the_projects_of_docker_are_stopped_before_its_engine_changes(self, tmp_path):
        """Refused before anything is changed: these projects would no longer belong to an engine
        of the host, whose commands no longer keep root nor reach Docker."""
        result = self._engine_change(tmp_path, projects=['20270102090000@@@sre@dhcp.py@@@alice'])
        assert result.returncode == 1 and result.stdout == ''
        assert result.stderr.startswith('ERROR: 1 project(s) run on this host with Kathara')
        assert 'sre wipe' in result.stderr and 'container_engine = "kathara" in /the/params.py' in result.stderr

    def test_a_host_that_keeps_kathara_allowed_keeps_its_projects(self, tmp_path):
        result = self._engine_change(tmp_path, allowed="('kathara', 'podman')", projects=['p'])
        assert result.returncode == 0 and result.stdout.endswith('again\n'), result.stderr

    def test_the_set_up_never_starts_again_for_ever(self, tmp_path):
        result = self._engine_change(tmp_path, after='kathara')
        assert result.returncode == 1 and 'again' not in result.stdout
        assert 'the engine of this host is still not Podman' in result.stderr

    def test_the_setup_script_knows_both_layouts(self):
        assert '[ -f "$ROOT/src/SRE/params.py" ]' in self.SETUP and '/usr/lib/sysreseval' in self.SETUP
        result = subprocess.run([str(ROOT / 'scripts' / 'podman-setup.sh'), '--help'], capture_output=True, text=True)
        assert result.returncode == 0 and 'sysreseval-podman-setup' in result.stdout and 'make podman-setup' in result.stdout
        assert result.stdout.rstrip().endswith('usage: podman-setup.sh [--verbose]') and 'set -e' not in result.stdout
        assert '--verbose' in result.stdout.rsplit('usage:', 1)[0]      # the header says what it does

    def test_the_setup_script_refuses_an_argument_it_does_not_know(self):
        """Before anything is read or changed (a mistyped --verbose must not run the setup)."""
        result = subprocess.run([str(ROOT / 'scripts' / 'podman-setup.sh'), '--verbos'], capture_output=True, text=True)
        assert result.returncode == 2 and result.stdout == ''
        assert result.stderr.splitlines() == ['podman-setup.sh: unknown argument: --verbos', 'usage: podman-setup.sh [--verbose]']

    def _verbose_helpers(self):
        """The part of the setup script that --verbose uses (say, run, quoted…)."""
        return re.search(r'^# ---- what --verbose says -+\n.*?(?=^# ---- )', self.SETUP, re.M | re.S).group(0)

    def test_verbose_shows_commands_as_they_can_be_typed_again(self, tmp_path):
        words = ['usermod', '--add-subuids', '20000000-22162687', 'two words', "it's", '', 'a&b', '$HOME',
                 'line\nbreak', '\\back', "{{.Version.Version}} ({{.Store.GraphDriverName}})", 'Delegate=cpu cpuset']
        script = tmp_path / 'quoted.sh'
        script.write_text(f'verbose=1\n{self._verbose_helpers()}line="$(quoted "$@")"\n'
                          'printf "%s\\n" "$line" >&2\neval "back=($line)"\nprintf "%s\\0" "${back[@]}"\n')
        result = subprocess.run(['bash', str(script)] + words, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert result.stdout.split('\0')[:-1] == words
        assert result.stderr.startswith("usermod --add-subuids 20000000-22162687 'two words' 'it'\\''s' '' 'a&b' '$HOME'")

    def test_verbose_says_every_command_that_changes_the_host(self):
        """Each one goes through run(), which says it before it runs it (the commands run as the
        account go through with_group(), which says them too)."""
        changing = r'usermod|loginctl|install|chown|chmod|rm|apparmor_parser|sysctl -q|modprobe|' \
                   r'systemctl (?:daemon-reload|restart|enable|disable|start|stop)'
        position = re.compile(rf'(?:^\s*|[;&|]\s*|\b(?:then|if|elif|do|else)\s+|!\s+)(run\s+)?({changing})(?=\s)', re.M)
        code = '\n'.join(line for line in self.SETUP.splitlines() if not line.lstrip().startswith('#'))
        found = [(m.group(2), bool(m.group(1))) for m in position.finditer(code)]
        assert len(found) >= 20
        assert [command for command, said in found if not said] == []

    def test_the_setup_script_changes_nothing_where_systemd_does_not_run(self):
        """The postinst of the package runs it in image builds and containers too: it must say
        so in one line before it gives the account its subordinate ids or writes a file."""
        check = self.SETUP.index('[ -d /run/systemd/system ] || fail "systemd is not running here')
        for change in ('usermod --add-subuids', 'write_if_changed "/etc/systemd', 'loginctl enable-linger "$user"', 'install -d -m 700'):
            assert check < self.SETUP.index(change), change

    def test_what_the_setup_script_writes_is_removed_with_the_package(self):
        """The unit of the host address and the drop-ins are written into /etc by the setup
        script, not shipped: the postrm removes them by the names the script uses."""
        postrm = (DEBIAN / 'sysreseval-podman.postrm').read_text()
        unit = re.search(r'^ADDRESS_UNIT=(\S+)$', self.SETUP, re.M).group(1)
        assert unit == 'sre-host-address.service' and f'/etc/systemd/system/{unit}' in postrm
        assert self.SETUP.count('.d/10-sre-podman.conf') >= 2 and '/etc/systemd/system/*.d/10-sre-podman.conf' in postrm
        postinst = (DEBIAN / 'sysreseval-podman.postinst').read_text()
        assert 'sysreseval-podman-setup' in postinst and '/run/systemd/system' in postinst

    def test_the_setup_waits_for_the_account_of_sysreseval(self):
        """The setup needs the sre user, which the postinst of sysreseval creates.  On a first
        install dpkg configured sysreseval-podman BEFORE sysreseval (seen on a Debian 13 host:
        "no account sre on this host", and the host was left unprepared): sysreseval names the
        package among its alternatives to Docker, so the order of the two is open.  sysreseval
        therefore activates a trigger once it is configured, and the setup runs at the configure
        step only when the user is already there, else when the trigger is processed."""
        assert (DEBIAN / 'sysreseval-podman.triggers').read_text() == 'interest-noawait sysreseval-configured\n'
        activated = (DEBIAN / 'sysreseval.postinst').read_text()
        assert 'dpkg-trigger --no-await sysreseval-configured' in activated
        # after everything the postinst of sysreseval does (the user, the directories, the modes)
        assert activated.index('adduser --system') < activated.index('chmod -R u=rX,g=rX,o=') \
            < activated.index('dpkg-trigger --no-await sysreseval-configured')
        postinst = (DEBIAN / 'sysreseval-podman.postinst').read_text()
        configure = postinst.split('    configure)', 1)[1].split(';;', 1)[0]
        triggered = postinst.split('    triggered)', 1)[1].split(';;', 1)[0]
        assert 'if getent passwd sre >/dev/null; then\n            setup\n' in configure
        assert triggered.strip() == 'setup'

    TCPDUMP_PROFILE = 'profile tcpdump /usr/bin/tcpdump {\n  include <abstractions/base>\n' \
                      '  include if exists <local/usr.bin.tcpdump>\n}\n'
    TCPDUMP_RULES = ['signal (receive) peer=crun,', 'signal (receive) peer=runc,']

    def _tcpdump_signals(self, tmp_path, enabled='Y', verbose=False):
        """The function of the setup script run on a directory of profiles of the test, with a
        stand-in for apparmor_parser that writes its arguments to `loaded`."""
        function = re.search(r'^tcpdump_signals\(\) \{\n.*?^\}\n', self.SETUP, re.M | re.S).group(0)
        helpers = f'verbose={"1" if verbose else ""}\n{self._verbose_helpers()}'
        labels = re.search(r'^MACHINE_LABELS=.*$', self.SETUP, re.M).group(0)
        programs = tmp_path / 'bin'
        programs.mkdir(exist_ok=True)
        parser = programs / 'apparmor_parser'
        parser.write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/loaded\n')
        parser.chmod(0o755)
        (tmp_path / 'enabled').write_text(enabled + '\n')
        script = tmp_path / 'sysreseval-podman-setup'       # the name the package gives the script
        script.write_text(f'set -e\nnote() {{ echo "NOTE: $*"; }}\n{helpers}APPARMOR_DIR={tmp_path}/apparmor.d\n'
                          f'APPARMOR_ENABLED={tmp_path}/enabled\n{labels}\n{function}tcpdump_signals\n')
        result = subprocess.run(['bash', str(script)], capture_output=True, text=True,
                                env=dict(os.environ, PATH=f'{programs}{os.pathsep}{os.environ["PATH"]}'))
        assert result.returncode == 0, result.stderr
        return result.stdout

    def test_a_tcpdump_of_a_machine_can_be_ended_on_a_host_with_apparmor(self, tmp_path):
        """Seen on a Debian 13 host with AppArmor: `timeout 3 tcpdump` in a machine never ended.
        A tcpdump of a machine runs under the tcpdump profile of the host, which takes signals
        from unconfined processes only, and those of a machine carry the label of the container
        runtime.  The setup script adds one line per label to the site file of the profile, once,
        and has the profile loaded again."""
        profiles = tmp_path / 'apparmor.d'
        profiles.mkdir()
        site = profiles / 'local' / 'usr.bin.tcpdump'
        # no such profile on the host (the package tcpdump is not installed): nothing is written
        assert self._tcpdump_signals(tmp_path) == '' and not site.exists()
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        assert self._tcpdump_signals(tmp_path) == f'written: {site}\n'
        lines = site.read_text().splitlines()
        assert lines[0].startswith('# written by sysreseval-podman-setup of SRE: ') and lines[1:] == self.TCPDUMP_RULES
        assert (tmp_path / 'loaded').read_text() == f'-r {profiles}/usr.bin.tcpdump\n'
        # again: nothing written, nothing loaded
        assert self._tcpdump_signals(tmp_path) == ''
        assert site.read_text().splitlines() == lines and (tmp_path / 'loaded').read_text().count('\n') == 1

    def test_the_site_file_of_the_tcpdump_profile_keeps_what_the_administrator_wrote(self, tmp_path):
        """Lines are only added; one the file already names, even commented out, is left as it
        is (how an administrator declines it); and the postrm of the package removes the lines
        of the setup script and nothing else."""
        profiles = tmp_path / 'apparmor.d'
        (profiles / 'local').mkdir(parents=True)
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        site = profiles / 'local' / 'usr.bin.tcpdump'
        own = '# site rules\n/srv/captures/** rw,\n# signal (receive) peer=crun,\n'
        site.write_text(own)
        assert self._tcpdump_signals(tmp_path) == f'written: {site}\n'
        text = site.read_text()
        assert text.startswith(own) and text.count('peer=crun,') == 1
        added = text[len(own):].splitlines()
        assert len(added) == 2 and added[0].startswith('# written by ') and added[1] == self.TCPDUMP_RULES[1]
        # the postrm: its sed expressions, applied here to the lines of the file
        postrm = (DEBIAN / 'sysreseval-podman.postrm').read_text()
        assert 'site=/etc/apparmor.d/local/usr.bin.tcpdump' in postrm
        expressions = re.findall(r"-e '/\^([^']*?)(\$?)/d'", postrm)
        assert [e[0] for e in expressions] == ['# written by sysreseval-podman-setup of SRE: '] + self.TCPDUMP_RULES

        def removed(line):
            return any(line == start if whole else line.startswith(start) for start, whole in expressions)
        assert [line for line in text.splitlines() if not removed(line)] == own.splitlines()

    @pytest.mark.parametrize('enabled, disabled', [('N', False), ('Y', True)])
    def test_the_tcpdump_profile_is_not_loaded_where_it_is_not_in_use(self, tmp_path, enabled, disabled):
        """AppArmor off on the host (apparmor=0), or the profile disabled: the lines are written,
        for the day the profile is used, and nothing is loaded."""
        profiles = tmp_path / 'apparmor.d'
        (profiles / 'disable').mkdir(parents=True)
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        if disabled:
            (profiles / 'disable' / 'usr.bin.tcpdump').symlink_to(profiles / 'usr.bin.tcpdump')
        assert self._tcpdump_signals(tmp_path, enabled=enabled).startswith('written: ')
        assert (profiles / 'local' / 'usr.bin.tcpdump').read_text().splitlines()[1:] == self.TCPDUMP_RULES
        assert not (tmp_path / 'loaded').exists()

    def test_the_tcpdump_step_runs_and_a_profile_without_site_file_is_left_alone(self, tmp_path):
        assert re.search(r'^tcpdump_signals$', self.SETUP, re.M)        # defined and called
        profiles = tmp_path / 'apparmor.d'
        profiles.mkdir()
        (profiles / 'usr.bin.tcpdump').write_text('profile tcpdump /usr/bin/tcpdump {\n}\n')
        assert self._tcpdump_signals(tmp_path) == '' and not (profiles / 'local').exists()

    def test_the_tcpdump_step_with_verbose(self, tmp_path):
        """--verbose says what it finds, the lines it appends and the commands it runs; what it
        does is what it does without the option."""
        profiles = tmp_path / 'apparmor.d'
        profiles.mkdir()
        assert self._tcpdump_signals(tmp_path, verbose=True) == f'   no {profiles}/usr.bin.tcpdump (the package tcpdump): nothing to do\n'
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        site = profiles / 'local' / 'usr.bin.tcpdump'
        lines = self._tcpdump_signals(tmp_path, verbose=True).splitlines()
        assert lines[1:] == [f'   + install -d -m 0755 {profiles}/local', f'   append to {site}:',
                             '   | ' + site.read_text().splitlines()[0],
                             '   | signal (receive) peer=crun,', '   | signal (receive) peer=runc,',
                             f'written: {site}', '   AppArmor is on and the profile in use: loaded again',
                             f'   + apparmor_parser -r {profiles}/usr.bin.tcpdump']
        assert site.read_text().splitlines()[1:] == self.TCPDUMP_RULES
        assert (tmp_path / 'loaded').read_text() == f'-r {profiles}/usr.bin.tcpdump\n'
        again = self._tcpdump_signals(tmp_path, verbose=True).splitlines()
        assert again[1:] == [f'   {site} names "{rule}" already (perhaps commented out): kept' for rule in self.TCPDUMP_RULES]

    def test_the_host_address_unit(self):
        """The unit itself does nothing when another interface has the address by the time it
        starts; in auto it is written even when an interface has the address now (the bridge of
        a Docker that no longer starts at boot keeps it until the boot)."""
        start = re.search(r'"ExecStart=(.*)" \\$', self.SETUP, re.M).group(1)
        assert 'then exit 0; fi' in start and 'type dummy' in start and 'ip addr replace $host_ip/32' in start
        assert "'After=docker.service'" in self.SETUP
        assert 'elif [ -e "$address_unit" ] || [ "$PODMAN_HOST_ADDRESS" = auto ] || ! on_another_interface; then' in self.SETUP

    BRIDGE = '3: docker0    inet {}/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever'
    OWN = '9: sre-host    inet {}/32 scope global sre-host\\       valid_lft forever preferred_lft forever'

    def _choose_address(self, tmp_path, docker=None, addresses=(), mode=None):
        """`choose_address` of the setup script, run under bash with stand-ins for `dockerd`,
        `systemctl` and `ip`.  *docker*: None (not installed), 'enabled' or 'disabled' (what
        `systemctl is-enabled docker.service` says); *addresses*: the lines of
        `ip -4 -o addr show`.  Returns (exit status, address, why)."""
        functions = re.search(r'^docker_installed\(\) .*?^choose_address\(\) \{\n.*?^\}\n', self.SETUP, re.M | re.S).group(0)
        programs = tmp_path / 'bin'
        programs.mkdir(parents=True)
        for tool in ('awk', 'sort', 'tr', 'cat'):        # nothing else of the host: no dockerd of its own
            (programs / tool).symlink_to(shutil.which(tool))
        state = tmp_path / 'state'
        state.mkdir()
        (state / 'addresses').write_text(''.join(line + '\n' for line in addresses))
        if docker is not None:
            (programs / 'dockerd').write_text('#!/bin/sh\nexit 0\n')
            (programs / 'dockerd').chmod(0o755)
            (state / 'enabled').write_text(docker + '\n')
        (programs / 'systemctl').write_text(
            '#!/bin/sh\n'
            f'case "$1" in\n'
            f'    cat) [ -f {state}/enabled ];;\n'
            f'    is-enabled) if [ -f {state}/enabled ]; then cat {state}/enabled; [ "$(cat {state}/enabled)" = enabled ];\n'
            f'                else echo "Failed to get unit file state for $2: No such file or directory" >&2; exit 1; fi;;\n'
            '    *) exit 3;;\nesac\n')
        (programs / 'ip').write_text(f'#!/bin/sh\ncat {state}/addresses\n')
        for program in ('systemctl', 'ip'):
            (programs / program).chmod(0o755)
        script = tmp_path / 'choose.sh'
        script.write_text('verbose=\nfail() { echo "ERROR: $*" >&2; exit 1; }\n'
                          f'{re.search(r"^ADDRESS_INTERFACE=.*$", self.SETUP, re.M).group(0)}\nhost_ip=172.17.0.1\n'
                          f'{functions}choose_address\nprintf "%s\\n%s\\n" "$address" "$why"\n')
        environment = {'PATH': str(programs), 'LANG': 'C'}
        if mode is not None:
            environment['PODMAN_HOST_ADDRESS'] = mode
        result = subprocess.run([shutil.which('bash'), str(script)], capture_output=True, text=True, env=environment)
        address, _, why = result.stdout.partition('\n')
        return result.returncode, address, why.strip() or result.stderr.strip()

    def test_the_unit_is_wanted_where_nothing_else_gives_the_address_at_boot(self, tmp_path):
        """Seen on a pool host (sre1, 2026-12-04): Docker installed with a bridge of another
        address (bip of daemon.json), then disabled; the script wrote no unit because Docker was
        installed, no interface had 172.17.0.1 and every lab with an outside interface was
        refused.  auto now writes the unit unless Docker starts at boot AND an interface has the
        address."""
        bridge, own = self.BRIDGE.format('172.17.0.1'), self.OWN.format('172.17.0.1')
        cases = [
            # (docker, addresses, wanted, start of why)
            (None, [], 'yes', 'no Docker on this host'),
            (None, [own], 'yes', 'no Docker on this host'),
            ('enabled', [bridge], 'no', 'Docker starts at boot and docker0 has 172.17.0.1: the address is the one of its bridge'),
            ('enabled', [bridge, own], 'no', 'Docker starts at boot and docker0 has'),
            ('enabled', [self.BRIDGE.format('10.24.42.1')], 'yes', 'Docker starts at boot but no interface but sre-host has 172.17.0.1'),
            ('enabled', [own], 'yes', 'Docker starts at boot but no interface but sre-host has 172.17.0.1'),
            ('enabled', [], 'yes', 'Docker starts at boot but no interface but sre-host'),
            ('disabled', [bridge], 'yes', 'Docker is installed but does not start at boot'),
            ('disabled', [self.BRIDGE.format('10.24.42.1')], 'yes', 'Docker is installed but does not start at boot'),
        ]
        for number, (docker, addresses, wanted, why) in enumerate(cases):
            status, address, said = self._choose_address(tmp_path / str(number), docker, addresses)
            assert (status, address) == (0, wanted), (docker, addresses, said)
            assert said.startswith(why), (docker, addresses, said)
        # an address that only begins like the one of the host is not it
        status, address, _ = self._choose_address(tmp_path / 'prefix', 'enabled', [self.BRIDGE.format('172.17.0.10')])
        assert (status, address) == (0, 'yes')

    def test_the_administrator_decides_the_host_address_unit(self, tmp_path):
        bridge = self.BRIDGE.format('172.17.0.1')
        assert self._choose_address(tmp_path / 'no', None, [], mode='no') == (0, 'no', 'PODMAN_HOST_ADDRESS=no')
        assert self._choose_address(tmp_path / 'yes', 'enabled', [bridge], mode='yes') == (0, 'yes', 'PODMAN_HOST_ADDRESS=yes')
        assert self._choose_address(tmp_path / 'auto', 'enabled', [bridge], mode='auto')[1] == 'no'
        assert self._choose_address(tmp_path / 'bad', None, [], mode='maybe') == (1, '', 'ERROR: PODMAN_HOST_ADDRESS=maybe: auto, yes or no')

    def test_the_install_test_has_a_scenario_without_docker(self):
        build_deb = (ROOT / 'scripts' / 'build-deb.sh').read_text()
        assert '--stage test-podman' in build_deb and 'test-podman) test_podman_main;;' in build_deb
        scenario = build_deb.split('test_podman_main() {', 1)[1].split('\n}\n', 1)[0]
        assert 'python3-kathara_' not in scenario and 'sysreseval-podman_*.deb' in scenario
        for package in ('docker.io', 'docker-ce', 'python3-docker', 'python3-kathara'):
            assert f' {package} ' in scenario.split('for docker_package in', 1)[1].split(';', 1)[0] + ' '

    def test_the_install_test_has_the_scenarios_of_the_default_engine(self):
        """A Docker host that set nothing keeps Kathara, a plain install gets Podman, and no
        scenario writes the engine it then checks."""
        build_deb = (ROOT / 'scripts' / 'build-deb.sh').read_text()
        assert '--stage test-default' in build_deb and 'test-default) test_default_main;;' in build_deb
        docker, podman, plain = (build_deb.split(f'\n{name}() {{', 1)[1].split('\n}\n', 1)[0]
                                 for name in ('test_main', 'test_podman_main', 'test_default_main'))
        assert 'apt_install docker.io docker-cli python3-docker "${debs[@]}"' in docker
        assert "host_allowed_engines() == ('kathara',)" in docker
        assert '\n    apt_install sysreseval\n' in plain and "host_allowed_engines() == ('podman',)" in plain
        for scenario in (docker, podman, plain):
            assert 'p.container_engine is None' in scenario
            assert "echo 'container_engine = \"podman\"'" not in scenario


class TestTheInstallerAsksForTheEngines:
    """scripts/install.sh, the installer of a checkout, asks which container engines to install:
    one or several, `podman` by default, `kathara` for a host whose labs run on Docker.
    Each engine brings its packages, its checks and its last steps.  The lines that read the
    answer and write params.py are run here by themselves, under the bash of the system; the
    whole script is run on a real host."""
    INSTALL = (ROOT / 'scripts' / 'install.sh').read_text()
    START, END = '# >>> the engines of this host\n', '# <<< the engines of this host\n'
    PARAMS = ROOT / 'src' / 'SRE' / 'params.py'
    A_HOST = 'a-host-no-entry-names'

    def run(self, calls: str, answers: str = '') -> subprocess.CompletedProcess:
        """The lines of the installer about the engines, then *calls*, with the settings of the
        script and *answers* as what is typed."""
        assert self.INSTALL.count(self.START) == 1 and self.INSTALL.count(self.END) == 1
        block = self.INSTALL.split(self.START, 1)[1].split(self.END, 1)[0]
        return subprocess.run(['bash', '-c', f'set -euo pipefail\n{block}\n{calls}\n'], input=answers,
                              capture_output=True, text=True)

    def lines(self, calls: str, answers: str = '') -> list:
        result = self.run(calls, answers)
        assert result.returncode == 0, result.stderr
        return result.stdout.splitlines()

    def written(self, tmp_path, engine='"kathara"', allowed='None') -> Path:
        """A copy of the params.py of the tree whose two engine lines have these values (the
        tree may be one whose site chose its engines: whatever the two lines say, and with the
        comments they have there, or none)."""
        text, one = re.subn(r'^container_engine = (?:None|"[^"]*")', f'container_engine = {engine}',
                            self.PARAMS.read_text(), flags=re.M)
        text, two = re.subn(r'^container_engines_allowed = (?:None|[\[(][^\])]*[\])])',
                            f'container_engines_allowed = {allowed}', text, flags=re.M)
        assert (one, two) == (1, 1)
        path = tmp_path / 'params.py'
        path.write_text(text)
        return path

    @staticmethod
    def line_of(path, name: str) -> tuple:
        """`(value, rest)` of the line of the file *path* that sets the parameter *name*: the
        line up to its comment, without the spaces before it, and what follows: those spaces
        and the comment (`''` for a line without comment)."""
        line, = [line for line in Path(path).read_text().splitlines() if line.startswith(f'{name} = ')]
        value = line.partition('#')[0].rstrip()
        return value, line[len(value):]

    def said(self, path) -> list:
        """What that copy, imported, says of a host no per-host entry names: its default engine,
        its engines, and whether none of them needs root."""
        code = ('import importlib.util, json, sys\n'
                'spec = importlib.util.spec_from_file_location("params_copy", sys.argv[1])\n'
                'copy = importlib.util.module_from_spec(spec)\n'
                'spec.loader.exec_module(copy)\n'
                'host = sys.argv[2]\n'
                'print(json.dumps([copy.host_container_engine(host), list(copy.host_allowed_engines(host)),\n'
                '                  copy.host_needs_no_root(host)]))\n')
        result = subprocess.run([sys.executable, '-c', code, str(path), self.A_HOST], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    # ---- the question ---------------------------------------------------------------------

    def test_the_engines_are_those_of_params(self):
        names = re.search(r'^ENGINES="([^"]*)"$', self.INSTALL, re.M).group(1).split()
        assert len(names) == len(set(names)) and set(names) == set(params.container_engines)
        assert names[0] == params.container_engine_podman       # the default one first

    def test_the_question_names_the_default_and_the_alternative(self):
        text = self.INSTALL.split('hr "Container engines"\n', 1)[1].split('\nEOF\n', 1)[0]
        for name in params.container_engines:
            assert f'\n  {name} ' in text, name
        assert 'The default is podman alone' in text and self.no_engine_needs_root('podman')
        alternative = re.search(r'Answer "([^"]*)" for a host', text).group(1)
        # what the text gives as the alternative is an answer the question takes as written
        assert self.lines('prompt_engines podman', alternative + '\n') == ['kathara']
        assert text.index('\n  podman ') < text.index('\n  kathara ') < text.index('\n  kathara-kvm ')

    def no_engine_needs_root(self, engines: str) -> bool:
        """Whether a host given these engines is one none of whose engines needs root."""
        return not set(engines.split()) & set(params.container_engines_that_need_root)

    @pytest.mark.parametrize('answer, engines', [
        ('', 'kathara'),                                        # Enter: what is offered
        ('   ', 'kathara'),
        ('podman', 'podman'),
        ('podman kathara-kvm', 'podman kathara-kvm'),
        ('podman+kathara-kvm', 'podman kathara-kvm'),           # as the pair is usually written
        ('kathara-kvm, podman', 'kathara-kvm podman'),          # the order given is kept
        ('Podman\tKATHARA  podman', 'podman kathara'),          # any case, each engine once
        ('kathara podman kathara-kvm', 'kathara podman kathara-kvm'),
    ])
    def test_the_answer(self, answer, engines):
        assert self.lines('prompt_engines kathara', answer + '\n') == [engines]

    def test_enter_takes_what_is_offered(self):
        assert self.lines('prompt_engines "podman kathara-kvm"', '\n') == ['podman kathara-kvm']

    @pytest.mark.parametrize('wrong', ['docker', 'podman docker', 'kathara-kv', 'kvm', 'podman;kathara', '*',
                                       'podman $(id)', '-'])
    def test_a_name_that_is_no_engine_is_asked_again(self, wrong):
        result = self.run('prompt_engines kathara', f'{wrong}\npodman\n')
        assert result.returncode == 0 and result.stdout == 'podman\n'
        assert 'try again' in result.stderr and 'podman kathara kathara-kvm' in result.stderr

    def test_the_question_ends_with_its_input(self):
        """Nothing left to read: the script ends there, it does not ask for ever."""
        result = self.run('prompt_engines kathara\necho not reached', 'docker\n')
        assert result.returncode != 0 and result.stdout == ''

    @pytest.mark.parametrize('before, engines, offered', [
        ('kathara', 'podman kathara-kvm', 'podman'),            # a first run: the first one named
        ('kathara', 'podman kathara', 'kathara'),               # the default engine of before, kept
        ('podman kathara-kvm', 'kathara-kvm podman', 'podman'),
        ('podman', 'kathara-kvm kathara', 'kathara-kvm'),
    ])
    def test_the_default_engine_offered(self, before, engines, offered):
        assert self.lines(f'default_offered "{before}" "{engines}"') == [offered]
        question = self.INSTALL.split('default_engine=${engines%% *}\n', 1)[1].split('\nfi\n', 1)[0]
        assert question.startswith('if [[ $engines == *" "* ]]; then\n'), "asked only of a host with several engines"
        assert 'prompt_choice "default engine of this host' in question
        assert '"$(default_offered "$current_engines" "$engines")" $engines)' in question

    def test_has_engine(self):
        """(`kathara` is the beginning of `kathara-kvm`: a whole name is looked for)"""
        calls = ('engines="podman kathara-kvm"\n'
                 'for name in kathara podman kathara-kvm kvm; do if has_engine $name; then echo $name; fi; done')
        assert self.lines(calls) == ['podman', 'kathara-kvm']

    @pytest.mark.parametrize('names', [('podman',), ('podman', 'kathara-kvm'), ('kathara-kvm', 'kathara', 'podman')])
    def test_the_tuple_is_python(self, names):
        assert ast.literal_eval(self.lines('engines_tuple ' + ' '.join(names))[0]) == names

    # ---- params.py ------------------------------------------------------------------------

    @pytest.mark.parametrize('engine, allowed, offered', [
        ('"kathara"', 'None', 'kathara'),
        ('"podman"', 'None', 'podman'),
        ('"kathara-kvm"', 'None', 'kathara-kvm'),
        ('"podman"', '("podman", "kathara-kvm")', 'podman kathara-kvm'),
        ('"podman"', '("kathara-kvm", "podman")', 'podman kathara-kvm'),     # the default engine first
        ('"kathara"', '["kathara", "podman"]', 'kathara podman'),
        ('"podman"', "('podman', 'kathara')", 'podman kathara'),
        ('None', 'None', 'podman'),                                          # a first run
        ('None', '("kathara", "podman")', 'podman kathara'),
        ('"docker"', 'None', 'podman'),                                      # not an engine: as on a first run
        ('"kathara"', '("kathara", "lxc")', 'podman'),
    ])
    def test_what_is_offered_is_what_params_say(self, tmp_path, engine, allowed, offered):
        path = self.written(tmp_path, engine=engine, allowed=allowed)
        assert self.lines(f'engines_of_params {shlex.quote(str(path))}') == [offered]

    def test_what_is_offered_for_the_tree_itself(self, tmp_path):
        """What the tree gives its hosts, Podman when it leaves the engine to them."""
        offered = self.lines(f'engines_of_params {shlex.quote(str(self.PARAMS))}')
        text = re.sub(r'^container_engine = None', 'container_engine = "podman"', self.PARAMS.read_text(), flags=re.M)
        path = tmp_path / 'params.py'
        path.write_text(text)
        assert offered == [' '.join(self.said(path)[1])]

    def offered(self, path, *, account: bool, now: str | None) -> list:
        """`engines_offered` on *path*, on a host with or without the account sre, whose params.py
        gives it the engines *now* (None: params.py cannot be read there)."""
        stand_ins = (f'id() {{ [ "$*" = "-u sre" ] && {"true" if account else "false"}; }}\n'
                     + (f'engines_said() {{ echo "{now}"; }}\n' if now else 'engines_said() { return 1; }\n'))
        return self.lines(f'{stand_ins}engines_offered {shlex.quote(str(path))}')

    def test_an_enter_never_moves_a_docker_host_to_podman(self, tmp_path):
        """The installer run again on an updated tree (`container_engine = None`): it offers what
        the host runs, which its params.py says."""
        path = self.written(tmp_path, engine='None')
        assert self.offered(path, account=True, now='kathara') == ['kathara']
        assert self.offered(path, account=True, now='podman') == ['podman']
        # a first run: Podman, Docker being there or not
        assert self.offered(path, account=False, now='kathara') == ['podman']
        assert self.offered(path, account=True, now=None) == ['podman']
        # an engine the tree names is the one offered, as before
        path = self.written(tmp_path, engine='"podman"', allowed='("podman", "kathara")')
        assert self.offered(path, account=True, now='kathara') == ['podman kathara']
        assert 'current_engines=$(engines_offered "$PARAMS")' in self.INSTALL

    @pytest.mark.parametrize('default, engines, allowed, no_root', [
        ('kathara', 'kathara', 'None', False),
        ('podman', 'podman', 'None', True),
        ('kathara-kvm', 'kathara-kvm', 'None', True),
        ('podman', 'podman kathara-kvm', '("podman", "kathara-kvm")', True),
        ('podman', 'kathara-kvm podman', '("podman", "kathara-kvm")', True),          # the default engine first
        ('kathara', 'podman kathara', '("kathara", "podman")', False),
        ('kathara-kvm', 'kathara podman kathara-kvm', '("kathara-kvm", "kathara", "podman")', False),
    ])
    @pytest.mark.parametrize('before_it', ['None', '"kathara"', '"kathara-kvm"'])
    def test_params_say_what_was_asked(self, tmp_path, before_it, default, engines, allowed, no_root):
        path = self.written(tmp_path, engine=before_it)
        before = path.read_text().splitlines()
        self.lines(f'set_engines {shlex.quote(str(path))} {default} {engines}')
        after = path.read_text().splitlines()
        assert len(after) == len(before) and not (tmp_path / 'params.py.engines').exists()
        changed = [(old, new) for old, new in zip(before, after) if old != new]
        # nothing but the two lines, whose comments are kept (a line a site wrote may have none)
        assert {new.split(' = ')[0] for _, new in changed} <= {'container_engine', 'container_engines_allowed'}
        for name in ('container_engine', 'container_engines_allowed'):
            assert self.line_of(path, name)[1] == self.line_of(self.PARAMS, name)[1], name
        assert self.line_of(path, 'container_engine')[0] == f'container_engine = "{default}"'     # never None
        assert self.line_of(path, 'container_engines_allowed')[0] == f'container_engines_allowed = {allowed}'
        assert self.said(path) == [default, [default] + [name for name in engines.split() if name != default], no_root]
        assert path.read_text().endswith('\n') and path.read_text().count('\n') == self.PARAMS.read_text().count('\n')

    def test_a_tree_that_had_several_engines_goes_back_to_one(self, tmp_path):
        path = self.written(tmp_path, engine='"podman"', allowed='("podman", "kathara-kvm")')
        assert self.said(path) == ['podman', ['podman', 'kathara-kvm'], True]
        self.lines(f'set_engines {shlex.quote(str(path))} kathara kathara')
        assert self.said(path) == ['kathara', ['kathara'], False]
        # None again, before the comment the line has in the tree (none, when a site wrote the line)
        assert self.line_of(path, 'container_engines_allowed') == (
            'container_engines_allowed = None', self.line_of(self.PARAMS, 'container_engines_allowed')[1])

    def test_a_tree_whose_default_engine_is_the_virtual_machine(self, tmp_path):
        """The installer read and rewrote `container_engine` with a pattern, "[a-z]*", that the
        hyphen of `kathara-kvm` does not match: run on such a tree it offered `kathara` and
        ended with "Failed to apply update"."""
        path = self.written(tmp_path, engine='"kathara-kvm"')
        assert self.lines(f'engines_of_params {shlex.quote(str(path))}') == ['kathara-kvm']
        self.lines(f'set_engines {shlex.quote(str(path))} podman podman kathara-kvm')
        assert self.said(path) == ['podman', ['podman', 'kathara-kvm'], True]
        assert '"[a-z]*"' not in self.INSTALL and r'\"[a-z]*\"' not in self.INSTALL

    def said_by_the_installer(self, path, host) -> subprocess.CompletedProcess:
        """`engines_said` of the installer on *path* for *host*, with the Python of the tests first
        in the PATH (that of the Mac, 3.9, cannot read params.py)."""
        python_dir = shlex.quote(os.path.dirname(sys.executable))
        return self.run(f'PATH={python_dir}:"$PATH" engines_said {shlex.quote(str(path))} {host}')

    def test_what_the_commands_will_read_for_this_host(self, tmp_path):
        """After its answers the installer reads params.py as the commands do: a site may have
        written its two functions again, and they decide over the two lines it rewrote."""
        path = self.written(tmp_path, engine='"podman"', allowed='("podman", "kathara-kvm")')
        result = self.said_by_the_installer(path, self.A_HOST)
        assert (result.returncode, result.stdout) == (0, 'podman kathara-kvm\n'), result.stderr
        stock = 'def container_engine_of_host(hostname: str):\n'
        assert path.read_text().count(stock) == 1
        text = path.read_text().replace(stock, stock + '    if hostname.startswith("s"):\n'
                                                       '        return "kathara-kvm"\n')
        path.write_text(text)
        assert self.said_by_the_installer(path, 's17').stdout == 'kathara-kvm podman\n'
        assert self.said_by_the_installer(path, 'z01').stdout == 'podman kathara-kvm\n'
        path.write_text(text.replace('return "kathara-kvm"', 'return "lxc"'))
        result = self.said_by_the_installer(path, 's17')
        assert result.returncode == 1
        assert result.stdout == ("container_engine_of_host('s17') = 'lxc' in params.py: not a container engine "
                                 "(kathara, podman, kathara-kvm)\n")

    def test_the_installer_warns_when_params_decides_otherwise(self):
        call = self.INSTALL.split('set_engines "$PARAMS" "$default_engine" $engines', 1)[1].split('update_param ', 1)[0]
        assert 'said="$(engines_said "$PARAMS")"' in call
        assert '[[ $said != "$(engines_of_answer "$default_engine" $engines)" ]]' in call
        assert 'container_engine_of_host / container_engines_allowed_of_host' in call

    def test_a_file_that_cannot_say_it_is_a_failure(self, tmp_path):
        """(what the installer ends on: "Failed to apply update")"""
        path = tmp_path / 'params.py'
        path.write_text('container_engine = "kathara"\n')       # no line for the list of the engines
        assert self.run(f'set_engines {shlex.quote(str(path))} podman podman kathara-kvm').returncode != 0
        assert self.run(f'set_engines {shlex.quote(str(path))} podman lxc').returncode != 0

    def test_the_lines_the_installer_rewrites_are_in_params(self):
        source = self.PARAMS.read_text()
        assert len(re.findall(r'^container_engine = (?:None|"[a-z-]*")', source, re.M)) == 1
        assert len(re.findall(r'^container_engines_allowed = (?:None|[\[(][^\])]*[\])])', source, re.M)) == 1
        # ... and the two it only looks at, to say that their entries win on the hosts they name
        for name in ('container_engine_by_host', 'container_engines_allowed_by_host'):
            assert len(re.findall(rf'^{name} = ', source, re.M)) == 1, name
            assert f"grep -q '^{name} = {{}}' \"$PARAMS\"" in self.INSTALL, name
        assert 'set_engines "$PARAMS" "$default_engine" $engines' in self.INSTALL
        assert 'sed -i "s|^container_engine' not in self.INSTALL

    # ---- what each engine brings ----------------------------------------------------------

    def packages(self) -> dict:
        """engine -> the lines that add its programs to the table of the packages."""
        table = self.INSTALL.split('declare -A APT_PKG=(', 1)[1].split('dbus_user_session_ok() {', 1)[0]
        assert '[docker]' not in table.split('\n)\n', 1)[0], "Docker must not be asked of a host that has no Kathara"
        found = dict(re.findall(r'^if has_engine ([a-z-]+); then\n((?:    .*\n)+?)fi\n', table, re.M))
        assert set(found) == set(params.container_engines)
        return found

    def test_each_engine_brings_its_packages(self):
        packages = self.packages()
        assert '[docker]=docker.io' in packages['kathara']
        for engine, expected in (('podman', (('podman', 'podman'), ('newuidmap', 'uidmap'), ('vde_plug', 'vdeplug'),
                                             ('pasta', 'passt'), ('catatonit', 'catatonit'), ('cmake', 'cmake'),
                                             ('curl', 'curl'))),
                                 ('kathara-kvm', (('qemu-system-x86_64', 'qemu-system-x86'), ('passt', 'passt'),
                                                  ('newuidmap', 'uidmap'), ('mkfs.ext4', 'e2fsprogs'),
                                                  ('mkfs.vfat', 'dosfstools'), ('curl', 'curl')))):
            for command, package in expected:
                assert f'[{command}]={package}' in packages[engine], (engine, command)
            assert 'docker' not in packages[engine], engine
        # the two packages that have no program on PATH, each for its engine
        assert re.search(r'dbus_user_session_ok\(\) \{\n    ! has_engine podman \|\| ', self.INSTALL)
        assert re.search(r'virtiofsd_ok\(\) \{\n    ! has_engine kathara-kvm \|\| ', self.INSTALL)
        for package, check in (('dbus-user-session', 'dbus_user_session_ok'), ('virtiofsd', 'virtiofsd_ok')):
            assert f'pkgs+=({package})' in self.INSTALL and f'{check} || still+=("{package}")' in self.INSTALL

    def test_the_virtual_machine_gets_what_its_scripts_check(self):
        """Every program the set-up of the kathara-kvm engine and the build of its image refuse
        to work without is one the installer installs, or one a Debian system always has."""
        asked = set(re.findall(r'\[([\w.-]+)\]=', self.packages()['kathara-kvm']))
        always_there = {'newgidmap',        # with newuidmap
                        'modprobe', 'python3', 'setpriv', 'sha512sum', 'sha256sum', 'base64', 'timeout'}
        for script in ('kvm-setup.sh', 'kvm-image-build.sh'):
            programs = re.search(r'^for program in (.*); do$', (ROOT / 'scripts' / script).read_text(), re.M).group(1).split()
            assert len(programs) > 5 and set(programs) - always_there <= asked, script
        setup = (ROOT / 'scripts' / 'kvm-setup.sh').read_text()
        for place in re.findall(r'-x (/usr/\S*virtiofsd)', self.INSTALL):
            assert place in setup, place

    def test_the_checks_of_each_engine(self):
        install = self.INSTALL
        # asked first: the packages checked and installed depend on the answer
        assert install.index('engines=$(prompt_engines "$current_engines")') < install.index('\ncheck_executables\n')
        socket_check = install.split('if has_engine kathara; then\n    DOCKER_SOCKET=', 1)[1].split('\nfi\n', 1)[0]
        with_kathara, without = socket_check.split('\nelse\n', 1)
        assert 'die "Docker socket' in with_kathara and "docker_gid=$(stat -c '%g' \"$DOCKER_SOCKET\")" in with_kathara
        assert 'docker_gid=""' in without
        assert 'if has_engine podman || has_engine kathara-kvm; then\n    [[ -d /run/systemd/system ]] || die ' in install
        # no hardware virtualization: a question (a tree may be built for other hosts), before the packages
        question = install.split("if has_engine kathara-kvm && ! grep -q -w -E 'vmx|svm' /proc/cpuinfo", 1)[1].split('\nfi\n', 1)[0]
        assert 'confirm "Go on anyway' in question and '"N" || { echo "Aborted."; exit 0; }' in question
        assert install.index("grep -q -w -E 'vmx|svm'") < install.index('\ncheck_executables\n')
        assert "grep -q -w -E 'vmx|svm' /proc/cpuinfo" in (ROOT / 'scripts' / 'kvm-setup.sh').read_text()

    def test_the_account_joins_the_docker_group_with_kathara_only(self):
        group = self.INSTALL.split('if has_engine kathara; then\n    # Add sre to docker group', 1)[1].split('\nfi\n\n', 1)[0]
        with_kathara, without = group.split('\nelse\n', 1)
        assert 'usermod -aG "$docker_group" sre' in with_kathara
        assert 'usermod' not in without and 'docker_gid="$actual_gid"' in without
        assert self.INSTALL.count('usermod -aG') == 1

    def test_the_last_steps_of_each_engine(self):
        last = self.INSTALL.split('hr "Running make install"', 1)[1]
        steps = [last.index(text) for text in (
            'if has_engine kathara; then', 'make network-plugin ||',
            'if has_engine podman; then', 'make vde-switch ||', 'make sre-cable ||', 'make podman-setup ||',
            'if has_engine kathara-kvm; then', 'if make kvm-setup; then', 'confirm "Build it now?" "Y"', 'make kvm-image ||')]
        assert steps == sorted(steps)
        # the engines add up: the steps of one are not the alternative of those of another
        engines_part = last[steps[0]:last.index('hr "Optional symlinks')]
        assert not re.search(r'^else$', engines_part, re.M)
        assert len(re.findall(r'^if has_engine [a-z-]+; then$', engines_part, re.M)) == 3
        # a set-up that fails is told with the command to run again, and the script goes on
        for target in ('network-plugin', 'vde-switch', 'sre-cable', 'podman-setup', 'kvm-image'):
            assert re.search(rf"make {target} \|\| warn \".*'make {target}'", engines_part), target
        assert re.search(r"\n    else\n        warn \".*'make kvm-setup' then 'make kvm-image'", engines_part)
        closing = self.INSTALL.split('Next steps (manual):', 1)[1]
        with_kathara, without = closing.split('if has_engine kathara; then\n', 1)[1].split('\nfi\n', 1)[0].split('\nelse\n', 1)
        assert 'docker ps' in with_kathara and 'docker ps' not in without and 'sre status' in without


class TestTheInstallerAndAnOldDocker:
    """scripts/install.sh says that the cables of the labs are hubs with a Docker before 28: before it
    installs the docker.io of a distribution that has such a one, then for the Docker that runs."""
    INSTALL = (ROOT / 'scripts' / 'install.sh').read_text()
    OFFERED = 'Install them now via apt-get?'

    def _run(self, tmp_path, script: str, *, running: str = '', offered: str | None = None):
        """*script* after the functions of the installer that look at Docker, with a daemon that is
        *running* this version ('' : none) and a distribution that has *offered* as docker.io."""
        functions = self.INSTALL[self.INSTALL.index('CABLE_DOCKER='):self.INSTALL.index('\ncheck_executables() {')]
        programs = tmp_path / 'bin'
        programs.mkdir()
        policy = '' if offered is None else (f"docker.io:\n  Installed: (none)\n  Candidate: {offered}\n  Version table:\n"
                                             f"     {offered} 500\n")
        for name, text in (('docker', f'[ -n "{running}" ] || exit 1; echo "{running}"'),
                           ('apt-cache', f"[ \"$1 $2\" = 'policy docker.io' ] && [ -n {shlex.quote(policy)} ] "
                                         f"&& printf '%s' {shlex.quote(policy)}")):
            (programs / name).write_text(f'#!/bin/sh\n{text}\n')
            (programs / name).chmod(0o755)
        warn = re.search(r'^warn\(\) \{.*\}$', self.INSTALL, re.M).group(0)
        return subprocess.run(['bash', '-c', f'set -euo pipefail\n{warn}\n{functions}\n{script}'], capture_output=True,
                              text=True, env={**os.environ, 'PATH': f"{programs}:{os.environ['PATH']}"})

    @pytest.mark.parametrize('version, old', [('26.1.5+dfsg1-9+deb13u1+b1', True), ('27.5.1', True), ('28.0.0', False),
                                              ('28.5.2+dfsg4-5', False), ('29.10.2', False), ('08.1', True), ('', False),
                                              ('(none)', False), ('dev', False)])
    def test_which_versions_are_too_old(self, tmp_path, version, old):
        result = self._run(tmp_path, f'docker_before_cables {shlex.quote(version)} && echo old || echo fine')
        assert (result.stdout, result.stderr) == ('old\n' if old else 'fine\n', '')

    @pytest.mark.parametrize('candidate, version', [('26.1.5+dfsg1-9+deb13u1', '26.1.5+dfsg1-9+deb13u1'),
                                                    ('5:29.10.2-1~debian.13~trixie', '29.10.2-1~debian.13~trixie'),
                                                    ('(none)', ''), (None, '')])
    def test_the_docker_the_distribution_has(self, tmp_path, candidate, version):
        result = self._run(tmp_path, 'docker_offered', offered=candidate)
        assert (result.returncode, result.stdout.strip()) == (0, version)

    def test_the_docker_that_runs(self, tmp_path):
        assert self._run(tmp_path, 'docker_running', running='26.1.5+dfsg1').stdout == '26.1.5+dfsg1\n'

    def test_no_daemon_ends_nothing(self, tmp_path):
        result = self._run(tmp_path, 'v=$(docker_running); echo "<$v>"')
        assert (result.returncode, result.stdout, result.stderr) == (0, '<>\n', '')

    def _packages(self, listed: str) -> str:
        """What is said between the list of the packages and the question, as the script has it."""
        block = self.INSTALL.split("printf '    %s\\n' \"${pkgs[@]}\"\n", 1)[1].split(f'if confirm "{self.OFFERED}"', 1)[0]
        return f'f() {{ local listed="{listed}"\n{block}\necho asked; }}; f'

    def test_told_before_the_package_is_installed(self, tmp_path):
        result = self._run(tmp_path, self._packages(' make docker.io '), offered='26.1.5+dfsg1-9+deb13u1')
        assert result.returncode == 0 and result.stdout == 'asked\n'
        assert result.stderr.startswith("WARNING: The package docker.io of this distribution, Docker 26.1.5+dfsg1-9+deb13u1, "
                                        "is too old for the cables of the network plugin, which need Docker 28 or later.\n")
        assert 'Answer no to install docker-ce first' in result.stderr

    @pytest.mark.parametrize('listed, offered', [(' make docker.io ', '28.5.2+dfsg4-5'), (' make podman ', '26.1.5')])
    def test_nothing_with_a_later_one_or_without_docker(self, tmp_path, listed, offered):
        result = self._run(tmp_path, self._packages(listed), offered=offered)
        assert (result.returncode, result.stdout, result.stderr) == (0, 'asked\n', '')

    def test_a_host_without_package_lists(self, tmp_path):
        """The version is not known yet: what is at stake is told."""
        result = self._run(tmp_path, self._packages(' docker.io '))
        said, asked = result.stdout.splitlines()
        assert asked == 'asked' and 'older than Docker 28' in said and 'the cables of the labs are hubs' in said

    @pytest.mark.parametrize('running, told', [('26.1.5+dfsg1', True), ('29.10.2', False), ('', False)])
    def test_told_for_the_docker_that_runs(self, tmp_path, running, told):
        """At the step of the network plugin, and at the end among the steps left."""
        step = self.INSTALL.split('Run \'make network-plugin\' later otherwise."\n', 1)[1].split('    if confirm ', 1)[0]
        last = self.INSTALL.split("'sudo -u sre docker ps'.\"\n", 1)[1].split('\nelse\n', 1)[0]
        (tmp_path / 'step').mkdir()
        (tmp_path / 'last').mkdir()
        result = self._run(tmp_path / 'step', step + '\necho goes on', running=running)
        assert result.returncode == 0 and result.stdout == 'goes on\n'
        assert result.stderr.startswith(f"WARNING: Docker {running}, which runs on this host, is too old ") is told
        result = self._run(tmp_path / 'last', last + '\necho goes on', running=running)
        assert result.returncode == 0 and result.stderr == ''
        assert (f"Docker {running} is older than 28: the cables of the labs are hubs" in result.stdout) is told


class TestTheInstallerOffersTheDisplayPackages:
    """scripts/install.sh offers a host that gets the agent the packages of the Display tab
    (TigerVNC's Xvnc, openbox, the X core fonts of xfonts-base: the Recommends of the Debian
    package sysreseval-agent), when they are missing.  Before, it only named them in a prompt, and
    a checkout install could end with desktops that did not run, or ran without fonts (sre1,
    2026-12-08).  The block is run here by itself, under the bash of the system, with apt-get and
    the questions replaced by functions that say what they were asked."""
    INSTALL = (ROOT / 'scripts' / 'install.sh').read_text()
    START, END = '# >>> the packages of the Display tab\n', '# <<< the packages of the Display tab\n'
    ALL = ['tigervnc-standalone-server', 'openbox', 'xfonts-base']

    def block_on_a_host(self, tmp_path, programs, fonts) -> tuple:
        """The block, on a host whose PATH holds *programs* only (nothing of the real host: a
        test host may have the packages), whose core fonts are there when *fonts*; and the
        directories of that host."""
        assert self.INSTALL.count(self.START) == 1 and self.INSTALL.count(self.END) == 1
        block = self.INSTALL.split(self.START, 1)[1].split(self.END, 1)[0]
        bin_dir, fonts_dir = tmp_path / 'bin', tmp_path / 'fonts'
        bin_dir.mkdir()
        fonts_dir.mkdir()
        for name in programs:
            (bin_dir / name).write_text('#!/bin/sh\n')
            (bin_dir / name).chmod(0o755)
        if fonts:
            (fonts_dir / 'fonts.dir').write_text('0\n')
        script = (f'set -euo pipefail\n{block}\nX_CORE_FONTS_DIR={shlex.quote(str(fonts_dir))}\n'
                  f'PATH={shlex.quote(str(bin_dir))}\n')
        return script, bin_dir, fonts_dir

    @staticmethod
    def bash(script: str) -> list:
        result = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        return result.stdout.splitlines()

    def run(self, tmp_path, *, programs=(), fonts=False, debian=True, answer='y', installs=()) -> list:
        """`display_packages_step` on such a host, the questions answered *answer*; the fake
        apt-get puts the packages *installs* in place.  The lines printed and the calls made."""
        script, bin_dir, fonts_dir = self.block_on_a_host(tmp_path, programs, fonts)
        put = {'tigervnc-standalone-server': f': > {bin_dir}/Xvnc; /bin/chmod 755 {bin_dir}/Xvnc',
               'openbox': f': > {bin_dir}/openbox; /bin/chmod 755 {bin_dir}/openbox',
               'xfonts-base': f'echo 0 > {fonts_dir}/fonts.dir'}
        # functions in place of the questions and of apt-get (`command -v apt-get` finds it)
        fakes = (f'warn() {{ echo "WARNING: $*"; }}\n'
                 f'confirm() {{ echo "ASKED: $1 [$2]"; [[ {shlex.quote(answer)} == y ]]; }}\n'
                 f'is_debian_like() {{ {"true" if debian else "false"}; }}\n'
                 f'apt-get() {{ echo "APT: $*"; if [[ $1 == install ]]; then {"; ".join(put[p] for p in installs) or ":"}; fi; }}\n')
        return self.bash(script + fakes + 'display_packages_step\n')

    def missing(self, tmp_path, programs, fonts) -> list:
        script, _, _ = self.block_on_a_host(tmp_path, programs, fonts)
        return self.bash(script + 'display_missing_packages\n')

    @pytest.mark.parametrize('programs, fonts, expected', [
        ((), False, 'tigervnc-standalone-server openbox xfonts-base'),
        (('Xvnc', 'openbox'), True, ''),
        (('openbox',), True, 'tigervnc-standalone-server'),
        (('Xvnc',), True, 'openbox'),
        (('Xvnc', 'openbox'), False, 'xfonts-base'),
    ])
    def test_what_is_missing_is_judged_as_the_agent_does(self, tmp_path, programs, fonts, expected):
        assert self.missing(tmp_path, programs, fonts) == [expected]

    def test_the_fonts_are_looked_for_where_the_agent_looks(self):
        """The directory of the script is the CORE_FONTS_DIR of the agent, whose warning at its
        start says the same thing (read in the source: the test needs no web dependency)."""
        agent = (ROOT / 'src' / 'sreweb' / 'agent' / 'display.py').read_text()
        core_fonts_dir, = re.findall(r"^CORE_FONTS_DIR = Path\('([^']+)'\)$", agent, re.M)
        assert f'\nX_CORE_FONTS_DIR={core_fonts_dir}\n' in self.INSTALL
        assert "xvnc_command: str = 'Xvnc'" in (ROOT / 'src' / 'sreweb' / 'config.py').read_text()

    def test_nothing_is_asked_when_everything_is_there(self, tmp_path):
        lines = self.run(tmp_path, programs=('Xvnc', 'openbox'), fonts=True)
        assert len(lines) == 1 and 'are installed' in lines[0]

    def test_the_missing_ones_are_installed_without_the_recommends(self, tmp_path):
        lines = self.run(tmp_path, programs=('openbox',), installs=('tigervnc-standalone-server', 'xfonts-base'))
        asked, = [line for line in lines if line.startswith('ASKED: ')]
        assert asked == 'ASKED: Install them now via apt-get (tigervnc-standalone-server xfonts-base)? [Y]'
        assert [line for line in lines if line.startswith('APT: ')] == [
            'APT: update', 'APT: install -y --no-install-recommends tigervnc-standalone-server xfonts-base']
        assert lines[-1] == 'Installed the packages of the Display tab.'
        assert not [line for line in lines if line.startswith('WARNING')]

    def test_what_is_still_missing_is_warned_and_the_script_goes_on(self, tmp_path):
        lines = self.run(tmp_path, installs=('openbox',))
        assert 'APT: install -y --no-install-recommends ' + ' '.join(self.ALL) in lines
        assert lines[-1].startswith('WARNING: Still missing for the Display tab: tigervnc-standalone-server xfonts-base ')

    def test_a_no_installs_nothing(self, tmp_path):
        lines = self.run(tmp_path, answer='n')
        assert any(line.startswith('ASKED: ') for line in lines)
        assert not [line for line in lines if line.startswith(('APT: ', 'WARNING'))]

    def test_another_system_is_told_the_names(self, tmp_path):
        lines = self.run(tmp_path, debian=False)
        assert not [line for line in lines if line.startswith(('ASKED: ', 'APT: '))]
        assert any(' '.join(self.ALL) in line for line in lines)
        assert "install them with your distro's package manager" in lines[-1]

    def test_the_step_comes_with_the_agent_unit_installed_now_or_before(self):
        agent_part = self.INSTALL.split('if [[ -f $ETC_DIR/sre-agent.service ]]', 1)[1].split(
            'if [[ -f $ETC_DIR/sre-web.service ]]', 1)[0]
        step = agent_part.split('if [[ -f /etc/systemd/system/sre-agent.service ]]; then\n', 1)[1].split('\n    fi\n', 1)[0]
        assert 'display_packages_step' in step and 'adduser --system --group' in step and 'sreweb-x11' in step
        # one place only names the packages: the function of the block
        outside = self.INSTALL.replace(self.INSTALL.split(self.START, 1)[1].split(self.END, 1)[0], '')
        assert 'tigervnc-standalone-server' not in outside and 'xfonts-base' not in outside


class TestTheInstallerOffersTheWebSite:
    """scripts/install.sh ends with one question: the guided set-up of the web site
    (scripts/install-web.sh), which needs what the script installed.  The block is run here by
    itself, the question and the set-up script replaced by ones that say what they were asked."""
    INSTALL = (ROOT / 'scripts' / 'install.sh').read_text()
    START, END = '# >>> the web site\n', '# <<< the web site\n'

    def run(self, tmp_path, *, answer='n', status=0, systemctl=True, script=True) -> list:
        assert self.INSTALL.count(self.START) == 1 and self.INSTALL.count(self.END) == 1
        block = self.INSTALL.split(self.START, 1)[1].split(self.END, 1)[0]
        scripts, bin_dir = tmp_path / 'scripts', tmp_path / 'bin'
        scripts.mkdir()
        bin_dir.mkdir()
        (bin_dir / 'bash').symlink_to('/bin/bash')
        if systemctl:
            (bin_dir / 'systemctl').write_text('#!/bin/sh\n')
            (bin_dir / 'systemctl').chmod(0o755)
        if script:
            (scripts / 'install-web.sh').write_text(f'echo "RAN: $# arguments"\nexit {status}\n')
        fakes = ('set -euo pipefail\n'
                 f'SCRIPT_DIR={shlex.quote(str(scripts))}\nPATH={shlex.quote(str(bin_dir))}\n'
                 'hr() { echo "=== $* ==="; }\nwarn() { echo "WARNING: $*"; }\n'
                 f'confirm() {{ echo "ASKED: $1 [$2]"; [[ {shlex.quote(answer)} == y ]]; }}\n')
        result = subprocess.run(['/bin/bash', '-c', fakes + block + 'echo "the script goes on"\n'],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert result.stdout.endswith('the script goes on\n')
        return result.stdout.splitlines()[:-1]

    def test_it_is_the_last_thing_asked_and_the_answer_is_no_unless_given(self, tmp_path):
        assert self.INSTALL.endswith('web_site_step\n' + self.END)
        # after the build: the set-up needs the venv and the account
        assert self.INSTALL.index('make install\n') < self.INSTALL.index(self.START)
        lines = self.run(tmp_path)
        assert lines[0] == '=== The web site ===' and 'ASKED: Set the web site up on this host now? [N]' in lines
        assert not [line for line in lines if line.startswith(('RAN', 'WARNING'))]
        assert lines[-1] == f"Not now.  Later: {tmp_path}/scripts/install-web.sh"

    def test_yes_runs_the_set_up_which_asks_its_own_questions(self, tmp_path):
        lines = self.run(tmp_path, answer='y')
        assert lines[-1] == 'RAN: 0 arguments'

    def test_a_set_up_that_fails_does_not_fail_the_installation(self, tmp_path):
        lines = self.run(tmp_path, answer='y', status=1)
        assert lines[-2:] == ['RAN: 0 arguments', "WARNING: The set-up of the web site did not finish: run "
                              f"'{tmp_path}/scripts/install-web.sh' again."]

    @pytest.mark.parametrize('missing', ['systemctl', 'script'])
    def test_nothing_is_asked_where_it_cannot_run(self, tmp_path, missing):
        assert self.run(tmp_path, answer='y', **{missing: False}) == []

    def test_the_questions_of_before_are_as_they_were(self):
        """The units alone can still be installed, not enabled, with the examples to edit."""
        for question in ('confirm "Install the systemd unit sre-agent.service (not enabled)?" "N"',
                         'confirm "Install the systemd unit sre-web.service (not enabled)?" "N"'):
            assert self.INSTALL.count(question) == 1
            assert self.INSTALL.index(question) < self.INSTALL.index(self.START)


class TestRelease:
    """scripts/release.sh: the version comparison and the changelog entry it writes (its helper
    modes; the git / gh steps are not run here)."""
    SCRIPT = str(ROOT / 'scripts' / 'release.sh')

    @pytest.mark.parametrize('old, new, greater', [
        ('0.13.1', '0.13.2', True), ('0.13.1', '0.14.0', True), ('0.9', '0.10.0', True), ('0.13.1', '1.0', True),
        ('0.13.1', '0.13.1', False), ('0.13.2', '0.13.1', False), ('0.10.0', '0.9.9', False),
    ])
    def test_compare(self, old, new, greater):
        rc = subprocess.run([self.SCRIPT, '--compare', old, new]).returncode
        assert (rc == 0) is greater

    def test_changelog_entry(self):
        out = subprocess.run([self.SCRIPT, '--changelog-entry', '0.13.2'], capture_output=True, text=True,
                             check=True).stdout
        lines = out.splitlines()
        assert lines[0] == 'sysreseval (0.13.2-1) unstable; urgency=medium'
        assert lines[1] == '' and lines[2] == '  * Release 0.13.2.' and lines[3] == ''
        maintainer = re.search(r'^ -- (.*>)  ', (DEBIAN / 'changelog').read_text(), re.M).group(1)
        assert lines[4].startswith(f' -- {maintainer}  ')
        assert re.search(r'  \w{3}, \d{1,2} \w{3} \d{4} \d\d:\d\d:\d\d [+-]\d{4}$', lines[4])

    def test_changelog_entry_with_notes(self):
        notes = "Debian packages for trixie and forky, published in the apt repository of the project on GitHub Pages.\n- new `make release` target\n  (and `make release-setup`)\n* fixes\n"
        out = subprocess.run([self.SCRIPT, '--changelog-entry', '0.13.2', '-m', notes], capture_output=True, text=True,
                             check=True).stdout.splitlines()
        assert out[2] == '  * Debian packages for trixie and forky, published in the apt repository of the'
        assert out[3] == '    project on GitHub Pages.'
        assert out[4] == '  * new `make release` target (and `make release-setup`)'
        assert out[5] == '  * fixes' and out[6] == '' and out[7].startswith(' -- ')

    def test_workflows(self):
        release = (ROOT / '.github' / 'workflows' / 'release.yml').read_text()
        pages = (ROOT / '.github' / 'workflows' / 'pages.yml').read_text()
        assert '-dbgsym_' in release and 'scripts/build-deb.sh' in release
        assert 'scripts/apt-repo.sh' in pages and 'APT_SIGNING_KEY' in pages and 'workflows: [release]' in pages

    def test_makefile_calls_the_script(self):
        text = (ROOT / 'Makefile').read_text()
        assert 'scripts/network-plugin.sh' in text and 'scripts/build-deb.sh' in text

    # -- --setup on a machine without gpg: the private key of the apt repository ------------------

    #: What the stand-in of docker does: it tells the mode of the file its output goes to, and of
    #: its directory, at the moment the container runs, then prints a key.
    DOCKER = '''import json, os, sys
script = sys.stdin.read()
out, there = os.fstat(1), os.stat(os.environ['KEY_TMP'])
told = {'argv': sys.argv[1:], 'script': script, 'mode': out.st_mode & 0o777,
        'is the key file': (out.st_dev, out.st_ino) == (there.st_dev, there.st_ino),
        'directory': os.stat(os.path.dirname(os.environ['KEY_TMP'])).st_mode & 0o777}
with open(os.environ['DOCKER_TOLD'], 'w') as f:
    json.dump(told, f)
sys.stdout.write(os.environ['KEY_TEXT'])
'''
    GH = '''#!/bin/sh
echo "$*" >> "$GH_LOG"
case "$1 $2" in
    "secret set") cat > "$GH_SECRET";;
    "api repos/owner/name/pages") [ "$3" != --jq ] || echo https://owner.github.io/name/;;
esac
exit 0
'''
    GIT = '''#!/bin/sh
case "$*" in
    *rev-parse*) echo github/main;;
    *get-url*) echo git@github.com:owner/name.git;;
esac
'''
    #: The programs --setup runs besides git, gh and docker: the PATH of the test has these and
    #: no gpg, whatever the machine has.
    TOOLS = ('sed', 'head', 'grep', 'dirname', 'mkdir', 'rm', 'mv', 'chmod', 'cat')
    KEY_TEXT = '-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----\nnot a key\n-----END PGP ' + 'PRIVATE KEY BLOCK-----\n'

    def _setup(self, tmp_path, left=None, printed=KEY_TEXT):
        """``release.sh --setup`` without gpg, under the usual mask of a session: a copy of the
        script in a tree of its own (it makes ``build/`` beside itself), a home of its own and
        stand-ins for git, gh and docker, whose container prints *printed*.  *left*: the text
        of a key file a run that was interrupted left, readable by everybody.  The result, what
        docker told, the file of the key."""
        bash = shutil.which('bash')
        if bash is None or not all(shutil.which(tool) for tool in self.TOOLS):
            pytest.skip("bash and the usual tools are needed")
        tree, home, programs = tmp_path / 'tree', tmp_path / 'home', tmp_path / 'bin'
        for directory in (tree / 'scripts', tree / 'debian', home, programs):
            directory.mkdir(parents=True)
        shutil.copy(self.SCRIPT, tree / 'scripts' / 'release.sh')
        (tree / 'debian' / 'changelog').write_text('sysreseval (0.1-1) unstable; urgency=medium\n\n  * A release.\n\n'
                                                   ' -- A Maintainer <maintainer@example.org>  '
                                                   'Mon, 04 Jan 2027 10:00:00 +0100\n')
        for tool in self.TOOLS:
            (programs / tool).symlink_to(shutil.which(tool))
        (programs / 'docker.py').write_text(self.DOCKER)
        for name, text in (('git', self.GIT), ('gh', self.GH),
                           ('docker', f'#!/bin/sh\nexec "{sys.executable}" "{programs / "docker.py"}" "$@"\n')):
            (programs / name).write_text(text)
            (programs / name).chmod(0o755)
        key = home / '.config' / 'sysreseval' / 'apt-signing-key.asc'
        if left is not None:
            key.parent.mkdir(parents=True, mode=0o755)
            key.with_name(key.name + '.tmp').write_text(left)
            key.with_name(key.name + '.tmp').chmod(0o644)
        environment = {'HOME': str(home), 'PATH': str(programs), 'KEY_TMP': str(key) + '.tmp', 'KEY_TEXT': printed,
                       'DOCKER_TOLD': str(tmp_path / 'docker.json'), 'GH_LOG': str(tmp_path / 'gh.log'),
                       'GH_SECRET': str(tmp_path / 'gh.secret')}
        mask = os.umask(0o022)
        try:
            result = subprocess.run([bash, str(tree / 'scripts' / 'release.sh'), '--setup'], env=environment,
                                    capture_output=True, text=True, stdin=subprocess.DEVNULL)
        finally:
            os.umask(mask)
        told = json.loads((tmp_path / 'docker.json').read_text()) if (tmp_path / 'docker.json').exists() else None
        return result, told, key

    @pytest.mark.parametrize('left', [None, 'half a key\n'], ids=['a first run', 'after a run that was interrupted'])
    def test_the_private_key_is_never_readable_by_others(self, tmp_path, left):
        """The key is written by a redirection, and its container takes minutes: with the mask
        of a session (022) the file was readable by everybody until the ``chmod`` that follows
        (the security review of 2026-12-24, finding D12).  It is closed from the moment it
        exists, and a file left by an interrupted run is not written again as it is."""
        result, told, key = self._setup(tmp_path, left)
        assert result.returncode == 0, result.stderr
        assert f'gpg is not installed: generating the key in a debian container, kept in {key}' in result.stdout
        assert told['is the key file'] and told['mode'] == 0o600, oct(told['mode'])
        assert told['argv'][:3] == ['run', '--rm', '-i'] and 'gpg --batch --armor --export-secret-keys' in told['script']
        if left is None:
            assert told['directory'] == 0o700       # made for the key: nobody else lists it
        assert key.read_text() == self.KEY_TEXT and key.stat().st_mode & 0o777 == 0o600
        assert not key.with_name(key.name + '.tmp').exists()
        # the key went to the secret of the repository, and nowhere else
        assert (tmp_path / 'gh.secret').read_text() == self.KEY_TEXT
        assert 'secret set APT_SIGNING_KEY --repo owner/name' in (tmp_path / 'gh.log').read_text().splitlines()
        assert 'PRIVATE KEY' not in result.stdout + result.stderr

    def test_a_key_that_was_not_generated_leaves_no_file(self, tmp_path):
        result, told, key = self._setup(tmp_path, printed='apt-get: no network\n')
        assert result.returncode == 1 and result.stderr.strip() == 'release: the key was not generated'
        assert told['mode'] == 0o600 and not key.exists() and not key.with_name(key.name + '.tmp').exists()
        assert not (tmp_path / 'gh.secret').exists()
