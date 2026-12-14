#!/usr/bin/env bash
# Guided set-up of the SysResEval web site (docs/sphinx/installation.md, "The web portal"):
#
#   scripts/install-web.sh                    the site on this machine: the portal (sre-web), a
#                                             reverse proxy, the certificates and, as answered, the
#                                             sign-in with an LDAP directory, a MariaDB database
#                                             and the agent of this machine; on the machine
#                                             itself (systemd) or as a Docker Compose stack
#   scripts/install-web.sh add-host NAME ADDRESS    add a remote pool host (makes its bundle)
#   scripts/install-web.sh agent --bundle FILE      on a pool host: take that bundle
#   scripts/install-web.sh check                    the checks of the site once more
#   scripts/install-web.sh renew-certs              new dates for the certificates made here
#   scripts/install-web.sh --help                   every option
#
# It can be run on a machine that only serves the site (no lab there: scripts/install.sh is not
# needed), and run again at any time: it offers the answers of the run before, writes only what
# changed and restarts only what read it.  The work is done by src/sreweb/setup (Python, the
# standard library only), run here with the Python of the system.
set -euo pipefail

die() { echo "install-web.sh: $*" >&2; exit 1; }

tree="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f $tree/src/sre_web_setup.py && -f $tree/scripts/etc/web.toml ]] \
    || die "not run from a checkout of SysResEval ($tree): the Debian packages are set up by hand (docs/sphinx/installation.md, "The web portal")"
[[ $(uname -s) == Linux ]] || die "the web site is set up on Linux only"

python=""
for candidate in python3 python3.13 python3.12 python3.11; do
    if command -v "$candidate" >/dev/null 2>&1 \
            && "$candidate" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
        python=$candidate
        break
    fi
done
[[ -n $python ]] || die "Python 3.11 or later is needed (python3)"

case "${1:-}" in
    -h|--help|help) exec "$python" -I -B "$tree/src/sre_web_setup.py" --help ;;
esac
[[ $(id -u) -eq 0 ]] || die "this must be run as root"
exec "$python" -I -B "$tree/src/sre_web_setup.py" "$@"
