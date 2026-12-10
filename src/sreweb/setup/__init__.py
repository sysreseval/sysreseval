"""sreweb.setup: the guided set-up of the web site on a checkout (``scripts/install-web.sh``).

It brings a working site up on one machine: the portal (``sre-web``), a reverse proxy doing TLS
(nginx, or Apache authenticating the users itself), optionally a directory (LDAP), a MariaDB
database, the local agent, and the bundles of the remote pool hosts; directly on the machine
(systemd, apt) or as a Docker Compose stack.

Everything here runs with the Python of the system before any virtual environment exists: the
standard library only, plus the two modules of this package that are themselves standard
library only (``sreweb.config``, ``sreweb.portal.poolctl``).  Python 3.11 at least (``tomllib``).

* ``layout``: every path, under one root (the tests give another).
* ``tomlout``: a small TOML writer, and the transformation of ``web.toml`` / ``agent.toml``:
  the keys the installer manages are commented out there and written in ``web.d`` / ``agent.d``.
* ``answers``: what the administrator answered (``/etc/sreweb/setup.toml``, no secret in it).
* ``render``: pure functions, answers → the text of each file.
"""
