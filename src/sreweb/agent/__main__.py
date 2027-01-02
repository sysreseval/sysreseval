"""``python3 -m sreweb.agent [--config FILE] [--listen HOST:PORT]``: run the agent of a pool host.

Exit status: ``os.EX_CONFIG`` (78) on a configuration error (no configuration file, a bad
key, a token in a file the other users of the host can read, a missing certificate...), which
the systemd unit does not restart (``RestartPreventExitStatus=78``); anything else that fails
exits 1 and is restarted."""
import argparse
import logging
import os
import ssl
import sys

from aiohttp import web

from SRE import agent_state, params
from .app import Agent
from ..config import load_agent_config, parse_listen, ConfigError


def _is_under(path: str, base: str) -> bool:
    path, base = os.path.normpath(path), os.path.normpath(base)
    return path == base or path.startswith(base.rstrip('/') + '/')


def archive_dir_under(entry: str, pub_dir: str) -> str:
    """An entry of ``params.archive_dirs`` for an agent given its own public directory: the
    archives of that sre are under its directory too (a site directory elsewhere stays), and an
    entry keeps its suffixes (one subdirectory per day, per project)."""
    where = params.split_archive_dir(entry)
    if not where.directory.startswith(params.sre_pub_dir):
        return entry
    return os.path.join(pub_dir, 'archives') + where.suffix


def state_directory(configured: str, log) -> str:
    """The state directory of the agent of the host (``''``: none can be used, no state is
    kept), with the state files an agent of before left in the directory of the account taken
    over (``SRE/agent_state.py``).  Everything that is not as asked is said once, here."""
    directory, problem = agent_state.directory(configured)
    if problem:
        log.error("state files: %s", problem)
    if not directory:
        return ''
    former = [agent_state.former_directory()]
    if configured and os.path.normpath(configured) != os.path.normpath(directory):
        former.append(configured)
    for place in dict.fromkeys(os.path.normpath(p) for p in former):
        taken, refused = agent_state.take_over(place, directory)
        if taken:
            log.info("state files: %d taken over from %s into %s", taken, place, directory)
        if refused:
            log.error("state files: those of %s are not taken (%s): the web projects that were running on "
                      "this host when its agent changed are no longer managed by it (no periodic evaluation, "
                      "no idle close) and the exam of an exam project is forgotten; remove that directory "
                      "to end this message", place, refused)
    return directory


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='sre-agent', description="SRE web agent of a pool host")
    parser.add_argument('--config', default=params.agent_config_file, help="configuration file (TOML)")
    parser.add_argument('--listen', default=None, help="host:port to listen on (overrides the file)")
    parser.add_argument('--pub-dir', default=None,
                        help="development only: watch <dir>/projects instead of the projects directory of the "
                             "installation and export SRE_PUB_DIR to sre (the fake sre of tests/mock_sre.py honours it)")
    parser.add_argument('--debug', action='store_true', help="debug logging")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO,
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    try:
        # state_dir: decided below.  The agent of a host does not start with its token in a
        # file the other users of the host can read; one given its own directory (--pub-dir:
        # development, the tests) is not the agent of the machine and is not asked
        cfg = load_agent_config(args.config, sre_exe=params.sre_exe, closed_token=not args.pub_dir)
        if args.listen:
            cfg.listen = parse_listen(args.listen)
    except ConfigError as e:
        print(f"sre-agent: {e}", file=sys.stderr)
        return os.EX_CONFIG
    log = logging.getLogger('sreweb.agent')
    ssl_context = None
    if cfg.tls_cert:
        for key, file in (('tls_cert', cfg.tls_cert), ('tls_key', cfg.tls_key), ('tls_ca', cfg.tls_ca)):
            if file and not os.path.isfile(file):
                print(f"sre-agent: {key}: {file}: no such file", file=sys.stderr)
                return os.EX_CONFIG
        try:
            ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=cfg.tls_ca or None)
            ssl_context.load_cert_chain(cfg.tls_cert, cfg.tls_key)
        except OSError as e:          # unreadable file, not a PEM file, key and certificate that do not match (SSLError)
            print(f"sre-agent: TLS ({cfg.tls_cert}, {cfg.tls_key}{', ' + cfg.tls_ca if cfg.tls_ca else ''}): {e}",
                  file=sys.stderr)
            return os.EX_CONFIG
        if cfg.tls_ca:
            # only a client holding a certificate of that CA (the portal) gets past the handshake
            ssl_context.verify_mode = ssl.CERT_REQUIRED
            log.info("TLS: mutual (client certificates of %s)", cfg.tls_ca)
        else:
            log.info("TLS: server certificate only (any client with the token)")
    elif cfg.listen[0] not in ('127.0.0.1', '::1', 'localhost'):
        log.warning("plain HTTP on %s: the token and the terminals cross the network in clear", cfg.listen[0])
    if cfg.allowed_clients:
        log.info("clients allowed: %s", ', '.join(str(n) for n in cfg.allowed_clients))
    if args.pub_dir:
        pub_dir = os.path.abspath(args.pub_dir)
        os.makedirs(os.path.join(pub_dir, 'projects'), exist_ok=True)
        # the state of a development agent stays in its own directory, never in a place of the host
        if not cfg.state_dir or _is_under(cfg.state_dir, params.sre_pub_dir) \
                or _is_under(cfg.state_dir, params.agent_state_dir):
            cfg.state_dir = os.path.join(pub_dir, params.agent_former_state_dir_name)
        # the archives of that sre are under its SRE_PUB_DIR too (a site directory elsewhere stays)
        archive_dirs = list(dict.fromkeys(archive_dir_under(d, pub_dir) for d in params.archive_dirs))
        agent = Agent(cfg, pub_dir=pub_dir, projects_dir=os.path.join(pub_dir, 'projects'),
                      extra_env={'SRE_PUB_DIR': pub_dir}, archive_dirs=archive_dirs)
    else:
        cfg.state_dir = state_directory(cfg.state_dir, log)
        agent = Agent(cfg)
    host, port = cfg.listen
    logging.getLogger('sreweb.agent').info("listening on %s:%d, sre = %s", host, port, cfg.sre_exe)
    web.run_app(agent.make_app(), host=host, port=port, ssl_context=ssl_context, print=None)
    return 0


if __name__ == '__main__':
    sys.exit(main())
