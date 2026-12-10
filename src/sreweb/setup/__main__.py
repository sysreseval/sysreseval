"""``scripts/install-web.sh``: the guided set-up of the web site.

  install-web.sh [portal] [--answers FILE] [--dry-run] [--verbose]
        Set up the site on this machine: the portal, a reverse proxy, the certificates and, as
        answered, the sign-in with an LDAP directory, the database and the agent of this machine.
        Asks its questions (those of the run before are offered again), or takes them from a file
        such as /etc/sreweb/setup.toml.  Run it again to change an answer.
  install-web.sh add-host NAME ADDRESS [--max-projects N] [--mac MAC] [--power] [--instructors-only]
                                       [--portal-address A]... [--renew]
        Add a remote pool host: makes its bundle and adds it to the pool.
  install-web.sh agent --bundle FILE
        On a pool host: set its agent up from the bundle add-host made.
  install-web.sh check
        The checks of the site once more (exit status 1 when one fails).
  install-web.sh renew-certs [--restart-portal]
        New dates for the certificates made here.

Without questions (--answers), the passwords come from the environment: SRE_WEB_SETUP_LDAP_PASSWORD
(the service account of the directory), SRE_WEB_SETUP_DB_PASSWORD (the account of an existing
database), and for the test of the directory SRE_WEB_SETUP_TEST_LOGIN and SRE_WEB_SETUP_TEST_PASSWORD."""
import argparse
import os
import sys

from . import answers as A
from . import layout as L
from .system import SetupError, System

ENV_LDAP_PASSWORD = 'SRE_WEB_SETUP_LDAP_PASSWORD'
ENV_DB_PASSWORD = 'SRE_WEB_SETUP_DB_PASSWORD'
ENV_TEST_LOGIN = 'SRE_WEB_SETUP_TEST_LOGIN'
ENV_TEST_PASSWORD = 'SRE_WEB_SETUP_TEST_PASSWORD'
PROG = 'install-web.sh'


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, description=__doc__.split('\n', 2)[2],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                usage=f"{PROG} [portal | add-host | agent | check | renew-certs] [options]")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--dry-run', action='store_true', help="change nothing: say what would be done")
    common.add_argument('--verbose', action='store_true', help="every command and every file")
    common.add_argument('--tree', default=default_tree(), help=argparse.SUPPRESS)       # the checkout
    common.add_argument('--root', default='/', help=argparse.SUPPRESS)                  # the tests
    sub = p.add_subparsers(dest='command')
    portal = sub.add_parser('portal', parents=[common], help="set the site up (the default)")
    portal.add_argument('--answers', metavar='FILE', help="take the answers from this file, ask nothing")
    add = sub.add_parser('add-host', parents=[common], help="add a remote pool host")
    add.add_argument('name')
    add.add_argument('address')
    add.add_argument('--max-projects', type=int, default=25)
    add.add_argument('--mac', default='', help="its MAC address, for Wake-on-LAN")
    add.add_argument('--power', action='store_true', help="the portal may wake it and power it off")
    add.add_argument('--instructors-only', action='store_true')
    add.add_argument('--portal-address', action='append', default=[], metavar='A',
                     help="the address of this machine as the host sees it (found from the route by default)")
    add.add_argument('--renew', action='store_true', help="a new certificate and bundle for a host already added")
    agent = sub.add_parser('agent', parents=[common], help="on a pool host: take the bundle of add-host")
    agent.add_argument('--bundle', required=True, metavar='FILE')
    sub.add_parser('check', parents=[common], help="the checks of the site")
    renew = sub.add_parser('renew-certs', parents=[common], help="new dates for the certificates made here")
    renew.add_argument('--restart-portal', action='store_true', help="restart the portal on its new certificate")
    return p


def default_tree() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def read_answers(path: str) -> A.Answers:
    try:
        with open(path, encoding='utf-8') as f:
            return A.loads(f.read(), path)
    except OSError as e:
        raise SetupError(f"{path}: {e.strerror}") from e
    except A.AnswersError as e:
        raise SetupError(str(e)) from e


def portal(system: System, lay: L.Layout, args) -> int:
    from . import apply, ask, render
    previous = apply.previous_answers(system, lay)
    held = render.Secrets.from_config(apply.existing_config(system, lay))
    if args.answers:
        answers = read_answers(args.answers)
        given = render.Secrets(ldap_bind_password=os.environ.get(ENV_LDAP_PASSWORD, ''),
                               database_password=os.environ.get(ENV_DB_PASSWORD, ''))
        login, password = os.environ.get(ENV_TEST_LOGIN, ''), os.environ.get(ENV_TEST_PASSWORD, '')
        site = apply.gather(system, lay, answers, given=given, previous=previous,
                            test_login=(lambda: (login, password)) if login else (lambda: None))
    else:
        if not sys.stdin.isatty():
            raise SetupError("the questions need a terminal: answer them there, or give --answers FILE "
                             f"(the form of {lay.answers})")
        asker = ask.Asker(system)
        defaults = previous or A.answers_from_config(apply.existing_config(system, lay))
        other = apply.hand_made_local_host(system, lay)
        possible = apply.labs_installed(system, lay) and not other
        note = f"The agent of this machine is already the pool host {other} of web.toml: left as it is." if other else ''
        try:
            answers, given = ask.portal(asker, defaults, held, pool_host_possible=possible, pool_host_note=note,
                                        pool_host_elsewhere=apply.agent_of_another_portal(system, lay, previous))
        except ask.Stop:
            system.say("Nothing was changed.")
            return 1
        site = apply.gather(system, lay, answers, given=given, previous=previous, confirm=asker.yes,
                            test_login=lambda: ask.test_login(asker),
                            retry_directory=lambda s: ask.retry_directory(asker, s))
    try:
        return apply.run(site)
    except ask.Stop:
        system.say("Stopped.")
        return 1


def check_command(system: System, lay: L.Layout) -> int:
    from . import apply, check
    answers = apply.previous_answers(system, lay)
    if answers is None:
        raise SetupError(f"the site is not set up on this machine ({lay.answers} is not there)")
    site = apply.gather(system, lay, answers, previous=answers)
    return check.report(site, check.every(site))


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ['probe']:                    # run by the Python of the portal: see probe.py
        from . import probe
        return probe.main(argv[1:])
    if not argv or argv[0].startswith('-') and argv[0] not in ('-h', '--help'):
        argv = ['portal', *argv]
    args = parser().parse_args(argv)
    system = System(dry_run=args.dry_run, verbose=args.verbose)
    lay = L.Layout(tree=os.path.abspath(args.tree), root=args.root)
    try:
        if os.geteuid() != 0 and args.root == '/' and not args.dry_run:
            raise SetupError("this must be run as root")
        if args.command == 'portal':
            return portal(system, lay, args)
        if args.command == 'check':
            return check_command(system, lay)
        from . import hosts
        if args.command == 'add-host':
            return hosts.add_host(system, lay, args.name, args.address, max_projects=args.max_projects, mac=args.mac,
                                  power=args.power, instructors_only=args.instructors_only, renew=args.renew,
                                  portal_addresses=args.portal_address)
        if args.command == 'agent':
            return hosts.take_bundle(system, lay, args.bundle)
        if args.command == 'renew-certs':
            return hosts.renew_certificates(system, lay, restart_portal=args.restart_portal)
    except SetupError as e:
        complain(f"{PROG}: {e}")
        return 1
    except KeyboardInterrupt:
        complain(f"\n{PROG}: interrupted")
        return 130
    return 2


def complain(text: str):
    try:
        print(text, file=sys.stderr, flush=True)
    except BrokenPipeError:             # `2>&1 | head`: nobody reads
        pass


if __name__ == '__main__':
    sys.exit(main())
