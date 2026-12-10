"""What only the Python of the portal can tell (its venv on the machine, its image in the
Compose stack): the modules it has, a test login in the directory, a connection to the database.
Run by ``python3 src/sre_web_setup.py probe ...``; each prints one JSON object.

  probe modules NAME...       {"missing": [the modules that cannot be imported]}
  probe ldap CONFIG           the login and the password as a JSON object on the standard input;
                              {"ok": bool, "error": str, "login": ..., "fullname": ..., "email": ...,
                               "role": ..., "group": ..., "administrator": bool}
  probe database CONFIG       {"ok": bool, "error": str}

CONFIG is a ``web.toml`` (the staged one: what the portal is about to be given)."""
import importlib
import json
import sys


def modules(names) -> dict:
    missing = []
    for name in names:
        try:
            importlib.import_module(name)
        except ImportError:
            missing.append(name)
    return {'missing': missing}


def ldap_login(config_file: str, login: str, password: str) -> dict:
    """What the portal would answer to this login: the identity, or why there is none."""
    from ..config import ConfigError, load_web_config
    try:
        cfg = load_web_config(config_file)
    except ConfigError as e:
        return {'ok': False, 'error': str(e)}
    from ..portal.auth_ldap import LdapAuthenticator, LdapError, LdapRoleResolver
    try:
        identity = LdapAuthenticator(cfg.auth.ldap)._authenticate(login, password, 'en')
        if identity is None:
            return {'ok': False, 'error': "the directory does not know this login, or the password is wrong"}
        # the Apache sign-in asks the directory about a login Apache authenticated: the same answer
        lookup = LdapRoleResolver(cfg.auth.ldap).resolve(identity.login)
    except LdapError as e:
        return {'ok': False, 'error': str(e)}
    except ConfigError as e:          # the ldap3 module is missing
        return {'ok': False, 'error': str(e)}
    return {'ok': True, 'error': '', 'login': identity.login, 'fullname': identity.fullname,
            'email': identity.email, 'role': identity.role, 'group': identity.group,
            'administrator': bool(lookup.administrator or identity.administrator),
            'same_role_for_apache': lookup.role == identity.role}


def database(config_file: str) -> dict:
    from ..config import ConfigError, load_web_config
    try:
        cfg = load_web_config(config_file)
        db = cfg.access_log.database
        if not db.enabled:
            return {'ok': False, 'error': "no database in this configuration"}
        from ..portal.accessdb import connector
        connect, _ = connector(db)
    except ConfigError as e:
        return {'ok': False, 'error': str(e)}
    try:
        connection = connect()
    except Exception as e:            # whatever the driver raises: the text is what the administrator needs
        return {'ok': False, 'error': str(e)}
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            cursor.fetchall()
    except Exception as e:
        return {'ok': False, 'error': str(e)}
    finally:
        connection.close()
    return {'ok': True, 'error': ''}


def main(argv) -> int:
    what, rest = (argv[0] if argv else ''), argv[1:]
    if what == 'modules':
        result = modules(rest)
    elif what == 'ldap' and len(rest) == 1:
        try:
            asked = json.loads(sys.stdin.read())
            login, password = asked['login'], asked['password']
        except (ValueError, KeyError, TypeError):
            print("probe ldap: a JSON object with login and password is expected on the standard input", file=sys.stderr)
            return 2
        result = ldap_login(rest[0], login, password)
    elif what == 'database' and len(rest) == 1:
        result = database(rest[0])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(result))
    return 0
