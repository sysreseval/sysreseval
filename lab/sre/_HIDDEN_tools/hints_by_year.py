"""The levels of the hints by year of study: an example of a script that adjusts the parameters
of a project when it starts (``adjust_parameters``).

The students of the first year are offered the first two levels of the hints of each question,
those of the second year the first level alone.  The year is read in the LDAP directory of the
site, in the ``departmentNumber`` of the student: ``1A``, ``1B``... in the first year, ``2A``,
``2B``... in the second.  Everybody else gets the lab as its files give it, and so does
everybody while the directory does not answer.

To use it: copy it into a hidden directory of your own (``sre update`` replaces ``lab/sre/``),
write the server and the base of your directory below, and name the copy in the ``titles.json``
of the directory of the labs, the path being relative to that directory::

    {"@attributes": {"*": {"adjust_parameters": "../_HIDDEN_tools/hints_by_year.py"}}}

then try it with the login of a student of each year::

    sre check /opt/sre/lab/s4/dhcp.py --for-user alice --for-user bob

``nothing adjusted`` for one of them means that the directory was not reached (its address, its
certificate, the base) or that it gives no such ``departmentNumber`` for that login.

It needs the Python library ldap3 (the package ``python3-ldap3`` of Debian; a checkout has it in
its ``venv``).
"""
import re
import ssl

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

# The directory of the site, read without an account
LDAP_URI = "ldaps://ldap.example.org"
SEARCH_BASE = "ou=people,dc=example,dc=org"
TIMEOUT = 5                 # whole seconds: a student waits for the answer

# The beginning of the departmentNumber (a regular expression), the highest level of the hints
MAX_HINT_LEVELS = [
    (r"1.", 2),             # first year
    (r"2.", 1),             # second year
]


def department_of(login):
    """The ``departmentNumber`` of *login* (its first value), ``""`` without one."""
    server = ldap3.Server(LDAP_URI, get_info=ldap3.NONE, connect_timeout=TIMEOUT,
                          tls=ldap3.Tls(validate=ssl.CERT_REQUIRED))
    with ldap3.Connection(server, auto_bind=True, receive_timeout=TIMEOUT) as connection:
        connection.search(SEARCH_BASE, f"(uid={escape_filter_chars(login)})", attributes=["departmentNumber"])
        for entry in connection.entries:
            for value in entry["departmentNumber"].values:
                return str(value)
    return ""


def adjust_parameters(context):
    if context.privileged or context.debug_project:
        return None                                 # an instructor's project: the lab as it is
    try:
        department = department_of(context.user)
    except LDAPException:
        return None                                 # no answer: the lab as it is
    for beginning, level in MAX_HINT_LEVELS:
        if re.match(beginning, department):
            return {"max_hint_level": level}
    return None                                     # neither year: the lab as it is
