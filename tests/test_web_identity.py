"""Tests of sreweb.identity: the identity of a web user and its transport in headers."""
import pytest

from SRE import access
from sreweb import identity as ident
from sreweb.identity import Identity, IdentityError, encode_header_text, decode_header_text


def test_login_regex_is_the_one_of_sre_access():
    assert ident.VALID_LOGIN.pattern == access._VALID_USERNAME.pattern


def test_the_container_engines_are_those_of_sre():
    """The portal does not import SRE: it has its own list of the engines, and the names of the
    keys the CLI prints."""
    from SRE import params
    assert ident.CONTAINER_ENGINES == params.container_engines
    assert ident.LAB_ENGINES_KEY == params.lab_list_engines_key
    # the engine whose projects the agent measures in a virtual machine, and the portal counts apart
    assert ident.ENGINE_KATHARA_KVM == params.container_engine_kathara_kvm in ident.CONTAINER_ENGINES


def test_the_words_of_the_cables_are_those_of_sre():
    """What the agent tells of the cables of a lab on its host (SRE/engine/network_plugin.py), read
    by the portal under its own names."""
    from SRE import params
    assert ident.STATUS_NETWORK == params.status_network_keyword
    assert ident.NETWORK_VERDICTS == params.network_check_verdicts
    for name in ('verdict', 'version', 'expected', 'modes', 'reference', 'enabled', 'error', 'seen_at', 'path',
                 'docker'):
        assert getattr(ident, f'NETWORK_{name.upper()}') == getattr(params, f'network_check_{name}_keyword')
    for name in ('current', 'newer', 'older', 'unversioned', 'no_cable', 'no_plugin', 'cable', 'unknown'):
        assert getattr(ident, f'NETWORK_{name.upper()}') == getattr(params, f'network_check_{name}')
    assert ident.NETWORK_ERROR_VERDICT == params.network_check_error
    # the verdicts `sre-web-tool list` and the Pool page call a problem
    assert set(ident.NETWORK_HUBS) == {params.network_check_no_cable, params.network_check_no_plugin}
    assert set(ident.NETWORK_OUTDATED) == {params.network_check_older, params.network_check_unversioned}


class TestIdentity:
    def test_round_trip_through_headers(self):
        me = Identity(login='dupont', fullname='Émile Dupont', email='e.dupont@example.org', role='instructor',
                      language='fr', anonymous=False, view='instructor', group='Génie info', administrator=True)
        headers = me.headers()
        assert headers[ident.HEADER_LOGIN] == 'dupont' and headers[ident.HEADER_VIEW] == 'instructor'
        assert headers[ident.HEADER_ADMINISTRATOR] == '1'
        assert headers[ident.HEADER_FULLNAME] == encode_header_text('Émile Dupont')
        assert decode_header_text(headers[ident.HEADER_FULLNAME]) == 'Émile Dupont'
        assert decode_header_text(headers[ident.HEADER_GROUP]) == 'Génie info'
        assert Identity.from_headers(headers) == me
        assert all(v.isascii() for v in headers.values())
        # an agent fed by a portal without the group header (an older version) sees no group
        assert Identity.from_headers({k: v for k, v in headers.items() if k != ident.HEADER_GROUP}).group == ''
        # or without the administrator header: not one
        older = Identity.from_headers({k: v for k, v in headers.items() if k != ident.HEADER_ADMINISTRATOR})
        assert older.administrator is False and older.is_instructor

    def test_defaults_and_dict(self):
        me = Identity.from_headers({ident.HEADER_LOGIN: 'guest-1a2b3c4d', ident.HEADER_ANONYMOUS: '1'})
        assert me.anonymous and me.role == 'student' and me.view == 'student' and me.language == 'en'
        assert me.to_dict() == {'login': 'guest-1a2b3c4d', 'fullname': '', 'email': '', 'role': 'student',
                                'language': 'en', 'anonymous': True, 'group': '', 'administrator': False}
        assert not me.is_instructor and not me.instructor_view and not me.administrator

    def test_participant(self):
        """The flag of a student on a project somebody shares with them: the portal's word to
        the agent, request by request; never told to the browser nor kept in the cookie."""
        bob = Identity(login='bob', fullname='Bob B', group='INFO1')
        assert bob.participant is False and bob.headers()[ident.HEADER_PARTICIPANT] == '0'
        partner = bob.as_participant()
        assert partner.participant is True and partner.login == 'bob' and partner != bob
        assert partner.headers()[ident.HEADER_PARTICIPANT] == '1'
        assert Identity.from_headers(partner.headers()) == partner
        assert Identity.from_headers(bob.headers()) == bob
        # a portal older than the flag sends no header: not a participant
        older = {k: v for k, v in partner.headers().items() if k != ident.HEADER_PARTICIPANT}
        assert Identity.from_headers(older) == bob
        assert 'participant' not in partner.to_dict() and partner.to_dict() == bob.to_dict()
        with pytest.raises(IdentityError, match='never a participant'):
            Identity(login='prof', role='instructor').as_participant()

    def test_spectator(self):
        """The flag of a student watching a presentation, relayed under the presenter's identity:
        the portal's word to the agent, request by request; never told to the browser nor kept
        in the cookie.  The identity it marks is the presenter's, an instructor's."""
        prof = Identity(login='prof', fullname='Pr. Of', role='instructor', view='instructor')
        assert prof.spectator is False and prof.headers()[ident.HEADER_SPECTATOR] == '0'
        watched = prof.as_spectator()
        assert watched.spectator is True and watched.login == 'prof' and watched != prof
        assert watched.is_instructor and watched.instructor_view      # still the presenter's role and view
        assert watched.headers()[ident.HEADER_SPECTATOR] == '1'
        assert Identity.from_headers(watched.headers()) == watched
        assert Identity.from_headers(prof.headers()) == prof
        # a portal older than the flag sends no header: the presenter, as before
        older = {k: v for k, v in watched.headers().items() if k != ident.HEADER_SPECTATOR}
        assert Identity.from_headers(older) == prof
        assert 'spectator' not in watched.to_dict() and watched.to_dict() == prof.to_dict()
        with pytest.raises(IdentityError, match='never a participant'):
            Identity(login='bob').as_participant().as_spectator()

    def test_clean_group(self):
        assert ident.clean_group(' INFO1 ') == 'INFO1' and ident.clean_group(None) == ''
        assert ident.clean_group('a\x00b\x7fc\x85 ') == 'abc'
        assert ident.clean_group('x' * 100) == 'x' * ident.MAX_GROUP_LENGTH
        assert ident.clean_group('y' * 63 + '  z') == 'y' * 63      # the cut falls on a blank

    def test_case_insensitive_mapping(self):
        CIMultiDict = pytest.importorskip('multidict').CIMultiDict   # comes with aiohttp
        headers = CIMultiDict({'x-sre-login': 'alice', 'x-sre-role': 'student'})
        assert Identity.from_headers(headers).login == 'alice'

    @pytest.mark.parametrize('kwargs', [
        dict(login=''), dict(login='../x'), dict(login='a b'), dict(login='x' * 65), dict(login='é'),
        dict(login='ok', role='root'), dict(login='ok', view='instructor'),   # student with the instructor view
        dict(login='ok', administrator=True),                                  # a student administrator
        dict(login='ok', role='instructor', participant=True),                 # an instructor is never a participant
        dict(login='ok', participant=True, spectator=True),                    # one or the other
        dict(login='ok', language='french!'),
    ])
    def test_refused(self, kwargs):
        with pytest.raises(IdentityError):
            Identity(**kwargs)

    def test_missing_or_bad_headers(self):
        with pytest.raises(IdentityError, match='missing'):
            Identity.from_headers({})
        with pytest.raises(IdentityError):
            Identity.from_headers({ident.HEADER_LOGIN: 'ok', ident.HEADER_FULLNAME: '%%%'})

    def test_with_view(self):
        me = Identity(login='prof', role='instructor')
        assert me.with_view('instructor').instructor_view and not me.instructor_view

    def test_with_administrator(self):
        prof = Identity(login='prof', role='instructor')
        assert prof.with_administrator(True).administrator and not prof.administrator
        assert not prof.with_administrator(False).administrator
        assert not prof.with_administrator(True).with_administrator(False).administrator
        student = Identity(login='stu')
        assert not student.with_administrator(True).administrator          # never a student
        granted = prof.with_administrator(True)
        assert granted.to_dict()['administrator'] is True and Identity.from_headers(granted.headers()) == granted
