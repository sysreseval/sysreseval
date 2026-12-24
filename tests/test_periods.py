"""A period as a person writes it (``SRE/periods.py``): a number of seconds, ``"30m"``, ``"4h"``,
``"2d"``, ``"infinity"``; and the lab attribute read with it (``utils.lab_hint_transfer_period``)."""
import math
from types import SimpleNamespace

import pytest

from SRE import params, periods, utils
from SRE.periods import fault, parse_period, period_text


class TestParse:
    @pytest.mark.parametrize('value, seconds', [
        (0, 0.0), (90, 90.0), (1.5, 1.5), (14400, 14400.0),
        ('0', 0.0), ('90', 90.0), ('90s', 90.0), ('30m', 1800.0), ('4h', 14400.0), ('2d', 172800.0),
        ('1.5h', 5400.0), (' 4h ', 14400.0), ('4 h', 14400.0), ('0h', 0.0),
    ])
    def test_a_period(self, value, seconds):
        assert parse_period(value) == seconds
        assert isinstance(parse_period(value), float)
        assert fault(value) is None

    @pytest.mark.parametrize('value', ['infinity', ' infinity ', math.inf, float('inf')])
    def test_one_that_never_ends(self, value):
        assert parse_period(value) == math.inf
        assert fault(value) is None

    @pytest.mark.parametrize('value', [
        True, False, None, -1, -0.5, math.nan, -math.inf, 10 ** 400, -10 ** 400,
        '', ' ', '-4h', '4 hours', '4H', 'h', '4hh', '4h30m',
        'inf', 'Infinity', 'INFINITY', 'never', '1e3', '.5h', '4.h', '٤h', '9' * 400, '9' * 400 + 'd',
        [], {}, ['4h'], b'4h',
    ])
    def test_what_is_none(self, value):
        with pytest.raises(ValueError) as e:
            parse_period(value)
        assert 'not a period' in str(e.value)
        assert fault(value) == f"{periods.EXPECTED} is expected"

    def test_the_word_of_the_message_names_every_form(self):
        for form in ('seconds', '"90s"', '"30m"', '"4h"', '"2d"', '"infinity"'):
            assert form in periods.EXPECTED

    def test_the_grammar_is_the_one_of_the_durations_of_the_web_side_plus_infinity(self):
        """A site that writes "4h" in ``web.toml`` and in a lab means the same time."""
        from sreweb.config import parse_duration
        for text in ('90', '90s', '30m', '4h', '2d', '1.5h'):
            assert parse_period(text) == parse_duration(text, 'x')


class TestText:
    @pytest.mark.parametrize('seconds, text', [
        (14400, '4 h'), (1800, '30 min'), (172800, '2 d'), (90, '90 s'), (5400, '90 min'), (0, '0 s'),
        (1.5, '1.5 s'), (86400, '1 d'), (3600, '1 h'), (60, '1 min'), (59, '59 s'), (math.inf, 'no end'),
    ])
    def test_for_a_message(self, seconds, text):
        assert period_text(seconds) == text


class TestOfALab:
    """The period of a lab: its attribute, else the one of the site."""

    def test_the_names(self):
        assert params.hint_transfer_period_attribute == 'hint_transfer_period'
        assert params.default_hint_transfer_period == '4h'

    def test_a_lab_that_says_nothing_has_the_one_of_the_site(self, monkeypatch):
        assert utils.lab_hint_transfer_period(SimpleNamespace()) == (14400.0, None)
        monkeypatch.setattr(params, 'default_hint_transfer_period', '30m')
        assert utils.lab_hint_transfer_period(SimpleNamespace()) == (1800.0, None)
        assert utils.lab_hint_transfer_period(SimpleNamespace(hint_transfer_period=None)) == (1800.0, None)

    @pytest.mark.parametrize('value, seconds', [('2d', 172800.0), (0, 0.0), ('infinity', math.inf), (600, 600.0)])
    def test_the_attribute_of_the_lab_wins(self, value, seconds):
        assert utils.lab_hint_transfer_period(SimpleNamespace(hint_transfer_period=value)) == (seconds, None)

    @pytest.mark.parametrize('value', [True, '4 hours', -1, ['4h']])
    def test_one_that_cannot_be_read_is_the_one_of_the_site_and_is_told(self, value):
        seconds, said = utils.lab_hint_transfer_period(SimpleNamespace(hint_transfer_period=value))
        assert seconds == 14400.0
        assert said == f"hint_transfer_period = {value!r} of the lab: {periods.EXPECTED} is expected"

    def test_a_site_whose_own_cannot_be_read_gives_none(self, monkeypatch):
        monkeypatch.setattr(params, 'default_hint_transfer_period', 'four hours')
        seconds, said = utils.lab_hint_transfer_period(SimpleNamespace())
        assert seconds == 0.0
        assert said == ("default_hint_transfer_period = 'four hours' of the parameters: "
                        f"{periods.EXPECTED} is expected")
        # the lab's own is still read
        assert utils.lab_hint_transfer_period(SimpleNamespace(hint_transfer_period='1h')) == (3600.0, None)
        # and one that cannot be read either gives none, with the fault of the lab
        seconds, said = utils.lab_hint_transfer_period(SimpleNamespace(hint_transfer_period='x'))
        assert seconds == 0.0 and said.startswith("hint_transfer_period = 'x' of the lab")
