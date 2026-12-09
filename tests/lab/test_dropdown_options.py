"""No dropdown of a lab has an option of value '': the core reserves that value for the placeholder it
puts first in every dropdown of a question form (``form_spec.parse_form_description(placeholder=)``,
``params.form_choice_placeholder``), and a dropdown that has one gets no placeholder.

A static read of the lab files, fast: the literal markers ``@@{name:>…}@@`` and the
``@@{{name:>…}}@@`` of the texts given to ``.format()``.  Option lists built by code
(``@@{{name:>{choices}}}@@``) are left to the audit of the review skill (area ``forms``), which
builds the lab.
"""
import re
from pathlib import Path

import pytest

LAB_DIR = Path(__file__).resolve().parents[2] / 'lab' / 'sre'
# group 1 = name, group 2 = the options; one or two braces (a text given to .format())
DROPDOWN_RE = re.compile(r'@@\{\{?([A-Za-z_0-9~]+):>([^{}]*)\}\}?@@')


def lab_files():
    return sorted(p for p in LAB_DIR.rglob('*.py') if '@@' in p.read_text(encoding='utf-8'))


def empty_options(text: str) -> list:
    """``(line, name, option)`` of every literal dropdown option whose value is empty."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in DROPDOWN_RE.finditer(line):
            for option in match.group(2).split('|'):
                value = option.split('>>>', 1)[1] if '>>>' in option else option
                if not value.strip():
                    found.append((number, match.group(1), option))
    return found


def test_the_reader():
    assert empty_options("A @@{a:>x|y}@@ B @@{b:>X>>>x|Y>>>y}@@") == []
    assert empty_options("A @@{a:>Pick>>>|x}@@") == [(1, 'a', 'Pick>>>')]
    assert empty_options("A @@{{a:>x|none>>> }}@@") == [(1, 'a', 'none>>> ')]
    assert empty_options("A @@{{a:>{choices}}}@@") == []         # built by code: the audit's
    assert empty_options("A @@{a:>x||y}@@") == [(1, 'a', '')]


@pytest.mark.skipif(not LAB_DIR.is_dir(), reason="no lab/sre directory")
@pytest.mark.parametrize('path', lab_files(), ids=lambda p: str(p.relative_to(LAB_DIR)))
def test_no_dropdown_option_of_value_empty(path):
    assert empty_options(path.read_text(encoding='utf-8')) == []
