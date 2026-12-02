"""No module of the sources reads a global name that nothing defines: what raises ``NameError``
only when the line runs, in a command no unit test happens to run.  (From 2026-11-28 to
2026-12-01 ``sre eval-exam`` and ``sre end-exam`` did: ``evaluation_groups`` used without its
import, and the exam series run on a fake ``sre``.)"""
import builtins
import symtable
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
#: the directories whose Python files are read (the lab files import their library with `*`)
DIRECTORIES = ('src', 'lib', 'scripts')
SKIPPED_DIRECTORIES = {'__pycache__', 'venv', 'vendor', 'node_modules'}
#: ``__conditional_annotations__``: from Python 3.14 (forky) on, the compiler reads it in every module
#: with an annotated global (``CACHE: dict = {}``) and defines it itself (the 0.21.0 forky build failed on it)
KNOWN = set(dir(builtins)) | {'__file__', '__name__', '__doc__', '__package__', '__spec__', '__builtins__',
                              '__loader__', '__path__', '__debug__', '__class__', '__annotations__',
                              '__conditional_annotations__'}


def _scopes(table):
    yield table
    for child in table.get_children():
        yield from _scopes(child)


def undefined_names(source: str, name: str = '<source>') -> list:
    """The ``(name, scope)`` pairs of *source* read as globals that nothing defines: no import,
    assignment, ``def`` or ``class`` at the top of the module, no ``global`` assigned in a
    function, no builtin.  A module with a star import is not judged: its names cannot be told."""
    top = symtable.symtable(source, name, 'exec')
    if 'import *' in source:
        return []
    defined = {s.get_name() for s in top.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()}
    for scope in _scopes(top):
        defined |= {s.get_name() for s in scope.get_symbols() if s.is_declared_global() and s.is_assigned()}
    found = set()
    for scope in _scopes(top):
        for s in scope.get_symbols():
            if not s.is_referenced() or s.get_name() in defined or s.get_name() in KNOWN:
                continue
            if scope is top or s.is_global():
                found.add((s.get_name(), 'module' if scope is top else scope.get_name()))
    return sorted(found)


def python_files(directory: str) -> list:
    return sorted(path for path in (ROOT / directory).rglob('*.py')
                  if not SKIPPED_DIRECTORIES & set(path.relative_to(ROOT).parts))


class TestTheCheckItself:
    def test_a_name_used_without_its_import(self):
        source = "from .eval import do_eval\n\ndef action():\n    for group in evaluation_groups([]):\n        do_eval(group)\n"
        assert undefined_names(source) == [('evaluation_groups', 'action')]

    def test_what_defines_a_name(self):
        source = ("import os\nfrom a import b as c\nLIMIT = 3\n\ndef helper():\n    return LIMIT\n\n"
                  "class Thing:\n    def run(self, value=None):\n        global made\n        made = c(value)\n"
                  "        return [helper() for _ in range(len(os.sep))], made, __file__\n\n"
                  "def later():\n    return made\n")
        assert undefined_names(source) == []

    def test_a_name_read_at_the_top_and_in_a_nested_function(self):
        source = "print(missing)\n\ndef outer():\n    def inner():\n        return other\n    return inner\n"
        assert undefined_names(source) == [('missing', 'module'), ('other', 'inner')]

    def test_an_annotated_global(self):
        source = "from typing import Dict\nCACHE: Dict[str, int] = {}\n\ndef get(key):\n    return CACHE.get(key)\n"
        assert undefined_names(source) == []

    def test_a_star_import_is_not_judged(self):
        assert undefined_names("from lib_sre import *\n\ndef f():\n    return Grade0\n") == []


@pytest.mark.parametrize('directory', DIRECTORIES)
def test_no_name_is_read_without_being_defined(directory):
    files = python_files(directory)
    assert files, directory
    found = []
    for path in files:
        for name, scope in undefined_names(path.read_text(encoding='utf-8'), str(path)):
            found.append(f"{path.relative_to(ROOT)}: {name} (in {scope})")
    assert not found, "\n".join(found)
