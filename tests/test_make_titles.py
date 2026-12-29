"""Tests for ``sre make-titles``: title extraction, output layout, error tolerance, the rerun
on an existing titles.json (its options, its order and its sub-directory entries kept, the labs
no longer there dropped, the new ones appended), ``--directories`` (the sub-directories of
the lab tree listed in the titles.json of their parent), the computed options, and
``--keep-titles`` (the titles written in the file kept)."""
import ast
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params, utils
from SRE.command.make_titles import action_make_titles
from SRE.utils import get_lab_list_with_titles


def _write(path: Path, body: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


def _read_titles(path: Path) -> dict:
    return json.loads(path.read_text())


class TestNonRecursive:
    def test_plain_string_title(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', 'title = "Lab A"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        data = _read_titles(tmp_lab_dir / 'titles.json')
        assert data == {"a.py": "Lab A"}

    def test_default_language_respected(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', 'default_language = "fr"\ntitle = "Mon TP"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"a.py": "Mon TP"}

    def test_translated_text_title(self, tmp_lab_dir):
        body = (
            'from SRE.common import TranslatedText\n'
            'title = TranslatedText({"en": "Static routing", "fr": "Routage statique"})\n'
        )
        _write(tmp_lab_dir / 'a.py', body)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {
            "a.py": {"en": "Static routing", "fr": "Routage statique"}}

    def test_single_language_translated_text_collapses_to_string(self, tmp_lab_dir):
        body = (
            'from SRE.common import TranslatedText\n'
            'title = TranslatedText({"fr": "DNS 1"})\n'
        )
        _write(tmp_lab_dir / 'a.py', body)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"a.py": "DNS 1"}

    def test_directory_lab_title(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'tp_ssh' / 'srelab.py', 'title = "SSH lab"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"tp_ssh": "SSH lab"}

    def test_missing_title_attr_is_skipped(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', 'title = "Lab A"\n')
        _write(tmp_lab_dir / 'b.py', '# no title here\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"a.py": "Lab A"}

    def test_broken_module_is_logged_and_skipped(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'good.py', 'title = "Good"\n')
        _write(tmp_lab_dir / 'broken.py', 'raise RuntimeError("boom")\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"good.py": "Good"}
        err = capsys.readouterr().err
        assert "broken.py" in err

    def test_does_not_recurse_into_subdirs(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', 'title = "Lab A"\n')
        _write(tmp_lab_dir / 'sub' / 'b.py', 'title = "Lab B"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"a.py": "Lab A"}
        assert not (tmp_lab_dir / 'sub' / 'titles.json').exists()


class TestRecursive:
    def test_one_titles_file_per_directory(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'sre' / 'a.py', 'title = "Lab A"\n')
        _write(tmp_lab_dir / 's4' / 'b.py', 'title = "Lab B"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        assert _read_titles(tmp_lab_dir / 'sre' / 'titles.json') == {"a.py": "Lab A"}
        assert _read_titles(tmp_lab_dir / 's4' / 'titles.json') == {"b.py": "Lab B"}


class TestOutputFile:
    def test_writes_to_override_path(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', 'title = "Lab A"\n')
        target = tmp_path / 'custom.json'
        action_make_titles(str(tmp_lab_dir), output_file=str(target), recursive=False)
        assert _read_titles(target) == {"a.py": "Lab A"}
        assert not (tmp_lab_dir / 'titles.json').exists()


class TestRerun:
    """A second run merges into the existing titles.json instead of replacing it."""

    def test_options_and_manual_order_kept_new_labs_appended(self, tmp_lab_dir):
        for name, title in (('a', 'A'), ('b', 'B'), ('c', 'C')):
            _write(tmp_lab_dir / f'{name}.py', f'title = "{title}"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "c.py": "Old C", "a.py": "A"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        data = _read_titles(tmp_lab_dir / 'titles.json')
        assert list(data) == ['@sort', 'c.py', 'a.py', 'b.py']
        assert data == {"@sort": "manual", "c.py": "C", "a.py": "A", "b.py": "B"}

    def test_removed_lab_dropped_subdirectories_kept(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 's4' / 'x.py', 'title = "X"\n')
        (tmp_lab_dir / 's2').mkdir()                                  # a directory without lab
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"ghost.py": "Ghost", "s4": {"en": "Semester 4"}, "s2": None, "a.py": "A",
             "nowhere": None}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        data = _read_titles(tmp_lab_dir / 'titles.json')
        assert list(data) == ['s4', 's2', 'a.py']
        assert data == {"s4": {"en": "Semester 4"}, "s2": None, "a.py": "A"}
        assert not (tmp_lab_dir / 's4' / 'titles.json').exists()

    def test_lab_without_title_keeps_the_hand_written_one(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', '# no title here\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"b.py": "Hand"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "Hand"}

    def test_fresh_file_in_name_order_languages_sorted(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'z.py', 'from SRE.common import TranslatedText\n'
                                     'title = TranslatedText({"fr": "Zed", "en": "Z"})\n')
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        data = _read_titles(tmp_lab_dir / 'titles.json')
        assert list(data) == ['a.py', 'z.py'] and list(data['z.py']) == ['en', 'fr']

    def test_output_file_merges_the_existing_one(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        target = tmp_path / 'custom.json'
        target.write_text(json.dumps({"@sort": "title", "a.py": "Old"}))
        action_make_titles(str(tmp_lab_dir), output_file=str(target), recursive=False)
        data = _read_titles(target)
        assert list(data) == ['@sort', 'a.py', 'b.py']
        assert data == {"@sort": "title", "a.py": "A", "b.py": "B"}

    def test_invalid_sort_value_warned_and_kept(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@sort": "bogus"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"@sort": "bogus", "a.py": "A"}
        err = capsys.readouterr().err
        assert "@sort" in err and "bogus" in err and "manual" in err

    def test_malformed_existing_file_warned_and_replaced(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        (tmp_lab_dir / 'titles.json').write_text("{not json")
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"a.py": "A"}
        assert "unreadable" in capsys.readouterr().err

    def test_recursive_updates_a_directory_without_titled_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'sre' / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 's4' / 'b.py', '# no title here\n')
        (tmp_lab_dir / 's4' / 'titles.json').write_text(json.dumps(
            {"@sort": "title", "ghost.py": "G", "b.py": "Hand"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        assert _read_titles(tmp_lab_dir / 's4' / 'titles.json') == {"@sort": "title", "b.py": "Hand"}
        assert _read_titles(tmp_lab_dir / 'sre' / 'titles.json') == {"a.py": "A"}

    def test_recursive_creates_no_empty_file(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 's4' / 'b.py', '# no title here\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        assert not (tmp_lab_dir / 's4' / 'titles.json').exists()
        assert not (tmp_lab_dir / 'titles.json').exists()
        assert "no title found" in capsys.readouterr().err


def _tree_of(tmp_lab_dir):
    """The lab tree as `sre list --with-titles` gives it, the exam-only entries included, read
    afresh (the titles.json files are cached per process)."""
    utils._titles_cache.clear()
    try:
        return get_lab_list_with_titles(include_exam_only_labs=True)
    finally:
        utils._titles_cache.clear()


class TestDirectories:
    """``-d`` / ``--directories``: the sub-directories of the lab tree are listed in the
    titles.json of their parent, without title (null) until one is written by hand.  Without the
    option nothing changes: the tests above run without it."""

    def test_fresh_file_lists_the_subdirectories_first(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', 'title = "Lab B"\n')
        _write(tmp_lab_dir / 'a.py', '# no title here\n')
        _write(tmp_lab_dir / 's4' / 'x.py', 'title = "X"\n')
        _write(tmp_lab_dir / 'archive' / 'old' / 'y.py', '# no title here\n')   # a lab deeper
        _write(tmp_lab_dir / '_DRAFT_x' / 'z.py', 'title = "Z"\n')             # exam-only: listed
        _write(tmp_lab_dir / 'tp_ssh' / 'srelab.py', 'title = "SSH lab"\n')     # a lab, not a directory
        _write(tmp_lab_dir / 'tp_ssh' / 'initial' / 'all' / 'motd', 'hello\n')
        (tmp_lab_dir / 'empty' / 'deeper').mkdir(parents=True)                  # no lab below
        _write(tmp_lab_dir / '__pycache__' / 'b.cpython-313.pyc', '')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        data = _read_titles(tmp_lab_dir / 'titles.json')
        assert list(data) == ['_DRAFT_x', 'archive', 's4', 'b.py', 'tp_ssh']
        assert data == {"_DRAFT_x": None, "archive": None, "s4": None, "b.py": "Lab B",
                        "tp_ssh": "SSH lab"}
        assert not (tmp_lab_dir / 's4' / 'titles.json').exists()             # not recursive

    def test_without_the_option_no_subdirectory_is_listed(self, tmp_lab_dir):
        _write(tmp_lab_dir / 's4' / 'week1' / 'x.py', 'title = "X"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        assert not (tmp_lab_dir / 'titles.json').exists()
        assert not (tmp_lab_dir / 's4' / 'titles.json').exists()
        assert _read_titles(tmp_lab_dir / 's4' / 'week1' / 'titles.json') == {"x.py": "X"}

    def test_recursive_writes_every_level_with_its_direct_children(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 's4' / 'week1' / 'x.py', 'title = "X"\n')
        _write(tmp_lab_dir / 's4' / 'week2' / 'y.py', '# no title here\n')
        _write(tmp_lab_dir / 'sre' / 'a.py', 'title = "A"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True, directories=True)
        # the root and s4 hold directories only: they get their file too
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"s4": None, "sre": None}
        assert _read_titles(tmp_lab_dir / 's4' / 'titles.json') == {"week1": None, "week2": None}
        assert _read_titles(tmp_lab_dir / 's4' / 'week1' / 'titles.json') == {"x.py": "X"}
        assert _read_titles(tmp_lab_dir / 'sre' / 'titles.json') == {"a.py": "A"}
        assert not (tmp_lab_dir / 's4' / 'week2' / 'titles.json').exists()   # nothing to write
        err = capsys.readouterr().err
        assert f"wrote 2 title(s) to {tmp_lab_dir / 'titles.json'} " \
               "(sub-directories without a title: s4, sre)" in err
        assert f"wrote 1 title(s) to {tmp_lab_dir / 'sre' / 'titles.json'}\n" in err

    def test_rerun_keeps_the_entries_and_places_the_new_directories(self, tmp_lab_dir, capsys):
        for name in ('a', 'b'):
            _write(tmp_lab_dir / f'{name}.py', f'title = "{name.upper()}"\n')
        for name in ('s1', 's2', 's3', 's4'):
            _write(tmp_lab_dir / name / 'x.py', 'title = "X"\n')
        (tmp_lab_dir / 'gone').mkdir()                                # listed, no lab any more
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps(
            {"@sort": "manual", "b.py": "Old B", "s3": {"fr": "Semestre 3", "en": "Semester 3"},
             "gone": None, "a.py": "A", "ghost": "Ghost"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        data = _read_titles(target)
        # the new directories by name after the last directory entry, nothing else moved
        assert list(data) == ['@sort', 'b.py', 's3', 'gone', 's1', 's2', 's4', 'a.py']
        assert data == {"@sort": "manual", "b.py": "B", "s3": {"en": "Semester 3", "fr": "Semestre 3"},
                        "gone": None, "s1": None, "s2": None, "s4": None, "a.py": "A"}
        assert "(sub-directories without a title: s1, s2, s4)" in capsys.readouterr().err
        # a title written by hand afterwards, a second run: the file is left as it is
        data["s1"] = "Semester 1"
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
        before = target.read_bytes()
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        assert target.read_bytes() == before
        assert "(sub-directories without a title: s2, s4)" in capsys.readouterr().err
        # and a run without the option keeps the directory entries, adding none
        _write(tmp_lab_dir / 's5' / 'x.py', 'title = "X"\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert target.read_bytes() == before
        assert "sub-directories" not in capsys.readouterr().err

    def test_new_directories_come_first_in_a_file_listing_labs_only(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 's4' / 'x.py', 'title = "X"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@sort": "title", "a.py": "A"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        data = _read_titles(tmp_lab_dir / 'titles.json')
        assert list(data) == ['@sort', 's4', 'a.py'] and data["s4"] is None

    def test_output_file(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', 'title = "Lab A"\n')
        _write(tmp_lab_dir / 's4' / 'x.py', 'title = "X"\n')
        target = tmp_path / 'custom.json'
        action_make_titles(str(tmp_lab_dir), output_file=str(target), recursive=False,
                           directories=True)
        assert _read_titles(target) == {"s4": None, "a.py": "Lab A"}
        assert not (tmp_lab_dir / 'titles.json').exists()

    @pytest.mark.parametrize('mode', ['name', 'manual', 'title'])
    def test_the_lab_tree_is_the_same_afterwards(self, tmp_lab_dir, mode):
        """The null entries change nothing in what `sre list --with-titles` gives."""
        for name in ('m.py', 'c.py', 's4/x.py', 's4/deep/y.py', 'a1/x.py', 'late/x.py'):
            _write(tmp_lab_dir / name, f'title = "{name}"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": mode, "m.py": "M", "late": {"en": "Late"}, "c.py": "C"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        before = _tree_of(tmp_lab_dir)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True, directories=True)
        assert _read_titles(tmp_lab_dir / 'titles.json')["a1"] is None
        assert _read_titles(tmp_lab_dir / 's4' / 'titles.json')["deep"] is None
        assert _tree_of(tmp_lab_dir) == before

    def test_a_directory_that_two_names_lead_to(self, tmp_lab_dir, tmp_path, capsys):
        """A course links a directory of labs: `-r -d` meets that directory under both names.
        Its one titles.json is the file a run on the directory alone writes, each parent lists
        the name it has for it, and a second run changes no file."""
        _write(tmp_lab_dir / 'sre' / 'routing' / 'ospf.py', 'title = "OSPF"\n')
        _write(tmp_lab_dir / 'sre' / 'routing' / 'deep' / 'bgp.py', 'title = "BGP"\n')
        _write(tmp_lab_dir / 'r405' / 'own.py', 'title = "Own"\n')
        (tmp_lab_dir / 'r405' / 'this_week').symlink_to(Path('..') / 'sre' / 'routing')
        alone = tmp_path / 'alone'
        _write(alone / 'ospf.py', 'title = "OSPF"\n')
        _write(alone / 'deep' / 'bgp.py', 'title = "BGP"\n')
        action_make_titles(str(alone), output_file=None, recursive=True, directories=True)

        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True, directories=True)
        routing = tmp_lab_dir / 'sre' / 'routing'
        assert (routing / 'titles.json').read_bytes() == (alone / 'titles.json').read_bytes()
        assert (routing / 'deep' / 'titles.json').read_bytes() == (alone / 'deep' / 'titles.json').read_bytes()
        assert _read_titles(routing / 'titles.json') == {"deep": None, "ospf.py": "OSPF"}
        assert _read_titles(tmp_lab_dir / 'sre' / 'titles.json') == {"routing": None}
        assert _read_titles(tmp_lab_dir / 'r405' / 'titles.json') == {"this_week": None, "own.py": "Own"}
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"r405": None, "sre": None}
        assert [entry['name'] for entry in _tree_of(tmp_lab_dir)] == [
            'r405', 'r405/this_week', 'r405/this_week/deep', 'r405/this_week/deep/bgp.py',
            'r405/this_week/ospf.py', 'r405/own.py',
            'sre', 'sre/routing', 'sre/routing/deep', 'sre/routing/deep/bgp.py', 'sre/routing/ospf.py']

        files = sorted(tmp_lab_dir.rglob('titles.json'))
        before = [f.read_bytes() for f in files]
        capsys.readouterr()
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True, directories=True)
        assert sorted(tmp_lab_dir.rglob('titles.json')) == files
        assert [f.read_bytes() for f in files] == before


class TestSubtitles:
    """The subtitles of the manual order ("@subtitle…" keys written among the entries) are
    positional: a rerun keeps each one where it is, unlike the options, which come first."""

    ROUTING = {"fr": "Routage", "en": "Routing"}

    def _labs(self, tmp_lab_dir, *names):
        for name in names:
            _write(tmp_lab_dir / name, f'title = "{Path(name).stem.upper()}"\n')

    def test_subtitles_stay_in_place(self, tmp_lab_dir, capsys):
        self._labs(tmp_lab_dir, 'dhcp.py', 'dns.py', 'ospf.py', 'rip.py')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps(
            {"@subtitle addressing": "Addressing", "dns.py": "Old", "dhcp.py": "DHCP", "@sort": "manual",
             "@subtitle routing": self.ROUTING, "rip.py": "RIP", "gone.py": "Gone", "@future": 1}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        data = _read_titles(target)
        # the options first, as before; the subtitles among the entries; the new lab at the end
        assert list(data) == ['@sort', '@future', '@subtitle addressing', 'dns.py', 'dhcp.py',
                              '@subtitle routing', 'rip.py', 'ospf.py']
        assert data["@subtitle addressing"] == "Addressing" and data["dns.py"] == "DNS"
        assert data["@subtitle routing"] == {"en": "Routing", "fr": "Routage"}
        assert list(data["@subtitle routing"]) == ['en', 'fr']         # languages sorted, as a title
        assert "wrote 4 title(s)" in capsys.readouterr().err           # the subtitles are no titles
        before = target.read_bytes()
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert target.read_bytes() == before                           # a second run changes nothing

    def test_the_subtitle_of_a_group_gone_is_kept(self, tmp_lab_dir):
        self._labs(tmp_lab_dir, 'a.py')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "@subtitle 1": "One", "gone.py": "Gone", "@subtitle 2": "Two", "a.py": "A"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert list(_read_titles(tmp_lab_dir / 'titles.json')) == ['@sort', '@subtitle 1', '@subtitle 2', 'a.py']

    def test_the_tree_shown_is_the_same_after_a_rerun(self, tmp_lab_dir):
        self._labs(tmp_lab_dir, 'a.py', 'b.py', 'c.py', 's4/x.py')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "@subtitle 1": "One", "c.py": "C", "s4": "Semester 4",
             "@subtitle 2": self.ROUTING, "a.py": "A"}))
        def shown():        # the names in their order, each with the subtitle before it
            return [(e["name"], e.get("subtitle")) for e in _tree_of(tmp_lab_dir)]

        before = shown()
        assert before == [('s4', "One"), ('s4/x.py', None), ('c.py', None), ('a.py', self.ROUTING), ('b.py', None)]
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        assert shown() == before                        # the run only wrote the titles of the labs

    def test_a_subtitle_without_text_is_kept_and_warned_about(self, tmp_lab_dir, capsys):
        self._labs(tmp_lab_dir, 'a.py', 'b.py')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({"@sort": "manual", "@subtitle 1": None, "b.py": "B",
                                      "@subtitle 2": {"en": ""}, "a.py": "A"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        data = _read_titles(target)
        assert list(data) == ['@sort', '@subtitle 1', 'b.py', '@subtitle 2', 'a.py']
        assert data["@subtitle 1"] is None and data["@subtitle 2"] == {"en": ""}
        err = capsys.readouterr().err
        assert f"{target}: the subtitle '@subtitle 1' has no text" in err
        assert f"{target}: the subtitle '@subtitle 2' has no text" in err

    def test_a_key_written_twice_is_warned_about(self, tmp_lab_dir, capsys):
        """JSON keeps the last value of a repeated key, at the place of the first: two subtitles
        under one key are one, and the command says so."""
        self._labs(tmp_lab_dir, 'a.py', 'b.py')
        target = tmp_lab_dir / 'titles.json'
        target.write_text('{"@sort": "manual", "@subtitle": "One", "b.py": {"en": "B", "en": "B again"},\n'
                          ' "@subtitle": "Two", "a.py": "A"}\n')
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        err = capsys.readouterr().err
        assert f"{target}: the key '@subtitle' is written more than once, only its last value is read " \
               '(each subtitle needs a key of its own: "@subtitle 1", "@subtitle 2"…)' in err
        assert f"{target}: the key 'en' is written more than once, only its last value is read\n" in err
        assert _read_titles(target) == {"@sort": "manual", "@subtitle": "Two", "b.py": "B", "a.py": "A"}

    def test_no_warning_on_a_plain_file(self, tmp_lab_dir, capsys):
        self._labs(tmp_lab_dir, 'a.py', 'b.py')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "@subtitle 1": "One", "b.py": "B", "@subtitle 2": self.ROUTING, "a.py": "A"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False)
        assert capsys.readouterr().err == f"wrote 2 title(s) to {tmp_lab_dir / 'titles.json'}\n"

    def test_new_directories_go_into_the_last_group(self, tmp_lab_dir):
        """``-d``: the lab tree shows an unlisted sub-directory in the last group of the file,
        after the sub-directories listed there: that is where its entry is written."""
        self._labs(tmp_lab_dir, 'a.py', 'b.py', 's1/x.py', 's2/x.py', 's3/x.py', 's4/x.py')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps(
            {"@sort": "manual", "@subtitle 1": "One", "s1": "First", "a.py": "A",
             "@subtitle 2": "Two", "b.py": "B", "s3": None}))
        before = _tree_of(tmp_lab_dir)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        assert list(_read_titles(target)) == ['@sort', '@subtitle 1', 's1', 'a.py',
                                              '@subtitle 2', 'b.py', 's3', 's2', 's4']
        assert _tree_of(tmp_lab_dir) == before

    def test_new_directories_start_a_last_group_without_any(self, tmp_lab_dir):
        self._labs(tmp_lab_dir, 'a.py', 'b.py', 's1/x.py', 's2/x.py')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps(
            {"@sort": "manual", "@subtitle 1": "One", "s1": None, "a.py": "A", "@subtitle 2": "Two", "b.py": "B"}))
        before = _tree_of(tmp_lab_dir)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        assert list(_read_titles(target)) == ['@sort', '@subtitle 1', 's1', 'a.py', '@subtitle 2', 's2', 'b.py']
        assert _tree_of(tmp_lab_dir) == before

    def test_a_subtitle_without_text_starts_no_group_for_the_directories(self, tmp_lab_dir):
        """``sre list`` ignores it, so the last group begins before it."""
        self._labs(tmp_lab_dir, 'a.py', 'b.py', 's1/x.py', 's2/x.py')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps(
            {"@sort": "manual", "@subtitle 1": "One", "s1": None, "a.py": "A", "@subtitle 2": None, "b.py": "B"}))
        before = _tree_of(tmp_lab_dir)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=False, directories=True)
        assert list(_read_titles(target)) == ['@sort', '@subtitle 1', 's1', 's2', 'a.py', '@subtitle 2', 'b.py']
        assert _tree_of(tmp_lab_dir) == before

    @pytest.mark.parametrize('mode', ['name', 'manual', 'title'])
    def test_the_lab_tree_is_the_same_after_directories(self, tmp_lab_dir, mode):
        self._labs(tmp_lab_dir, 'm.py', 'c.py', 'n.py', 's4/x.py', 's4/deep/y.py', 'a1/x.py', 'late/x.py')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": mode, "@subtitle 1": "One", "m.py": "M", "late": {"en": "Late"},
             "@subtitle 2": "Two", "c.py": "C"}))
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True)
        before = _tree_of(tmp_lab_dir)
        action_make_titles(str(tmp_lab_dir), output_file=None, recursive=True, directories=True)
        assert _read_titles(tmp_lab_dir / 'titles.json')["a1"] is None
        assert _tree_of(tmp_lab_dir) == before


# --- the weights of the labs ("@weights") -------------------------------------------------------

_FIXTURE_LAB = (Path(__file__).parent / 'labs' / 'functional_test_lab.py').read_text()
_FIXTURE_SPECS = "_machine_specs = {'router': {}, 'client': {}}"
SHIPPED_LABS = Path(__file__).parent.parent / 'lab' / 'sre'


def _lab(specs: str | None = None, head: str = '') -> str:
    """The text of a real lab of two machines (the fixture lab of the functional tests), with
    other machine specs and lines added at the top of the module."""
    assert _FIXTURE_SPECS in _FIXTURE_LAB
    text = _FIXTURE_LAB if specs is None else _FIXTURE_LAB.replace(_FIXTURE_SPECS, f"_machine_specs = {specs}")
    return head + text


def _make(directory, **options):
    action_make_titles(str(directory), output_file=options.pop('output_file', None),
                       recursive=options.pop('recursive', False), **options)


def _but_details(titles: dict) -> dict:
    """*titles* without the two options every real lab of these tests gets, "@languages"
    (``TestLanguages``) and "@save_restore" (``TestSaveRestore``: the fixture lab allows it):
    what the tests of the other computed options compare whole files with."""
    return {key: value for key, value in titles.items()
            if key not in (params.titles_languages_key, params.titles_save_restore_key)}


class TestWeights:
    """`sre make-titles` stores the weight of every lab it can build under the "@weights" option
    of titles.json: what `sre list --with-titles` gives the web portal as the first estimate of
    the cost of a project."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {'netdev13': 3})

    def test_written_among_the_options(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')           # no NetScheme: not a lab, no weight
        _make(tmp_lab_dir)
        path = tmp_lab_dir / 'titles.json'
        assert _but_details(_read_titles(path)) == {"@weights": {"a.py": 2}, "a.py": "A", "b.py": "B"}
        assert list(_read_titles(path)) == ["@weights", "@languages", "@save_restore", "a.py", "b.py"]

    def test_no_key_without_a_lab_to_weigh(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "B"}
        assert "weight" not in capsys.readouterr().err

    def test_the_spec_and_the_image_of_each_machine(self, tmp_lab_dir):
        frr = params.sre_docker_image('netdev13')
        _write(tmp_lab_dir / 'a.py', _lab(
            f"{{'router': {{'image': {frr!r}}}, 'client': {{'weight': 0.25}}, 'probe': {{'hidden': True}}}}"))
        _make(tmp_lab_dir)
        assert _but_details(_read_titles(tmp_lab_dir / 'titles.json')) == {"@weights": {"a.py": 4.25}}

    def test_the_default_image_of_the_lab(self, tmp_lab_dir):
        """The machines without image take the `default_image` of their lab: the module is the
        lab being built while its NetScheme is."""
        frr = params.sre_docker_image('netdev13')
        _write(tmp_lab_dir / 'a.py', _lab(head=f"default_image = {frr!r}\n"))
        _write(tmp_lab_dir / 'b.py', _lab())
        _make(tmp_lab_dir)
        assert _but_details(_read_titles(tmp_lab_dir / 'titles.json')) == {"@weights": {"a.py": 6, "b.py": 2}}

    def test_directory_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'tp' / 'srelab.py', _lab(head='title = "TP"\n'))
        _make(tmp_lab_dir)
        assert _but_details(_read_titles(tmp_lab_dir / 'titles.json')) == {"@weights": {"tp": 2}, "tp": "TP"}

    def test_the_weight_the_module_declares_wins(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', _lab(head='lab_weight = 13\n'))
        # declared: the weight is owed to no build (this lab could not be built: nothing is said)
        _write(tmp_lab_dir / 'b.py', _lab(head='lab_weight = 7.126\n').replace(
            'return cls(value=42)', 'raise RuntimeError("no generation here")'))
        _make(tmp_lab_dir)
        assert _but_details(_read_titles(tmp_lab_dir / 'titles.json')) == {"@weights": {"a.py": 13, "b.py": 7.13}}
        err = capsys.readouterr().err
        assert err.count("no weight") == 0 and "no generation here" not in err

    def test_a_bad_declared_weight_is_warned_about(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', _lab(head='lab_weight = "heavy"\ntitle = "A"\n'))
        _make(tmp_lab_dir)
        assert _but_details(_read_titles(tmp_lab_dir / 'titles.json')) == {"a.py": "A"}
        err = capsys.readouterr().err
        assert "no weight for" in err and "lab_weight = 'heavy'" in err and err.count("no weight") == 1

    def test_a_lab_that_cannot_be_built_has_no_weight(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n').replace(
            'return cls(value=42)', 'raise RuntimeError("no generation here")'))
        # error_quit() of the core library: ports without the bridged mode
        _write(tmp_lab_dir / 'b.py', _lab("{'router': {'ports': ['80:80']}, 'client': {}}"))
        _write(tmp_lab_dir / 'c.py', _lab())
        _make(tmp_lab_dir)
        assert _but_details(_read_titles(tmp_lab_dir / 'titles.json')) == {"@weights": {"c.py": 2}, "a.py": "A"}
        err = capsys.readouterr().err
        assert "a.py: RuntimeError: no generation here" in err
        assert "b.py: the lab cannot be built here" in err

    def test_the_weights_of_the_file_are_replaced(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab())
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "@weights": {"a.py": 99, "ghost.py": 5}, "a.py": "Hand"}))
        _make(tmp_lab_dir)
        path = tmp_lab_dir / 'titles.json'
        assert _but_details(_read_titles(path)) == {"@sort": "manual", "@weights": {"a.py": 2}, "a.py": "Hand"}
        assert list(_read_titles(path)) == ["@sort", "@weights", "@languages", "@save_restore", "a.py"]

    def test_the_weights_of_the_file_go_with_the_last_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@weights": {"gone.py": 5}, "b.py": "B"}))
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "B"}

    def test_a_second_run_changes_nothing(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'z.py', _lab(head='title = "Z"\n'))
        _write(tmp_lab_dir / 'a.py', _lab(head='lab_weight = 2.5\n'))
        _write(tmp_lab_dir / 's4' / 'x.py', _lab())
        _make(tmp_lab_dir, recursive=True, directories=True)
        first = {p: p.read_bytes() for p in tmp_lab_dir.rglob('titles.json')}
        assert len(first) == 2
        _make(tmp_lab_dir, recursive=True, directories=True)
        assert {p: p.read_bytes() for p in tmp_lab_dir.rglob('titles.json')} == first

    def test_recursive_writes_the_weights_of_untitled_labs(self, tmp_lab_dir):
        _write(tmp_lab_dir / 's4' / 'x.py', _lab())
        _make(tmp_lab_dir, recursive=True)
        assert _but_details(_read_titles(tmp_lab_dir / 's4' / 'titles.json')) == {"@weights": {"x.py": 2}}
        assert not (tmp_lab_dir / 'titles.json').exists()

    def test_the_new_directories_stay_after_the_options(self, tmp_lab_dir):
        """`--directories` places the missing sub-directories right after the options: the
        weights and the languages are two of them."""
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _write(tmp_lab_dir / 's4' / 'x.py', '# a lab\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@sort": "manual", "a.py": "A"}))
        _make(tmp_lab_dir, directories=True)
        assert list(_read_titles(tmp_lab_dir / 'titles.json')) == ["@sort", "@weights", "@languages",
                                                                   "@save_restore", "s4", "a.py"]

    def test_output_file(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', _lab())
        out = tmp_path / 'elsewhere.json'
        _make(tmp_lab_dir, output_file=str(out))
        assert _but_details(_read_titles(out)) == {"@weights": {"a.py": 2}}
        assert not (tmp_lab_dir / 'titles.json').exists()

    def test_the_lab_module_of_the_process_is_left_as_it_was(self, tmp_lab_dir, monkeypatch):
        _write(tmp_lab_dir / 'a.py', _lab())
        monkeypatch.delitem(sys.modules, 'srelab', raising=False)
        _make(tmp_lab_dir)
        assert 'srelab' not in sys.modules
        mine = object()
        monkeypatch.setitem(sys.modules, 'srelab', mine)
        _make(tmp_lab_dir)
        assert sys.modules['srelab'] is mine

    def test_the_lab_list_carries_the_weights(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        _write(tmp_lab_dir / 's4' / 'x.py', _lab(head='lab_weight = 40\n'))
        _make(tmp_lab_dir, recursive=True)
        utils._titles_cache.clear()
        entries = {e['name']: e for e in get_lab_list_with_titles()}
        assert entries['a.py'] == {'name': 'a.py', 'title': 'A', 'kind': 'lab', 'sort': 'name', 'weight': 2,
                                   'languages': ['en'], 'save_restore': True}
        assert entries['s4/x.py']['weight'] == 40
        assert 'weight' not in entries['b.py'] and 'weight' not in entries['s4']


class TestShippedWeights:
    """The weights committed with the shipped labs are still those `sre make-titles` computes: a
    lab that gained machines, or a changed `params.image_weights`, asks for a new run of
    `sre make-titles <directory>` on the directories named here.  A lab that has no weight yet (a
    new one) is no failure: the web portal counts it for its default until the next run."""

    def test_the_stored_weights_are_not_stale(self, tmp_path):
        files = sorted(SHIPPED_LABS.rglob(params.titles_file_name)) if SHIPPED_LABS.is_dir() else []
        if not files:
            pytest.skip(f"no titles.json readable under {SHIPPED_LABS}")
        stale = {}
        for number, path in enumerate(files):
            out = tmp_path / f'{number}.json'
            action_make_titles(str(path.parent), output_file=str(out), recursive=False)
            stored = _read_titles(path).get(params.titles_weights_key, {})
            computed = _read_titles(out).get(params.titles_weights_key, {})
            changed = {name: (weight, computed.get(name)) for name, weight in stored.items()
                       if computed.get(name) != weight}
            if changed:
                stale[str(path.parent.relative_to(SHIPPED_LABS.parent.parent))] = changed
        assert not stale, f"weights (stored, computed) to refresh with `sre make-titles`: {stale}"


# --- the engines the labs accept ("@engines") ------------------------------------------------------

class TestShippedEngines:
    """The three READMEs tell how many labs the Podman engine cannot run."""

    @pytest.mark.parametrize('name, sentence, numbers', [
        ('README.md', r'for the (\w+) labs? Podman cannot run today', ('one', 'two', 'three', 'four', 'five')),
        ('README.fr.md', r'pour les? (\w+) TP que Podman ne sait pas', ('seul', 'deux', 'trois', 'quatre', 'cinq')),
        ('README.de.md', r'für (?:das|die) (\w+) Labore?, (?:das|die) Podman heute nicht', ('eine', 'zwei', 'drei', 'vier', 'fünf')),
    ])
    def test_the_number_in_the_readmes(self, name, sentence, numbers):
        files = sorted(SHIPPED_LABS.rglob(params.titles_file_name)) if SHIPPED_LABS.is_dir() else []
        readme = SHIPPED_LABS.parent.parent / name
        if not files or not readme.is_file():
            pytest.skip("the shipped labs or the README are not here")
        engines = {lab: value for path in files for lab, value in _read_titles(path).get(params.titles_engines_key, {}).items()}
        refused = sorted(lab for lab, value in engines.items() if 'podman' not in value)
        assert re.search(sentence, readme.read_text(encoding='utf-8')).group(1) == numbers[len(refused) - 1], refused


class TestEngines:
    """`sre make-titles` stores the engines of every lab that restricts them (its
    `container_engines` attribute) under the "@engines" option of titles.json: what
    `sre list --with-titles` gives the web portal, which places a project on a host that
    allows one of them."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})

    def test_written_after_the_weights(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\ncontainer_engines = ("kathara",)\n'))
        _write(tmp_lab_dir / 'b.py', _lab(head='title = "B"\n'))
        _write(tmp_lab_dir / 'c.py', _lab(head='container_engines = ["podman", "kathara", "podman"]\n'))
        _make(tmp_lab_dir)
        path = tmp_lab_dir / 'titles.json'
        assert _but_details(_read_titles(path)) == {"@weights": {"a.py": 2, "b.py": 2, "c.py": 2},
                                                    "@engines": {"a.py": ["kathara"], "c.py": ["podman", "kathara"]},
                                                    "a.py": "A", "b.py": "B"}
        assert list(_read_titles(path))[:2] == ["@weights", "@engines"]

    def test_no_key_when_no_lab_restricts_them(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _make(tmp_lab_dir)
        assert "@engines" not in _read_titles(tmp_lab_dir / 'titles.json')

    def test_computed_never_kept_from_the_file(self, tmp_lab_dir):
        """A lab that no longer restricts its engines, a lab that is gone: the option of the
        file is replaced by what the labs say now."""
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _write(tmp_lab_dir / 'b.py', _lab(head='container_engines = ("podman",)\n'))
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "@engines": {"a.py": ["kathara"], "ghost.py": ["kathara"]}, "a.py": "Hand"}))
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert titles["@engines"] == {"b.py": ["podman"]}
        assert titles["@sort"] == "manual" and titles["a.py"] == "A"

    def test_a_bad_attribute_is_warned_about_and_left_out(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\ncontainer_engines = "kathara"\n'))
        _make(tmp_lab_dir)
        err = capsys.readouterr().err
        assert "no engines for" in err and "container_engines = 'kathara'" in err
        assert "@engines" not in _read_titles(tmp_lab_dir / 'titles.json')

    def test_a_lab_in_a_directory(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'tp' / 'srelab.py', _lab(head='title = "TP"\ncontainer_engines = ("kathara",)\n'))
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json')["@engines"] == {"tp": ["kathara"]}

    def test_recursive_each_directory_has_its_own(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='container_engines = ("kathara",)\n'))
        _write(tmp_lab_dir / 's4' / 'b.py', _lab(head='container_engines = ("podman",)\n'))
        _make(tmp_lab_dir, recursive=True)
        assert _read_titles(tmp_lab_dir / 'titles.json')["@engines"] == {"a.py": ["kathara"]}
        assert _read_titles(tmp_lab_dir / 's4' / 'titles.json')["@engines"] == {"b.py": ["podman"]}

    def test_the_labs_of_the_repository(self):
        """The "@engines" stored in the tree are those the labs declare now."""
        stale = {}
        for path in sorted(SHIPPED_LABS.rglob(params.titles_file_name)):
            stored = json.loads(path.read_text()).get(params.titles_engines_key, {})
            declared = {}
            for lab in sorted(path.parent.glob('*.py')):
                for line in lab.read_text(errors='replace').splitlines():
                    if line.startswith(f"{params.lab_engines_attribute} = "):
                        declared[lab.name] = list(ast.literal_eval(line.split('=', 1)[1].strip()))
            if stored != declared:
                stale[str(path.parent.relative_to(SHIPPED_LABS.parent.parent))] = (stored, declared)
        assert not stale, f"engines (stored, declared) to refresh with `sre make-titles`: {stale}"


# --- the languages the labs exist in ("@languages") ------------------------------------------------

_FIXTURE_INIT = "super().__init__(data=data, running_lab_name=running_lab_name)"
_TEXTS = 'from SRE.common import TranslatedText\n'


def _translated(head: str = '', tail: str = '', informations: str | None = None) -> str:
    """The real lab of ``_lab()`` with lines at its top (*head*) and at its end (*tail*: where a
    lab file writes its ``_TRANSLATIONS``), and with *informations* (an expression) as the text
    of its ``NetScheme``."""
    text = _lab(head=head)
    if informations is not None:
        assert _FIXTURE_INIT in text
        text = text.replace(_FIXTURE_INIT, f"{_FIXTURE_INIT}\n        self.informations = {informations}")
    return text + tail


def _languages(directory, name: str = 'titles.json') -> dict:
    return _read_titles(Path(directory) / name).get(params.titles_languages_key)


class TestLanguages:
    """`sre make-titles` stores the languages every lab exists in under the "@languages" option
    of titles.json, the lab's own language first: what `sre list --with-titles` gives the lab
    pickers of the GUI and of the web front-end, which show them beside each lab."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})

    def test_the_language_of_the_lab_first_then_by_code(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _translated(
            head='default_language = "fr"\n',
            tail='_TRANSLATIONS = {"en": {"Mon TP": "My lab"}, "de": {"Mon TP": "Mein Labor"}}\n'))
        _write(tmp_lab_dir / 'b.py', _translated(tail='_TRANSLATIONS = {"fr": {"My lab": "Mon TP"}}\n'))
        _write(tmp_lab_dir / 'c.py', _translated())                     # no default_language: English
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr", "de", "en"], "b.py": ["en", "fr"], "c.py": ["en"]}

    def test_written_after_the_engines(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _translated(head='title = "A"\ncontainer_engines = ("kathara",)\n'))
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@sort": "manual", "a.py": "A"}))
        _make(tmp_lab_dir)
        assert list(_read_titles(tmp_lab_dir / 'titles.json'))[:4] == ["@sort", "@weights", "@engines", "@languages"]

    def test_a_language_needs_a_translation(self, tmp_lab_dir):
        """A table of `_TRANSLATIONS` that translates nothing yet (no entry, `None` or empty
        texts only: the placeholders of the translation tools) is no language of the lab."""
        _write(tmp_lab_dir / 'a.py', _translated(
            head='default_language = "fr"\n',
            tail='_TRANSLATIONS = {"en": {"Un": "One", "Deux": None}, "de": {"Un": None}, "es": {}, '
                 '"it": {"Un": ""}, "nl": None}\n'))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr", "en"]}

    def test_the_languages_of_the_title(self, tmp_lab_dir):
        """Translations given inline to `tr()`: a lab without `_TRANSLATIONS`."""
        _write(tmp_lab_dir / 'a.py', _translated(
            head=_TEXTS + 'default_language = "fr"\ntitle = TranslatedText({"fr": "Exemple", "en": "Example"})\n'))
        _write(tmp_lab_dir / 'b.py', _translated(head='default_language = "fr"\ntitle = "Exemple"\n'))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr", "en"], "b.py": ["fr"]}
        # the title of b.py is one text, written as a string: its language is only told here
        assert _read_titles(tmp_lab_dir / 'titles.json')["b.py"] == "Exemple"

    def test_the_languages_of_the_text_of_the_lab(self, tmp_lab_dir, capsys):
        """The `informations` of the `NetScheme`, when the lab can be built: the build of the
        weight, and a build of its own, without a word, for a lab that declares its weight."""
        text = 'TranslatedText({"fr": "Texte", "es": "Texto", "it": ""})'
        _write(tmp_lab_dir / 'a.py', _translated(head=_TEXTS + 'default_language = "fr"\n', informations=text))
        _write(tmp_lab_dir / 'b.py', _translated(head=_TEXTS + 'default_language = "fr"\nlab_weight = 3\n',
                                                 informations=text))
        _write(tmp_lab_dir / 'c.py', _translated(head='default_language = "fr"\n', informations='"Texte"'))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr", "es"], "b.py": ["fr", "es"], "c.py": ["fr"]}
        assert _read_titles(tmp_lab_dir / 'titles.json')["@weights"] == {"a.py": 2, "b.py": 3, "c.py": 2}
        assert "no weight" not in capsys.readouterr().err

    def test_a_lab_that_cannot_be_built_has_those_of_its_file(self, tmp_lab_dir, capsys):
        broken = ('return cls(value=42)', 'raise RuntimeError("no generation here")')
        tail = '_TRANSLATIONS = {"en": {"Un": "One"}}\n'
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\n', tail=tail).replace(*broken))
        _write(tmp_lab_dir / 'b.py', _translated(head='default_language = "fr"\nlab_weight = 3\n',
                                                 tail=tail).replace(*broken))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr", "en"], "b.py": ["fr", "en"]}
        err = capsys.readouterr().err
        # one warning, the one of the weight a.py does not have: nothing is said for the languages
        assert err.count("no generation here") == 1 and "a.py: RuntimeError" in err and "languages" not in err

    def test_a_module_that_is_no_lab_has_none(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', 'default_language = "fr"\ntitle = "B"\n_TRANSLATIONS = {"en": {"B": "B"}}\n')
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "B"}

    def test_what_is_no_language_code_is_left_out(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _translated(
            head='default_language = "fr"\n',
            tail='_TRANSLATIONS = {"EN": {"Un": "One"}, "x": {"Un": "One"}, 42: {"Un": "One"}, '
                 '"pt-BR": {"Un": "Um"}, "en us": {"Un": "One"}}\n'))
        _write(tmp_lab_dir / 'b.py', _translated(head='default_language = "French"\n',
                                                 tail='_TRANSLATIONS = {"en": {"Un": "One"}}\n'))
        _write(tmp_lab_dir / 'c.py', _translated(head='default_language = None\n'))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr", "pt-BR"], "b.py": ["en"]}       # c.py: none at all

    def test_translations_that_are_no_table_are_ignored(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\ntitle = 7\n',
                                                 tail='_TRANSLATIONS = ["en"]\n'))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr"]}

    def test_computed_never_kept_from_the_file(self, tmp_lab_dir):
        """A lab translated since, a lab that is gone, a list written by hand: the option of the
        file is replaced by what the labs say now."""
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\n',
                                                 tail='_TRANSLATIONS = {"en": {"Un": "One"}}\n'))
        (tmp_lab_dir / 'titles.json').write_text(json.dumps(
            {"@sort": "manual", "@languages": {"a.py": ["de"], "ghost.py": ["fr"]}, "a.py": "Hand"}))
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert titles["@languages"] == {"a.py": ["fr", "en"]}
        assert titles["@sort"] == "manual" and titles["a.py"] == "Hand"

    def test_the_languages_of_the_file_go_with_the_last_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@languages": {"gone.py": ["fr"]}, "b.py": "B"}))
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "B"}

    def test_a_lab_in_a_directory(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'tp' / 'srelab.py', _translated(head='default_language = "fr"\ntitle = "TP"\n'))
        _make(tmp_lab_dir)
        assert _languages(tmp_lab_dir) == {"tp": ["fr"]}

    def test_recursive_each_directory_has_its_own(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\n'))
        _write(tmp_lab_dir / 's4' / 'b.py', _translated())
        _make(tmp_lab_dir, recursive=True)
        assert _languages(tmp_lab_dir) == {"a.py": ["fr"]}
        assert _languages(tmp_lab_dir / 's4') == {"b.py": ["en"]}

    def test_output_file(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\n'))
        out = tmp_path / 'elsewhere.json'
        _make(tmp_lab_dir, output_file=str(out))
        assert _but_details(_read_titles(out)) == {"@weights": {"a.py": 2}}
        assert _languages(out.parent, out.name) == {"a.py": ["fr"]}

    def test_the_lab_list_carries_the_languages(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\ntitle = "A"\n',
                                                 tail='_TRANSLATIONS = {"en": {"A": "A"}}\n'))
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        _write(tmp_lab_dir / 's4' / 'x.py', _translated())
        _make(tmp_lab_dir, recursive=True)
        utils._titles_cache.clear()
        entries = {e['name']: e for e in get_lab_list_with_titles()}
        assert entries['a.py'] == {'name': 'a.py', 'title': 'A', 'kind': 'lab', 'sort': 'name', 'weight': 2,
                                   'languages': ['fr', 'en'], 'save_restore': True}
        assert entries['s4/x.py']['languages'] == ['en']
        assert 'languages' not in entries['b.py'] and 'languages' not in entries['s4']


class TestShippedLanguages:
    """The languages committed with the shipped labs are still those `sre make-titles` computes:
    a lab translated into one more language asks for a new run of `sre make-titles <directory>`
    on the directories named here.  A lab that has no languages yet (a new one) is no failure:
    the pickers show none for it until the next run."""

    def test_the_stored_languages_are_not_stale(self, tmp_path):
        files = sorted(SHIPPED_LABS.rglob(params.titles_file_name)) if SHIPPED_LABS.is_dir() else []
        if not files:
            pytest.skip(f"no titles.json readable under {SHIPPED_LABS}")
        stale, told = {}, 0
        for number, path in enumerate(files):
            out = tmp_path / f'{number}.json'
            action_make_titles(str(path.parent), output_file=str(out), recursive=False)
            stored = _read_titles(path).get(params.titles_languages_key, {})
            computed = _read_titles(out).get(params.titles_languages_key, {})
            told += len(stored)
            changed = {name: (languages, computed.get(name)) for name, languages in stored.items()
                       if computed.get(name) != languages}
            if changed:
                stale[str(path.parent.relative_to(SHIPPED_LABS.parent.parent))] = changed
        assert not stale, f"languages (stored, computed) to refresh with `sre make-titles`: {stale}"
        assert told, "the shipped titles.json tell the languages of no lab: run `sre make-titles` on them"


# --- the labs whose projects may be saved and restored ("@save_restore") ---------------------------

_FIXTURE_SAVE = "allow_save_restore = True"


def _save_restore(directory, name: str = 'titles.json'):
    return _read_titles(Path(directory) / name).get(params.titles_save_restore_key)


def _not_savable(text: str, line: str = '') -> str:
    """The lab *text* (of ``_lab()``, which allows save / restore) with *line* in place of its
    ``allow_save_restore = True``: nothing by default, the lab then says nothing about it."""
    assert text.count(_FIXTURE_SAVE) == 1
    return text.replace(_FIXTURE_SAVE, line)


class TestSaveRestore:
    """`sre make-titles` stores, under the "@save_restore" option of titles.json, the labs whose
    projects may be saved and restored (`allow_save_restore = True`): what `sre list
    --with-titles` gives both lab pickers for their Details button."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})

    def test_only_the_labs_that_allow_it(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab())
        _write(tmp_lab_dir / 'b.py', _not_savable(_lab()))                          # says nothing: False
        _write(tmp_lab_dir / 'c.py', _not_savable(_lab(), 'allow_save_restore = False'))
        _write(tmp_lab_dir / 'd.py', _not_savable(_lab(), 'allow_save_restore = 1'))  # read as `sre save` does
        _make(tmp_lab_dir)
        assert _save_restore(tmp_lab_dir) == {"a.py": True, "d.py": True}

    def test_no_option_without_such_a_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _not_savable(_lab(head='title = "A"\n')))
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert params.titles_save_restore_key not in titles and titles["a.py"] == "A"

    def test_a_module_that_is_no_lab(self, tmp_lab_dir):
        """A helper module of the lab tree (no `Data`, no `NetScheme`) starts no project."""
        _write(tmp_lab_dir / 'helper.py', 'title = "Helper"\nallow_save_restore = True\n')
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"helper.py": "Helper"}

    def test_a_lab_that_cannot_be_built(self, tmp_lab_dir, capsys):
        """The attribute is read from the module: no build of the lab is needed."""
        _write(tmp_lab_dir / 'a.py', _lab().replace('return cls(value=42)', 'raise RuntimeError("no generation here")'))
        _make(tmp_lab_dir)
        assert _save_restore(tmp_lab_dir) == {"a.py": True}
        assert "no weight for" in capsys.readouterr().err

    def test_written_last_of_the_computed_options(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\ncontainer_engines = ("kathara",)\n'))
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@sort": "manual", "a.py": "A"}))
        _make(tmp_lab_dir)
        assert list(_read_titles(tmp_lab_dir / 'titles.json')) == [
            "@sort", "@weights", "@engines", "@languages", "@save_restore", "a.py"]

    def test_the_option_of_the_file_is_replaced(self, tmp_lab_dir):
        """Computed, never written by hand: a lab that no longer allows it, a lab that is gone
        and a value that is no `true` leave the file; the other options stay."""
        _write(tmp_lab_dir / 'a.py', _lab())
        _write(tmp_lab_dir / 'b.py', _not_savable(_lab()))
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({
            "@sort": "manual", "@save_restore": {"b.py": True, "gone.py": True, "a.py": "yes"},
            "b.py": "Hand B", "a.py": "Hand A"}))
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert titles["@save_restore"] == {"a.py": True}
        assert titles["@sort"] == "manual" and [titles["b.py"], titles["a.py"]] == ["Hand B", "Hand A"]
        assert [key for key in titles if not key.startswith('@')] == ["b.py", "a.py"]

    def test_the_option_goes_with_the_last_savable_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@save_restore": {"gone.py": True}, "b.py": "B"}))
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "B"}

    def test_a_lab_in_a_directory(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'tp' / 'srelab.py', _lab(head='title = "TP"\n'))
        _make(tmp_lab_dir)
        assert _save_restore(tmp_lab_dir) == {"tp": True}

    def test_recursive_each_directory_has_its_own(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab())
        _write(tmp_lab_dir / 's4' / 'b.py', _lab())
        _write(tmp_lab_dir / 's5' / 'c.py', _not_savable(_lab()))
        _make(tmp_lab_dir, recursive=True)
        assert _save_restore(tmp_lab_dir) == {"a.py": True}
        assert _save_restore(tmp_lab_dir / 's4') == {"b.py": True}
        assert _save_restore(tmp_lab_dir / 's5') is None

    def test_output_file(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', _lab())
        out = tmp_path / 'elsewhere.json'
        _make(tmp_lab_dir, output_file=str(out))
        assert _save_restore(out.parent, out.name) == {"a.py": True}
        assert not (tmp_lab_dir / 'titles.json').exists()

    def test_the_lab_list_carries_the_mark(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _write(tmp_lab_dir / 'b.py', _not_savable(_lab(head='title = "B"\n')))
        _write(tmp_lab_dir / 's4' / 'x.py', _lab())
        _make(tmp_lab_dir, recursive=True)
        utils._titles_cache.clear()
        entries = {e['name']: e for e in get_lab_list_with_titles()}
        assert entries['a.py'] == {'name': 'a.py', 'title': 'A', 'kind': 'lab', 'sort': 'name', 'weight': 2,
                                   'languages': ['en'], 'save_restore': True}
        assert entries['s4/x.py']['save_restore'] is True
        assert 'save_restore' not in entries['b.py'] and 'save_restore' not in entries['s4']


class TestShippedSaveRestore:
    """The marks committed with the shipped labs are those `sre make-titles` computes: a lab
    that starts or stops allowing save / restore asks for a new run of `sre make-titles
    <directory>` on the directories named here.  Both ways for the labs a file lists (a mark
    missing or left behind fails); a lab the file does not list yet (a new one) is no failure:
    the pickers show nothing for it until the next run."""

    def test_the_stored_marks_are_not_stale(self, tmp_path):
        files = sorted(SHIPPED_LABS.rglob(params.titles_file_name)) if SHIPPED_LABS.is_dir() else []
        if not files:
            pytest.skip(f"no titles.json readable under {SHIPPED_LABS}")
        stale = {}
        for number, path in enumerate(files):
            out = tmp_path / f'{number}.json'
            action_make_titles(str(path.parent), output_file=str(out), recursive=False)
            titles = _read_titles(path)
            stored = titles.get(params.titles_save_restore_key, {})
            computed = _read_titles(out).get(params.titles_save_restore_key, {})
            listed = {name for name in titles if not name.startswith(params.titles_reserved_prefix)}
            changed = {name: (stored.get(name), computed.get(name)) for name in sorted(set(stored) | set(computed))
                       if stored.get(name) != computed.get(name) and (name in stored or name in listed)}
            if changed:
                stale[str(path.parent.relative_to(SHIPPED_LABS.parent.parent))] = changed
        assert not stale, f"save / restore marks (stored, computed) to refresh with `sre make-titles`: {stale}"

    def test_the_published_labs_have_marks(self):
        """The option is there at all: without it the Details button would show the languages
        alone, and the test above would have nothing to compare."""
        path = SHIPPED_LABS / params.titles_file_name
        if not path.is_file():
            pytest.skip(f"no {path}")
        assert _read_titles(path).get(params.titles_save_restore_key), \
            "lab/sre/titles.json marks no lab as savable: run `sre make-titles` on it"


# ---------------------------------------------------------------------------------------------
# the labs students start from the web site only
# ---------------------------------------------------------------------------------------------

_WEB_ONLY = f'{params.disable_local_run_attribute} = True\n'


def _disable_local_run(directory, name: str = 'titles.json'):
    return _read_titles(Path(directory) / name).get(params.titles_disable_local_run_key)


class TestDisableLocalRun:
    """`sre make-titles` stores, under the "@disable_local_run" option of titles.json, the labs
    students start from the web site only (`disable_local_run = True`): what `sre list
    --with-titles` gives the lab picker of the host, which greys them for a student."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})

    def test_only_the_labs_that_say_so(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head=_WEB_ONLY))
        _write(tmp_lab_dir / 'b.py', _lab())                                                # says nothing: False
        _write(tmp_lab_dir / 'c.py', _lab(head=f'{params.disable_local_run_attribute} = False\n'))
        _write(tmp_lab_dir / 'd.py', _lab(head=f'{params.disable_local_run_attribute} = 1\n'))  # read as `sre start` does
        _make(tmp_lab_dir)
        assert _disable_local_run(tmp_lab_dir) == {"a.py": True, "d.py": True}

    def test_no_option_without_such_a_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert params.titles_disable_local_run_key not in titles and titles["a.py"] == "A"

    def test_a_module_that_is_no_lab(self, tmp_lab_dir):
        """A helper module of the lab tree (no `Data`, no `NetScheme`) starts no project."""
        _write(tmp_lab_dir / 'helper.py', 'title = "Helper"\n' + _WEB_ONLY)
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"helper.py": "Helper"}

    def test_a_lab_that_cannot_be_built(self, tmp_lab_dir, capsys):
        """The attribute is read from the module: no build of the lab is needed."""
        _write(tmp_lab_dir / 'a.py', _lab(head=_WEB_ONLY).replace('return cls(value=42)',
                                                                  'raise RuntimeError("no generation here")'))
        _make(tmp_lab_dir)
        assert _disable_local_run(tmp_lab_dir) == {"a.py": True}
        assert "no weight for" in capsys.readouterr().err

    def test_written_last_of_the_computed_options(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\ncontainer_engines = ("kathara",)\n' + _WEB_ONLY))
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@sort": "manual", "a.py": "A"}))
        _make(tmp_lab_dir)
        assert list(_read_titles(tmp_lab_dir / 'titles.json')) == [
            "@sort", "@weights", "@engines", "@languages", "@save_restore", "@disable_local_run", "a.py"]

    def test_the_option_of_the_file_is_replaced(self, tmp_lab_dir):
        """Computed, never written by hand: a lab that no longer says so, a lab that is gone and
        a value that is no `true` leave the file; the other options stay."""
        _write(tmp_lab_dir / 'a.py', _lab(head=_WEB_ONLY))
        _write(tmp_lab_dir / 'b.py', _lab())
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({
            "@sort": "manual", "@disable_local_run": {"b.py": True, "gone.py": True, "a.py": "yes"},
            "b.py": "Hand B", "a.py": "Hand A"}))
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert titles["@disable_local_run"] == {"a.py": True}
        assert titles["@sort"] == "manual" and [titles["b.py"], titles["a.py"]] == ["Hand B", "Hand A"]
        assert [key for key in titles if not key.startswith('@')] == ["b.py", "a.py"]

    def test_the_option_goes_with_the_last_such_lab(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        (tmp_lab_dir / 'titles.json').write_text(json.dumps({"@disable_local_run": {"gone.py": True}, "b.py": "B"}))
        _make(tmp_lab_dir)
        assert _read_titles(tmp_lab_dir / 'titles.json') == {"b.py": "B"}

    def test_a_lab_in_a_directory(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'tp' / 'srelab.py', _lab(head='title = "TP"\n' + _WEB_ONLY))
        _make(tmp_lab_dir)
        assert _disable_local_run(tmp_lab_dir) == {"tp": True}

    def test_recursive_each_directory_has_its_own(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head=_WEB_ONLY))
        _write(tmp_lab_dir / 's4' / 'b.py', _lab(head=_WEB_ONLY))
        _write(tmp_lab_dir / 's5' / 'c.py', _lab())
        _make(tmp_lab_dir, recursive=True)
        assert _disable_local_run(tmp_lab_dir) == {"a.py": True}
        assert _disable_local_run(tmp_lab_dir / 's4') == {"b.py": True}
        assert _disable_local_run(tmp_lab_dir / 's5') is None

    def test_output_file(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', _lab(head=_WEB_ONLY))
        out = tmp_path / 'elsewhere.json'
        _make(tmp_lab_dir, output_file=str(out))
        assert _disable_local_run(out.parent, out.name) == {"a.py": True}
        assert not (tmp_lab_dir / 'titles.json').exists()

    def test_the_lab_list_of_a_student_at_the_host_carries_the_mark(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n' + _WEB_ONLY))
        _write(tmp_lab_dir / 'b.py', _lab(head='title = "B"\n'))
        _write(tmp_lab_dir / 's4' / 'x.py', _lab(head=_WEB_ONLY))
        _make(tmp_lab_dir, recursive=True)
        utils._titles_cache.clear()
        entries = {e['name']: e for e in get_lab_list_with_titles(for_a_student_at_the_host=True)}
        assert entries['a.py'] == {'name': 'a.py', 'title': 'A', 'kind': 'lab', 'sort': 'name', 'weight': 2,
                                   'languages': ['en'], 'save_restore': True, 'disable_local_run': True}
        assert entries['s4/x.py']['disable_local_run'] is True
        assert 'disable_local_run' not in entries['b.py'] and 'disable_local_run' not in entries['s4']
        # ... and of nobody else
        assert not any('disable_local_run' in e for e in get_lab_list_with_titles())


class TestShippedDisableLocalRun:
    """The marks committed with the shipped labs are those `sre make-titles` computes: a lab
    that starts or stops setting `disable_local_run` asks for a new run of `sre make-titles
    <directory>` on the directories named here.  Both ways for the labs a file lists (a mark
    missing or left behind fails); a lab the file does not list yet (a new one) is no failure:
    the picker of the host greys nothing for it until the next run, and `sre start` still
    refuses it."""

    def test_the_stored_marks_are_not_stale(self, tmp_path):
        files = sorted(SHIPPED_LABS.rglob(params.titles_file_name)) if SHIPPED_LABS.is_dir() else []
        if not files:
            pytest.skip(f"no titles.json readable under {SHIPPED_LABS}")
        stale = {}
        for number, path in enumerate(files):
            out = tmp_path / f'{number}.json'
            action_make_titles(str(path.parent), output_file=str(out), recursive=False)
            titles = _read_titles(path)
            stored = titles.get(params.titles_disable_local_run_key, {})
            computed = _read_titles(out).get(params.titles_disable_local_run_key, {})
            listed = {name for name in titles if not name.startswith(params.titles_reserved_prefix)}
            changed = {name: (stored.get(name), computed.get(name)) for name in sorted(set(stored) | set(computed))
                       if stored.get(name) != computed.get(name) and (name in stored or name in listed)}
            if changed:
                stale[str(path.parent.relative_to(SHIPPED_LABS.parent.parent))] = changed
        assert not stale, f"web-only marks (stored, computed) to refresh with `sre make-titles`: {stale}"


# --- --keep-titles: the titles written in the file kept ---------------------------------------------

class TestKeepTitles:
    """`sre make-titles --keep-titles` refreshes a titles.json whose titles were written by hand:
    the computed options are replaced as without it, but an entry that already has a title keeps
    it whatever its lab says; only the entries without one (`null`, `""`) and the labs not listed
    yet get the title of their lab."""

    BILINGUAL = {"en": "LAN attacks", "fr": "Attaques sur un LAN"}

    def test_a_title_written_by_hand_stays(self, tmp_lab_dir):
        """The case of `lan-attacks.py`: a bilingual title in the file, a French one in the lab;
        and a plain string in the file against a table in the lab."""
        _write(tmp_lab_dir / 'lan.py', 'default_language = "fr"\ntitle = "Attaques LAN"\n')
        _write(tmp_lab_dir / 'dns.py', 'from SRE.common import TranslatedText\n'
                                       'title = TranslatedText({"fr": "DNS 1", "en": "DNS one"})\n')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({"lan.py": self.BILINGUAL, "dns.py": "Names"}))
        _make(tmp_lab_dir, keep_titles=True)
        assert _read_titles(target) == {"lan.py": self.BILINGUAL, "dns.py": "Names"}
        _make(tmp_lab_dir)                                     # without the option: the titles of the labs
        assert _read_titles(target) == {"lan.py": "Attaques LAN", "dns.py": {"en": "DNS one", "fr": "DNS 1"}}

    def test_an_entry_without_title_gets_the_one_of_its_lab(self, tmp_lab_dir):
        for name in ('a', 'b', 'c', 'd'):
            _write(tmp_lab_dir / f'{name}.py', f'title = "{name.upper()}"\n')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({"@sort": "manual", "d.py": {}, "c.py": None, "b.py": "", "a.py": "Hand A"}))
        _make(tmp_lab_dir, keep_titles=True)
        data = _read_titles(target)
        assert list(data) == ["@sort", "d.py", "c.py", "b.py", "a.py"]          # each at its place
        assert data == {"@sort": "manual", "d.py": "D", "c.py": "C", "b.py": "B", "a.py": "Hand A"}

    def test_a_lab_without_title_keeps_its_entry(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'a.py', '# no title here\n')
        _write(tmp_lab_dir / 'b.py', '# no title here\n')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({"a.py": "Hand", "b.py": None}))
        _make(tmp_lab_dir, keep_titles=True)
        assert _read_titles(target) == {"a.py": "Hand", "b.py": None}

    def test_new_labs_appended_labs_gone_dropped_the_rest_kept(self, tmp_lab_dir):
        for name in ('a.py', 'b.py', 'new.py', 's4/x.py'):
            _write(tmp_lab_dir / name, f'title = "{Path(name).stem.upper()}"\n')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({
            "@sort": "manual", "@future": 1, "s4": {"en": "Semester 4"}, "@subtitle 1": "One",
            "b.py": "Hand B", "gone.py": "Gone", "@subtitle 2": {"fr": "Deux", "en": "Two"}, "a.py": "Hand A"}))
        _make(tmp_lab_dir, keep_titles=True)
        data = _read_titles(target)
        assert list(data) == ["@sort", "@future", "s4", "@subtitle 1", "b.py", "@subtitle 2", "a.py", "new.py"]
        assert data == {"@sort": "manual", "@future": 1, "s4": {"en": "Semester 4"}, "@subtitle 1": "One",
                        "b.py": "Hand B", "@subtitle 2": {"en": "Two", "fr": "Deux"}, "a.py": "Hand A",
                        "new.py": "NEW"}
        before = target.read_bytes()
        _make(tmp_lab_dir, keep_titles=True)
        assert target.read_bytes() == before                                    # a second run changes nothing

    def test_the_computed_options_are_still_replaced(self, tmp_lab_dir, tmp_path, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})
        _write(tmp_lab_dir / 'a.py', _translated(head='default_language = "fr"\ntitle = "TP A"\n',
                                                 tail='_TRANSLATIONS = {"en": {"TP A": "Lab A"}}\n'))
        _write(tmp_lab_dir / 'b.py', _not_savable(_lab(head='title = "B"\n')))
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({
            "@sort": "manual", "@weights": {"a.py": 99, "gone.py": 1}, "@languages": {"a.py": ["fr"], "gone.py": ["en"]},
            "@save_restore": {"b.py": True, "gone.py": True}, "@disable_local_run": {"a.py": True},
            "b.py": "Hand B", "a.py": {"fr": "Mon TP A", "en": "My lab A"}}))
        _make(tmp_lab_dir, keep_titles=True)
        plain = tmp_path / 'plain.json'                     # what a run on no file computes
        _make(tmp_lab_dir, output_file=str(plain))
        kept, computed = _read_titles(target), _read_titles(plain)
        assert kept["@save_restore"] == {"a.py": True} and kept["@languages"]["a.py"] == ["fr", "en"]
        for key in (params.titles_weights_key, params.titles_engines_key, params.titles_languages_key,
                    params.titles_save_restore_key, params.titles_disable_local_run_key):
            assert kept.get(key) == computed.get(key), key
        assert [kept["b.py"], kept["a.py"]] == ["Hand B", {"en": "My lab A", "fr": "Mon TP A"}]
        assert [computed["a.py"], computed["b.py"]] == ["TP A", "B"]

    def test_output_file(self, tmp_lab_dir, tmp_path):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 'b.py', 'title = "B"\n')
        target = tmp_path / 'custom.json'
        target.write_text(json.dumps({"a.py": "Hand A"}))
        _make(tmp_lab_dir, output_file=str(target), keep_titles=True)
        assert _read_titles(target) == {"a.py": "Hand A", "b.py": "B"}

    def test_recursive_each_file_keeps_its_titles(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'sre' / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 's4' / 'b.py', 'title = "B"\n')
        _write(tmp_lab_dir / 's4' / 'c.py', 'title = "C"\n')
        (tmp_lab_dir / 'sre' / 'titles.json').write_text(json.dumps({"a.py": "Hand A"}))
        (tmp_lab_dir / 's4' / 'titles.json').write_text(json.dumps({"c.py": "Hand C", "b.py": None}))
        _make(tmp_lab_dir, recursive=True, keep_titles=True)
        assert _read_titles(tmp_lab_dir / 'sre' / 'titles.json') == {"a.py": "Hand A"}
        assert _read_titles(tmp_lab_dir / 's4' / 'titles.json') == {"c.py": "Hand C", "b.py": "B"}
        assert not (tmp_lab_dir / 'titles.json').exists()

    def test_with_directories(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        _write(tmp_lab_dir / 's4' / 'x.py', 'title = "X"\n')
        _write(tmp_lab_dir / 's5' / 'y.py', 'title = "Y"\n')
        target = tmp_lab_dir / 'titles.json'
        target.write_text(json.dumps({"s4": "Semester 4", "a.py": "Hand A"}))
        _make(tmp_lab_dir, directories=True, keep_titles=True)
        data = _read_titles(target)
        assert list(data) == ["s4", "s5", "a.py"]
        assert data == {"s4": "Semester 4", "s5": None, "a.py": "Hand A"}
        assert "(sub-directories without a title: s5)" in capsys.readouterr().err


# -- the flavor and the attributes a titles.json gives its labs ("@flavors", "@attributes") ----------

_FLAVOR_LAB = (Path(__file__).parent / 'labs' / 'flavor_test_lab.py').read_text()
_FLAVORS = params.titles_flavors_key
_ATTRIBUTES = params.titles_attributes_key


def _weights(directory, name: str = 'titles.json'):
    return _read_titles(Path(directory) / name).get(params.titles_weights_key)


class TestSettings:
    """Two options written by hand that `sre make-titles` keeps as they are, and reads: the
    options it computes are those of each lab as it is in the directory, with the attributes
    overwritten there and for the flavor it starts with.  Their faults are warned about."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})

    def given(self, directory, name: str = 'titles.json', **options):
        """Write the options (`flavors=`, `attributes=`) in the titles.json of *directory*."""
        path = Path(directory) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'@sort': 'manual',
                                    **{{'flavors': _FLAVORS, 'attributes': _ATTRIBUTES}[key]: value
                                       for key, value in options.items()}}))
        return path

    def warnings(self, capsys) -> list:
        """What the last run said of the two options."""
        return [line for line in capsys.readouterr().err.splitlines()
                if _FLAVORS in line or _ATTRIBUTES in line]

    def test_both_are_kept_as_written(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        _write(tmp_lab_dir / 'a.py', _lab(head='title = "A"\n'))
        flavors = {'f.py': {'size': 'large', 'clients': 2}}
        attributes = {'*': {'no_hints': True}, 'a.py': {'delay_between_self_grade': 120, 'archive_dirs': ['/x']}}
        self.given(tmp_lab_dir, flavors=flavors, attributes=attributes)
        for _ in range(2):
            _make(tmp_lab_dir)
            titles = _read_titles(tmp_lab_dir / 'titles.json')
            assert titles[_FLAVORS] == flavors and titles[_ATTRIBUTES] == attributes
            assert list(titles)[:3] == ['@sort', _FLAVORS, _ATTRIBUTES]
            assert self.warnings(capsys) == []

    @pytest.mark.parametrize('text', ['[1, 2]', '"@flavors @attributes"', '3', 'null', '{"@flavors": ', ''])
    def test_a_file_that_is_no_table_gives_no_settings(self, tmp_lab_dir, text):
        """As for the commands of a lab (`utils.load_titles`); the file is not there either."""
        from SRE.command import make_titles
        path = tmp_lab_dir / 'titles.json'
        assert make_titles._settings_of(str(path)) == {}
        path.write_text(text)
        assert make_titles._settings_of(str(path)) == {}
        path.write_text('{"@flavors": {"f.py": "big"}}')
        assert make_titles._settings_of(str(path)) == {"@flavors": {"f.py": "big"}}

    def test_they_are_no_labs_of_the_list(self, tmp_lab_dir):
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        self.given(tmp_lab_dir, flavors={'f.py': 'big'}, attributes={'*': {'no_hints': True}})
        _make(tmp_lab_dir)
        utils._titles_cache.clear()
        assert [entry['name'] for entry in get_lab_list_with_titles()] == ['f.py']

    def test_the_weight_of_a_lab_is_the_one_of_its_flavor(self, tmp_lab_dir):
        """What the portal takes as the first estimate of the cost of a project of that entry."""
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        _make(tmp_lab_dir)
        assert _weights(tmp_lab_dir) == {'f.py': 2}
        self.given(tmp_lab_dir, flavors={'f.py': 'big'})
        _make(tmp_lab_dir)
        assert _weights(tmp_lab_dir) == {'f.py': 5}
        self.given(tmp_lab_dir, flavors={'f.py': {'clients': 2}})
        _make(tmp_lab_dir)
        assert _weights(tmp_lab_dir) == {'f.py': 3}
        self.given(tmp_lab_dir, flavors={'f.py': None})
        _make(tmp_lab_dir)
        assert _weights(tmp_lab_dir) == {'f.py': 2}

    def test_a_lab_listed_from_the_web_site_only(self, tmp_lab_dir, capsys):
        """The computed option follows the attribute as the directory overwrites it."""
        _write(tmp_lab_dir / 'a.py', _lab())
        _write(tmp_lab_dir / 'b.py', _lab(head=_WEB_ONLY))
        _write(tmp_lab_dir / 'c.py', _lab())
        self.given(tmp_lab_dir, attributes={'a.py': {'disable_local_run': True}, 'b.py': {'disable_local_run': False}})
        _make(tmp_lab_dir)
        assert _disable_local_run(tmp_lab_dir) == {'a.py': True}
        self.given(tmp_lab_dir, attributes={'*': {'disable_local_run': True}, 'c.py': {'disable_local_run': False}})
        _make(tmp_lab_dir)
        assert _disable_local_run(tmp_lab_dir) == {'a.py': True, 'b.py': True}
        self.given(tmp_lab_dir)
        _make(tmp_lab_dir)
        assert _disable_local_run(tmp_lab_dir) == {'b.py': True}
        assert self.warnings(capsys) == []

    def test_each_directory_has_its_own(self, tmp_lab_dir):
        """A course directory that links the lab of another one."""
        _write(tmp_lab_dir / 'shipped' / 'f.py', _FLAVOR_LAB)
        (tmp_lab_dir / 'course').mkdir()
        (tmp_lab_dir / 'course' / 'f.py').symlink_to(tmp_lab_dir / 'shipped' / 'f.py')
        self.given(tmp_lab_dir / 'course', flavors={'f.py': 'big'}, attributes={'f.py': {'disable_local_run': True}})
        _make(tmp_lab_dir, recursive=True)
        assert _weights(tmp_lab_dir / 'shipped') == {'f.py': 2}
        assert _weights(tmp_lab_dir / 'course') == {'f.py': 5}
        assert _disable_local_run(tmp_lab_dir / 'shipped') is None
        assert _disable_local_run(tmp_lab_dir / 'course') == {'f.py': True}
        assert _FLAVORS not in _read_titles(tmp_lab_dir / 'shipped' / 'titles.json')

    def test_output_file(self, tmp_lab_dir, tmp_path):
        """The file the labs are listed in is the one their settings are read from."""
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        self.given(tmp_lab_dir, flavors={'f.py': {'clients': 2}})
        target = self.given(tmp_path, 'custom.json', flavors={'f.py': 'big'})
        _make(tmp_lab_dir, output_file=str(target))
        assert _weights(tmp_path, 'custom.json') == {'f.py': 5}
        assert _read_titles(target)[_FLAVORS] == {'f.py': 'big'}
        assert _read_titles(tmp_lab_dir / 'titles.json') == {'@sort': 'manual', _FLAVORS: {'f.py': {'clients': 2}}}

    def test_the_faults_are_warned_about(self, tmp_lab_dir, capsys):
        """Nothing is corrected: the commands refuse a lab with a faulty entry, and the file is
        the instructor's to edit."""
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        _write(tmp_lab_dir / 'a.py', _lab())
        flavors = {'f.py': 'nothing', 'a.py': 'big', 'gone.py': 'big', 'b.py': 3}
        attributes = {'a.py': {'no_hints': 1}, '*': {'title': 'x'}, 'gone.py': {'no_hints': True}}
        path = self.given(tmp_lab_dir, flavors=flavors, attributes=attributes)
        _make(tmp_lab_dir)
        said = self.warnings(capsys)
        assert all(line.startswith(f"sre make-titles: {path}: ") for line in said)
        said = [line.removeprefix(f"sre make-titles: {path}: ") for line in said]
        assert said[:3] == ['"@flavors": gone.py is no lab of this directory',
                            '"@flavors": b.py is no lab of this directory',
                            '"@flavors", b.py: 3 is neither the name of a preset nor a table of field values']
        assert said[3] == '"@attributes", a.py: no_hints = 1: true or false is expected'
        assert said[4].startswith('"@attributes", *: \'title\' is not an attribute a titles.json may set')
        assert said[5] == '"@attributes": gone.py is no lab of this directory'
        assert sorted(said[6:]) == ['"@flavors", a.py: the lab defines no Flavor class',
                                    '"@flavors", f.py: the Flavor of the lab has no preset named \'nothing\'']
        titles = _read_titles(path)
        assert titles[_FLAVORS] == flavors and titles[_ATTRIBUTES] == attributes
        # a lab with a faulty entry is looked at as its file says
        assert titles[params.titles_weights_key] == {'a.py': 2, 'f.py': 2}

    def test_an_option_that_is_no_table(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        path = self.given(tmp_lab_dir, flavors=['f.py'], attributes='no_hints')
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == [
            f'sre make-titles: {path}: "@flavors" is not a table ({{lab: value}} is expected)',
            f'sre make-titles: {path}: "@attributes" is not a table ({{lab: value}} is expected)']
        assert _weights(tmp_lab_dir) == {'f.py': 2}
        assert _read_titles(path)[_FLAVORS] == ['f.py']

    def test_a_fault_is_told_once(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        self.given(tmp_lab_dir, flavors={'f.py': 3})
        _make(tmp_lab_dir)
        assert len(self.warnings(capsys)) == 1

    def test_a_lab_that_cannot_be_imported_is_still_a_lab_of_the_directory(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'broken.py', 'raise RuntimeError("boom")\n')
        self.given(tmp_lab_dir, flavors={'broken.py': 'big'}, attributes={'broken.py': {'no_hints': True}})
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == []

    def test_a_file_without_the_options_is_not_changed_by_them(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'f.py', _FLAVOR_LAB)
        _make(tmp_lab_dir)
        titles = _read_titles(tmp_lab_dir / 'titles.json')
        assert _FLAVORS not in titles and _ATTRIBUTES not in titles
        assert self.warnings(capsys) == []

    def test_the_module_of_a_lab_is_not_left_changed(self, tmp_lab_dir):
        """Two labs of one file in two directories: what one directory overwrites is not seen
        by the other (each lab is imported for itself)."""
        _write(tmp_lab_dir / 'one' / 'a.py', _lab())
        (tmp_lab_dir / 'two').mkdir()
        (tmp_lab_dir / 'two' / 'a.py').symlink_to(tmp_lab_dir / 'one' / 'a.py')
        self.given(tmp_lab_dir / 'one', attributes={'*': {'disable_local_run': True}})
        _make(tmp_lab_dir, recursive=True)
        assert _disable_local_run(tmp_lab_dir / 'one') == {'a.py': True}
        assert _disable_local_run(tmp_lab_dir / 'two') is None


class TestTheScriptOfALab:
    """A lab may name a script that adjusts the parameters of each project when it starts
    (``adjust_parameters``, in its file or in the titles.json).  `sre make-titles` never runs
    it (it answers for a user, and there is none), keeps the option as written, and warns when
    the script a lab names cannot be found: no project of that lab would start."""

    NAME = params.adjust_parameters_attribute
    #: a script that must never be imported nor called here
    SCRIPT = "raise RuntimeError('imported by sre make-titles')\n"

    @pytest.fixture(autouse=True)
    def _labs_are_taken_from_here(self, tmp_lab_dir, monkeypatch):
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_lab_dir)])

    def named(self, value) -> str:
        return _lab(head=f"{self.NAME} = {value!r}\n")

    def given(self, directory, attributes):
        (Path(directory) / 'titles.json').write_text(json.dumps({_ATTRIBUTES: attributes}))

    def warnings(self, capsys) -> list:
        return [line for line in capsys.readouterr().err.splitlines() if self.NAME in line]

    def refusal(self, lab: Path, said: str) -> str:
        return f"sre make-titles: {lab}: {self.NAME}: {said} (no project of this lab would start)"

    def test_a_script_that_is_there_is_neither_told_nor_run(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', self.named('tools/adjust.py'))
        _write(tmp_lab_dir / 'tools' / 'adjust.py', self.SCRIPT)
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == []
        assert _weights(tmp_lab_dir) == {'a.py': 2}                 # (the lab was built all the same)

    def test_a_lab_without_script_says_nothing(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', _lab())
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == []

    def test_a_script_that_is_not_there(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', self.named('tools/adjust.py'))
        _make(tmp_lab_dir)
        script = Path(tmp_lab_dir / 'tools' / 'adjust.py').resolve()
        assert self.warnings(capsys) == [self.refusal(
            tmp_lab_dir / 'a.py', f"the script {script} does not exist (or is not a file)")]
        assert _weights(tmp_lab_dir) == {'a.py': 2}                 # (told, and the lab still listed)

    def test_a_script_named_by_the_file_of_the_directory(self, tmp_lab_dir, capsys):
        """Relative to that directory, for one lab or for all; the file is kept as written."""
        _write(tmp_lab_dir / 'course' / 'a.py', _lab())
        _write(tmp_lab_dir / 'course' / 'b.py', _lab())
        _write(tmp_lab_dir / 'tools' / 'adjust.py', self.SCRIPT)
        attributes = {'*': {self.NAME: '../tools/adjust.py'}, 'b.py': {self.NAME: 'gone.py'}}
        self.given(tmp_lab_dir / 'course', attributes)
        _make(tmp_lab_dir / 'course')
        gone = Path(tmp_lab_dir / 'course' / 'gone.py').resolve()
        assert self.warnings(capsys) == [self.refusal(
            tmp_lab_dir / 'course' / 'b.py', f"the script {gone} does not exist (or is not a file)")]
        assert _read_titles(tmp_lab_dir / 'course' / 'titles.json')[_ATTRIBUTES] == attributes

    def test_no_script_for_a_lab_whose_file_names_one(self, tmp_lab_dir, capsys):
        _write(tmp_lab_dir / 'a.py', self.named('gone.py'))
        self.given(tmp_lab_dir, {'a.py': {self.NAME: ''}})
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == []

    def test_a_lab_linked_in_another_directory(self, tmp_lab_dir, capsys):
        """The name of a lab file is relative to the real directory of that file."""
        _write(tmp_lab_dir / 'shipped' / 'a.py', self.named('adjust.py'))
        _write(tmp_lab_dir / 'shipped' / 'adjust.py', self.SCRIPT)
        (tmp_lab_dir / 'course').mkdir()
        (tmp_lab_dir / 'course' / 'a.py').symlink_to(tmp_lab_dir / 'shipped' / 'a.py')
        _make(tmp_lab_dir, recursive=True)
        assert self.warnings(capsys) == []

    def test_the_script_met_in_the_tree_is_no_lab(self, tmp_lab_dir, capsys):
        """A script is a ``.py`` file of the tree: a recursive run meets it like a lab, and its
        function has the name of the attribute.  It names no script, and gets no titles.json."""
        _write(tmp_lab_dir / 'a.py', self.named('_HIDDEN_tools/adjust.py'))
        _write(tmp_lab_dir / '_HIDDEN_tools' / 'adjust.py',
               f"def {params.adjust_parameters_function}(context):\n    return None\n")
        _make(tmp_lab_dir, recursive=True)
        assert self.warnings(capsys) == []
        assert not (tmp_lab_dir / '_HIDDEN_tools' / 'titles.json').exists()

    def test_a_script_named_by_the_file_of_a_directory_of_links(self, tmp_lab_dir, capsys):
        """The name of a titles.json is relative to the directory of that file, also for a lab
        that is a link to a file of another directory."""
        _write(tmp_lab_dir / 'shipped' / 'a.py', _lab())
        (tmp_lab_dir / 'course').mkdir()
        (tmp_lab_dir / 'course' / 'a.py').symlink_to(tmp_lab_dir / 'shipped' / 'a.py')
        _write(tmp_lab_dir / 'course' / 'tools' / 'adjust.py', self.SCRIPT)
        self.given(tmp_lab_dir / 'course', {'a.py': {self.NAME: 'tools/adjust.py'}})
        _make(tmp_lab_dir / 'course')
        assert self.warnings(capsys) == []
        # the same name in the directory of the file itself names a script that is not there
        self.given(tmp_lab_dir / 'shipped', {'a.py': {self.NAME: 'tools/adjust.py'}})
        _make(tmp_lab_dir / 'shipped')
        gone = Path(tmp_lab_dir / 'shipped' / 'tools' / 'adjust.py').resolve()
        assert self.warnings(capsys) == [self.refusal(
            tmp_lab_dir / 'shipped' / 'a.py', f"the script {gone} does not exist (or is not a file)")]

    def test_a_script_outside_the_directories_of_the_labs(self, tmp_lab_dir, tmp_path, capsys):
        outside = tmp_path / 'outside.py'
        outside.write_text(self.SCRIPT)
        _write(tmp_lab_dir / 'a.py', self.named(str(outside)))
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == [self.refusal(
            tmp_lab_dir / 'a.py', f"the script {outside.resolve()} is not in a directory labs are taken from")]

    def test_a_name_that_names_no_script(self, tmp_lab_dir, capsys):
        """In the lab file: told for the lab.  In the titles.json: a fault of that file, told
        with the others, and the lab is then looked at as its file says."""
        _write(tmp_lab_dir / 'a.py', self.named('adjust'))
        _write(tmp_lab_dir / 'b.py', _lab())
        self.given(tmp_lab_dir, {'b.py': {self.NAME: 3}})
        _make(tmp_lab_dir)
        found = self.warnings(capsys)
        assert self.refusal(tmp_lab_dir / 'a.py', f"{self.NAME} = 'adjust': the path of a Python script "
                            f'(a name ending with .py), or "" for none, is expected') in found
        assert [line for line in found if _ATTRIBUTES in line] == [
            f'sre make-titles: {tmp_lab_dir / "titles.json"}: "@attributes", b.py: {self.NAME} = 3: '
            f'the path of a Python script, or "" for none, is expected']
        assert len(found) == 2

    def test_a_module_that_is_no_lab(self, tmp_lab_dir, capsys):
        """A helper module of the lab tree is asked nothing."""
        _write(tmp_lab_dir / 'a.py', 'title = "A"\n')
        _make(tmp_lab_dir)
        assert self.warnings(capsys) == []
