#!/usr/bin/env python3
"""snapshot — every text of sre labs built offline, in every language, with the question hashes, the weights and
the maxima: taken before and after a translation, `compare.py` proves that only the new language changed.

    venv/bin/python <skill>/scripts/snapshot.py <out.json> <lab.py>... [--langs fr,en,de]

Run from the root of the repository. Each lab is built as `sre check` does (default data drawn with a fixed
seed, `initial`, one `grade()` pass in instructor mode, so the solutions are included). Run it twice before the
change and compare the two files: a lab whose texts still differ draws values outside `random` (secrets, time)
and its texts cannot be compared, only its hashes and maxima.
"""
import argparse
import atexit
import contextlib
import importlib.util
import io
import json
import random
import re
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

REPO = Path.cwd()
if not (REPO / 'src' / 'SRE').is_dir():
    sys.exit("ERROR: run this from the root of the sre repository")
sys.path[:0] = [str(REPO / 'src'), str(REPO / 'lib')]

from SRE import params  # noqa: E402
from SRE.common import TranslatedText  # noqa: E402
from SRE.utils import generate_default_data, lab_module_as_srelab, offline_net_scheme  # noqa: E402


def isolate():
    """The process-wide state the build needs, in a fresh temporary pub directory."""
    args = MagicMock()
    args.user = args.debug = args.instructor_mode = args.debug_web_project = args.update_web = False
    args.engine = None
    params.SRE.args = args
    top = tempfile.mkdtemp(prefix='sre-snapshot-')
    atexit.register(shutil.rmtree, top, True)      # one per lab built: removed at exit
    pub = Path(top) / 'pub'
    pub.mkdir()
    params.sre_pub_dir = str(pub)
    params.sre_projects_dir = str(pub / 'projects')
    params.self_grade_timestamp_dir = str(pub / 'last_self_grades')
    params.save_tmp_dir = str(pub / 'tmp')
    params.web_updates_dir = str(pub / params.web_updates_dir_name)


def deterministic_secrets():
    """The functions of `secrets` drawn from the seeded `random` (labs draw tokens and passwords with them)."""
    import secrets
    secrets.token_bytes = lambda n=32: random.getrandbits(8 * n).to_bytes(n, 'big')
    secrets.token_hex = lambda n=32: secrets.token_bytes(n).hex()
    secrets.token_urlsafe = lambda n=32: __import__('base64').urlsafe_b64encode(
        secrets.token_bytes(n)).rstrip(b'=').decode()
    secrets.choice = random.choice
    secrets.randbelow = random.randrange
    secrets.randbits = random.getrandbits


SEED = 1234


def build(path):
    """(module, net_scheme, grade) of the lab file *path*: default data, `initial`, one grade() in instructor mode."""
    isolate()
    deterministic_secrets()
    random.seed(SEED)
    name = path.parent.name if path.name == 'srelab.py' else path.stem
    spec = importlib.util.spec_from_file_location(f"snapshot_{re.sub(r'\W', '_', name)}", path)
    module = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()), lab_module_as_srelab(module):
        spec.loader.exec_module(module)
        data = generate_default_data(module)
        ns = offline_net_scheme(module, data, name)
        marker = Path(params.instructor_mode_marker_filename(ns.running_lab_name))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        ns = offline_net_scheme(module, data, name)
        initial = getattr(ns, params.initial_state_name, None)
        if callable(initial):
            ns._ops, ns._host_ops = {}, {}
            initial()
        grade = module.Grade(net_scheme=ns)
        grade._default_language = getattr(module, 'default_language', 'en')
        grade.grade()
    return module, ns, grade


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out')
    parser.add_argument('labs', nargs='+')
    parser.add_argument('--langs', default='fr,en,de')
    parser.add_argument('--seed', type=int, default=1234,
                        help='another seed (in another process) shows the questions whose text depends on the '
                             'drawn values: their hash moves; never pin those')
    args = parser.parse_args()
    global SEED
    SEED = args.seed
    langs = args.langs.split(',')

    def texts(t):
        if isinstance(t, TranslatedText):
            return {lang: t.get(lang) for lang in langs}       # None: the language is absent (no fallback)
        return {lang: str(t or '') for lang in langs}

    out = {}
    for lab in args.labs:
        path = Path(lab).resolve()
        module, ns, grade = build(path)
        entry = {'weight': ns.get_weight(), 'title': texts(module.title), 'informations': texts(ns.informations)}
        # legacy_hash: the hash over every language, by which a question without hash= finds its answers in the
        # archives written up to 0.19.0; a new language changes it (see reference/code-and-tests.md)
        entry['questions'] = [{'hash': q.question_hash, 'legacy_hash': getattr(q, 'legacy_hash', None),
                               'title': texts(q.title), 'description': texts(q.description)}
                              for q in grade.get_questions_ordered()]
        entry['elements'] = [{'title': str(e.title), 'description': texts(e.description), 'max': e.max_grade,
                              'bonus': getattr(e, 'bonus', False)} for e in grade.get_grade_list()]
        entry['parts'] = [{'title': str(p.title), 'description': texts(p.description)}
                          for p in grade.get_grade_parts()]
        entry['states'] = {a: texts(getattr(getattr(module.NetScheme, a), '_sre_state_description', None))
                           for a in dir(module.NetScheme)
                           if getattr(getattr(module.NetScheme, a), '_is_sre_state', False)}
        out[lab] = entry
        print(f"{lab}: weight {entry['weight']}, {len(entry['questions'])} questions, "
              f"{len(entry['elements'])} grade elements", file=sys.stderr)
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=1, default=str))


main()
