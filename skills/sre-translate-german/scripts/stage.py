#!/usr/bin/env python3
"""stage — a tarball to run translated labs live on a test host, apart from its production install:

    venv/bin/python <skill>/scripts/stage.py [--script FILE]... [--working FILE]... <out.tgz> <run_dir> <lab.py>...

The tarball holds the **committed** HEAD of src/, lib/ and sbin/ (never uncommitted work that is not yours), the given
lab files of the working tree at their paths under lab/, live_de.py at its top (or the --script files instead:
sre-review-lab passes its live_review.py), the --working files (a file of src/ or lib/ of the working tree that you
changed yourself, a lib module of the lab under review: it replaces the HEAD copy), and a params.py whose sre_pub_dir,
sre_user_public_dir and archive_dirs point into <run_dir> on the host, with debug_mode = True. `main_sre_dir` follows
the location of the tree, so lab/ and lib/ are the stage's.
Every account of the host can read the stage: a lab that git ignores (a private one) is reported, so that it goes only
where its readers may see it.
"""
import argparse
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path.cwd()
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out')
    parser.add_argument('run_dir')
    parser.add_argument('labs', nargs='+')
    parser.add_argument('--script', action='append', default=[],
                        help='a script copied to the top of the stage instead of live_de.py (repeatable)')
    parser.add_argument('--working', action='append', default=[],
                        help='a file of src/ or lib/ taken from the working tree, not HEAD (repeatable): '
                             'only a file you changed yourself')
    args = parser.parse_args()
    if not (REPO / 'src' / 'SRE').is_dir():
        sys.exit("ERROR: run this from the root of the sre repository")
    private = []
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        archive = subprocess.run(['git', 'archive', 'HEAD', 'src', 'lib', 'sbin'], cwd=REPO, check=True,
                                 capture_output=True).stdout
        subprocess.run(['tar', '-x', '-C', str(stage)], input=archive, check=True)
        for lab in args.labs:
            rel = Path(lab).resolve().relative_to(REPO)
            if rel.parts[0] != 'lab':
                sys.exit(f"ERROR: {rel}: only labs of lab/ go to a test host")
            if subprocess.run(['git', 'check-ignore', '-q', str(rel)], cwd=REPO).returncode == 0:
                private.append(str(rel))
            (stage / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, stage / rel)
        for path in args.working:
            rel = Path(path).resolve().relative_to(REPO)
            if rel.parts[0] not in ('src', 'lib') or rel == Path('src/SRE/params.py'):
                sys.exit(f"ERROR: {rel}: --working takes a file of src/ or lib/ (not params.py)")
            (stage / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, stage / rel)
        params = stage / 'src' / 'SRE' / 'params.py'
        text = params.read_text()
        run = args.run_dir.rstrip('/')
        for name, value in (('sre_pub_dir', f'"{run}/pub"'), ('sre_user_public_dir', f'"{run}/home"'),
                            ('archive_dirs', f'["{run}/archives"]'), ('debug_mode', 'True')):
            text, n = re.subn(rf'^{name} = .*$', f'{name} = {value}', text, count=1, flags=re.M)
            if n != 1:
                sys.exit(f"ERROR: no line '{name} = ...' in params.py")
        params.write_text(text)
        for script in args.script or [HERE / 'live_de.py']:
            shutil.copy2(script, stage / Path(script).name)
        # the top of the tarball is the temporary directory, mode 700: extracted as root, it would close the
        # stage to the sre account that the commands drop to (sre check: PermissionError on the lab file)
        stage.chmod(0o755)
        with tarfile.open(args.out, 'w:gz') as tar:
            tar.add(stage, arcname='.')
    extra = f" + working {', '.join(args.working)}" if args.working else ''
    scripts = ', '.join(Path(s).name for s in args.script) or 'live_de.py'
    print(f"{args.out}: HEAD src/lib/sbin{extra} + {len(args.labs)} lab(s) + {scripts}, params pointing into {run}")
    if private:
        print(f"note: git ignores {', '.join(private)} (private?): every account of the host can read the stage")


main()
