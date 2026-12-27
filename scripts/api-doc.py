#!/usr/bin/env python3
"""api-doc: run pdoc for ``make api_doc``, with the paths of an install in ``/opt/sre``.

    venv/bin/python3 scripts/api-doc.py --output-dir docs/html/api ... SRE.params ...

The arguments are those of pdoc. pdoc prints the value of each parameter of ``SRE.params`` as it is
in its own process, and ``params.py`` works its directories out from the place of the checkout: the
pages would show the directories of the machine that builds them. The checkout is replaced by
``/opt/sre`` in these values before pdoc reads them, so its search index follows too.

Exit status: that of pdoc, 1 when a page still names the checkout.
"""
import os
import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parent.parent)
INSTALL_ROOT = "/opt/sre"


def moved(value, old: str, new: str):
    """``value`` with ``old`` replaced by ``new`` in its strings, at any depth of the built-in containers."""
    if isinstance(value, str):
        return value.replace(old, new)
    if type(value) in (list, tuple, set, frozenset):
        return type(value)(moved(v, old, new) for v in value)
    if type(value) is dict:
        return {moved(k, old, new): moved(v, old, new) for k, v in value.items()}
    return value


def move_module(module, old: str, new: str) -> None:
    """Replace ``old`` by ``new`` in the values of ``module``, its ``__file__`` and the like left alone."""
    for name, value in list(vars(module).items()):
        if not name.startswith('__'):
            setattr(module, name, moved(value, old, new))


def files_naming(directory: Path, text: str) -> list[Path]:
    """The files under ``directory`` that hold ``text``."""
    return [p for p in sorted(directory.rglob('*')) if p.is_file() and text.encode() in p.read_bytes()]


def main() -> int:
    import pdoc.__main__
    from SRE import params

    # pdoc shows the name of an environment variable in place of a value equal to it: main_sre_dir
    # was "$PWD" when make runs in the checkout
    for name in ('PWD', 'OLDPWD'):
        os.environ.pop(name, None)
    # before pdoc imports the other modules, whose own values may come from these
    move_module(params, ROOT, INSTALL_ROOT)
    pdoc.__main__.cli()

    output = pdoc.__main__.parser.parse_args().output_directory
    left = files_naming(output, ROOT) if output and ROOT != INSTALL_ROOT else []
    for path in left:
        print(f"api-doc: {path} still names {ROOT}", file=sys.stderr)
    return 1 if left else 0


if __name__ == '__main__':
    sys.exit(main())
