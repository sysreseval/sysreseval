"""The example configuration files of ``scripts/etc`` as the tests read them.

The loaders refuse the secrets these files ship, which anybody can read.  A test that wants the
settings of an example reads it through here: the same text with a secret of the tests in place
of each example value.  Every example value is counted, so that an example that gains or loses
one is noticed here."""
from pathlib import Path

ETC = Path(__file__).resolve().parent.parent / 'scripts' / 'etc'
COOKIE_AND_AGENT = 'change-me-to-a-long-random-string'
ADMIN = 'change-me-to-another-long-random-string'
#: for each example file, how many times it writes each example value (the comments included)
SHIPPED = {'web.toml': {COOKIE_AND_AGENT: 3, ADMIN: 2},
           'agent.toml': {COOKIE_AND_AGENT: 2}}
#: what takes the place of each example value
SECRETS = {COOKIE_AND_AGENT: 'k4' * 24, ADMIN: 'q7' * 24}


def shipped(name: str) -> str:
    """The text of the example *name* (``web.toml`` or ``agent.toml``) as it ships."""
    return (ETC / name).read_text(encoding='utf-8')


def usable(name: str) -> str:
    """The text of the example *name* with a secret of the tests in place of each example value."""
    text = shipped(name)
    for value, count in SHIPPED[name].items():
        assert text.count(value) == count, f"{name}: {value!r} is written {text.count(value)} times, not {count}"
        text = text.replace(value, SECRETS[value])
    assert 'change-me' not in text.lower(), f"{name}: an example value this module does not know"
    return text


def usable_file(directory, name: str, change=None) -> str:
    """The path of a usable copy of the example *name* written in *directory*; *change*, a
    function, is applied to its text first."""
    text = usable(name)
    Path(directory).mkdir(parents=True, exist_ok=True)
    path = Path(directory) / name
    path.write_text(change(text) if change else text, encoding='utf-8')
    return str(path)
