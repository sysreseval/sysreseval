"""What the tests of the labs with hints share (`hint()`, rule 18 of the lab skills: three free levels on every
question of a part)."""
from SRE.instructor_text import has_instructor, keep_fragments


def has_solution(text) -> bool:
    """True when *text* holds an instructor() text. `has_instructor()` alone is true for a hint() too: both are
    written with the same marks."""
    return has_instructor(keep_fragments(text, instructor=True, hints=0))
