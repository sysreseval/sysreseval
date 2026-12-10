"""``sre saves list`` / ``sre saves delete``: the saved projects of the web site, from the host
(``save_store.py``), and what ``sre save --store`` and ``sre restore --store`` share with them.

In user mode a caller sees and removes their own saves only (what the Qt GUI shows: the saves
shared with a group are restored from the web site, which knows the groups); a privileged
caller names the owner (``--owner``) or lists everybody's.  Never in exam mode.
"""
import json
import platform

from .. import params, save_store
from ..params import SRE
from ..utils import error_quit, get_lab_list_with_titles, in_user_mode, student_at_the_host, \
    user_not_allowed_in_exam_mode

NOT_LISTED = "its lab is not one you can start here"
OTHER_MACHINE = "it was saved on another kind of machine ({arch})"
EXAM_SAVE = "it is the save of an exam project"
WEB_ONLY = "its lab can only be started from the web site"
LIMIT_REACHED = "the limit of saved projects is reached ({used} of {max}): delete one first"


def the_store() -> save_store.HostStore:
    """The store of this host, or the end of the command with the reason it has none."""
    store = save_store.host
    if not store.usable:
        error_quit(store.reason)
    return store


def owner_of_the_call(store, default: str | None = None) -> str:
    """Whose saved projects the command is about: the caller's in user mode, where ``--owner``
    is refused; for a privileged caller the owner named, else *default*."""
    asked = getattr(SRE.args, 'owner', None)
    if in_user_mode():
        if asked:
            error_quit("--owner is only available to privileged users")
        owner = SRE.username
    else:
        owner = asked or default
        if not owner:
            error_quit("whose saved project? (--owner LOGIN)")
    if not store.keys.valid_owner(owner):
        error_quit(f"'{owner}' cannot have saved projects")
    return owner


class LabsOfTheCaller(dict):
    """``{lab: title}`` of the labs of the caller's list, and in *web_only* those of them the
    list says this caller starts from the web site only (``disable_local_run``: a student at
    the host; empty for everybody else)."""
    web_only: frozenset = frozenset()


def labs_of_the_caller() -> LabsOfTheCaller:
    """``{lab: title}`` of the labs the caller may start here (the exam-only ones too for a
    privileged caller), the title as ``sre list --with-titles`` gives it; its ``web_only``
    names the labs of it a student at the host starts from the web site only."""
    entries = [entry for entry in get_lab_list_with_titles(include_exam_only_labs=not in_user_mode(),
                                                           for_a_student_at_the_host=student_at_the_host())
               if entry.get(params.lab_list_kind_key) == params.lab_list_kind_lab]
    labs = LabsOfTheCaller((entry[params.lab_list_name_key], entry.get(params.lab_list_title_key))
                           for entry in entries)
    labs.web_only = frozenset(entry[params.lab_list_name_key] for entry in entries
                              if entry.get(params.lab_list_disable_local_run_key) is True)
    return labs


def why_not_restorable(store, entry: dict, labs: dict) -> str:
    """Why this caller cannot restore the save *entry* on this host; ``''`` when they can (the
    rules of the web agent, ``save_restore``: the lab in the caller's list — ``sre restore``
    itself accepts the exam-only labs —, the same kind of machine, an exam save for the
    privileged callers only), and a lab the list of the caller says they start from the web
    site only (``labs.web_only``; ``sre restore`` reads the lab itself)."""
    keys = store.keys
    if entry[keys.KEY_EXAM] and in_user_mode():
        return EXAM_SAVE
    if entry[keys.KEY_ARCH] and entry[keys.KEY_ARCH] != platform.machine():
        return OTHER_MACHINE.format(arch=entry[keys.KEY_ARCH])
    if not entry[keys.KEY_LAB] or entry[keys.KEY_LAB] not in labs:
        return NOT_LISTED
    if entry[keys.KEY_LAB] in getattr(labs, 'web_only', ()):
        return WEB_ONLY
    return ''


def view(store, owner: str | None) -> dict:
    """What ``sre saves list --json`` prints for a store that answers: the saves of *owner* (of
    everybody without one), each with whether it can be restored here, and the limit."""
    listing = store.list(owner)
    labs = labs_of_the_caller()
    saves = []
    for entry in listing[save_store.ANSWER_SAVES]:
        why_not = why_not_restorable(store, entry, labs)
        saves.append({**entry, params.saves_restorable_keyword: not why_not, params.saves_why_not_keyword: why_not,
                      params.saves_lab_title_keyword: labs.get(entry[store.keys.KEY_LAB])})
    # the newest first, as the web page lists them
    saves.sort(key=lambda entry: entry[store.keys.KEY_SAVED_AT], reverse=True)
    answer = {params.saves_configured_keyword: True, params.saves_available_keyword: True,
              params.saves_reason_keyword: '', params.saves_list_keyword: saves}
    if owner is not None:
        answer[params.saves_quota_keyword] = {
            params.saves_quota_max_keyword: store.limit_of(owner) if in_user_mode() else 0,
            params.saves_quota_used_keyword: len(saves)}
    return answer


def unavailable(store, reason: str) -> dict:
    return {params.saves_configured_keyword: store.configured, params.saves_available_keyword: False,
            params.saves_reason_keyword: reason, params.saves_list_keyword: []}


def action_saves():
    user_not_allowed_in_exam_mode()
    as_json = bool(getattr(SRE.args, 'json', False))
    store = save_store.host
    if SRE.args.saves_action == 'list':
        # the GUI asks whether there is a store at all: for it, no store is an answer, not an error
        if not store.usable:
            if not as_json:
                error_quit(store.reason)
            print(json.dumps(unavailable(store, store.reason)))
            return
        # a privileged caller who names nobody lists the saves of everybody
        owner = owner_of_the_call(store) if in_user_mode() or getattr(SRE.args, 'owner', None) else None
        try:
            answer = view(store, owner)
        except save_store.StoreRefused as e:
            if not as_json:
                error_quit(e.message)
            answer = unavailable(store, e.message)
        if as_json:
            print(json.dumps(answer, ensure_ascii=False))
        else:
            _print_table(store, answer)
        return
    store = the_store()
    save_id = getattr(SRE.args, 'save_id', None)
    if not save_id:
        error_quit("which saved project? (sre saves delete ID)")
    owner = owner_of_the_call(store)
    try:
        entry = store.delete(owner, save_id)
    except save_store.StoreRefused as e:
        error_quit(e.message)
    if as_json:
        print(json.dumps(entry, ensure_ascii=False))


def _print_table(store, answer: dict):
    keys = store.keys
    for entry in answer[params.saves_list_keyword]:
        note = '' if entry[params.saves_restorable_keyword] else f"  ({entry[params.saves_why_not_keyword]})"
        print(f"{entry[keys.KEY_ID]}  {entry[keys.KEY_OWNER]:<16} {entry[keys.KEY_SAVED_AT]:<25} "
              f"{entry[keys.KEY_SIZE] >> 20:>5} MiB  {entry[keys.KEY_LAB]}  {entry[keys.KEY_COMMENT]}{note}")
    quota = answer.get(params.saves_quota_keyword)
    if quota:
        limit = quota[params.saves_quota_max_keyword]
        print(f"{quota[params.saves_quota_used_keyword]} saved project(s)" + (f" of {limit}" if limit else ''))


def check_limit(store, owner: str, listing: dict):
    """A user-mode caller at their limit saves nothing more (the limit of the web site: the
    saves made there and here count together)."""
    if not in_user_mode():
        return
    limit = store.limit_of(owner)
    used = len(listing[save_store.ANSWER_SAVES])
    if limit and used >= limit:
        error_quit(LIMIT_REACHED.format(used=used, max=limit))
