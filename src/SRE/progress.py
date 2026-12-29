"""
Progress reporting for the long-running operations of the engine.
Emits JSON lines to stderr so callers (GUI or CLI) can parse and display them.

Format:
  {"phase": "pull",   "status": "search", "image": "..."}   (looked for in the other stores of the host)
  {"phase": "pull",   "status": "start"}
  {"phase": "pull",   "status": "downloading", "layer": "...", "current": N, "total": N, "overall_percent": N}
  {"phase": "pull",   "status": "layer_complete", "layer": "..."}
  {"phase": "pull",   "status": "end"}
  {"phase": "deploy", "status": "start",    "total": N}
  {"phase": "deploy", "status": "progress", "current": N, "total": N, "machine": "..."}
  {"phase": "deploy", "status": "end"}
  {"phase": "network", "status": "cables_as_hubs", "networks": [...]}    (this host makes no cable: `start.set_cables`)
  {"phase": "project", "status": "created", "running_lab_name": "..."}   (end of `sre start` / `sre restore`)
  {"phase": "preload", "status": "start", "total": N}                    (`sre preload-images --progress`)
  {"phase": "preload", "status": "pull",  "image": "...", "current": N, "total": N}
  {"phase": "preload", "status": "error", "image": "..."}                (and "reason": "space", not tried for lack of it)
"""

import json
import sys

from .engine import get_engine
from .params import SRE

#: The ``reason`` of an ``error`` of a preload that is no failed pull: too little free space.
PRELOAD_REASON_SPACE = 'space'


def _emit(obj: dict):
    print(json.dumps(obj), file=sys.stderr, flush=True)


class _PullHandler:
    def __init__(self):
        self._layers: dict[str, tuple[int, int]] = {}  # layer_id -> (current, total)

    def started(self, **kwargs):
        self._layers.clear()
        _emit({"phase": "pull", "status": "start"})

    def progress(self, progress=None, **kwargs):
        if not progress:
            return
        status = progress.get("status", "")
        layer_id = progress.get("id", "")

        if status == "Downloading":
            detail = progress.get("progressDetail") or {}
            current = detail.get("current") or 0
            total = detail.get("total") or 0
            self._layers[layer_id] = (current, total)

            total_bytes = sum(t for _, t in self._layers.values() if t)
            current_bytes = sum(c for c, _ in self._layers.values())
            overall = int(current_bytes * 100 / total_bytes) if total_bytes else 0

            _emit({"phase": "pull", "status": "downloading",
                   "layer": layer_id, "current": current, "total": total,
                   "overall_percent": overall})

        elif status == "Download complete":
            if layer_id in self._layers:
                _, t = self._layers[layer_id]
                self._layers[layer_id] = (t, t)
            _emit({"phase": "pull", "status": "layer_complete", "layer": layer_id})

    def ended(self, **kwargs):
        _emit({"phase": "pull", "status": "end"})


class _DeployHandler:
    def __init__(self):
        self._total = 0
        self._current = 0

    def started(self, items=None, **kwargs):
        self._total = len(items) if items is not None else 0
        self._current = 0
        _emit({"phase": "deploy", "status": "start", "total": self._total})

    def update(self, item=None, **kwargs):
        self._current += 1
        if isinstance(item, (list, tuple)) and item:
            machine_name = str(item[0])
        elif item is not None:
            machine_name = str(item)
        else:
            machine_name = ""
        msg = {"phase": "deploy", "status": "progress",
               "current": self._current, "total": self._total}
        if not (SRE.args and SRE.args.user):
            msg["machine"] = machine_name
        _emit(msg)

    def ended(self, **kwargs):
        _emit({"phase": "deploy", "status": "end"})


def emit_pull(status: str, **fields):
    """The ``start`` or the ``end`` of images being fetched before the engine deploys: the two
    lines of a download that tells no progress, for an image copied from another store of the
    host (``start.images_from_other_stores``); before them, ``search`` (``image``): an image
    the store of the project lacks is being looked for in the other stores of the host."""
    _emit({"phase": "pull", "status": status, **fields})


def emit_cables_as_hubs(networks: list[str], reason: str | None = None):
    """The *networks* of the lab that should have been cables are hubs on this host.  *reason*: why,
    with what to do about it; given for the web agent alone, which writes it to its log and sends
    nothing of the event to the browser (it names the engine)."""
    event = {"phase": "network", "status": "cables_as_hubs", "networks": networks}
    if reason is not None:
        event["reason"] = reason
    _emit(event)


def emit_project_created(running_lab_name: str):
    """The new running project is ready (its ``info.json`` is written): the last event of
    ``sre start`` and ``sre restore``, so that a caller streaming stderr learns the project name
    without scanning the projects directory."""
    _emit({"phase": "project", "status": "created", "running_lab_name": running_lab_name})


def emit_preload(status: str, **fields):
    """One step of ``sre preload-images --progress``: ``start`` (``total`` steps), ``pull``
    (``image``, ``current``, ``total``: the pull that begins), ``error`` (``image``: its pull
    failed, or with ``reason`` ``PRELOAD_REASON_SPACE`` it was not tried), and with ``--uid-ranges`` ``prepare`` (``image``, ``current``, ``total``: the
    image being made ready for the uid ranges, counted after the pulls); the web agent reads
    them to say how far the preload of its host is.

    With ``--prune`` / ``--prune-only``, none of them counted in ``total``: ``prune`` (``image``:
    its removal begins), then for each engine ``pruned`` (``removed``, ``in_use``, ``kept``,
    ``not_removed``, ``freed`` in bytes) or ``prune_error`` (``text``: nothing was removed).  A
    dry run writes ``would_prune`` (``image``) in place of ``prune``, and its ``pruned`` has
    ``dry_run`` true, ``would_remove``, and 0 for ``removed``."""
    _emit({"phase": "preload", "status": status, **fields})


def register_progress_handlers(engine=None):
    """*engine* (the engine of the project being created; the default one of the host without
    it) reports the image downloads and the start of the machines of the deployments to come to
    two new handlers, which print the lines above (they read the events as Kathara gives them:
    the progress of a Docker pull, the machine just deployed)."""
    (engine or get_engine()).register_progress_handlers(pull=_PullHandler(), deploy=_DeployHandler())
