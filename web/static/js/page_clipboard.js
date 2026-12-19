// Cut, copy and paste on the project page outside its terminals, with the keys of the terminals,
// as the Edit menu of the Qt GUI has them for every view (Shift+Ctrl+X / C / V):
//   Ctrl+Shift+C   copies what is selected, text of the page or of a text field.  It is "inspect
//                  element" in Chrome, Edge and Firefox: the key is cancelled, with or without
//                  a selection, or the developer tools open.
//   Ctrl+Shift+X   cuts in a text field the user may change (a text field of Firefox takes the
//                  key for "switch text direction"); the field's input event saves the answer
//                  as a typed change does.
//   Ctrl+Shift+V   pastes in a text field: the browser's own "paste as plain text", which the
//                  page leaves alone.
// Ctrl+C / Ctrl+X / Ctrl+V stay the browser's.  The copy and the cut are the browser's own
// commands, so they give what Ctrl+C and Ctrl+X give.  terminal_keys.js decides
// (pageClipboardKey()).  A terminal handles its copy and paste keys itself (terminal.js) and has
// nothing to cut: there the cut key is cancelled and nothing more (Firefox would switch the
// direction of the terminal's hidden input field).  The keys of the Display tab belong to the
// remote desktop: they are left alone.
//
// Copy on selection (the user's setting of the Terminals tab): text selected with the mouse in
// the text of the lab (the course text, the questions and the texts of their forms: `.content`
// in a pane) is copied when the button is released.  Never in a field: a text selected there to
// be replaced by a paste would take the place of what is to be pasted.  Never on a spectator's
// page, whose selection may be the presenter's.

import {pageClipboardKey, COPY, CUT} from './terminal_keys.js';
import {tellNotCopied, tellRefused, tellCutRefused} from './clipboard.js';

// the inputs whose selection a page may read (not those of a number, a date…)
const TEXT_TYPES = ['text', 'search', 'url', 'tel', 'password'];

// The text field that has the keyboard, or null.
function textField() {
  const field = document.activeElement;
  if (field instanceof HTMLTextAreaElement) {
    return field;
  }
  return field instanceof HTMLInputElement && TEXT_TYPES.includes(field.type) ? field : null;
}

// What a copy would take: the selection of the field that has the keyboard, else the one of
// the page.
function selectedText() {
  const field = textField();
  if (field) {
    return field.value.slice(field.selectionStart, field.selectionEnd);
  }
  const selection = document.getSelection();
  return selection ? selection.toString() : '';
}

// Whether the target of an event is inside an element matching the selector.
function inside(target, selector) {
  return target instanceof Element && Boolean(target.closest(selector));
}

// The text of the lab, outside the controls of a form.
function inLabText(target) {
  return inside(target, '#panes .content') && !inside(target, 'input, textarea, select, button, label');
}

// The browser's own command on what is selected: whether it ran.
function run(command) {
  try {
    return document.execCommand(command) !== false;
  } catch (e) {
    return false;
  }
}

// spectator: the page of a spectator of a presentation; copyOnSelect(): the user's setting,
// asked at each use so that a change applies at once.
export function installPageClipboard({spectator = false, copyOnSelect = () => false} = {}) {
  document.addEventListener('keydown', (ev) => {
    if (ev.defaultPrevented || inside(ev.target, '.display-screen')) {
      return;
    }
    if (inside(ev.target, '.xterm')) {
      // the terminal handled its own keys (a copy made here too would be a second one); the cut
      // key, which it leaves alone, only loses the browser's own action
      if (pageClipboardKey(ev, {editable: true}) === CUT) {
        ev.preventDefault();
      }
      return;
    }
    const field = textField();
    const action = pageClipboardKey(ev, {editable: Boolean(field) && !field.readOnly && !field.disabled});
    if (action !== COPY && action !== CUT) {
      return;
    }
    // cancelled before anything else, and with nothing selected too: the browser's own action
    // for the key (the developer tools, the text direction) must not run
    ev.preventDefault();
    const wanted = selectedText() !== '';
    if (action === COPY) {
      if (!run('copy') && wanted) {
        tellRefused();
      }
    } else if (!run('cut') && wanted) {
      tellCutRefused();
    }
  });
  if (spectator) {
    return;
  }
  // where the button went down in the text of the lab, or null
  let down = null;
  document.addEventListener('mousedown', (ev) => {
    down = ev.button === 0 && inLabText(ev.target) ? {x: ev.clientX, y: ev.clientY} : null;
  }, true);
  document.addEventListener('mouseup', (ev) => {
    const from = down;
    down = null;
    // a selection is made by a drag, by a double or a triple click, or by a click with Shift.
    // A plain click makes none: on text already selected the browser keeps the selection until
    // the button is released, and it would be copied a second time
    if (!from || !(ev.detail > 1 || ev.shiftKey || ev.clientX !== from.x || ev.clientY !== from.y)) {
      return;
    }
    const selection = document.getSelection();
    if (!copyOnSelect() || !selection || selection.isCollapsed || selection.toString() === '') {
      return;
    }
    if (!run('copy')) {
      tellNotCopied();
    }
  });
}
