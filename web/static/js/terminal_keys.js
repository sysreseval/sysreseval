// The keys that cut, copy and paste on the project page, in a terminal (terminal.js) and in the
// rest of the page (page_clipboard.js): what a key press does with the clipboard, decided here
// without the page (no import, no DOM: run by the tests).
//
// A terminal cannot use the keys of a text field: Ctrl+C interrupts and Ctrl+V is a key of the
// programs (nano, vim, the shell).  On a Mac the browser copies and pastes with ⌘C / ⌘V, which
// are no terminal keys, and xterm.js answers its copy and paste events.  Elsewhere the page
// takes Ctrl+Shift+C / Ctrl+Shift+V, the keys of the xterm of the Qt GUI and of the Linux
// terminals, which are also keys of the browser there:
//   Ctrl+Shift+C   "inspect element" in Chrome, Edge and Firefox: its action must be cancelled,
//                  or the developer tools open on every copy
//   Ctrl+Shift+V   "paste as plain text": the browser sends an ordinary paste event, which
//                  xterm.js handles.  The page must paste nothing itself (it would be twice),
//                  and asks for no permission to read the clipboard.
// The setting terminal_copy_keys = 'plain' adds the keys of Windows: Ctrl+C copies when text is
// selected (and interrupts otherwise), Ctrl+V pastes and no longer reaches the programs.
//
// Outside a terminal Ctrl+C / Ctrl+X / Ctrl+V are the browser's and stay so.  The keys of the
// terminals work there too, as the Edit menu of the Qt GUI has them for every view
// (Shift+Ctrl+X / C / V): pageClipboardKey().

export const COPY_KEYS = ['shift', 'plain'];

// What the key does:
export const COPY = 'copy';                // the selection copied; the browser's own action cancelled
export const COPY_CLEAR = 'copy-clear';    // the same, then the selection cleared: the next Ctrl+C interrupts
export const PASTE = 'paste';              // left to the browser: its paste event does it, nothing cancelled
export const PASTE_READ = 'paste-read';    // the clipboard read by the page: the browser has no such key (a Mac)
export const CUT = 'cut';                  // the selection of a text field cut; the browser's own action cancelled

const KEY_C = 67;
const KEY_V = 86;
const KEY_X = 88;

// A browser of Apple (navigator.platform, what xterm.js itself reads): ⌘C / ⌘V copy and paste.
export function isApple(platform) {
  return /^(Mac|iPhone|iPad|iPod)/.test(String(platform || ''));
}

// What the keyboard event `ev` of a terminal does with the clipboard: one of the four words
// above, or null when the key is the terminal's (xterm.js handles it).
//   apple      the browser is one of Apple
//   keys       the setting terminal_copy_keys ('shift' or 'plain')
//   selection  text is selected in the terminal
//   readonly   a spectator's terminal: nothing is typed nor pasted in it
// The letter is the one of ev.keyCode: what xterm.js turns into ^C / ^V and what the browser
// takes for its own shortcut, so the key labelled C on any keyboard layout (ev.code names a
// place of the keyboard).  AltGr is Ctrl+Alt on Windows: never taken.
export function clipboardKey(ev, {apple = false, keys = 'shift', selection = false, readonly = false} = {}) {
  if (!ev || ev.type !== 'keydown' || !ev.ctrlKey || ev.altKey || ev.metaKey) {
    return null;
  }
  const plain = keys === 'plain' && !apple;
  if (ev.keyCode === KEY_C) {
    if (ev.shiftKey) {
      return COPY;                  // without a selection too: the developer tools stay closed
    }
    if (!plain || !selection) {
      return null;                  // ^C: it interrupts
    }
    // the selection of a read-only terminal is the presenter's, and no ^C is sent from it
    return readonly ? COPY : COPY_CLEAR;
  }
  if (ev.keyCode === KEY_V) {
    if (readonly) {
      return null;
    }
    if (ev.shiftKey) {
      return apple ? PASTE_READ : PASTE;
    }
    return plain ? PASTE : null;
  }
  return null;
}

// What the keyboard event `ev` does with the clipboard outside a terminal: COPY, CUT, or null
// when the key is the browser's or the page's.
//   editable   the keyboard is in a text field the user may change
//   Ctrl+Shift+C   COPY, with or without a selection: the developer tools stay closed
//   Ctrl+Shift+X   CUT in such a field (in a text field of Firefox the key is "switch text
//                  direction"); nothing to cut elsewhere, and the key is left alone
//   Ctrl+Shift+V   null: the browser's "paste as plain text" pastes into the field by itself
// Without Shift the keys are the browser's own copy, cut and paste.
export function pageClipboardKey(ev, {editable = false} = {}) {
  if (!ev || ev.type !== 'keydown' || !ev.ctrlKey || !ev.shiftKey || ev.altKey || ev.metaKey) {
    return null;
  }
  if (ev.keyCode === KEY_C) {
    return COPY;
  }
  if (ev.keyCode === KEY_X) {
    return editable ? CUT : null;
  }
  return null;
}
