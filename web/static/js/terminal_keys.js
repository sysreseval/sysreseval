// The keys that copy and paste in a terminal of the page (terminal.js): what a key press does
// with the clipboard, decided here without the page (no import, no DOM: run by the tests).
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

export const COPY_KEYS = ['shift', 'plain'];

// What the key does:
export const COPY = 'copy';                // the selection copied; the browser's own action cancelled
export const COPY_CLEAR = 'copy-clear';    // the same, then the selection cleared: the next Ctrl+C interrupts
export const PASTE = 'paste';              // left to the browser: its paste event does it, nothing cancelled
export const PASTE_READ = 'paste-read';    // the clipboard read by the page: the browser has no such key (a Mac)

const KEY_C = 67;
const KEY_V = 86;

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
