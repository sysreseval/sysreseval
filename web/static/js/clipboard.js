// What the terminals (terminal.js) and the rest of the project page (page_clipboard.js) share to
// copy: the name of the copy key, whether the browser still lets the page write the clipboard,
// the copy through the browser's own command, and the messages of a copy that was not made.

import {toast} from './ui.js';
import {_, format} from './i18n.js';
import {isApple} from './terminal_keys.js';

export const APPLE = isApple(window.navigator.platform);

// The key that copies the selection whatever the user's choices, as a message names it.
export function copyKeyName() {
  return APPLE ? '⌘C' : _('Ctrl+Shift+C');
}

// Whether the browser no longer counts the page as just used (no key nor mouse button pressed
// in the last seconds): a write of the clipboard would then be refused, or asked to the user as
// a permission of the site.  A browser that does not tell (no navigator.userActivation) is asked
// to copy: it answers by itself.
export function lateForACopy() {
  const activation = window.navigator.userActivation;
  return !!activation && activation.isActive === false;
}

// A page served without TLS has no navigator.clipboard: the text is put in a field of its own,
// selected, and the browser's copy command copies it.  (The command alone would not do: with
// nothing selected in the focused field, the textarea of xterm.js, a browser may refuse it
// without sending the copy event that xterm.js answers.)  The field takes the keyboard focus:
// the caller gives it back.  Whether the browser ran the command.
export function copyByCommand(text) {
  const field = document.createElement('textarea');
  field.value = text;
  field.setAttribute('aria-hidden', 'true');
  field.style.position = 'fixed';
  field.style.left = '-9999px';
  field.style.top = '0';
  document.body.append(field);
  field.select();
  let copied = false;
  try {
    copied = document.execCommand('copy') !== false;
  } catch (e) {
    // refused: nothing more to try
  }
  field.remove();
  return copied;
}

// A selection made with the mouse that copy on selection could not copy: the key that does.
export function tellNotCopied() {
  toast(format(_('Selection not copied (the mouse button was held too long for the browser): press {key}.'),
               {key: copyKeyName()}));
}

// A copy key, or a cut key, that the browser did not obey.
export function tellRefused() {
  toast(_('The browser refused to copy the selection.'), {error: true});
}

export function tellCutRefused() {
  toast(_('The browser refused to cut the selection.'), {error: true});
}
