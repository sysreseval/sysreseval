// The question asked before a hint is taken, for a lab that says what its hints cost
// (Grade.set_hints_text() of the lab file): "Show hint 2 of 3?", the text of the lab, and the
// buttons Cancel (the default: Escape and Enter cancel) and "Show the hint".  A lab that says
// nothing has no question: its hints are shown at the click.

import {el} from './ui.js';
import {_, format} from './i18n.js';

// html: the text of the lab as the agent rendered it (the hints_text_html of the project).
// Resolves to true when the student asks for the hint, false otherwise.
export function confirmHint({level, total, html}) {
  return new Promise((resolve) => {
    let wanted = false;
    const text = el('div', {class: 'content hints-text'});
    text.innerHTML = html;
    const cancel = el('button', {type: 'button', class: 'hint-cancel'}, _('Cancel'));
    const show = el('button', {type: 'button', class: 'primary hint-show'}, _('Show the hint'));
    const dialog = el('dialog', {class: 'modal hint-dialog'},
      el('h2', {}, format(_('Show hint {level} of {total}?'), {level, total})),
      text,
      el('div', {class: 'buttons'}, cancel, show));
    cancel.addEventListener('click', () => dialog.close());
    show.addEventListener('click', () => {
      wanted = true;
      dialog.close();
    });
    dialog.addEventListener('close', () => {
      dialog.remove();
      resolve(wanted);
    });
    document.body.append(dialog);
    dialog.showModal();
    cancel.focus();
  });
}
