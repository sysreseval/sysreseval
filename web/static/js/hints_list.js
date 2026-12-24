// The hints a student had taken, as the dialogs of an evaluation show them (the Watch page, the
// Archives page and its archive file): a table question / level / time, in the order taken.  A
// hint taken in another project of the lab and given to this one has a mark after its time, and
// one line under the table says what the mark means (as the report of `sre outline`).

import {el} from './ui.js';
import {_, resolveText} from './i18n.js';
import {hintEntries} from './hints_model.js';

const ELSEWHERE_MARK = '*';

// The element for the list *hints* of an evaluation: the table, a line saying that none was
// taken, or null for an evaluation that has no list (a lab without hints: nothing is shown).
// The titles are resolved in the language of the page, else in English, else in *language*.
export function hintsTaken(hints, language) {
  const entries = hintEntries(hints, (title) => resolveText(title, language));
  if (entries === null) {
    return null;
  }
  const heading = el('h3', {}, _('Hints taken'));
  if (!entries.length) {
    return el('div', {class: 'hints-taken'}, heading, el('p', {class: 'muted'}, _('No hint taken.')));
  }
  const body = el('tbody', {});
  let elsewhere = false;
  for (const entry of entries) {
    elsewhere = elsewhere || entry.elsewhere;
    body.append(el('tr', {}, el('td', {title: entry.question}, entry.title), el('td', {class: 'num'}, entry.of),
                   el('td', {}, entry.elsewhere ? `${entry.at} ${ELSEWHERE_MARK}` : entry.at)));
  }
  return el('div', {class: 'hints-taken'}, heading,
    el('table', {class: 'grid'},
      el('thead', {}, el('tr', {}, el('th', {}, _('Question')), el('th', {}, _('Level')), el('th', {}, _('Time')))),
      body),
    elsewhere
      ? el('p', {class: 'muted hints-elsewhere'}, `${ELSEWHERE_MARK} ${_('taken in another project of this lab')}`)
      : null);
}

// The same in *container* (emptied first), hidden when there is nothing to show.
export function showHintsTaken(container, hints, language) {
  container.textContent = '';
  const element = hintsTaken(hints, language);
  container.hidden = element === null;
  if (element !== null) {
    container.append(element);
  }
}
