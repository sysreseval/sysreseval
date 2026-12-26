// The parameters the script of a lab adjusted when a project started, as the dialogs of an
// evaluation show them to an instructor (the Watch page, the Archives page): a table
// parameter / value, the flavor last, and the script that answered under it.  An evaluation
// of a project without them shows nothing.

import {el} from './ui.js';
import {_, format} from './i18n.js';
import {adjustedEntries, adjustedScript} from './adjusted_model.js';

// The element for the record *record* of an evaluation, or null when it has none.
export function adjustedParameters(record) {
  const entries = adjustedEntries(record);
  if (entries === null || !entries.length) {
    return null;
  }
  const body = el('tbody', {});
  for (const entry of entries) {
    body.append(el('tr', {}, el('td', {}, entry.name), el('td', {}, entry.value)));
  }
  const script = adjustedScript(record);
  return el('div', {class: 'adjusted-parameters'},
    el('h3', {}, _('Parameters adjusted at the start of the project')),
    el('table', {class: 'grid'},
      el('thead', {}, el('tr', {}, el('th', {}, _('Parameter')), el('th', {}, _('Value')))),
      body),
    script ? el('p', {class: 'muted adjusted-script'}, format(_('Script: {script}'), {script})) : null);
}

// The same in *container* (emptied first), hidden when there is nothing to show.
export function showAdjustedParameters(container, record) {
  container.textContent = '';
  const element = adjustedParameters(record);
  container.hidden = element === null;
  if (element !== null) {
    container.append(element);
  }
}
