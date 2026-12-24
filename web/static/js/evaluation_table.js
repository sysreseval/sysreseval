// The table of an evaluation as the agent lays it out (SRE/evaluation_table.py: the header
// labels and the rows with their kind, colours and spans), drawn by the Evaluation tab of the
// project page and by the dialogs of the Watch page.
//
// The background of a cell is the class of its role (ev-ok, ev-meh, ev-fail, ev-total, ev-zebra,
// ev-separator: sre.css gives each one the colour of the theme), not the colour the row carries,
// which is the one of the light theme.

import {el, clear} from './ui.js';
import {roleOf} from './evaluation_rows.js';

const KIND_SEPARATOR = 'separator';

// A cell of a row: the class of its role, its alignment as an inline style.  A colour that is
// none of the table's (no role) is drawn as it is.
export function styledCell(cell, colspan, numeric) {
  const td = el('td', {colspan: colspan > 1 ? colspan : undefined, class: numeric ? 'num' : undefined}, cell.text || '');
  const role = roleOf(cell);
  if (role) {
    td.classList.add(`ev-${role}`);
  } else if (cell.color) {
    td.style.backgroundColor = cell.color;
  }
  if (cell.align && cell.align !== 'left') {
    td.style.textAlign = cell.align;
  }
  return td;
}

// The number of columns above which the number columns are drawn narrower (the class
// many-columns): the table of a debug project whose hints cost points has nine.
export const MANY_COLUMNS = 6;

// Fills *table* (emptied first) with the header labels and the rows; returns the column count.
export function renderEvaluationTable(table, header, rows) {
  clear(table);
  const columns = header.length || 3;
  table.classList.toggle('many-columns', columns > MANY_COLUMNS);
  table.append(el('thead', {}, el('tr', {}, ...header.map((label) => el('th', {}, label)))));
  const body = el('tbody');
  for (const row of rows) {
    const tr = el('tr', {class: (row.bold ? 'bold ' : '') + (row.kind === KIND_SEPARATOR ? 'separator' : '')});
    if (row.span) {
      const cell = row.cells[0] || {text: ''};
      tr.append(styledCell(cell, columns));
    } else {
      row.cells.forEach((cell, index) => tr.append(styledCell(cell, 1, index > 0)));
    }
    body.append(tr);
  }
  table.append(body);
  return columns;
}
