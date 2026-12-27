// What the tabs of the view of one user (the Users page) share: the cells of their tables, a
// table built from its headers, a section with its title.  Called by the tabs once the catalog
// of the page is loaded: nothing here runs at module load.

import {_, format} from '../i18n.js';
import {el, clear} from '../ui.js';

export function timeText(seconds) {
  return typeof seconds === 'number' && seconds > 0 ? new Date(seconds * 1000).toLocaleString() : '';
}

export function timeCell(seconds) {
  return el('td', {class: 'ts', title: typeof seconds === 'number' && seconds > 0 ? new Date(seconds * 1000).toISOString() : null},
            timeText(seconds));
}

export function numCell(value, attributes) {
  return el('td', {class: 'num', ...(attributes || {})}, value === null || value === undefined ? '' : String(value));
}

// an ISO time of the API ("2026-12-27T10:12:00Z") in the words of the browser
export function isoText(text) {
  const date = text ? new Date(text) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : (text || '');
}

// "12 s ago", "5 min ago", "3 h ago", as the Watch page says an age
export function ageText(seconds) {
  if (seconds < 60) {
    return format(_('{n} s ago'), {n: seconds});
  }
  if (seconds < 3600) {
    return format(_('{n} min ago'), {n: Math.floor(seconds / 60)});
  }
  return format(_('{n} h ago'), {n: Math.floor(seconds / 3600)});
}

// A table of the given classes with one header per entry of `headers` ({text, title, hidden,
// key}): {table, body, header(key), columns()}.
export function gridTable(classes, headers) {
  const cells = new Map();
  const row = el('tr', {});
  for (const header of headers) {
    const th = el('th', {title: header.title || null, hidden: Boolean(header.hidden)}, header.text);
    if (header.key) {
      cells.set(header.key, th);
    }
    row.append(th);
  }
  const body = el('tbody', {});
  const table = el('table', {class: `grid watch ${classes}`}, el('thead', {}, row), body);
  return {
    table, body,
    header: (key) => cells.get(key) || null,
    columns: () => row.querySelectorAll('th:not([hidden])').length,
  };
}

// one row saying `text` in place of the rows of a table of gridTable()
export function message(grid, text, cls = 'muted') {
  clear(grid.body);
  grid.body.append(el('tr', {}, el('td', {colspan: grid.columns(), class: cls}, text)));
}

export function section(title, ...children) {
  return el('section', {class: 'user-section'}, el('h2', {}, title), ...children);
}

// what a part of the user holds for a tab: null (not answered yet), {error} or the data
export function unanswered(data) {
  return data === null || data === undefined;
}

export function refused(data) {
  return Boolean(data && data.error);
}
