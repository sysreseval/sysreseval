// The lab summary dialog of the Watch page (Enter on a lab row of `sre watch`): for the rows
// shown of one lab, or for every project of one lab whose owner belongs to one student group
// (a lab = the file really run, lab_key.js: the projects started through a symbolic link to it
// and through its own path are together),
// GET /api/watch/evaluations?lab= gives every running project of the lab with
// the elements of its last archived evaluation; the elements are matched across the projects by
// their key (the title, whatever the language) in the order of first appearance, and drawn as a
// matrix (one row per project, one column per element coloured OK / MEH / FAIL under a header
// row of the parts, then Total and Mark, Total without hints when an evaluation tells what
// it would have given without any hint, and Hints when a project is of a lab with hints: the
// levels its student has taken, of those the lab offers, as the table of the page tells them;
// the rows Max / Average / Success below), followed by
// the table of the elements with their statistics (max, min, average, distribution, a subtotal
// row per part) as `sre watch` shows them.  update() reloads the content when the rows of the
// lab (and of the group), their archives or the hints their students have taken change.

import * as api from './api.js';
import {el, clear, formatNumber} from './ui.js';
import {_, format} from './i18n.js';
import {parseKey, rowMatchesGroup} from './groups_model.js';
import {labKey} from './lab_key.js';
import {gradeWithoutHints, withoutHintsText, withoutHintsTitle, watchHintsText, summaryHintsText,
        summaryHintsStats} from './hints_model.js';

const LETTER_ORDER = ['OK', 'MEH', 'FAIL'];
const LETTER_CLASSES = {OK: 'g-ok', MEH: 'g-meh', FAIL: 'g-fail'};
const UNGROUPED = '';            // the group of the elements of no part

function isNumber(value) {
  return value !== null && value !== undefined && Number.isFinite(Number(value));
}

function mean(values) {
  return values.reduce((a, b) => a + b, 0) / values.length;
}

// an average with one decimal, as sre watch prints it
function avgText(avg) {
  return avg === null ? '' : formatNumber(Math.round(avg * 10) / 10);
}

function elementMap(entry) {
  if (!entry.byKey) {
    entry.byKey = new Map((entry.elements || []).map((e) => [e.key, e]));
  }
  return entry.byKey;
}

// -- aggregation (pure) ---------------------------------------------------------------------

// The columns of the matrix: [{key, label, part, bonus}] in the order of first appearance.
export function columnsOf(entries) {
  const columns = [];
  const seen = new Map();
  for (const entry of entries) {
    for (const e of entry.elements || []) {
      let column = seen.get(e.key);
      if (!column) {
        column = {key: e.key, label: e.label || '', part: e.part || null, bonus: Boolean(e.bonus)};
        seen.set(e.key, column);
        columns.push(column);
      } else {
        column.label = column.label || e.label || '';
        column.part = column.part || e.part || null;
        column.bonus = column.bonus || Boolean(e.bonus);
      }
    }
  }
  return columns;
}

// The parts: [{title, label}] in the order of first appearance.
export function partsOf(entries) {
  const parts = [];
  const seen = new Set();
  for (const entry of entries) {
    for (const p of entry.parts || []) {
      if (!seen.has(p.title)) {
        seen.add(p.title);
        parts.push({title: p.title, label: p.label || p.title});
      }
    }
  }
  return parts;
}

// The columns grouped by part: the registered parts in order, the elements of no part last.
export function groupsOf(columns, parts) {
  const groups = parts.map((p) => ({title: p.title, label: p.label, columns: []}));
  const rest = {title: UNGROUPED, label: '', columns: []};
  for (const column of columns) {
    const group = groups.find((g) => column.part && g.title === column.part) || rest;
    group.columns.push(column);
  }
  return [...groups.filter((g) => g.columns.length), ...(rest.columns.length ? [rest] : [])];
}

function distribution(values) {
  const counts = new Map();
  for (const v of values) {
    counts.set(v, (counts.get(v) || 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => a[0] - b[0]).map(([v, c]) => `${formatNumber(v, 2)}(${c})`).join(' ');
}

// The statistics of one element over the entries having it, with the rules of sre watch: the
// letter mode when the first one carries a letter, the maximum from the first that has one.
export function columnStats(entries, key) {
  const found = entries.map((entry) => elementMap(entry).get(key)).filter(Boolean);
  if (found.length && found[0].grade_letter) {
    const counts = new Map();
    for (const e of found) {
      if (e.grade_letter) {
        counts.set(e.grade_letter, (counts.get(e.grade_letter) || 0) + 1);
      }
    }
    const letters = [...LETTER_ORDER.filter((l) => counts.has(l)), ...[...counts.keys()].filter((l) => !LETTER_ORDER.includes(l))];
    return {letter: true, n: found.length, tot: null, min: null, max: null, avg: null,
            dist: letters.map((l) => `${l}(${counts.get(l)})`).join(' '), ok: counts.get('OK') || 0};
  }
  const grades = found.map((e) => e.grade).filter(isNumber).map(Number);
  const maxima = found.map((e) => e.max_grade).filter(isNumber).map(Number);
  const tot = maxima.length ? maxima[0] : null;
  return {letter: false, n: grades.length, tot,
          min: grades.length ? Math.min(...grades) : null,
          max: grades.length ? Math.max(...grades) : null,
          avg: grades.length ? mean(grades) : null,
          dist: distribution(grades),
          ok: tot === null ? 0 : grades.filter((g) => g >= tot).length};
}

// The subtotal of a part: the sum of its elements for each entry having a grade in it, then the
// statistics of the sums; the maximum from the first such entry, its bonus elements left out.
export function partStats(entries, keys) {
  const sums = [];
  let tot = null;
  for (const entry of entries) {
    const map = elementMap(entry);
    let sum = 0;
    let max = 0;
    let any = false;
    let hasMax = false;
    for (const key of keys) {
      const e = map.get(key);
      if (e && isNumber(e.grade)) {
        sum += Number(e.grade);
        any = true;
      }
      if (e && isNumber(e.max_grade) && !e.bonus) {
        max += Number(e.max_grade);
        hasMax = true;
      }
    }
    if (any) {
      sums.push(sum);
      if (tot === null && hasMax) {
        tot = max;
      }
    }
  }
  if (!sums.length) {
    return null;
  }
  return {n: sums.length, tot, min: Math.min(...sums), max: Math.max(...sums), avg: mean(sums), dist: distribution(sums)};
}

// The colour of a cell as the evaluation table gives it: OK at the maximum, MEH above zero, FAIL.
export function gradeClass(e) {
  if (!e) {
    return '';
  }
  if (e.grade_letter) {
    return LETTER_CLASSES[e.grade_letter] || '';
  }
  if (!isNumber(e.grade) || !isNumber(e.max_grade)) {
    return '';
  }
  const grade = Number(e.grade);
  if (grade >= Number(e.max_grade)) {
    return 'g-ok';
  }
  return grade > 0 ? 'g-meh' : 'g-fail';
}

// -- rendering --------------------------------------------------------------------------------

function cellText(e) {
  if (!e) {
    return '';
  }
  return e.grade_letter ? e.grade_letter : formatNumber(e.grade);
}

function maxText(s, bonus) {
  const max = s.tot === null ? '' : formatNumber(s.tot);
  return bonus && max ? format(_('{max} (Bonus)'), {max}) : max;
}

// onRow(entry): a click handler of the rows (the Archives page opens the evaluation);
// hintsTitle: the tooltip of the header of the Hints column
function renderMatrix(entries, groups, onRow, hintsTitle) {
  const columns = groups.flatMap((g) => g.columns);
  const evaluated = entries.filter((entry) => entry.elements);
  const table = el('table', {class: 'grid matrix'});
  const head1 = el('tr', {}, el('th', {rowspan: 2}, _('Owner')), el('th', {rowspan: 2}, _('Name')));
  for (const group of groups) {
    head1.append(el('th', {class: 'part', colspan: group.columns.length}, group.label));
  }
  head1.append(el('th', {rowspan: 2}, _('Total')), el('th', {rowspan: 2}, _('Mark')));
  // one more column when an evaluation tells its total without hints (a lab whose hints cost points)
  const withoutHints = entries.some((entry) => gradeWithoutHints(entry.last_eval) !== null);
  if (withoutHints) {
    head1.append(el('th', {rowspan: 2, class: 'without-hints',
                           title: _('What the evaluation would have given if the student had taken no hint (a lab whose hints cost points)')},
                    _('Total without hints')));
  }
  // and a last one when an entry tells the hints of its student (a lab with hints)
  const withHints = entries.some((entry) => summaryHintsText(entry.hints) !== '');
  if (withHints) {
    head1.append(el('th', {rowspan: 2, class: 'hints', title: hintsTitle}, _('Hints')));
  }
  const head2 = el('tr');
  columns.forEach((column, index) => head2.append(el('th', {class: 'element', title: column.label}, String(index + 1))));
  table.append(el('thead', {}, head1, head2));
  const body = el('tbody');
  for (const entry of entries) {
    const tr = el('tr', {class: onRow ? 'link' : undefined, onclick: onRow ? () => onRow(entry) : undefined},
                  el('td', {}, entry.owner || ''), el('td', {}, entry.fullname || ''));
    if (!entry.elements) {
      tr.append(el('td', {colspan: columns.length, class: 'muted'}, _('never evaluated')));
    } else {
      const map = elementMap(entry);
      for (const column of columns) {
        const e = map.get(column.key);
        tr.append(el('td', {class: `num ${gradeClass(e)}`.trim()}, cellText(e)));
      }
    }
    const last = entry.last_eval;
    tr.append(el('td', {class: 'num'}, last ? `${formatNumber(last.grade)} / ${formatNumber(last.max_grade)}` : ''),
              el('td', {class: 'num'}, last && isNumber(last.mark)
                ? `${formatNumber(last.mark)} / ${formatNumber(last.maximum_mark)}` : ''));
    if (withoutHints) {
      tr.append(el('td', {class: 'num without-hints', title: withoutHintsTitle(last, formatNumber)},
                   withoutHintsText(last, formatNumber)));
    }
    if (withHints) {
      tr.append(el('td', {class: 'num hints'}, summaryHintsText(entry.hints)));
    }
    body.append(tr);
  }
  table.append(body);
  // the statistics rows: the maxima, the averages, how many got the full grade
  const maxRow = el('tr', {class: 'stats'}, el('td', {colspan: 2}, _('Max')));
  const avgRow = el('tr', {class: 'stats'}, el('td', {colspan: 2}, _('Average')));
  const okRow = el('tr', {class: 'stats'}, el('td', {colspan: 2}, _('Success')));
  for (const column of columns) {
    const s = columnStats(evaluated, column.key);
    maxRow.append(el('td', {class: 'num'}, maxText(s, column.bonus)));
    avgRow.append(el('td', {class: 'num'}, avgText(s.avg)));
    okRow.append(el('td', {class: 'num'}, s.n ? `${s.ok} / ${s.n}` : ''));
  }
  const totals = evaluated.map((entry) => entry.last_eval).filter(Boolean);
  const first = totals[0];
  const grades = totals.map((t) => t.grade).filter(isNumber).map(Number);
  const marks = totals.map((t) => t.mark).filter(isNumber).map(Number);
  maxRow.append(el('td', {class: 'num'}, first ? formatNumber(first.max_grade) : ''),
                el('td', {class: 'num'}, first && isNumber(first.maximum_mark) ? formatNumber(first.maximum_mark) : ''));
  avgRow.append(el('td', {class: 'num'}, grades.length ? avgText(mean(grades)) : ''),
                el('td', {class: 'num'}, marks.length ? avgText(mean(marks)) : ''));
  okRow.append(el('td'), el('td'));
  if (withoutHints) {
    const without = totals.map(gradeWithoutHints).filter((value) => value !== null);
    maxRow.append(el('td', {class: 'num'}, first ? formatNumber(first.max_grade) : ''));
    avgRow.append(el('td', {class: 'num'}, without.length ? avgText(mean(without)) : ''));
    okRow.append(el('td'));
  }
  if (withHints) {
    // the levels the lab offers when the entries tell them, and the average of the levels taken
    // over every entry that tells its hints, evaluated or not; no success count
    const stats = summaryHintsStats(entries.map((entry) => entry.hints));
    maxRow.append(el('td', {class: 'num'}, stats.max === null ? '' : String(stats.max)));
    avgRow.append(el('td', {class: 'num'}, avgText(stats.average)));
    okRow.append(el('td'));
  }
  table.append(el('tfoot', {}, maxRow, avgRow, okRow));
  return table;
}

function statsCells(s, bonus) {
  return [el('td', {class: 'num'}, maxText(s, bonus)),
          el('td', {class: 'num'}, s.min === null ? '' : formatNumber(s.min)),
          el('td', {class: 'num'}, avgText(s.avg)),
          el('td', {}, s.dist || '')];
}

function renderElements(entries, groups) {
  const evaluated = entries.filter((entry) => entry.elements);
  const table = el('table', {class: 'grid elements'});
  table.append(el('thead', {}, el('tr', {}, el('th', {}, '#'), el('th', {}, _('Element')), el('th', {}, _('Max')),
                                       el('th', {}, _('Min')), el('th', {}, _('Average')), el('th', {}, _('Distribution')))));
  const body = el('tbody');
  let index = 0;
  for (const group of groups) {
    const grouped = group.title !== UNGROUPED;
    if (grouped) {
      body.append(el('tr', {class: 'part bold'}, el('td', {colspan: 6}, group.label)));
    }
    for (const column of group.columns) {
      index += 1;
      body.append(el('tr', {}, el('td', {class: 'num'}, String(index)), el('td', {}, column.label),
                     ...statsCells(columnStats(evaluated, column.key), column.bonus)));
    }
    const s = grouped ? partStats(evaluated, group.columns.map((c) => c.key)) : null;
    if (s) {
      body.append(el('tr', {class: 'bold'}, el('td'), el('td', {}, format(_('Subtotal for {part}'), {part: group.label})),
                     ...statsCells(s, false)));
    }
  }
  table.append(body);
  return table;
}

// The matrix and the elements table of the entries of one lab, appended to *container*
// (emptied first): the dialog of the Watch page and the Summary view of the Archives page
// (onRow: a click handler of the matrix rows).  An entry: {owner, fullname, last_eval: {grade,
// max_grade, mark, maximum_mark}, elements: [{key, label, part, bonus, grade, max_grade,
// grade_letter}] (null: never evaluated), parts: [{title, label}]}.
// An entry may tell the hints of its student (`hints`: {used, levels} as a row of the Watch page,
// the levels taken now; {used} for an archived evaluation, the levels taken then): the matrix
// then has a last column Hints, whose header has the tooltip *hintsTitle* of the caller.
export function renderSummaryTables(container, entries, {onRow = null, hintsTitle = null} = {}) {
  clear(container);
  const evaluated = entries.filter((entry) => entry.elements);
  if (!evaluated.length) {
    container.append(el('p', {class: 'muted'}, _('No archived evaluation yet.')));
    return;
  }
  const groups = groupsOf(columnsOf(evaluated), partsOf(evaluated));
  container.append(renderMatrix(entries, groups, onRow, hintsTitle), renderElements(entries, groups));
}

// -- the dialog -------------------------------------------------------------------------------

export function createSummaryDialog() {
  // the open dialog: {lab, group, source, dialog, caption, body, shown, signature}
  let current = null;

  // (the hints of a row are in it: the dialog follows a hint taken, which no archive tells)
  function signatureOf(rows) {
    return rows.map((r) => `${r.host}/${r.running_lab_name}:${r.last_eval ? r.last_eval.archive : ''}`
                           + `:${watchHintsText(r.hints)}`).join('\n');
  }

  // labName: the lab of the rows (labKey(row)); labTitle: as the table shows it; source: a
  // function giving the candidate rows (the rows of the table after the filters, or every row
  // of the pool), in their order, called at open and at every update; group: the key of the
  // group to keep (groups_model.js; null: every row of the lab)
  function open(labName, labTitle, source, {group = null} = {}) {
    if (current) {
      current.dialog.close();
    }
    const caption = el('p', {class: 'muted'}, _('Loading…'));
    const body = el('div', {class: 'watch-summary-tables'});
    const close = el('button', {type: 'button'}, _('Close'));
    const heading = group === null
      ? format(_('Lab summary: {lab}'), {lab: labTitle})
      : format(_('Lab summary: {lab}, group {group}'), {lab: labTitle, group: parseKey(group).name});
    const dialog = el('dialog', {class: 'modal watch-summary'},
      el('h2', {}, heading), caption, body,
      el('div', {class: 'buttons'}, close));
    close.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => {
      dialog.remove();
      if (current && current.dialog === dialog) {
        current = null;
      }
    });
    current = {lab: labName, group, source, dialog, caption, body, shown: [], signature: null};
    document.body.append(dialog);
    dialog.showModal();
    update();
  }

  // after a poll: a change of the rows of the lab (and of the group), of their archives or of
  // the hints their students have taken reloads
  function update() {
    const c = current;
    if (!c) {
      return;
    }
    const shown = c.source().filter((r) => labKey(r) === c.lab && rowMatchesGroup(r, c.group));
    const signature = signatureOf(shown);
    if (signature === c.signature) {
      return;
    }
    c.signature = signature;
    c.shown = shown;
    load();
  }

  async function load() {
    const c = current;
    if (!c) {
      return;
    }
    let rows;
    try {
      rows = await api.get(api.withQuery('/api/watch/evaluations', {lab: c.lab}));
    } catch (e) {
      if (c !== current) {
        return;
      }
      c.caption.textContent = format(_('Error: {error}'), {error: e.message});
      return;
    }
    if (c !== current) {
      return;
    }
    const byId = new Map((Array.isArray(rows) ? rows : []).map((r) => [`${r.host}/${r.running_lab_name}`, r]));
    // each project with the hints of its row of the table (the levels its student has taken now,
    // of those the lab offers): the evaluations do not tell them.  A row whose cell of the table
    // is blank tells none here either.
    render(c, c.shown.map((r) => {
      const entry = byId.get(`${r.host}/${r.running_lab_name}`);
      return entry ? {...entry, hints: watchHintsText(r.hints) ? r.hints : null} : null;
    }).filter(Boolean));
  }

  function render(c, entries) {
    const evaluated = entries.filter((entry) => entry.elements);
    c.caption.textContent = format(_('{n} project(s) shown, {m} evaluated'), {n: entries.length, m: evaluated.length});
    renderSummaryTables(c.body, entries, {
      hintsTitle: _('The levels of hints the student has taken, of those the lab offers'),
    });
  }

  return {open, update};
}
