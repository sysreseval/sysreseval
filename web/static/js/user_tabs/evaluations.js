// The Evaluations tab of a user (the Users page): the table of the Archives page for exactly
// this login (GET /api/archives with the filter `login`, which is the login as it is spelled,
// where the Student field of the Archives page takes the beginning of a login or a part of a
// name), newest first: the time, the lab, the pool host, the start of the project, the grade,
// the mark, the errors and warnings, the self-evaluations, the levels of hints taken and the
// exam flag.  Above, the lab (one lab file of those the user was evaluated in, or all), what to
// show (the last evaluation of each project, of each lab, or every one), a time window and the
// exam flag: each change asks again.  Older / Newer page through the rows with a cursor.  A click
// on a row opens the evaluation (archive_detail.js, with the content of the archive file when
// the portal has the files).  The reports and Moodle are those of the Archives page, which a
// link opens on this login.  The lab chosen is in the address of the page (ctx.stateChanged).

import * as api from '../api.js';
import {_, format} from '../i18n.js';
import {el, clear, formatNumber} from '../ui.js';
import {siteUrl} from '../base_path.js';
import {startOf} from '../archive_detail.js';
import {gradeText, markText, errorsText} from '../grade_text.js';
import {gradeWithoutHints, withoutHintsText, withoutHintsTitle, evaluationHintsTaken,
        evaluationHintsText} from '../hints_model.js';
import {timeCell, numCell, gridTable, message, unanswered, refused} from './common.js';

const LIMIT = 100;
const DEFAULT_SHOW = 'project';

export function createEvaluationsTab(ctx) {
  const labSelect = el('select', {name: 'lab', title: _('The lab file the evaluations are of')});
  const showSelect = el('select', {name: 'show'},
    el('option', {value: 'project'}, _('The last evaluation of each project')),
    el('option', {value: 'student'}, _('The last evaluation of each lab')),
    el('option', {value: 'all'}, _('Every evaluation')));
  const since = el('input', {type: 'datetime-local', name: 'since'});
  const until = el('input', {type: 'datetime-local', name: 'until'});
  const examSelect = el('select', {name: 'exam'},
    el('option', {value: ''}, _('All')),
    el('option', {value: '1'}, _('Exam only')),
    el('option', {value: '0'}, _('No exam')));
  const count = el('span', {class: 'muted'});
  const archivesLink = el('a', {href: siteUrl('/archives'),
                                title: _('The Archives page, for the reports and Moodle; its Student field takes the beginning of a login')},
                          _('Open in the Archives page'));
  const form = el('form', {class: 'history-filters user-filters'},
    el('label', {}, _('Lab'), ' ', labSelect),
    el('label', {}, _('Show'), ' ', showSelect),
    el('label', {title: _('The time of the evaluation')}, _('From'), ' ', since),
    el('label', {title: _('The time of the evaluation')}, _('To'), ' ', until),
    el('label', {}, _('Exam'), ' ', examSelect),
    count, archivesLink);
  const notice = el('p', {class: 'muted user-note', hidden: true});
  const grid = gridTable('archives user-evaluations', [
    {text: _('Time')}, {text: _('Lab')}, {text: _('Host')}, {text: _('Project start')}, {text: _('Grade')},
    {text: _('Mark')},
    {text: _('Grade without hints'), key: 'without', hidden: true,
     title: _('What the evaluation would have given if the student had taken no hint (a lab whose hints cost points)')},
    {text: _('Errors')},
    {text: _('Self-evaluations'), title: _('The number of self-evaluations the student had run')},
    {text: _('Hints'), key: 'hints', hidden: true, title: _('The levels of hints the student had taken when the evaluation ran')},
    {text: _('Exam')}]);
  const newer = el('button', {type: 'button', disabled: true}, _('Newer'));
  const older = el('button', {type: 'button', disabled: true}, _('Older'));
  const pageText = el('span', {class: 'muted'});
  const element = el('div', {class: 'user-pane'}, form, notice, grid.table,
                     el('div', {class: 'history-pager'}, newer, older, pageText));
  // lab: the lab file chosen ('' = every lab); rows: the rows of the page; before: the cursor of
  // the page shown (null = the newest rows); cursors: those of the previous pages, for Newer
  const state = {lab: '', rows: [], more: false, before: null, cursors: [], loaded: false, listed: null};
  let serial = 0;

  // the labs of the select: every lab, then the lab files the user was evaluated in (and the
  // chosen one while the list is not there, or does not hold it)
  function fillLabs() {
    const data = ctx.labs();
    const entries = data && !data.error && Array.isArray(data.labs) ? data.labs : [];
    const keys = entries.map((entry) => entry.canonical_lab || entry.lab || '').filter(Boolean);
    if (state.lab && !keys.includes(state.lab)) {
      keys.push(state.lab);
    }
    const joined = keys.join('\n');
    if (joined !== state.listed) {
      state.listed = joined;
      clear(labSelect);
      labSelect.append(el('option', {value: ''}, _('All labs')));
      for (const key of keys.slice().sort((a, b) => a.localeCompare(b))) {
        labSelect.append(el('option', {value: key}, key));
      }
    }
    labSelect.value = state.lab;
  }

  function filters() {
    const query = {login: ctx.login(), show: showSelect.value || DEFAULT_SHOW, limit: String(LIMIT)};
    if (state.lab) {
      query.canonical_lab = state.lab;
    }
    for (const [key, input] of [['since', since], ['until', until]]) {
      const ms = Date.parse(input.value);
      if (!Number.isNaN(ms)) {
        query[key] = String(Math.floor(ms / 1000));
      }
    }
    if (examSelect.value) {
      query.exam = examSelect.value;
    }
    if (state.before !== null) {
      query.before = String(state.before);
    }
    return query;
  }

  function renderRow(row) {
    const tr = el('tr', {class: row.errors ? 'row-errors' : '', dataset: {id: String(row.id)}},
      timeCell(row.ts),
      el('td', {title: row.canonical_lab || ''}, row.lab || ''),
      el('td', {}, row.host || ''),
      el('td', {class: 'ts', title: row.rln || ''}, startOf(row.rln)),
      numCell(gradeText(row)),
      numCell(markText(row)),
      numCell(withoutHintsText(row, formatNumber),
              {hidden: grid.header('without').hidden, title: withoutHintsTitle(row, formatNumber)}),
      numCell(errorsText(row), {title: _('errors / warnings')}),
      numCell(row.auto_eval_count),
      numCell(evaluationHintsText(row), {hidden: grid.header('hints').hidden}),
      el('td', {}, row.exam ? _('Yes') : ''));
    tr.addEventListener('click', () => ctx.openEvaluation(row));
    return tr;
  }

  function render() {
    grid.header('without').hidden = !state.rows.some((row) => gradeWithoutHints(row) !== null);
    grid.header('hints').hidden = !state.rows.some((row) => evaluationHintsTaken(row) !== null);
    if (!state.rows.length) {
      message(grid, _('No evaluation matches the filters.'));
    } else {
      clear(grid.body);
      for (const row of state.rows) {
        grid.body.append(renderRow(row));
      }
    }
    const n = state.rows.length;
    count.textContent = state.more ? format(_('{n} evaluation(s) shown, older ones exist'), {n})
                                   : format(_('{n} evaluation(s) shown'), {n});
    older.disabled = !state.more || !n;
    newer.disabled = state.cursors.length === 0;
    pageText.textContent = state.cursors.length ? format(_('page {n}'), {n: state.cursors.length + 1}) : '';
  }

  async function load() {
    serial += 1;
    const mine = serial;
    const token = ctx.token();
    older.disabled = true;
    newer.disabled = true;
    notice.hidden = true;
    archivesLink.href = api.withQuery(siteUrl('/archives'), {student: ctx.login(), show: 'all'});
    let data;
    try {
      data = await api.get(api.withQuery('/api/archives', filters()));
    } catch (e) {
      if (mine !== serial || token !== ctx.token()) {
        return;
      }
      state.rows = [];
      count.textContent = '';
      pageText.textContent = '';
      if (e.status === 409) {
        // no archives table on this site: the notice says what to set, as the Archives page does
        clear(grid.body);
        notice.hidden = false;
        notice.textContent = _('The evaluations are not stored in a database: set [access_log.database] in web.toml to browse them here.');
      } else {
        message(grid, e.message, 'error');
      }
      return;
    }
    if (mine !== serial || token !== ctx.token()) {
      return;
    }
    state.loaded = true;
    state.rows = Array.isArray(data.rows) ? data.rows : [];
    state.more = Boolean(data.more);
    render();
  }

  // the filters changed: the first page again
  function search() {
    state.before = null;
    state.cursors = [];
    load();
  }

  labSelect.addEventListener('change', () => {
    state.lab = labSelect.value;
    ctx.stateChanged();
    search();
  });
  for (const control of [showSelect, since, until, examSelect]) {
    control.addEventListener('change', search);
  }
  form.addEventListener('submit', (event) => event.preventDefault());
  older.addEventListener('click', () => {
    if (state.rows.length) {
      state.cursors.push(state.before);
      state.before = state.rows[state.rows.length - 1].id;
      load();
    }
  });
  newer.addEventListener('click', () => {
    if (state.cursors.length) {
      state.before = state.cursors.pop();
      load();
    }
  });

  return {
    element,
    lab: () => state.lab,
    // shown: on the lab asked (a click on a lab of the Overview tab, a link), else as it was
    show: ({lab} = {}) => {
      const asked = typeof lab === 'string' && lab !== '' && lab !== state.lab;
      if (asked) {
        state.lab = lab;
        // every evaluation of the lab: what one comes for from the row of a lab
        showSelect.value = 'all';
      }
      fillLabs();
      if (asked || !state.loaded) {
        search();
      }
    },
    changed: (what) => {
      if (what === 'labs' && !unanswered(ctx.labs()) && !refused(ctx.labs())) {
        fillLabs();
      }
    },
    reset: () => {
      serial += 1;
      Object.assign(state, {lab: '', rows: [], more: false, before: null, cursors: [], loaded: false, listed: null});
      showSelect.value = DEFAULT_SHOW;
      since.value = '';
      until.value = '';
      examSelect.value = '';
      count.textContent = '';
      pageText.textContent = '';
      notice.hidden = true;
      clear(grid.body);
    },
  };
}
