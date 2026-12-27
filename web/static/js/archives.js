// The Archives page of the instructors: the evaluations of the pool hosts collected into the
// database (every archive sre eval wrote: the self-evaluations, the periodic ones, the final
// one of a closing project), in two views chosen by the buttons of the toolbar (the summary is
// kept in the URL as view=summary; the page opens on the evaluations).
//
// Evaluations (GET /api/archives): newest first, one row per evaluation with its time (local
// time), the student (login, name, group when a group source is configured), the lab, the pool
// host, the start of the project, the grade, the mark, the errors / warnings counts, the number
// of self-evaluations the student had run, the number of levels of hints the student had taken
// (a lab with hints) and the exam flag.  The form filters by student (a
// login prefix or a part of a name), group (exact), lab (a part of the name), host (exact), a
// time window on the evaluation time and the exam flag, and chooses what to show: the last
// evaluation of each project (the default), the last of each student (per lab) or every one.
// A click on a row opens the evaluation (archive_detail.js); a click on a login, group, lab or
// host cell filters on that value.  When the portal has the archive files (data-files: `[archives]
// directory` of web.toml), the dialog of an evaluation opens the content of its file, what
// `sre cat` shows (archive_file.js).
//
// Summary (GET /api/archives/summary): the lab summary of the Watch page for the evaluations
// found by the same filters (a lab is required; the last evaluation of each student by default):
// one block per lab, the matrix of the students and the elements, then the elements table
// (watch_summary.js; its Hints column tells the levels taken when each evaluation ran); a click
// on a matrix row opens the evaluation.  Without a lab the view
// lists the labs of the archives (the suggestions of the Lab field), a click on one loads its
// summary.
//
// The filters and the view are kept in the URL (a filtered view reloads and can be shared;
// ?open=<id> opens the evaluation of that id once the page is loaded: a link to one result).
// Older / Newer page through the rows with a cursor (the id of the oldest row shown).  Nothing
// is polled: the page shows what was asked, Search asks again.
//
// Reports (POST /api/archives/report): a checkbox per row selects evaluations (kept across the
// pages and the searches; the header checkbox takes the rows shown), and the bar under the
// filters downloads a spreadsheet (what `sre sheet` gives), the PDF reports (what `sre outline`
// gives: a zip of one PDF per student, lab and host, and the summary spreadsheet) or that summary
// spreadsheet alone (what `sre outline -o` gives: one row per student with the best evaluation)
// of the selected evaluations, which stand for their whole projects: every stored evaluation of
// the same projects goes in unless the option "Every evaluation of the selected projects" is
// unticked (the ticked rows alone then); the other options are the flags of the two commands.
// The file is built by one agent of the pool from the stored rows and saved by the browser.
//
// Moodle (the button is there when web.toml names Moodle servers or the files mode, `[moodle]`): the PDF report and
// the mark of each student of the selection put in an assignment of one of these servers by the
// instructor's own Moodle account (moodle_dialog.js: the browser talks to Moodle itself).

import './base.js';
import * as api from './api.js';
import * as i18n from './i18n.js';
import {_, format, resolveText} from './i18n.js';
import {el, clear, toast, formatNumber} from './ui.js';
import {renderSummaryTables} from './watch_summary.js';
import {labKey} from './lab_key.js';
import {createArchiveDialog, startOf} from './archive_detail.js';
import {inExoScope} from './evaluation_rows.js';
import {gradeWithoutHints, withoutHintsText, withoutHintsTitle, evaluationHintsTaken, evaluationHintsText,
        listHintsTaken} from './hints_model.js';
import {refusedHosts, refusedText} from './re_evaluation_model.js';
import {attachmentName, saveBlob} from './download.js';
import {createMoodleDialog} from './moodle_dialog.js';

const FILTER_KEYS = ['student', 'group', 'lab', 'host', 'since', 'until', 'exam', 'show', 'limit'];
const DEFAULT_LIMIT = '100';
const DEFAULT_SHOW = 'project';
const SUMMARY_SHOW = 'student';
const VIEWS = ['evaluations', 'summary'];
const DEFAULT_VIEW = 'evaluations';

const form = document.getElementById('archives-filters');
const table = document.getElementById('archives');
const summaryRoot = document.getElementById('archives-summary');
const viewButtons = Array.from(document.querySelectorAll('.history-views button[data-view]'));
const notice = document.getElementById('archives-notice');
const countElement = document.getElementById('archives-count');
const newerButton = document.getElementById('archives-newer');
const olderButton = document.getElementById('archives-older');
const pageElement = document.getElementById('archives-page');
const pager = document.querySelector('.history-pager');
const databaseConfigured = table.dataset.database === 'true';
const groupsEnabled = table.dataset.groups === 'true';   // a group source is configured: Group column shown
// The Grade without hints column: shown while an evaluation of the page tells what it would have
// given without any hint (a lab whose hints cost points), so that the table of a site without
// such a lab is the one of before.  null under a template without it.
const withoutHintsHeader = document.getElementById('archives-without-hints');
// The Hints column: shown while an evaluation of the page is of a lab that has hints (it tells
// how many levels its student had taken, 0 included), so that the table of a site without such
// a lab is the one of before.  null under a template without it.
const hintsHeader = document.getElementById('archives-hints');
// the portal has the archive files themselves ([archives] directory of web.toml): the dialog of
// an evaluation offers their content
const detail = createArchiveDialog({files: table.dataset.files === 'true'});
const selectionBar = document.getElementById('archives-selection');
const selectAll = document.getElementById('archives-select-all');
const selectedElement = document.getElementById('archives-selected');
const reportButtons = Array.from(document.querySelectorAll('#archives-selection button[data-report]'));
const moodleButton = document.getElementById('archives-moodle');    // absent without [moodle] in web.toml
const selected = new Set();    // the ids of the selected evaluations, kept across loads, pages and views
let generating = false;        // a report is being built: the buttons disabled meanwhile

// view: evaluations or summary; rows: the rows of the page (or of the summary); before: the
// cursor of the page shown (null = the newest rows); cursors: those of the previous pages, for
// Newer; truncated: the summary holds its newest rows only; labs: the labs of the archives
// (GET /api/archives/options; null until they are known)
const state = {view: DEFAULT_VIEW, rows: [], more: false, before: null, cursors: [], truncated: false, labs: null};

function body() {
  return table.querySelector('tbody');
}

function columnCount() {
  return table.querySelectorAll('thead th').length;
}

// the filters of the form as the query parameters of the API: the local times of the
// datetime-local inputs become seconds since the epoch; the summary sends no row count
function readForm() {
  const data = new FormData(form);
  const filters = {};
  for (const key of FILTER_KEYS) {
    if (state.view === 'summary' && key === 'limit') {
      continue;
    }
    const value = String(data.get(key) || '').trim();
    if (!value) {
      continue;
    }
    if (key === 'since' || key === 'until') {
      const ms = Date.parse(value);
      if (!Number.isNaN(ms)) {
        filters[key] = String(Math.floor(ms / 1000));
      }
    } else {
      filters[key] = value;
    }
  }
  return filters;
}

// the form values and the view in the URL (the raw values, so that the inputs are refilled on
// a reload; the defaults are not written)
function writeUrl() {
  const url = new URL(window.location.href);
  const data = new FormData(form);
  for (const key of FILTER_KEYS) {
    const value = String(data.get(key) || '').trim();
    const isDefault = (key === 'limit' && value === DEFAULT_LIMIT) || (key === 'show' && value === DEFAULT_SHOW);
    if (value && !isDefault) {
      url.searchParams.set(key, value);
    } else {
      url.searchParams.delete(key);
    }
  }
  if (state.view !== DEFAULT_VIEW) {
    url.searchParams.set('view', state.view);
  } else {
    url.searchParams.delete('view');
  }
  window.history.replaceState(null, '', url);
}

function fillForm() {
  const params = new URLSearchParams(window.location.search);
  for (const key of FILTER_KEYS) {
    const field = form.elements[key];
    if (field && params.has(key)) {
      field.value = params.get(key);
    }
  }
  const view = params.get('view');
  state.view = VIEWS.includes(view) ? view : DEFAULT_VIEW;
}

// the view chosen: the buttons, the table or the summary shown, the row count and the pager
// hidden in the summary view, which starts on the last evaluation of each student
function applyView() {
  for (const button of viewButtons) {
    button.setAttribute('aria-pressed', String(button.dataset.view === state.view));
  }
  const summary = state.view === 'summary';
  table.hidden = summary;
  summaryRoot.hidden = !summary;
  form.classList.toggle('statistics', summary);
  pager.hidden = summary;
  selectionBar.hidden = summary || !databaseConfigured;
  if (summary && form.elements.show.value === DEFAULT_SHOW) {
    form.elements.show.value = SUMMARY_SHOW;
  }
}

// -- the selection and the reports ------------------------------------------------------------

// the checkbox of a row (a selected evaluation stands for its whole project unless the option
// "Every evaluation of the selected projects" is unticked)
function selectBox(row) {
  const box = el('input', {type: 'checkbox', 'aria-label': `${row.login || ''} ${row.lab || ''}`.trim()});
  box.checked = selected.has(row.id);
  box.addEventListener('change', () => {
    if (box.checked) {
      selected.add(row.id);
    } else {
      selected.delete(row.id);
    }
    renderSelection();
  });
  return box;
}

// the header checkbox (the rows shown: all, some or none of them selected) and the bar: the
// count of the selected evaluations (those of other pages counted apart) and the report buttons,
// enabled when something is selected and no report is being built
function renderSelection() {
  const shown = state.view === 'summary' ? [] : state.rows;
  const shownSelected = shown.filter((row) => selected.has(row.id)).length;
  const count = selected.size;
  let text = format(_('{n} evaluation(s) selected'), {n: count});
  if (count > shownSelected) {
    text += ' ' + format(_('({n} not shown)'), {n: count - shownSelected});
  }
  selectedElement.textContent = text;
  selectAll.disabled = !shown.length;
  selectAll.checked = shown.length > 0 && shownSelected === shown.length;
  selectAll.indeterminate = shownSelected > 0 && shownSelected < shown.length;
  for (const button of reportButtons) {
    button.disabled = !count || generating;
  }
  if (moodleButton) {
    moodleButton.disabled = !count || generating;
  }
}

// the options of the bar: the portal's (every evaluation of the selected projects) and the flags
// of sre report; the two "keep" boxes travel negated (the flags are --no-timeline / --no-parts)
function readOptions() {
  const ticked = (name) => {
    const box = selectionBar.querySelector(`input[name="${name}"]`);
    return Boolean(box && box.checked);
  };
  return {all_evaluations: ticked('all_evaluations'), separate_instances: ticked('separate_instances'),
          bonus_in_prefix: ticked('bonus_in_prefix'), no_timeline: !ticked('timeline'),
          remaining_time: ticked('remaining_time'), no_parts: !ticked('parts')};
}

// the file name of a download when the answer carries none, per kind
const FALLBACK_NAMES = {sheet: 'evaluations.ods', outline: 'reports.zip', summary: 'summary.ods'};

// a report of the selected evaluations: POST /api/archives/report, the file saved by the browser
// (download.js); the button reads "Generating…" meanwhile, an error (the
// portal's or the agent's, relayed with its status) is a toast
async function download(kind) {
  if (!selected.size || generating) {
    return;
  }
  generating = true;
  const labels = new Map(reportButtons.map((button) => [button, button.textContent]));
  for (const button of reportButtons) {
    button.disabled = true;
    if (button.dataset.report === kind) {
      button.textContent = _('Generating…');
    }
  }
  try {
    const response = await api.fetchRaw('POST', '/api/archives/report',
                                        {json: {kind, ids: Array.from(selected), options: readOptions()}});
    saveBlob(await response.blob(), attachmentName(response, FALLBACK_NAMES[kind] || 'report'));
  } catch (e) {
    toast(e.message, {error: true});
  } finally {
    generating = false;
    for (const [button, label] of labels) {
      button.textContent = label;
    }
    renderSelection();
  }
}

// the Moodle servers the page is given ([moodle] of web.toml): [{name, url}]
function moodleServers() {
  let servers;
  try {
    servers = JSON.parse(table.dataset.moodleServers || '[]');
  } catch (e) {
    servers = [];
  }
  return (Array.isArray(servers) ? servers : []).filter(
    (server) => server && typeof server.name === 'string' && typeof server.url === 'string');
}

let moodleDialog = null;

// the reports of the selection sent to an assignment of Moodle, with the options of the bar
function openMoodle() {
  if (!selected.size || generating) {
    return;
  }
  if (!moodleDialog) {
    moodleDialog = createMoodleDialog({servers: moodleServers(), files: table.dataset.moodleFiles === 'true',
                                       login: document.body.dataset.login || ''});
  }
  moodleDialog.open({ids: Array.from(selected), options: readOptions()});
}

function timeText(ts) {
  return ts ? new Date(ts * 1000).toLocaleString() : '';
}

function timeCell(ts) {
  return el('td', {class: 'ts', title: ts ? new Date(ts * 1000).toISOString() : ''}, timeText(ts));
}

function filterCell(key, value, extra) {
  const text = value || '';
  if (!text) {
    return el('td', {...(extra || {})}, '');
  }
  return el('td', {class: 'link', title: _('Click to filter on this value'), onclick: () => setFilter(key, text), ...(extra || {})},
            text);
}

function gradeText(row) {
  return `${formatNumber(row.grade)} / ${formatNumber(row.max_grade)}`;
}

function markText(row) {
  if (row.mark === null || row.mark === undefined) {
    return '';
  }
  return row.maximum_mark === null || row.maximum_mark === undefined
    ? formatNumber(row.mark) : `${formatNumber(row.mark)} / ${formatNumber(row.maximum_mark)}`;
}

function errorsText(row) {
  return row.errors || row.warnings ? `${row.errors || 0} / ${row.warnings || 0}` : '';
}

function renderRow(row) {
  const tr = el('tr', {class: row.errors ? 'row-errors' : '', dataset: {id: String(row.id)}},
    el('td', {class: 'select'}, selectBox(row)),
    timeCell(row.ts),
    filterCell('student', row.login),
    el('td', {}, row.fullname || ''),
    filterCell('group', row.group, {hidden: !groupsEnabled}),
    filterCell('lab', row.lab),
    filterCell('host', row.host),
    el('td', {class: 'ts', title: row.rln || ''}, startOf(row.rln)),
    el('td', {class: 'num'}, gradeText(row)),
    el('td', {class: 'num'}, markText(row)),
    // what the evaluation would have given without any hint; blank unless the hints of the lab
    // cost points
    withoutHintsHeader
      ? el('td', {class: 'num without-hints', hidden: withoutHintsHeader.hidden,
                  title: withoutHintsTitle(row, formatNumber)},
           withoutHintsText(row, formatNumber))
      : null,
    el('td', {class: 'num', title: _('errors / warnings')}, errorsText(row)),
    el('td', {class: 'num'}, row.auto_eval_count === null || row.auto_eval_count === undefined ? '' : String(row.auto_eval_count)),
    // the levels of hints taken when the evaluation ran; blank for a lab without hints
    hintsHeader
      ? el('td', {class: 'num hints', hidden: hintsHeader.hidden}, evaluationHintsText(row))
      : null,
    el('td', {}, row.exam ? _('Yes') : ''));
  tr.addEventListener('click', (event) => {
    if (event.target.closest('td.link, td.select')) {
      return;
    }
    detail.open(row);
  });
  return tr;
}

// -- the summary view -------------------------------------------------------------------------

// a row of the summary as an entry of watch_summary.js: the stored elements with their labels
// resolved in the language of the page (the lab's language after it)
function entryOf(row) {
  const details = row.details || {};
  const language = details.language || 'en';
  const elements = (details.elements || []).filter(inExoScope).map((e) => ({
    key: e.key, label: resolveText(e.description, language) || resolveText(e.title, language),
    part: e.part || null, bonus: Boolean(e.bonus), grade: e.grade, max_grade: e.max_grade, grade_letter: e.grade_letter,
  }));
  const parts = (details.parts || []).map((p) => ({title: p.title, label: resolveText(p.description, language) || p.title}));
  // the levels of hints taken when the evaluation ran, counted in its list (null: a lab without
  // hints); an archive does not tell how many levels its lab offers
  const taken = listHintsTaken(details.hints);
  return {id: row.id, owner: row.login, fullname: row.fullname, group: row.group, host: row.host,
          running_lab_name: row.rln, elements, parts, row, hints: taken === null ? null : {used: taken},
          last_eval: {grade: row.grade, max_grade: row.max_grade, mark: row.mark, maximum_mark: row.maximum_mark,
                      grade_without_hints: details.grade_without_hints, mark_without_hints: details.mark_without_hints,
                      archive: row.archive}};
}

function renderSummary() {
  clear(summaryRoot);
  if (!state.rows.length) {
    summaryRoot.append(el('p', {class: 'muted'}, _('No evaluation matches the filters.')));
    return;
  }
  const byLab = new Map();      // by the lab file really run: a symlinked copy is the same lab
  for (const row of state.rows) {
    const lab = labKey(row);
    if (!byLab.has(lab)) {
      byLab.set(lab, []);
    }
    byLab.get(lab).push(entryOf(row));
  }
  for (const [lab, entries] of byLab) {
    summaryRoot.append(el('h2', {}, lab), el('p', {class: 'muted'}, format(_('{n} evaluation(s)'), {n: entries.length})));
    const tables = el('div', {class: 'watch-summary-tables'});
    renderSummaryTables(tables, entries, {
      onRow: (entry) => detail.open(entry.row),
      hintsTitle: _('The levels of hints the student had taken when the evaluation ran'),
    });
    summaryRoot.append(tables);
  }
}

// the summary view without a lab: the labs of the archives, each a link loading its summary
// (the plain hint while they are not known: the options are loading, or could not be read)
function renderLabChoice() {
  clear(summaryRoot);
  if (state.labs === null) {
    summaryRoot.append(el('p', {class: 'muted'}, _('Give a lab to see its summary.')));
    return;
  }
  if (!state.labs.length) {
    summaryRoot.append(el('p', {class: 'muted'}, _('No archived evaluation yet.')));
    return;
  }
  summaryRoot.append(el('p', {class: 'muted'}, _('Choose a lab to see its summary:')));
  const list = el('ul', {class: 'lab-choice'});
  for (const lab of state.labs) {
    const link = el('a', {href: '#', onclick: (event) => {
      event.preventDefault();
      setFilter('lab', lab);
    }}, lab);
    list.append(el('li', {}, link));
  }
  summaryRoot.append(list);
}

function showsLabChoice() {
  return state.view === 'summary' && databaseConfigured && !readForm().lab;
}

// -- the page -------------------------------------------------------------------------------

function countText() {
  const n = state.rows.length;
  if (state.view === 'summary') {
    return format(_('{n} evaluation(s) in the summary'), {n});
  }
  return state.more ? format(_('{n} evaluation(s) shown, older ones exist'), {n}) : format(_('{n} evaluation(s) shown'), {n});
}

function render() {
  if (state.view === 'summary') {
    renderSummary();
    countElement.textContent = countText();
    pageElement.textContent = '';
    return;
  }
  const tbody = body();
  clear(tbody);
  if (withoutHintsHeader) {
    withoutHintsHeader.hidden = !state.rows.some((row) => gradeWithoutHints(row) !== null);
  }
  if (hintsHeader) {
    hintsHeader.hidden = !state.rows.some((row) => evaluationHintsTaken(row) !== null);
  }
  if (!state.rows.length) {
    tbody.append(el('tr', {}, el('td', {colspan: columnCount(), class: 'muted'}, _('No evaluation matches the filters.'))));
  } else {
    for (const row of state.rows) {
      tbody.append(renderRow(row));
    }
  }
  countElement.textContent = countText();
  olderButton.disabled = !state.more || !state.rows.length;
  newerButton.disabled = state.cursors.length === 0;
  pageElement.textContent = state.cursors.length ? format(_('page {n}'), {n: state.cursors.length + 1}) : '';
  renderSelection();
}

function showNotice(text, {error = false} = {}) {
  notice.textContent = text;
  notice.hidden = !text;
  notice.classList.toggle('error', error);
}

// the writer's state: while the server refuses the rows, the last evaluations are not there yet;
// and the re-evaluations the portal refused lately (a host replaces the evaluations of another
// one only when the site names it): who ran `sre re-eval --update-web` there reads why nothing
// changed, and anybody that a host sent what it may not
function showDatabase(status) {
  const texts = [];
  if (status && status.last_error) {
    texts.push(format(_('The last evaluations may be missing: the database does not answer ({error}).'),
                      {error: status.last_error}));
  }
  const refused = refusedHosts(status);
  if (refused.length) {
    texts.push(format(_('Re-evaluations were refused in the last hour: {hosts}. A host replaces only the evaluations it reported itself, unless [archives] update_hosts of web.toml names it.'),
                      {hosts: refusedText(refused)}));
  }
  showNotice(texts.join(' '), {error: texts.length > 0});
}

function showError(e) {
  if (state.view === 'summary') {
    clear(summaryRoot);
  } else {
    const tbody = body();
    clear(tbody);
    tbody.append(el('tr', {}, el('td', {colspan: columnCount(), class: 'error'}, e.message)));
  }
  countElement.textContent = '';
  pageElement.textContent = '';
  if (e.status === 409 || e.status === 503) {
    showNotice(e.message, {error: true});
  } else {
    toast(e.message, {error: true});
  }
}

const URLS = {evaluations: '/api/archives', summary: '/api/archives/summary'};

async function load() {
  if (!databaseConfigured) {
    clear(body());          // the notice of the page says what to configure
    clear(summaryRoot);
    countElement.textContent = '';
    pageElement.textContent = '';
    olderButton.disabled = true;
    newerButton.disabled = true;
    return;
  }
  const filters = readForm();
  if (state.view === 'summary' && !filters.lab) {
    renderLabChoice();
    countElement.textContent = '';
    pageElement.textContent = '';
    return;
  }
  if (state.before !== null) {
    filters.before = String(state.before);
  }
  olderButton.disabled = true;
  newerButton.disabled = true;
  let data;
  try {
    data = await api.get(api.withQuery(URLS[state.view], filters));
  } catch (e) {
    showError(e);
    return;
  }
  state.rows = Array.isArray(data.rows) ? data.rows : [];
  state.more = Boolean(data.more);
  state.truncated = Boolean(data.truncated);
  showDatabase(data.database);
  if (state.truncated) {
    showNotice(format(_('The summary shows the {n} newest evaluations only: narrow the filters.'), {n: data.limit}),
               {error: true});
  }
  render();
}

// the labs and groups the table knows, as suggestions of the filters
async function loadOptions() {
  if (!databaseConfigured) {
    return;
  }
  let options;
  try {
    options = await api.get('/api/archives/options');
  } catch (e) {
    return;         // the suggestions only
  }
  const fill = (id, values) => {
    const list = document.getElementById(id);
    clear(list);
    for (const value of Array.isArray(values) ? values : []) {
      list.append(el('option', {value}));
    }
  };
  fill('archives-labs', options.labs);
  fill('archives-groups', options.groups);
  state.labs = Array.isArray(options.labs) ? options.labs.map(String) : [];
  if (showsLabChoice()) {
    renderLabChoice();      // the choice drawn before the labs were known
  }
}

function search() {
  state.before = null;
  state.cursors = [];
  writeUrl();
  load();
}

function setFilter(key, value) {
  const field = form.elements[key];
  if (!field) {
    return;
  }
  field.value = value;
  search();
}

function setupControls() {
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    search();
  });
  document.getElementById('archives-reset').addEventListener('click', () => {
    form.reset();
    applyView();
    search();
  });
  for (const button of viewButtons) {
    button.addEventListener('click', () => {
      if (button.dataset.view === state.view) {
        return;
      }
      state.view = VIEWS.includes(button.dataset.view) ? button.dataset.view : DEFAULT_VIEW;
      applyView();
      search();
    });
  }
  olderButton.addEventListener('click', () => {
    if (!state.rows.length) {
      return;
    }
    state.cursors.push(state.before);
    state.before = state.rows[state.rows.length - 1].id;
    load();
  });
  newerButton.addEventListener('click', () => {
    if (!state.cursors.length) {
      return;
    }
    state.before = state.cursors.pop();
    load();
  });
  selectAll.addEventListener('change', () => {   // the rows shown, selected or deselected together
    for (const row of state.rows) {
      if (selectAll.checked) {
        selected.add(row.id);
      } else {
        selected.delete(row.id);
      }
    }
    render();
  });
  for (const button of reportButtons) {
    button.addEventListener('click', () => download(button.dataset.report));
  }
  if (moodleButton) {
    moodleButton.addEventListener('click', openMoodle);
  }
}

// ?open=<id>: the evaluation of that id, with the fields of its row when the page shows it
function openFromUrl() {
  const id = new URLSearchParams(window.location.search).get('open');
  if (!id || !/^\d+$/.test(id) || !databaseConfigured) {
    return;
  }
  const row = state.rows.find((r) => String(r.id) === id);
  detail.open(row || {id: Number(id)});
}

async function main() {
  await i18n.init();
  fillForm();
  applyView();
  setupControls();
  loadOptions();
  await load();
  openFromUrl();
}

main();
