// The Overview tab of a user (the Users page).  Now: their browsers connected to the portal, as
// the Clients view of the Watch page lists them (the kind of browser, its system, since when,
// the pages it shows; the client addresses for an administrator: the portal sends them to
// nobody else), their local GUI on the pool hosts, and their running projects in short (a click
// opens the last evaluation of the project, as on the Watch page).  Labs: one row per lab file
// they were evaluated in or run (users_model.js labRows): the projects running now, the projects
// and the evaluations stored, the first and the last evaluation, the best grade and its mark,
// the last grade, the levels of hints taken at the last evaluation, whether an exam; a click on
// a lab opens the Evaluations tab on it.  Everything comes from the view (user_view.js), which
// asks the portal; the tab draws again when what it shows changed.

import {_, format} from '../i18n.js';
import {el, clear, formatTimestamp, formatNumber} from '../ui.js';
import {projectUrl} from '../creation.js';
import {pageLabel, pageNote, browserText} from '../watch_clients.js';
import {gradeText, markText} from '../grade_text.js';
import {evaluationHintsText} from '../hints_model.js';
import {labRows} from '../users_model.js';
import {timeText, timeCell, numCell, ageText, gridTable, message, section, unanswered, refused} from './common.js';

export function createOverviewTab(ctx) {
  const nowBox = el('div', {class: 'user-now'});
  const labsNote = el('p', {class: 'muted user-note', hidden: true});
  const labs = gridTable('user-labs striped', [
    {text: _('Lab')},
    {text: _('Running'), title: _('The projects of the lab the user runs now')},
    {text: _('Projects'), title: _('The projects of the lab that were evaluated')},
    {text: _('Evaluations')},
    {text: _('First evaluation')},
    {text: _('Last evaluation')},
    {text: _('Best grade'), title: _('The highest grade of the evaluations of the lab, the oldest among equals')},
    {text: _('Mark'), title: _('The mark of the evaluation with the highest grade')},
    {text: _('Last grade')},
    {text: _('Hints'), title: _('The levels of hints the student had taken when the evaluation ran'), key: 'hints', hidden: true},
    {text: _('Exam')},
  ]);
  const element = el('div', {class: 'user-pane'},
    section(_('Now'), nowBox),
    section(_('Labs'), labsNote, labs.table));

  function pagesCell(row) {
    const cell = el('td', {class: 'pages', title: format(_('{n} page(s) open'), {n: Number(row.tabs) || 0})});
    for (const page of Array.isArray(row.pages) ? row.pages : []) {
      // a link only to a project page, built from its host and name, never from the raw path
      const label = pageLabel(page);
      const note = pageNote(page);
      if (note) {
        cell.append(el('div', {class: 'gone', title: page.host}, `${label} – ${note}`));
      } else {
        cell.append(el('div', {}, page.host && page.rln
          ? el('a', {href: projectUrl(page.host, page.rln), title: page.host}, label) : label));
      }
    }
    return cell;
  }

  function browsersTable(rows) {
    const grid = gridTable('clients striped', [
      {text: _('Browser')}, {text: _('System')}, {text: _('Address'), hidden: !ctx.administrator},
      {text: _('Connected since')}, {text: _('Pages'), title: _('The pages the browser shows, one per tab')}]);
    for (const row of rows) {
      const system = row.system ? (row.mobile ? format(_('{system} (mobile)'), {system: row.system}) : row.system) : '';
      const gone = Array.isArray(row.pages) && row.pages.some((page) => pageNote(page) !== '');
      grid.body.append(el('tr', {class: gone ? 'row-gone' : ''},
        el('td', {title: row.ua || null}, browserText(row) || _('unknown')),
        el('td', {}, system),
        el('td', {hidden: !ctx.administrator}, Array.isArray(row.addrs) ? row.addrs.join(', ') : ''),
        el('td', {class: 'ts'}, timeText(row.since)),
        pagesCell(row)));
    }
    return grid.table;
  }

  function projectsTable(rows) {
    const grid = gridTable('user-running striped', [
      {text: _('Lab')}, {text: _('Host')}, {text: _('Started')}, {text: _('Last evaluation')}, {text: _('Grade')},
      {text: _('Actions')}]);
    for (const row of rows) {
      const last = row.last_eval;
      const tr = el('tr', {dataset: {rln: row.running_lab_name}},
        el('td', {}, ctx.projectTitle(row)),
        el('td', {}, row.host || ''),
        el('td', {class: 'ts', title: row.running_lab_name}, formatTimestamp(row.started_at)),
        el('td', {title: last ? last.eval_date : ''}, last ? ageText(last.age_s) : _('never')),
        numCell(last ? `${formatNumber(last.grade)} / ${formatNumber(last.max_grade)}` : ''),
        el('td', {class: 'actions'}, el('a', {class: 'button primary', href: projectUrl(row.host, row.running_lab_name)},
                                        _('Open'))));
      tr.addEventListener('click', (event) => {
        if (!event.target.closest('a, button')) {
          ctx.openProject(row);
        }
      });
      grid.body.append(tr);
    }
    return grid.table;
  }

  function renderNow() {
    clear(nowBox);
    const live = ctx.live();
    if (unanswered(live)) {
      nowBox.append(el('p', {class: 'muted'}, _('Loading…')));
      return;
    }
    if (refused(live)) {
      nowBox.append(el('p', {class: 'error'}, live.error));
      return;
    }
    const browsers = Array.isArray(live.browsers) ? live.browsers : [];
    const gui = Array.isArray(live.gui) ? live.gui : [];
    const projects = Array.isArray(live.projects) ? live.projects : [];
    if (!browsers.length && !gui.length) {
      nowBox.append(el('p', {class: 'muted'}, _('Not connected.')));
    }
    if (browsers.length) {
      nowBox.append(browsersTable(browsers));
    }
    for (const row of gui) {
      nowBox.append(el('p', {class: 'user-gui'},
                       format(_('Local GUI on {host} since {date}'), {host: row.host, date: timeText(row.since)})));
    }
    if (projects.length) {
      nowBox.append(el('h3', {}, _('Running projects')), projectsTable(projects));
    } else {
      nowBox.append(el('p', {class: 'muted'}, _('No running project.')));
    }
    if (Array.isArray(live.unreachable) && live.unreachable.length) {
      nowBox.append(el('p', {class: 'muted'}, format(_('These hosts do not answer, their projects are not listed: {hosts}'),
                                                     {hosts: live.unreachable.join(', ')})));
    }
  }

  function labRow(row) {
    const last = row.last;
    const best = row.best;
    const tr = el('tr', {class: row.archived ? 'link' : '', dataset: {lab: row.key},
                         title: row.archived ? _('The evaluations of the lab') : null},
      el('td', {class: 'lab', title: row.key !== row.lab ? row.key : null}, row.lab),
      numCell(row.running.length || ''),
      numCell(row.archived ? row.projects : ''),
      numCell(row.archived ? row.evaluations : ''),
      timeCell(row.first),
      timeCell(last ? last.ts : null),
      numCell(best ? gradeText(best) : ''),
      numCell(best ? markText(best) : ''),
      numCell(last ? gradeText(last) : ''),
      numCell(last ? evaluationHintsText(last) : '', {hidden: labs.header('hints').hidden}),
      el('td', {}, row.exam ? _('Yes') : ''));
    if (row.archived) {
      tr.addEventListener('click', () => ctx.selectTab('evaluations', {lab: row.key}));
    }
    return tr;
  }

  function renderLabs() {
    const data = ctx.labs();
    const live = ctx.live();
    labsNote.hidden = true;
    if (unanswered(data)) {
      message(labs, _('Loading…'));
      return;
    }
    let entries = [];
    if (refused(data)) {
      // no archives table on this site: the labs they run are still listed
      labsNote.hidden = false;
      labsNote.className = data.status === 409 ? 'muted user-note' : 'error user-note';
      labsNote.textContent = data.status === 409
        ? _('The evaluations are not stored in a database: set [access_log.database] in web.toml to browse them here.')
        : data.error;
    } else {
      entries = Array.isArray(data.labs) ? data.labs : [];
      if (data.truncated) {
        labsNote.hidden = false;
        labsNote.className = 'muted user-note';
        labsNote.textContent = format(_('Only the newest {n} evaluations were read: the older ones are not counted.'),
                                      {n: data.limit});
      }
    }
    const rows = labRows(entries, live && !live.error ? live.projects : []);
    labs.header('hints').hidden = !rows.some((row) => row.last && evaluationHintsText(row.last) !== '');
    if (!rows.length) {
      message(labs, _('No lab: no evaluation is stored and no project runs.'));
      return;
    }
    clear(labs.body);
    for (const row of rows) {
      labs.body.append(labRow(row));
    }
  }

  function render() {
    renderNow();
    renderLabs();
  }

  return {
    element,
    show: render,
    changed: (what) => {
      if (what === 'live' || what === 'labs') {
        render();
      }
    },
    reset: () => {
      clear(nowBox);
      clear(labs.body);
      labsNote.hidden = true;
    },
  };
}
