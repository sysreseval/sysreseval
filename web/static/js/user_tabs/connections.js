// The Connections tab of a user (the Users page): over a period (the last 7, 30, 90 or 365
// days), the time they were connected, their sessions, the first and the last time they were
// seen, the projects they started and the evaluations they asked (GET
// /api/user/{login}/statistics: their row of the statistics of the History page), the time
// spent on the project pages of each lab, and their sessions (GET /api/user/{login}/sessions):
// those still open first, green, then the closed ones, newest first, with their start, their
// end, their duration, their requests, the labs of the projects they used and what closed them;
// Older reads the sessions before those shown.  The client address of a session, the number of
// addresses and the link to the events of the History page are for an administrator: the portal
// sends the addresses to nobody else, and the lines of the log are on the History page alone.
// Without a database of the connection log the tab says what to set and lists the open sessions.

import * as api from '../api.js';
import {_, format} from '../i18n.js';
import {el, clear, formatDuration} from '../ui.js';
import {siteUrl} from '../base_path.js';
import {PERIODS, DEFAULT_PERIOD, periodSince, labPath} from '../users_model.js';
import {timeText, timeCell, numCell, gridTable, message, section} from './common.js';

const LIMIT = 100;

function isOpen(session) {
  return session.closed === null || session.closed === undefined;
}

// the lab of a running lab name (timestamp@@@lab@@@login)
function labOf(rln) {
  const parts = String(rln).split('@@@');
  return parts.length >= 2 ? labPath(parts[1]) : String(rln);
}

function reasonText(session) {
  if (isOpen(session)) {
    return session.sockets > 0 ? format(_('Still open ({n} connection(s))'), {n: session.sockets}) : _('Still open');
  }
  const reasons = {logout: _('Logout'), idle: _('Idle'), shutdown: _('Shutdown')};
  return reasons[session.reason] || session.reason || '';
}

export function createConnectionsTab(ctx) {
  const period = el('select', {name: 'period', title: _('The period the figures and the sessions are of')});
  for (const days of PERIODS) {
    period.append(el('option', {value: String(days)}, format(_('The last {n} days'), {n: days})));
  }
  period.value = String(DEFAULT_PERIOD);
  const eventsLink = el('a', {href: siteUrl('/history'), hidden: !ctx.administrator,
                              title: _('The lines of the connection log of this login, on the History page')},
                        _('Events in the History page'));
  const form = el('form', {class: 'history-filters user-filters'}, el('label', {}, _('Period'), ' ', period), eventsLink);
  const notice = el('p', {class: 'muted user-note', hidden: true});
  const totals = el('table', {class: 'grid stats totals user-totals'});
  const labs = gridTable('stats user-lab-times striped', [
    {text: _('Lab')}, {text: _('Projects')}, {text: _('On the project pages')}, {text: _('Starts')},
    {text: _('Evaluations')}]);
  const sessions = gridTable('history sessions user-sessions striped', [
    {text: _('Start time')}, {text: _('End time')}, {text: _('Duration')}, {text: _('Requests')},
    {text: _('Projects')}, {text: _('Closed by')}, {text: _('Address'), hidden: !ctx.administrator}]);
  const older = el('button', {type: 'button', disabled: true}, _('Older'));
  const figures = section(_('Totals'), totals);
  const times = section(_('Labs'), labs.table);
  const element = el('div', {class: 'user-pane'}, form, notice, figures, times,
                     section(_('Sessions'), sessions.table, el('div', {class: 'history-pager'}, older)));
  // rows: the closed sessions read so far; open: those still open; loaded: for the user shown
  const state = {rows: [], open: [], more: false, loaded: false};
  let serial = 0;

  // the period: from so many days ago to now (the end is the portal's clock, not sent)
  function range() {
    return {since: String(periodSince(period.value, Math.floor(Date.now() / 1000)))};
  }

  function totalRow(label, value) {
    return el('tr', {}, el('th', {}, label), el('td', {}, value === null || value === undefined ? '' : String(value)));
  }

  function renderTotals(data) {
    clear(totals);
    const user = data.user;
    const body = el('tbody', {});
    body.append(totalRow(_('Period'), `${timeText(data.since)} – ${timeText(data.until)}`));
    if (!user) {
      body.append(totalRow(_('Sessions'), _('none over the period')));
    } else {
      body.append(
        totalRow(_('Total connection time'), formatDuration(user.time)),
        totalRow(_('Sessions'), user.open ? format(_('{n} ({open} still open)'), {n: user.sessions, open: user.open})
                                          : user.sessions),
        totalRow(_('First seen'), timeText(user.first)),
        totalRow(_('Last seen'), timeText(user.last)),
        totalRow(_('Projects started'), data.projects_started),
        totalRow(_('Projects used'), user.projects),
        totalRow(_('Evaluations'), user.evaluations),
        totalRow(_('Time on the project pages'), formatDuration(user.page_time)),
        totalRow(_('Requests'), user.requests));
      if (ctx.administrator && user.addresses !== undefined) {
        body.append(totalRow(_('Addresses'), user.addresses));
      }
    }
    totals.append(body);
    if (data.truncated) {
      notice.hidden = false;
      notice.textContent = format(_('The period holds more than {n} lines of the log: the figures are of the newest ones.'),
                                  {n: data.limit});
    }
  }

  function renderLabs(data) {
    const rows = Array.isArray(data.labs) ? data.labs : [];
    times.hidden = !rows.length;
    clear(labs.body);
    for (const row of rows.slice().sort((a, b) => (b.time || 0) - (a.time || 0))) {
      labs.body.append(el('tr', {},
        el('td', {}, labPath(row.lab)),
        numCell(row.projects),
        numCell(formatDuration(row.time)),
        numCell(row.starts),
        numCell(row.evaluations)));
    }
  }

  function sessionRow(session) {
    const open = isOpen(session);
    const projects = Array.isArray(session.projects) ? session.projects : [];
    return el('tr', {class: open ? 'row-open' : '', dataset: {id: session.id === null ? '' : String(session.id)}},
      timeCell(session.start),
      open ? el('td', {class: 'ts'}, '') : timeCell(session.end),
      numCell(formatDuration(session.duration)),
      numCell(session.requests),
      el('td', {title: projects.join('\n')}, [...new Set(projects.map(labOf))].join(', ')),
      el('td', {title: open ? timeText(session.end) : null}, reasonText(session)),
      el('td', {hidden: !ctx.administrator}, session.addr || ''));
  }

  function renderSessions() {
    const rows = [...state.open, ...state.rows];
    if (!rows.length) {
      message(sessions, _('No session over the period.'));
    } else {
      clear(sessions.body);
      for (const session of rows) {
        sessions.body.append(sessionRow(session));
      }
    }
    older.disabled = !state.more || !state.rows.length;
  }

  function user(path) {
    return `/api/user/${encodeURIComponent(ctx.login())}${path}`;
  }

  async function loadStatistics(mine, token) {
    let data;
    try {
      data = await api.get(api.withQuery(user('/statistics'), range()));
    } catch (e) {
      if (mine !== serial || token !== ctx.token()) {
        return;
      }
      clear(totals);
      figures.hidden = e.status === 409;
      times.hidden = true;
      if (e.status === 409) {
        notice.hidden = false;
        notice.textContent = _('The connection log is not stored in a database: set [access_log.database] in web.toml to browse it here.');
      } else {
        totals.append(el('tbody', {}, el('tr', {}, el('td', {class: 'error'}, e.message))));
      }
      return;
    }
    if (mine !== serial || token !== ctx.token()) {
      return;
    }
    figures.hidden = false;
    renderTotals(data);
    renderLabs(data);
  }

  // the first page (the open sessions with it), or with `before` the sessions before those shown
  async function loadSessions(mine, token, before) {
    const query = {...range(), limit: String(LIMIT)};
    if (before !== undefined) {
      query.before = String(before);
    }
    let data;
    try {
      data = await api.get(api.withQuery(user('/sessions'), query));
    } catch (e) {
      if (mine === serial && token === ctx.token()) {
        message(sessions, e.message, 'error');
      }
      return;
    }
    if (mine !== serial || token !== ctx.token()) {
      return;
    }
    const rows = Array.isArray(data.rows) ? data.rows : [];
    if (before === undefined) {
      state.open = Array.isArray(data.open) ? data.open : [];
      state.rows = rows;
    } else {
      state.rows = [...state.rows, ...rows];
    }
    state.more = Boolean(data.more);
    renderSessions();
  }

  function load() {
    serial += 1;
    state.loaded = true;
    notice.hidden = true;
    older.disabled = true;
    eventsLink.href = api.withQuery(siteUrl('/history'), {view: 'events', login: ctx.login()});
    loadStatistics(serial, ctx.token());
    loadSessions(serial, ctx.token());
  }

  period.addEventListener('change', load);
  form.addEventListener('submit', (event) => event.preventDefault());
  older.addEventListener('click', () => {
    const last = state.rows[state.rows.length - 1];
    if (last && last.id !== null && last.id !== undefined) {
      older.disabled = true;
      loadSessions(serial, ctx.token(), last.id);
    }
  });

  return {
    element,
    show: () => {
      if (!state.loaded) {
        load();
      }
    },
    reset: () => {
      serial += 1;
      Object.assign(state, {rows: [], open: [], more: false, loaded: false});
      clear(totals);
      clear(labs.body);
      clear(sessions.body);
      notice.hidden = true;
      older.disabled = true;
    },
  };
}
