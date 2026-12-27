// The Users page of the instructors: who the site knows, and everything about one of them.
//
// The list (GET /api/users): one row per user with the login, the name, the department (when
// the site configures one), the role the site last saw, whether they are connected (their
// browsers showing a page of the site, their local GUI on a pool host), their running projects,
// the end of their last session (with a connection log in a database) and, with the archives
// table, the labs they were evaluated in and their last evaluation.  The Show select asks for
// the users the site has a trace of (the default), those connected now, or everybody the
// directory lists as well; the Group select for the members of one group of any kind: both are
// asked of the portal, which cuts the list beyond a number of rows and says so.  The text
// filter (every word in the login, the name or a group) and the Role select apply in the page,
// as typed.  The headers sort; the page opens with the connected users first, then the last
// seen first; the row of a connected user is green.  The two live columns follow the portal's
// memory every 10 s (GET /api/users/live); Refresh reads the list again.
//
// A click on a row opens the user (user_view.js) in place of the list: a card, then five tabs.
// The address of the page holds everything (users_model.js: ?user=, ?tab=, and the filters of the
// list), so a link reproduces the page.  Opening a user from the list adds an entry to the
// history of the browser: its Back button returns to the list as it was (the filters, the sort,
// the place in the page); a change of tab and Previous / Next, which walk the list shown,
// replace the address.

import './base.js';
import * as api from './api.js';
import * as i18n from './i18n.js';
import {_, format} from './i18n.js';
import {el, clear} from './ui.js';
import {markSort} from './table_sort.js';
import {KINDS, parseKey, rowGroupKeys, sortGroups, kindsLabel} from './groups_model.js';
import {SHOW_SEEN, SHOW_MODES, ROLE_INSTRUCTOR, ROLE_STUDENT, DEFAULT_SORT, DEFAULT_TAB, isConnected, matches,
        sortUsers, applyLive, appeared, ascendingFirst, parseState, buildSearch, neighbours} from './users_model.js';
import {createUserView} from './user_view.js';

const LIVE_INTERVAL = 10000;
const RELOAD_INTERVAL = 30000;     // the least time between two reads of the list a poll asks for

const page = document.getElementById('users-page');
const listRoot = document.getElementById('users-list');
const viewRoot = document.getElementById('user-view');
const table = document.getElementById('users');
const body = table.querySelector('tbody');
const filterInput = document.getElementById('users-filter');
const groupSelect = document.getElementById('users-group');
const showSelect = document.getElementById('users-show');
const roleSelect = document.getElementById('users-role');
const refreshButton = document.getElementById('users-refresh');
const countElement = document.getElementById('users-count');
const notice = document.getElementById('users-notice');
const scroller = document.querySelector('main.page');
const groupsEnabled = page.dataset.groups === 'true';                 // a department source: the Group column
const groupSourcesEnabled = page.dataset.groupSources === 'true';     // any group source: the select

// base: the rows of the last read of the list; live: those of the last poll (null before one);
// rows: both merged; shown: the rows after the filters, in the order of the table; pushed: the
// user shown was opened from the list of this page (Back returns to it)
const state = {base: [], live: null, rows: [], shown: [], total: 0, truncated: false, limit: 0, loaded: false,
               error: '', errors: {}, now: 0, filter: '', group: null, show: SHOW_SEEN, role: '',
               sortKey: DEFAULT_SORT, sortAsc: false, user: null, tab: DEFAULT_TAB, lab: '', pushed: false,
               scroll: 0};
let view = null;
let listSerial = 0;            // the read of the list in flight: an older answer is dropped
let lastReload = 0;
let catalog = [];              // the groups of GET /api/groups (every kind), read once per page load
let listedGroups = null;       // the groups the select offers, joined: rebuilt only when they change

function columnCount() {
  return table.querySelectorAll('thead th:not([hidden])').length;
}

function hiddenColumn(key) {
  const th = table.querySelector(`th[data-sort="${key}"]`);
  return !th || th.hidden;
}

function timeText(seconds) {
  return typeof seconds === 'number' && seconds > 0 ? new Date(seconds * 1000).toLocaleString() : '';
}

function isoText(seconds) {
  return typeof seconds === 'number' && seconds > 0 ? new Date(seconds * 1000).toISOString() : '';
}

function roleText(role) {
  if (role === ROLE_INSTRUCTOR) {
    return _('instructor');
  }
  return role === ROLE_STUDENT ? _('student') : '';
}

// "2 browser(s), local GUI on h12": '' for a user who is not connected
function connectedText(row) {
  const parts = [];
  if (row.web > 0) {
    parts.push(format(_('{n} browser(s)'), {n: row.web}));
  }
  if (Array.isArray(row.gui) && row.gui.length) {
    parts.push(format(_('local GUI on {hosts}'), {hosts: row.gui.join(', ')}));
  }
  return parts.join(', ');
}

// -- the address of the page -------------------------------------------------------------------

function writeUrl({push = false} = {}) {
  const url = new URL(window.location.href);
  url.search = buildSearch(state);
  if (push) {
    window.history.pushState(null, '', url);
  } else {
    window.history.replaceState(null, '', url);
  }
}

// -- the group select -------------------------------------------------------------------------

function selectGroup() {
  const kind = state.group === null ? 'all' : (state.group === '' ? 'none' : 'group');
  for (const option of groupSelect.options) {
    option.selected = option.dataset.kind === kind && (kind !== 'group' || option.value === state.group);
  }
}

// its fixed entries (every group, no department) then, by kind, the groups of GET /api/groups
// and those of the rows, plus the selected one while it is gone
function fillGroups() {
  const entries = new Map();
  for (const group of catalog) {
    entries.set(group.key, group);
  }
  for (const row of state.rows) {
    for (const key of rowGroupKeys(row)) {
      if (!entries.has(key)) {
        entries.set(key, {key, ...parseKey(key)});
      }
    }
  }
  if (state.group && !entries.has(state.group)) {
    entries.set(state.group, {key: state.group, ...parseKey(state.group)});
  }
  const sorted = sortGroups([...entries.values()], {key: 'kind'});
  const joined = sorted.map((group) => group.key).join('\n');
  if (joined === listedGroups) {
    return;
  }
  listedGroups = joined;
  for (const child of [...groupSelect.children]) {
    if (child.tagName === 'OPTGROUP' || child.dataset.kind === 'group') {
      child.remove();
    }
  }
  for (const kind of KINDS) {
    const ofKind = sorted.filter((group) => group.kind === kind);
    if (!ofKind.length) {
      continue;
    }
    const optgroup = el('optgroup', {label: kindsLabel(kind)});
    for (const group of ofKind) {
      optgroup.append(el('option', {value: group.key, dataset: {kind: 'group'}}, group.name));
    }
    groupSelect.append(optgroup);
  }
  selectGroup();
}

async function loadCatalog() {
  try {
    const data = await api.get('/api/groups');
    catalog = Array.isArray(data.groups) ? data.groups : [];
  } catch (e) {
    catalog = [];
  }
  listedGroups = null;
  fillGroups();
}

// -- the table ---------------------------------------------------------------------------------

function renderRow(row) {
  const connected = isConnected(row);
  const link = el('a', {href: buildSearch({...state, user: row.login, tab: DEFAULT_TAB, lab: ''})}, row.login);
  const tr = el('tr', {class: connected ? 'row-open' : '', dataset: {login: row.login}},
    el('td', {class: 'login'}, link),
    el('td', {}, row.fullname || ''),
    el('td', {hidden: !groupsEnabled}, row.group || ''),
    el('td', {}, roleText(row.role)),
    el('td', {title: connected && row.since ? format(_('session open since {date}'), {date: timeText(row.since)}) : null},
       connectedText(row)),
    el('td', {class: 'num'}, row.projects ? String(row.projects) : ''),
    el('td', {class: 'ts', hidden: hiddenColumn('last_session'), title: isoText(row.last_session)},
       row.open ? _('now') : timeText(row.last_session)),
    el('td', {class: 'num', hidden: hiddenColumn('labs')}, typeof row.labs === 'number' && row.labs ? String(row.labs) : ''),
    el('td', {class: 'ts', hidden: hiddenColumn('last_eval'), title: isoText(row.last_eval)}, timeText(row.last_eval)));
  // the row opens the user; its link too, which a new tab or a copy takes as it is
  tr.addEventListener('click', (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    event.preventDefault();
    openUser(row.login, {push: true});
  });
  return tr;
}

function noticeText() {
  const texts = [];
  if (state.truncated) {
    texts.push(format(_('The list holds the first {limit} of {total} users: choose a group to see the others.'),
                      {limit: state.limit, total: state.total}));
  }
  if (state.errors.sessions) {
    texts.push(_('The sessions could not be read from the database of the connection log: the list shows what was read before.'));
  }
  if (state.errors.archives) {
    texts.push(_('The evaluations could not be read from the database: the list shows what was read before.'));
  }
  if (state.errors.directory) {
    texts.push(_('The directory could not be read: the list shows what was read before.'));
  }
  return texts.join(' ');
}

// the rows shown, from the rows the portal gave and the filters of the page
function computeShown() {
  state.rows = state.live === null ? state.base : applyLive(state.base, state.live, state.show);
  const kept = state.rows.filter((row) => matches(row, {filter: state.filter, role: state.role}));
  state.shown = sortUsers(kept, {key: state.sortKey, asc: state.sortAsc}, state.now);
  if (view && state.user) {
    view.setNeighbours(neighbours(state.shown, state.user));
  }
}

function render() {
  computeShown();
  if (state.user) {
    return;      // the list is not shown: drawn again when it comes back
  }
  if (groupSourcesEnabled) {
    fillGroups();
  }
  markSort(table, {key: state.sortKey, asc: state.sortAsc});
  const text = noticeText();
  notice.textContent = text;
  notice.hidden = !text;
  clear(body);
  if (state.error) {
    countElement.textContent = '';
    body.append(el('tr', {}, el('td', {colspan: columnCount(), class: 'error'}, state.error)));
    return;
  }
  if (!state.loaded) {
    body.append(el('tr', {}, el('td', {colspan: columnCount(), class: 'muted'}, _('Loading…'))));
    return;
  }
  const total = state.truncated ? state.total : state.rows.length;
  countElement.textContent = state.shown.length === total
    ? format(_('{n} user(s)'), {n: total})
    : format(_('{n} of {total} user(s)'), {n: state.shown.length, total});
  if (!state.shown.length) {
    body.append(el('tr', {}, el('td', {colspan: columnCount(), class: 'muted'},
                                state.rows.length ? _('No user matches the filter.') : _('No user to list.'))));
    return;
  }
  for (const row of state.shown) {
    body.append(renderRow(row));
  }
}

// -- what the portal is asked -------------------------------------------------------------------

function listQuery() {
  const query = {show: state.show};
  if (state.group !== null) {
    query.group = state.group;
  }
  return query;
}

async function loadList({refresh = false} = {}) {
  listSerial += 1;
  const serial = listSerial;
  lastReload = Date.now();
  let data;
  try {
    data = await api.get(api.withQuery('/api/users', refresh ? {...listQuery(), refresh: '1'} : listQuery()));
  } catch (e) {
    if (serial === listSerial) {
      state.error = e.message;
      render();
    }
    return;
  }
  if (serial !== listSerial) {
    return;
  }
  state.error = '';
  state.loaded = true;
  state.base = Array.isArray(data.users) ? data.users : [];
  state.live = null;
  state.total = Number(data.total) || state.base.length;
  state.truncated = Boolean(data.truncated);
  state.limit = Number(data.limit) || 0;
  state.errors = data.errors || {};
  state.now = Number(data.now) || Date.now() / 1000;
  render();
}

// the live columns, while the list is shown
async function pollLive() {
  if (state.user || !state.loaded || document.hidden) {
    return;
  }
  const serial = listSerial;
  let data;
  try {
    data = await api.get(api.withQuery('/api/users/live', state.group === null ? {} : {group: state.group}));
  } catch (e) {
    return;      // the next poll tries again; the list stays as it was
  }
  if (serial !== listSerial || state.user) {
    return;
  }
  state.live = Array.isArray(data.users) ? data.users : [];
  state.now = Number(data.now) || state.now;
  // somebody the list did not hold: it is read again (not at every poll) for their other columns
  if (appeared(state.base, state.live).length && Date.now() - lastReload > RELOAD_INTERVAL) {
    loadList();
    return;
  }
  render();
}

// -- the list and the view ----------------------------------------------------------------------

function showList() {
  state.user = null;
  state.pushed = false;
  if (view) {
    view.close();
  }
  viewRoot.hidden = true;
  listRoot.hidden = false;
  render();
  if (scroller) {
    scroller.scrollTop = state.scroll;
  }
  pollLive();
}

function showUser() {
  listRoot.hidden = true;
  viewRoot.hidden = false;
  if (scroller) {
    scroller.scrollTop = 0;
  }
  view.open(state.user, state.tab, {lab: state.lab});
  view.setNeighbours(neighbours(state.shown, state.user));
}

function openUser(login, {push = false} = {}) {
  if (!state.user && scroller) {
    state.scroll = scroller.scrollTop;
  }
  state.pushed = push || state.pushed;
  state.user = login;
  state.tab = push ? DEFAULT_TAB : state.tab;
  state.lab = '';
  writeUrl({push});
  showUser();
}

// the controls of the list as the state says them
function applyControls() {
  filterInput.value = state.filter;
  showSelect.value = SHOW_MODES.includes(state.show) && showSelect.querySelector(`option[value="${state.show}"]`)
    ? state.show : SHOW_SEEN;
  state.show = showSelect.value;
  roleSelect.value = state.role;
  if (groupSourcesEnabled) {
    selectGroup();
  } else {
    state.group = null;
  }
}

// the address changed (Back, Forward): the page follows it
function followAddress() {
  const next = parseState(window.location.search);
  const reload = next.show !== state.show || next.group !== state.group;
  Object.assign(state, next, {pushed: false});
  applyControls();
  if (reload) {
    state.loaded = false;
    state.base = [];
    state.live = null;
    loadList();
  }
  if (state.user) {
    computeShown();
    showUser();
  } else {
    showList();
  }
}

function setupControls() {
  for (const th of table.querySelectorAll('th.sortable')) {
    th.addEventListener('click', () => {
      const key = th.dataset.sort;
      if (state.sortKey === key) {
        state.sortAsc = !state.sortAsc;
      } else {
        state.sortKey = key;
        state.sortAsc = ascendingFirst(key);
      }
      writeUrl();
      render();
    });
  }
  filterInput.addEventListener('input', () => {
    state.filter = filterInput.value.trim();
    writeUrl();
    render();
  });
  roleSelect.addEventListener('change', () => {
    state.role = roleSelect.value;
    writeUrl();
    render();
  });
  showSelect.addEventListener('change', () => {
    state.show = showSelect.value;
    writeUrl();
    loadList();
  });
  groupSelect.addEventListener('change', () => {
    const option = groupSelect.selectedOptions[0];
    const kind = option ? option.dataset.kind : 'all';
    state.group = kind === 'all' ? null : (kind === 'none' ? '' : option.value);
    writeUrl();
    loadList();
  });
  refreshButton.addEventListener('click', async () => {
    refreshButton.disabled = true;
    await loadList({refresh: true});
    refreshButton.disabled = false;
  });
  window.addEventListener('popstate', followAddress);
}

async function main() {
  await i18n.init();
  Object.assign(state, parseState(window.location.search));
  view = createUserView(viewRoot, {
    administrator: page.dataset.administrator === 'true',
    groupsEnabled,
    files: page.dataset.files === 'true',
    sharingEnabled: page.dataset.sharing === 'true',
    // ‹ Users: back in the history when the user was opened from the list of this page, which
    // is then as it was; else the list in place of the view
    onBack: () => {
      if (state.pushed) {
        window.history.back();
        return;
      }
      state.user = null;
      state.lab = '';
      state.tab = DEFAULT_TAB;
      writeUrl();
      showList();
    },
    onNavigate: (login) => openUser(login),
    onState: ({tab, lab}) => {
      state.tab = tab;
      state.lab = lab || '';
      writeUrl();
    },
  });
  applyControls();
  setupControls();
  if (groupSourcesEnabled) {
    loadCatalog();
  }
  if (state.user) {
    showUser();
  }
  await loadList();
  window.setInterval(pollLive, LIVE_INTERVAL);
}

main();
