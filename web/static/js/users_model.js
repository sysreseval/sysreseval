// The Users page of the instructors as data: what its list keeps of the rows of GET /api/users
// (the text filter, the role, the sort), the rows followed between two reads (GET
// /api/users/live), what the address of the page says (the user shown, the tab, the filters:
// a link reproduces the page) and the neighbours of a user in the list shown; for the view of
// one user, the labs of the Overview tab (their evaluations and their running projects, one row
// per lab file) and the period of the Connections tab.  Nothing here touches the DOM nor runs at
// module load: the tests run it under node.

import {parseKey, rowGroupKeys, normalizeKey} from './groups_model.js';
import {compareValues} from './table_sort.js';

export const SHOW_SEEN = 'seen';
export const SHOW_CONNECTED = 'connected';
export const SHOW_ALL = 'all';
export const SHOW_MODES = [SHOW_SEEN, SHOW_CONNECTED, SHOW_ALL];
export const ROLE_STUDENT = 'student';
export const ROLE_INSTRUCTOR = 'instructor';
export const ROLES = [ROLE_STUDENT, ROLE_INSTRUCTOR];
export const TABS = ['overview', 'projects', 'evaluations', 'connections', 'groups'];
export const DEFAULT_TAB = 'overview';
// the order the list opens in: the connected users, then the last seen first
export const DEFAULT_SORT = 'seen';
export const SORT_KEYS = ['login', 'fullname', 'group', 'role', 'connected', 'projects', 'last_session', 'labs',
                          'last_eval'];
// the columns sorted ascending on the first click (the others, numbers and times, descending)
const TEXT_KEYS = ['login', 'fullname', 'group', 'role'];
// the periods of the Connections tab, in days
export const PERIODS = [7, 30, 90, 365];
export const DEFAULT_PERIOD = 30;
const LOGIN = /^[a-zA-Z0-9._-]{1,64}$/;

export function isLogin(text) {
  return typeof text === 'string' && LOGIN.test(text);
}

// a browser of theirs shows a page of the site, or their local GUI runs on a pool host
export function isConnected(row) {
  return Boolean(row && (row.web > 0 || (Array.isArray(row.gui) && row.gui.length > 0)));
}

// when the user was last seen: now for one who is there (connected, or a session still open),
// else the latest of their last session and their last evaluation (0 for neither)
export function lastSeen(row, now) {
  if (isConnected(row) || row.open) {
    return now;
  }
  return Math.max(Number(row.last_session) || 0, Number(row.last_eval) || 0);
}

// the words a row is searched by the text filter: the login, the name, the department and the
// names of the other groups
export function haystack(row) {
  const names = [...rowGroupKeys(row)].map((key) => parseKey(key).name);
  return [row.login, row.fullname, row.group, ...names].filter(Boolean).join(' ').toLowerCase();
}

// every word of the filter is in the row, and the role is the one asked ('' = whatever the
// role, which is the only choice that lists a login the site never saw: it has none)
export function matches(row, {filter = '', role = ''} = {}) {
  if (role && row.role !== role) {
    return false;
  }
  const words = String(filter).toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) {
    return true;
  }
  const text = haystack(row);
  return words.every((word) => text.includes(word));
}

// the value a column sorts on
export function sortValue(row, key) {
  switch (key) {
    case 'fullname': return (row.fullname || '').toLowerCase();
    case 'connected': return (Number(row.web) || 0) * 1000 + (Array.isArray(row.gui) ? row.gui.length : 0);
    case 'projects': return Number(row.projects) || 0;
    case 'last_session': return row.open ? Infinity : (typeof row.last_session === 'number' ? row.last_session : -Infinity);
    case 'labs': return typeof row.labs === 'number' ? row.labs : -1;
    case 'last_eval': return typeof row.last_eval === 'number' ? row.last_eval : -Infinity;
    default: return row[key] || '';
  }
}

export function ascendingFirst(key) {
  return TEXT_KEYS.includes(key);
}

// two logins in order; those a language takes for one word (Bob, bob) by their characters, so
// that the order of two users never depends on the order they came in
function compareLogins(a, b) {
  return compareValues(a, b) || (a < b ? -1 : (a > b ? 1 : 0));
}

// a sorted copy of the rows: by a column ({key, asc}), the ties by login; with the key
// DEFAULT_SORT the order of the page when it opens, whatever asc
export function sortUsers(rows, {key = DEFAULT_SORT, asc = false} = {}, now = 0) {
  if (key === DEFAULT_SORT || !SORT_KEYS.includes(key)) {
    return rows.slice().sort((a, b) => (Number(isConnected(b)) - Number(isConnected(a)))
                                       || (lastSeen(b, now) - lastSeen(a, now))
                                       || compareLogins(a.login, b.login));
  }
  return rows.slice().sort((a, b) => {
    const result = compareValues(sortValue(a, key), sortValue(b, key));
    return (asc ? result : -result) || compareLogins(a.login, b.login);
  });
}

// The rows of the list after a poll: `rows` are those of the last read of the list, `live` what
// the portal's memory tells now (one row per login that is connected, has an open session or a
// running project).  The live columns of each row are replaced (nothing for a login the poll
// does not name), a login that appeared since the list was read gets a row of its own (marked
// `partial`: its sessions and evaluations are not known yet), and under "Connected now" the
// rows of who left are dropped.
export function applyLive(rows, live, show = SHOW_SEEN) {
  const now = new Map((Array.isArray(live) ? live : []).map((row) => [row.login, row]));
  const merged = [];
  for (const row of rows) {
    const fresh = now.get(row.login);
    now.delete(row.login);
    merged.push({...row,
                 web: fresh ? fresh.web : 0, gui: fresh ? fresh.gui : [], projects: fresh ? fresh.projects : 0,
                 open: fresh ? fresh.open : false, since: fresh ? fresh.since : null,
                 fullname: row.fullname || (fresh && fresh.fullname) || '',
                 group: row.group || (fresh && fresh.group) || '',
                 role: (fresh && fresh.role) || row.role || '',
                 groups: fresh && Array.isArray(fresh.groups) && fresh.groups.length ? fresh.groups : row.groups});
  }
  for (const row of now.values()) {
    merged.push({...row, partial: true});
  }
  return show === SHOW_CONNECTED ? merged.filter(isConnected) : merged;
}

// the logins the poll names that the list did not hold (the page then reads the list again)
export function appeared(rows, live) {
  const known = new Set(rows.map((row) => row.login));
  return (Array.isArray(live) ? live : []).map((row) => row.login).filter((login) => !known.has(login));
}

// -- the address of the page --------------------------------------------------------------------

// What the query string says: user (the login shown, null = the list), tab and lab (the lab the
// Evaluations tab is on), then the list: filter (the text), group (null = every group, '' = no
// department, else a key), show, role, sortKey and sortAsc.  Anything else than a known value
// is the default.
export function parseState(search) {
  const params = new URLSearchParams(search || '');
  const user = params.get('user');
  const tab = params.get('tab');
  const show = params.get('show');
  const role = params.get('role');
  const sort = params.get('sort');
  let group = null;
  if (params.has('group')) {
    group = params.get('group') === '' ? '' : normalizeKey(params.get('group'));
  }
  return {
    user: isLogin(user) ? user : null,
    tab: TABS.includes(tab) ? tab : DEFAULT_TAB,
    lab: params.get('lab') || '',
    filter: params.get('q') || '',
    group,
    show: SHOW_MODES.includes(show) ? show : SHOW_SEEN,
    role: ROLES.includes(role) ? role : '',
    sortKey: SORT_KEYS.includes(sort) ? sort : DEFAULT_SORT,
    sortAsc: params.get('asc') === '1',
  };
}

// the query string of a state ('' for the page as it opens): the defaults are not written
export function buildSearch(state) {
  const params = new URLSearchParams();
  if (state.user) {
    params.set('user', state.user);
    if (state.tab && state.tab !== DEFAULT_TAB) {
      params.set('tab', state.tab);
    }
    if (state.lab && state.tab === 'evaluations') {
      params.set('lab', state.lab);
    }
  }
  if (state.filter) {
    params.set('q', state.filter);
  }
  if (state.group !== null && state.group !== undefined) {
    params.set('group', state.group);
  }
  if (state.show && state.show !== SHOW_SEEN) {
    params.set('show', state.show);
  }
  if (state.role) {
    params.set('role', state.role);
  }
  if (state.sortKey && state.sortKey !== DEFAULT_SORT) {
    params.set('sort', state.sortKey);
    if (state.sortAsc) {
      params.set('asc', '1');
    }
  }
  const text = params.toString();
  return text ? `?${text}` : '';
}

// where a user is in the rows shown: {index (-1 when the filters hide them), total, previous,
// next (logins, null at an end)}
export function neighbours(shown, login) {
  const index = shown.findIndex((row) => row.login === login);
  return {
    index, total: shown.length,
    previous: index > 0 ? shown[index - 1].login : null,
    next: index >= 0 && index < shown.length - 1 ? shown[index + 1].login : null,
  };
}

// -- one user -------------------------------------------------------------------------------------

// a lab name of a Watch row (sre@dhcp.py) as the archives name the lab file (sre/dhcp.py)
export function labPath(name) {
  return String(name || '').replace(/@/g, '/');
}

// The labs of a user, one row per lab file: those they were evaluated in (`labs`, the entries of
// GET /api/user/{login}/labs, the lab evaluated last first) each with its running projects
// (`projects`, the rows of the Watch page), then the labs they run without any stored
// evaluation.  {key, lab, running, projects, evaluations, first, last, best, exam, archived}.
export function labRows(labs, projects) {
  const running = new Map();
  for (const project of Array.isArray(projects) ? projects : []) {
    const key = labPath(project.canonical_lab || project.lab_name);
    if (!running.has(key)) {
      running.set(key, []);
    }
    running.get(key).push(project);
  }
  const rows = [];
  for (const entry of Array.isArray(labs) ? labs : []) {
    const key = entry.canonical_lab || entry.lab || '';
    rows.push({key, lab: entry.lab || key, running: running.get(key) || [], projects: entry.projects,
               evaluations: entry.evaluations, first: entry.first, last: entry.last || null, best: entry.best || null,
               exam: Boolean(entry.exam), archived: true});
    running.delete(key);
  }
  for (const [key, list] of running) {
    rows.push({key, lab: labPath(list[0].lab_name) || key, running: list, projects: 0, evaluations: 0, first: null,
               last: null, best: null, exam: list.some((project) => Boolean(project.exam)), archived: false});
  }
  return rows;
}

// the start of a period of `days` days ending at `now` (seconds since the epoch)
export function periodSince(days, now) {
  const length = PERIODS.includes(Number(days)) ? Number(days) : DEFAULT_PERIOD;
  return Math.floor(now - length * 86400);
}
