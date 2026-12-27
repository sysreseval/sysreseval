// The view of one user of the Users page: what the other pages tell of them, in one place.
// Above, a bar (‹ Users, Previous and Next through the list shown, the place in it) and a card:
// who they are (GET /api/user/{login}: name, login, role, department, the other groups; the
// e-mail address their last evaluation tells), whether they are connected now, and how many
// running projects, labs and saved projects they have.  Below, five tabs (user_tabs/*.js), each
// drawn when it is first shown:
// - Overview: what they do now (their browsers, their local GUI, their running projects) and
//   the labs they were evaluated in or run;
// - Projects: their running projects as the Watch page lists them, the projects of others they
//   take part in, their saved projects;
// - Evaluations: the table of the Archives page for exactly this login;
// - Connections: the time they spent and their sessions, over a period;
// - Groups and exams: their groups, the group priorities of the pool and the exams naming them.
// What they do now is asked every 10 s while the view is shown (GET /api/user/{login}/live);
// the rest when the user is opened.  Nothing is changed from here: the tabs link to the pages
// where one acts.  users.js owns the address of the page: it is told of a change of tab
// (onState), of Previous / Next (onNavigate) and of ‹ Users (onBack).

import * as api from './api.js';
import {_, format, resolveText} from './i18n.js';
import {el, clear} from './ui.js';
import {projectUrl} from './creation.js';
import {createDetailDialog} from './watch_detail.js';
import {createArchiveDialog} from './archive_detail.js';
import {KIND_DEPARTMENT} from './groups_model.js';
import {TABS, DEFAULT_TAB, ROLE_INSTRUCTOR, ROLE_STUDENT} from './users_model.js';
import {createOverviewTab} from './user_tabs/overview.js';
import {createProjectsTab} from './user_tabs/projects.js';
import {createEvaluationsTab} from './user_tabs/evaluations.js';
import {createConnectionsTab} from './user_tabs/connections.js';
import {createGroupsTab} from './user_tabs/groups.js';

const LIVE_INTERVAL = 10000;

function timeText(seconds) {
  return typeof seconds === 'number' && seconds > 0 ? new Date(seconds * 1000).toLocaleString() : '';
}

function projectApi(row) {
  return `/api/projects/${encodeURIComponent(row.host)}/${encodeURIComponent(row.running_lab_name)}`;
}

function projectTitle(row) {
  return resolveText(row.title) || row.lab_name || '';
}

// root: the #user-view section of users.html; administrator: the client addresses are shown
// (the portal sends them to nobody else); groupsEnabled: the site has departments; files: the
// portal has the archive files (the dialog of an evaluation offers their content)
export function createUserView(root, {administrator = false, groupsEnabled = false, files = false,
                                      sharingEnabled = false, onBack = () => {}, onNavigate = () => {},
                                      onState = () => {}} = {}) {
  const card = root.querySelector('#user-card');
  const panes = root.querySelector('#user-panes');
  const buttons = Array.from(root.querySelectorAll('#user-tabs [role="tab"]'));
  const back = root.querySelector('#user-back');
  const previous = root.querySelector('#user-previous');
  const next = root.querySelector('#user-next');
  const position = root.querySelector('#user-position');
  const archiveDialog = createArchiveDialog({files});
  const projectDialog = createDetailDialog({projectUrl: (row) => projectUrl(row.host, row.running_lab_name),
                                            projectApi, title: projectTitle});
  // the user shown: {login, serial, tab, card, live, labs, saves}; card, live, labs and saves
  // are null until the portal answered, {error, status} when it refused
  let current = null;
  let serial = 0;
  let timer = null;
  let around = {index: -1, total: 0, previous: null, next: null};

  // what the tabs are given: the data of the user shown, and what they may ask of the view
  const ctx = {
    administrator, groupsEnabled, sharingEnabled,
    login: () => (current ? current.login : ''),
    token: () => (current ? current.serial : 0),
    card: () => (current ? current.card : null),
    live: () => (current ? current.live : null),
    labs: () => (current ? current.labs : null),
    saves: () => (current ? current.saves : null),
    selectTab: (name, options) => selectTab(name, options),
    openEvaluation: (row) => archiveDialog.open(row),
    openProject: (row) => projectDialog.open(row),
    projectTitle,
    // the address of the page follows what a tab shows (the lab of the Evaluations tab)
    stateChanged: () => tellState(),
  };
  const tabs = {
    overview: createOverviewTab(ctx),
    projects: createProjectsTab(ctx),
    evaluations: createEvaluationsTab(ctx),
    connections: createConnectionsTab(ctx),
    groups: createGroupsTab(ctx),
  };
  for (const name of TABS) {
    tabs[name].element.hidden = true;
    tabs[name].element.dataset.tab = name;
    panes.append(tabs[name].element);
  }

  function tellState() {
    if (current) {
      onState({tab: current.tab, lab: current.tab === 'evaluations' ? tabs.evaluations.lab() : ''});
    }
  }

  function roleText(role) {
    if (role === ROLE_INSTRUCTOR) {
      return _('instructor');
    }
    return role === ROLE_STUDENT ? _('student') : '';
  }

  // "2 browser(s), local GUI on h12", '' for a user who is not connected
  function connectedText(live) {
    const parts = [];
    const browsers = Array.isArray(live.browsers) ? live.browsers.length : 0;
    const hosts = (Array.isArray(live.gui) ? live.gui : []).map((row) => row.host);
    if (browsers) {
      parts.push(format(_('{n} browser(s)'), {n: browsers}));
    }
    if (hosts.length) {
      parts.push(format(_('local GUI on {hosts}'), {hosts: hosts.join(', ')}));
    }
    return parts.join(', ');
  }

  function statusLine() {
    const data = current.card;
    const live = current.live;
    if (live && !live.error) {
      const what = connectedText(live);
      if (what) {
        const since = live.since ? format(_('session open since {date}'), {date: timeText(live.since)}) : '';
        return el('div', {class: 'status connected'}, format(_('Connected: {what}'), {what}), since ? ` (${since})` : '');
      }
      if (live.open) {
        return el('div', {class: 'status'}, _('A session is open, no page of the site is shown.'));
      }
    }
    const parts = [_('Not connected.')];
    if (data && !data.error && data.last_session) {
      parts.push(format(_('Last session: {date}.'), {date: timeText(data.last_session)}));
    }
    if (data && !data.error && data.last_eval) {
      parts.push(format(_('Last evaluation: {date}.'), {date: timeText(data.last_eval)}));
    }
    return el('div', {class: 'status'}, parts.join(' '));
  }

  function countsLine() {
    const parts = [];
    const live = current.live;
    const labs = current.labs;
    const saves = current.saves;
    if (live && !live.error && Array.isArray(live.projects)) {
      parts.push(format(_('Running projects: {n}'), {n: live.projects.length}));
    }
    if (labs && !labs.error && Array.isArray(labs.labs)) {
      parts.push(format(_('Labs: {n}'), {n: labs.labs.length}));
      parts.push(format(_('Evaluations: {n}'), {n: labs.truncated ? `${labs.evaluations}+` : labs.evaluations}));
    }
    if (saves && !saves.error && saves.enabled && Array.isArray(saves.saves)) {
      parts.push(format(_('Saved projects: {n}'), {n: saves.saves.length}));
    }
    return el('div', {class: 'counts muted'}, parts.join(' · '));
  }

  function renderCard() {
    clear(card);
    if (!current) {
      return;
    }
    const data = current.card;
    if (data === null) {
      card.append(el('h2', {}, current.login), el('div', {class: 'muted'}, _('Loading…')));
      return;
    }
    if (data.error) {
      card.append(el('h2', {}, current.login), el('div', {class: 'error'}, data.error));
      return;
    }
    const title = el('h2', {}, data.fullname || data.login);
    if (data.fullname) {
      title.append(' ', el('span', {class: 'login'}, `(${data.login})`));
    }
    const who = [roleText(data.role), data.group];
    const others = (Array.isArray(data.groups) ? data.groups : []).filter((group) => group.kind !== KIND_DEPARTMENT);
    if (others.length) {
      who.push(others.map((group) => group.name).join(', '));
    }
    const labs = current.labs;
    if (labs && !labs.error && labs.email) {
      who.push(labs.email);
    }
    card.append(title, el('div', {class: 'who'}, who.filter(Boolean).join(' · ')));
    if (!data.known) {
      card.append(el('div', {class: 'status unknown'}, _('Nobody of that login is known to the site.')));
    }
    card.append(statusLine(), countsLine());
  }

  // the tab buttons: the one shown, and the number of running projects on Projects
  function renderTabs() {
    for (const button of buttons) {
      button.setAttribute('aria-selected', current && button.dataset.tab === current.tab ? 'true' : 'false');
    }
    const live = current ? current.live : null;
    const button = buttons.find((b) => b.dataset.tab === 'projects');
    if (button) {
      if (live && !live.error && Array.isArray(live.projects) && live.projects.length) {
        button.dataset.count = String(live.projects.length);
      } else {
        delete button.dataset.count;
      }
    }
  }

  function selectTab(name, options) {
    if (!current) {
      return;
    }
    current.tab = TABS.includes(name) ? name : DEFAULT_TAB;
    for (const tab of TABS) {
      tabs[tab].element.hidden = tab !== current.tab;
    }
    renderTabs();
    tabs[current.tab].show(options || {});
    tellState();
  }

  // the data changed: the card, and the tab shown when it draws that data
  function changed(what) {
    renderCard();
    renderTabs();
    const tab = current ? tabs[current.tab] : null;
    if (tab && tab.changed) {
      tab.changed(what);
    }
  }

  // GET of a part of the user shown, stored under `key`; an answer for a user who is not shown
  // any more is dropped; a refusal is kept as {error, status} (409: the site has no such table)
  async function load(key, path, {quiet = false} = {}) {
    const mine = current;
    let answer;
    try {
      answer = await api.get(`/api/user/${encodeURIComponent(mine.login)}${path}`);
    } catch (e) {
      if (quiet && mine[key] && !mine[key].error) {
        return;      // a failed poll: what was shown stays
      }
      answer = {error: e.message, status: e.status};
    }
    if (current !== mine) {
      return;
    }
    mine[key] = answer;
    changed(key);
    if (key === 'live' && !answer.error && Array.isArray(answer.projects)) {
      projectDialog.update(answer.projects);
    }
  }

  function poll() {
    if (current && !document.hidden) {
      load('live', '/live', {quiet: true});
    }
  }

  function open(login, tab, {lab = ''} = {}) {
    if (!current || current.login !== login) {
      serial += 1;
      current = {login, serial, tab: DEFAULT_TAB, card: null, live: null, labs: null, saves: null};
      for (const name of TABS) {
        tabs[name].reset();
      }
      renderCard();
      load('card', '');
      load('live', '/live');
      load('labs', '/labs');
      load('saves', '/saves');
      if (timer === null) {
        timer = window.setInterval(poll, LIVE_INTERVAL);
      }
    }
    selectTab(tab, {lab});
  }

  function close() {
    current = null;
    if (timer !== null) {
      window.clearInterval(timer);
      timer = null;
    }
    clear(card);
  }

  function setNeighbours(found) {
    around = found;
    previous.disabled = !around.previous;
    next.disabled = !around.next;
    if (around.index >= 0) {
      position.textContent = format(_('{n} of {total}'), {n: around.index + 1, total: around.total});
    } else {
      position.textContent = around.total ? _('not in the list shown') : '';
    }
  }

  for (const button of buttons) {
    button.addEventListener('click', () => selectTab(button.dataset.tab));
  }
  back.addEventListener('click', (event) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    event.preventDefault();
    onBack();
  });
  previous.addEventListener('click', () => around.previous && onNavigate(around.previous));
  next.addEventListener('click', () => around.next && onNavigate(around.next));

  return {open, close, setNeighbours};
}
