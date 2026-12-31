// The project page: the tab bar and its panes (tabs/*.js), the data of GET {api_base} (the
// sanitised view of the project and the answers), the events WebSocket ({api_base}/events)
// refreshing them, the corner controls (instructor view, word wrap, content font size,
// Export Schema to PDF, Close project) and the touch keeping the project alive every minute.
// The page of the owner also reports the keys, the clicks and the scrolls of its user on the
// events socket (activity.js): the Last action column of the instructors' Watch page.
//
// Three more roles: an instructor may present the project (present.js: the Present button, the
// bar, the view published after each change through the ctx.onViewChange / onEvaluated /
// onScroll hooks of the tabs); the same page in the iframe of /present/{id} is a spectator's
// (data-presentation on the body): read-only, no control, the tabs, the terminals, the
// position inside the tab shown (the scroll, the pan and zoom of the schema) and the selection
// following the presenter's view, the presenter's mouse pointer drawn over the page (pointer.js;
// the socket /api/presentations/{id}/ws); and an instructor on a student's project may
// focus the student on it (focus.js: the Focus student on project button, the tab, the terminal
// and the question shared both ways with the student's own page, which follows through the same
// module).
//
// A fourth one: a student on a project its owner shares with them (sharing.js, share_dialog.js:
// a participant, `ctx.participant`).  They do what the owner does — the terminals of the
// others joined, the answers, the states, the evaluation — but neither close nor save the
// project; the Share button of the bar counts who is on the project and opens the dialog
// where the owner chooses whom to share with, answers the requests and takes somebody out.
// When the sharing ends for them (the push of the portal, the close code 4413 of their
// sockets, a 403) the page shuts down with a banner.
//
// During an exam (exam.js: the `sre-exam` event, currentExam()) a student's page of an exam
// project has no Close button, and is shut down when the exam ends (the overlay of exam.js
// covers it; the agent's {"t": "exam", "ended": true} event on the events socket ends it too);
// a bound student on any other project, or before the exam starts, is sent to the Projects page.

import './base.js';
import * as api from './api.js';
import * as i18n from './i18n.js';
import * as settings from './settings.js';
import {siteUrl} from './base_path.js';
import {_} from './i18n.js';
import {el, clear, toast} from './ui.js';
import {ProjectEvents, ReconnectingSocket} from './events.js';
import {createActivityTracker} from './activity.js';
import {createPresenter} from './present.js';
import {createFocus} from './focus.js';
import {createTalk} from './talk.js';
import {createPointerTracker, createPointerView} from './pointer.js';
import {installPageClipboard} from './page_clipboard.js';
import {currentExam, isBound, labOfRunningLabName, refreshExam, WS_EXAM_REFUSED} from './exam.js';
import {createSchemaTab} from './tabs/schema.js';
import {createInformationsTab} from './tabs/informations.js';
import {createMachinesTab} from './tabs/machines.js';
import {createNetworksTab} from './tabs/networks.js';
import {createQuestionsTab} from './tabs/questions.js';
import {createEvaluationTab} from './tabs/evaluation.js';
import {createTerminalsTab} from './tabs/terminals.js';
import {createDisplayTab} from './tabs/display.js';
import {createStatesTab} from './tabs/states.js';
import {createLogTab} from './tabs/log.js';
import {createDataTab} from './tabs/data.js';
import {createWebconfTab} from './tabs/webconf.js';
import {setTabHost as setWebconfTabHost} from './webconf.js';
import {openSaveDialog} from './save_dialog.js';
import {createSharing, WS_SHARE_ENDED} from './share_dialog.js';

const TOUCH_INTERVAL = 60000;   // ms

const body = document.body;
const apiBase = body.dataset.apiBase;
const isInstructor = body.dataset.instructor === 'true';
const login = body.dataset.login || '';
const owner = (body.dataset.rln || '').split('@@@')[2] || '';
const isOwner = owner === login;
// the owner's full name (the answers metadata, sent with the project JSON): the title of
// somebody else's project names its owner
let ownerName = '';
// a spectator of a presentation (the page in the iframe of /present/{id}): read-only, driven
// by the presenter's view
const presentationId = body.dataset.presentation || '';
const spectator = Boolean(presentationId);
// The close code of the sockets of a presentation when it is over, and of what a student of its
// audience was relayed of the project (the events, a terminal, the display) once it is no
// longer shown to them.
const WS_PRESENTATION_ENDED = 4411;
const groupSourcesEnabled = body.dataset.groupSources === 'true';   // any user group source: the groups of the audience dialog
// an instructor on somebody else's project (the helper: joins the student's terminals, sees the
// last archived evaluation, runs sre privileged): the top bars take the helper colour (sre.css);
// the student's own page and a spectator's page keep theirs.  The owner, instructor or not, is
// the student of their own project.
const helper = isInstructor && !isOwner && !spectator;
if (helper) body.classList.add('helping');
// a student on somebody else's project: only a participant of a shared project gets this page
// (the portal refuses anybody else); the top bars take the sharing colour (sre.css)
const participant = !isOwner && !isInstructor && !spectator;
if (participant) body.classList.add('participating');

const tabBar = document.getElementById('tabbar');
const panes = document.getElementById('panes');
const titleElement = document.getElementById('project-title');
const instructorToggle = document.getElementById('instructor-toggle');
const wrapToggle = document.getElementById('wrap-toggle');
const fontMinus = document.getElementById('font-minus');
const fontPlus = document.getElementById('font-plus');
const schemaPdfLink = document.getElementById('schema-pdf-link');
const closeButton = document.getElementById('close-project');
// Save Project: only on a site with the saved projects ([saves] of web.toml), never on a presentation
const saveButton = document.getElementById('save-project');
const closedBanner = document.getElementById('closed-banner');
const shareButton = document.getElementById('share-project');         // a site with the shared projects
const shareEndedBanner = document.getElementById('share-ended-banner');
const endedBanner = document.getElementById('ended-banner');          // a spectator's page
const leaveButton = document.getElementById('leave-presentation');    // a spectator's page, of an instructor
const presentButton = document.getElementById('present');             // an instructor's page
const presentationBar = document.getElementById('presentation-bar');
const focusButton = document.getElementById('focus-student');         // an instructor's page
const focusLabel = document.getElementById('focus-label');            // a student's page: "Followed by"
const talkButton = document.getElementById('talk-student');           // an instructor's page, with private conversations
let presenter = null;      // the presentation side of an instructor's page (present.js)
let focus = null;          // the focus side (focus.js): the instructor's button, or the student's page following
let talk = null;           // an instructor on a student's project: the Talk privately button (talk.js)
let pointerTracker = null; // an instructor's page: the mouse and the selection published while presenting or focusing (pointer.js)
let pointerView = null;    // a spectator's page: the presenter's pointer and selection drawn (pointer.js; focus.js keeps its own)
let sharing = null;        // the Share button and its dialog (share_dialog.js)

const state = {
  project: null,
  answers: {},
  terminals: [],            // the live terminal sessions of the project (shared with the viewers)
  instructorView: false,
  closed: false,
  exportQuery: {},          // the options of the Schema tab, as the presenter's view carries them
  view: null,               // a spectator: the last view of the presenter applied
};

// What the tabs get: the project URLs (with the instructor view when it is on), the answers,
// the terminals, the tab selection, who the user is for this project.
const ctx = {
  isInstructor,
  isOwner,
  owner,
  login,
  spectator,
  helper,
  participant,
  // the page of a presentation says so on every call: a participant of the project who is also
  // in the audience is a spectator there (the portal tells the two pages apart by it)
  url(suffix, params) {
    return api.withQuery(apiBase + suffix, {...(params || {}), view: state.instructorView ? 'instructor' : undefined,
                                            presentation: presentationId || undefined});
  },
  // a spectator of a presentation reads the answers; an instructor on a student's project
  // writes them like the student (the agent keeps the student's metadata)
  answersReadonly() {
    return spectator;
  },
  getAnswers() {
    return state.answers;
  },
  async putAnswers(patch) {
    const result = await api.put(ctx.url('/answers'), {answers: patch});
    if (result && result.answers) {
      state.answers = result.answers;
    }
    if (presenter) {
      presenter.bump('answers');     // the spectators fetch the answers again
    }
    return result;
  },
  applyAnswers(answers) {
    state.answers = answers || {};
    if (tabs.questions) {
      tabs.questions.setAnswers(state.answers);
    }
  },
  // the project as an answer of the agent just described it (a hint taken: its text is in the
  // description): applied at once, as the `info` event that follows it is
  projectChanged(project) {
    applyProject(project);
  },
  // a new terminal every time, in a floating window over the page whatever the tab shown, like
  // the external xterm the Connect buttons of the Qt GUI open
  openTerminal(device) {
    tabs.terminals.openWindow(device);
  },
  selectTab,
  // the Networks tab comes on the screen or leaves it: the agent follows the links meanwhile
  watchLinks(on) {
    linksShown = on;
    tellLinks();
  },
  onSchemaOptions(query) {
    state.exportQuery = query;
    updateSchemaPdfLink();
    if (presenter) {
      presenter.schedule();
    }
  },
  // the Webconf tab listed while a web conference is shown on this page (webconf.js through
  // tabs/webconf.js); gone with the conference, the page goes back to the first tab
  setWebconfTab(live) {
    if (spectator || live === webconfTab) {
      return;
    }
    webconfTab = live;
    if (!state.project) {
      return;
    }
    renderTabBar(tabIds());
    if (!live && currentTab === 'webconf') {
      selectTab(state.project.tabs[0]);
    }
  },
};
if (!spectator) {
  // the hooks of the tabs publishing the presenter's view and the view shared by a focus
  // (absent on a spectator's page, which applies the view without publishing anything)
  ctx.onViewChange = () => {
    if (presenter) {
      presenter.schedule();
    }
    if (focus) {
      focus.schedule();
    }
  };
  // the table of the Evaluation tab changed: the spectators get it as it is
  ctx.onEvaluated = () => {
    if (presenter) {
      presenter.publishEvaluation();
    }
  };
  // the position inside the tab shown changed (a scroll, the pan and zoom of the schema): the
  // presenter's view only, never the view of a focus (focus.js: the student keeps every control
  // there, and two pages scrolling each other would fight)
  ctx.onScroll = () => {
    if (presenter) {
      presenter.schedule();
    }
  };
  // scroll events do not bubble: one capturing listener for every scroller of every pane
  panes.addEventListener('scroll', () => ctx.onScroll(), {capture: true, passive: true});
  // the selection of a terminal changed (tabs/terminals.js): the presenter's view carries it
  ctx.onSelectionChange = (remoteId, term) => {
    if (pointerTracker) {
      pointerTracker.terminalSelection(remoteId, term);
    }
  };
}

// -- tabs ----------------------------------------------------------------------------------------

const tabs = {};        // id -> the tab object (created on first use, kept across updates)
let currentTab = null;
// the Webconf tab (tabs/webconf.js): listed while a web conference is shown on this page
// (webconf.js tells through ctx.setWebconfTab), never for a spectator
let webconfTab = false;

function tabLabels() {
  return {
    schema: _('Schema'), full_schema: _('Full Schema'), informations: _('Informations'),
    machines: _('Machines'), networks: _('Networks'), questions: _('Questions'),
    evaluation: _('Evaluation'), terminals: _('Terminals'), display: _('Display'),
    apply_config: _('Apply Configuration'), log: _('Log'), data: _('Data'), webconf: _('Webconf'),
  };
}

// The tabs of the page: the project's (the agent lists them) and the Webconf tab while it is shown.
function tabIds() {
  const ids = state.project ? state.project.tabs : [];
  return webconfTab ? [...ids, 'webconf'] : ids;
}

function isListed(id) {
  return id === 'webconf' ? webconfTab : Boolean(state.project && state.project.tabs.includes(id));
}

function createTab(id) {
  switch (id) {
    case 'schema': return createSchemaTab(ctx);
    case 'full_schema': return createSchemaTab(ctx, {hidden: true});
    case 'informations': return createInformationsTab(ctx);
    case 'machines': return createMachinesTab(ctx);
    case 'networks': return createNetworksTab(ctx);
    case 'questions': return createQuestionsTab(ctx);
    case 'evaluation': return createEvaluationTab(ctx);
    case 'terminals': return createTerminalsTab(ctx);
    case 'display': return createDisplayTab(ctx);
    case 'apply_config': return createStatesTab(ctx);
    case 'log': return createLogTab(ctx);
    case 'data': return createDataTab(ctx);
    case 'webconf': return spectator ? null : createWebconfTab(ctx);
    default: return null;
  }
}

function tab(id) {
  if (!tabs[id]) {
    const created = createTab(id);
    if (!created) {
      return null;
    }
    tabs[id] = created;
    created.element.hidden = true;
    created.element.setAttribute('role', 'tabpanel');
    panes.append(created.element);
    if (created.overlay) {
      panes.append(created.overlay);    // the floating terminal windows: over every pane, gone with them
    }
  }
  return tabs[id];
}

// options: what the tab's show() takes (the terminals tab: autoOpen false when a focus brings
// the page there, so that no terminal is opened for the user)
function selectTab(id, options = {}) {
  if (!state.project || !isListed(id) || !tab(id)) {
    return;
  }
  if (currentTab && currentTab !== id && tabs[currentTab]) {
    tabs[currentTab].element.hidden = true;
    tabs[currentTab].hide();
  }
  currentTab = id;
  for (const button of tabBar.querySelectorAll('[role="tab"]')) {
    button.setAttribute('aria-selected', button.dataset.tab === id ? 'true' : 'false');
  }
  tabs[id].element.hidden = false;
  tabs[id].show(options);
  if (ctx.onViewChange) {
    ctx.onViewChange();
  }
}

function renderTabBar(ids) {
  const labels = tabLabels();
  clear(tabBar);
  for (const id of ids) {
    const button = el('button', {type: 'button', role: 'tab', dataset: {tab: id}}, labels[id] || id);
    button.setAttribute('aria-selected', id === currentTab ? 'true' : 'false');
    if (spectator) {
      button.disabled = true;        // the presenter chooses the tab
    } else {
      button.addEventListener('click', () => selectTab(id));
    }
    tabBar.append(button);
  }
}

// -- the project -------------------------------------------------------------------------------

function applyProject(project) {
  state.project = project;
  const name = project.title || project.lab_name;
  document.title = `${name} - SRE`;
  // somebody else's project (an instructor helping): the owner next to the title, by full
  // name when the answers metadata give it, with the login
  const who = ownerName ? `${ownerName} (${owner})` : owner;
  titleElement.textContent = isOwner || !owner ? name : `${name} — ${who}`;
  renderTabBar(tabIds());
  for (const id of project.tabs) {
    const t = tab(id);
    if (t) {
      t.update(project);
    }
  }
  // the tabs that are no longer listed (the Log tab after the instructor view is turned off)
  for (const [id, t] of Object.entries(tabs)) {
    if (!isListed(id)) {
      t.element.hidden = true;
      if (currentTab === id) {
        currentTab = null;
      }
    }
  }
  if (tabs.terminals) {
    // before the first tab is shown: the page's own terminals are joined again first, so that
    // the Terminals tab, if it is the one shown, opens no terminal of its own
    tabs.terminals.setSessions(state.terminals);
  }
  if (!currentTab || !isListed(currentTab)) {
    selectTab(project.tabs[0]);
  }
  instructorToggle.hidden = spectator || !(isInstructor && project.has_instructor_texts);
  instructorToggle.setAttribute('aria-pressed', state.instructorView ? 'true' : 'false');
  if (schemaPdfLink) {
    schemaPdfLink.hidden = spectator || !project.export_schema_pdf;
    updateSchemaPdfLink();
  }
  if (saveButton) {
    // the lab allows it and the host has the saved projects (the agent says so in the project:
    // never to a participant of a shared project, the save is the owner's)
    saveButton.hidden = spectator || !project.can_save;
  }
  if (participant) {
    closeButton.hidden = true;     // ... and so is the close
  }
  if (presentButton && presenter && !presenter.isPresenting()) {
    presentButton.hidden = false;
  }
  if (focus) {
    if (focusButton && isInstructor && !isOwner) {
      focusButton.hidden = false;
    }
    focus.projectLoaded();     // a view received before the load
  }
  if (talk) {
    talk.render();             // the owner's name is known now
    talkButton.hidden = false;
  }
  if (spectator && pendingView) {
    const view = pendingView;
    pendingView = null;
    applyView(view);
  }
  if (spectator && pendingEvaluation) {
    const evaluation = pendingEvaluation;
    pendingEvaluation = null;
    applyEvaluation(evaluation);
  }
}

// The Export Schema to PDF link downloads the drawing of the Schema tab with its current options
// (never the Full Schema: the hidden machines are never exported, as in the Qt GUI).  The link
// may be missing when the page and this script are not of the same version (a script cached
// before an update): the project is shown without it.
function updateSchemaPdfLink() {
  if (schemaPdfLink) {
    schemaPdfLink.href = siteUrl(ctx.url('/schema.pdf', tabs.schema && tabs.schema.pdfQuery ? tabs.schema.pdfQuery() : {}));
  }
}

// The tab shown as the other pages may know it: the Webconf tab is this page's alone.
function sharedTab() {
  return currentTab === 'webconf' ? null : currentTab;
}

// The view a focus shares both ways (focus.js): the active tab, the terminal sub-tab shown (by
// the id of its session: the two pages share the student's sessions; never a private terminal
// of the instructor, which the student must not see) and the question selected.
function focusView() {
  return {
    tab: sharedTab(),
    terminal: tabs.terminals ? tabs.terminals.focusTarget() : null,
    question: tabs.questions ? tabs.questions.getSelected() : null,
  };
}

// The other page's view of a focus applied here: nothing is closed, the rest of the page is
// left alone (the user keeps every control).
function applyFocusView(view) {
  if (!state.project || state.closed) {
    return;
  }
  const listed = (id) => (state.project.tabs.includes(id) ? tab(id) : null);
  const questions = listed('questions');
  if (questions && view.question) {
    questions.setSelected(view.question);
  }
  if (view.tab && view.tab !== currentTab) {
    selectTab(view.tab, {autoOpen: false});    // the other page went there: no terminal opened here
  }
  const terminals = listed('terminals');
  if (terminals && view.terminal) {
    terminals.focusSession(view.terminal);
  }
}

// The tabs whose texts differ while the instructor view is on (the student's page never has it).
const INSTRUCTOR_VIEW_TABS = ['informations', 'questions', 'apply_config'];
// The tabs of whose pane no other page is told anything, neither the spectators of a presentation
// nor the student of a focus: the Data tab of a debug project (tabs/data.js: the secrets of the
// lab, which only an instructor is sent).  A place or a selection there names no text, but the
// length of the text is one of its numbers.
const UNPUBLISHED_TABS = ['data'];

// What the student's page of a focus may get of this page's pointer or selection (pointer.js: a
// locator or a selection; null: nothing).  Never anything of a private terminal (the student
// must not learn of it, and a terminal selection carries the text of its rows), nor a place in
// a text this page shows with the instructor fragments (not the same text on the student's
// page); a place of the tab bar names its tab (`button`): the two pages do not list the same.
function focusOutgoing(item) {
  if (!item || typeof item !== 'object') {
    return null;
  }
  if (item.terminal) {
    const terminal = tabs.terminals ? tabs.terminals.terminalByRemote(item.terminal) : null;
    return terminal && !terminal.private ? item : null;
  }
  if (item.tabbar) {
    const button = Array.isArray(item.path) ? tabBar.childNodes[item.path[0]] : null;
    const id = button && button.dataset ? button.dataset.tab : null;
    return id ? {...item, button: id} : null;
  }
  if (UNPUBLISHED_TABS.includes(item.tab)) {
    return null;
  }
  if (state.instructorView && INSTRUCTOR_VIEW_TABS.includes(item.tab)) {
    return null;
  }
  return item;
}

// The instructor's pointer as this page resolves it: a place of the tab bar on the button of
// the same tab here (null when this page does not list it).
function focusIncoming(locator) {
  if (!locator || locator.tabbar !== true) {
    return locator;
  }
  if (!Array.isArray(locator.path) || typeof locator.button !== 'string') {
    return null;
  }
  const index = [...tabBar.childNodes].findIndex((button) => button.dataset && button.dataset.tab === locator.button);
  return index < 0 ? null : {...locator, path: [index, ...locator.path.slice(1)]};
}

// The pointer and the selection of another page drawn on this one (a spectator's page: the
// presenter's; the student's page of a focus: the instructor's), labelled with their name.
function makePointerView(label) {
  return createPointerView({
    panes, tabbar: tabBar,
    paneOf: (id) => (id === currentTab && tabs[id] ? tabs[id].element : null),
    terminalByRemote: (id) => (tabs.terminals ? tabs.terminals.terminalByRemote(id) : null),
    label,
  });
}

// What the presenter's page tells the spectators of a place (the pointer) or of a selection.
// The students watching a debug project are shown none of its hidden machines: the agent lists
// them no such device, no Full Schema nor Log tab, and no terminal on such a device.  So:
// nothing of a terminal on a hidden device (a terminal selection carries the text of its rows);
// a place of the tab bar with the id of its tab, for focusIncoming() to find the button on a
// bar that has not the same ones; a place in a table or a bar holding rows the students lack
// moved to where it is on their page (spectatorPath() of the tab), or dropped when it is in
// one of those rows.  Without anything hidden, a place is published as it is.  And nothing of
// the pane of the Data tab (UNPUBLISHED_TABS).
function presentOutgoing(item) {
  if (!item || typeof item !== 'object') {
    return null;
  }
  if (UNPUBLISHED_TABS.includes(item.tab)) {
    return null;
  }
  if (item.terminal) {
    const shown = tabs.terminals ? tabs.terminals.terminalByRemote(item.terminal) : null;
    return shown && shown.hidden ? null : item;
  }
  if (item.tabbar) {
    const button = Array.isArray(item.path) ? tabBar.childNodes[item.path[0]] : null;
    const id = button && button.dataset ? button.dataset.tab : null;
    return id ? {...item, button: id} : item;
  }
  const pane = item.tab ? tabs[item.tab] : null;
  if (!pane || !pane.spectatorPath) {
    return item;
  }
  if (item.start && item.end) {      // a selection: its two ends, or nothing
    const start = pane.spectatorPath(item.start.path);
    const end = pane.spectatorPath(item.end.path);
    return start && end ? {...item, start: {...item.start, path: start}, end: {...item.end, path: end}} : null;
  }
  const path = pane.spectatorPath(item.path);
  return path ? {...item, path} : null;
}

// The presenter's view, as present.js publishes it to the spectators: the active tab, the
// terminals, the question, the schema options, the instructor texts, the position inside the
// tab shown as the tab reports it (getScroll(): the scroll anchor of a pane, the viewBox of a
// schema; null for a tab without one), applied by the same tab on a spectator's page, and the
// presenter's selection (pointer.js: in the texts of the pane shown, or in a terminal).
function getView() {
  const current = currentTab ? tabs[currentTab] : null;
  return {
    tab: sharedTab(),
    terminals: tabs.terminals ? tabs.terminals.getView() : {open: [], active: null},
    question: tabs.questions ? tabs.questions.getSelected() : null,
    schema: state.exportQuery,
    instructorView: state.instructorView,
    scroll: current && current.getScroll ? current.getScroll() : null,
    selection: pointerTracker ? pointerTracker.getSelection() : null,
  };
}

async function load() {
  const data = await api.get(ctx.url(''));
  state.answers = data.answers || {};
  state.terminals = data.terminals || [];
  ownerName = data.fullname || '';
  applyProject(data.project);
  if (tabs.questions) {
    tabs.questions.setAnswers(state.answers);
  }
  // also after a reconnection of the events socket: an end the page missed
  applyRunningEvaluation(data.evaluation);
}

// The page is over (the project closed, or the presentation ended): every socket closed, the
// tabs hidden (the floating terminal windows with them: their layer lives in #panes); false
// when it already was.
function shutDown() {
  if (state.closed) {
    return false;
  }
  state.closed = true;
  events.close();
  if (presentationSocket) {
    presentationSocket.close();
  }
  if (touchTimer) {
    window.clearInterval(touchTimer);
  }
  if (activity) {
    activity.stop();
  }
  if (tabs.terminals) {
    tabs.terminals.closeAll();
  }
  if (tabs.display) {
    tabs.display.close();
  }
  if (pointerView) {
    pointerView.destroy();
  }
  if (sharing) {
    sharing.stop();
  }
  setWebconfTabHost(null);      // the conference goes on in a window over the page
  tabBar.hidden = true;
  panes.hidden = true;
  closeButton.disabled = true;
  if (presentButton) {
    presentButton.hidden = true;
  }
  return true;
}

function projectClosed() {
  if (state.closed) {
    return;
  }
  if (presenter) {
    presenter.end();      // the spectators are told the presentation is over (before the controls go)
  }
  if (focus) {
    focus.end();          // the student's page released (the instructor's page), or the label dropped
  }
  shutDown();
  closedBanner.hidden = false;
}

// A participant: the project is no longer shared with them (the owner stopped, they were taken
// out or left, an instructor forbade it).  The project itself goes on: the page ends here.
function sharingEnded() {
  if (!participant || !shutDown()) {
    return;
  }
  if (shareEndedBanner) {
    shareEndedBanner.hidden = false;
  }
}

// A spectator: the presentation is over (the presenter stopped it, or left); the parent page
// removes the overlay when told.
function presentationEnded() {
  if (!shutDown()) {
    return;
  }
  if (endedBanner) {
    endedBanner.hidden = false;
  }
  if (window.parent !== window) {
    window.parent.postMessage({t: 'presentation-ended', id: presentationId}, window.location.origin);
  }
}

// -- a spectator: the presenter's view ----------------------------------------------------------

let pendingView = null;          // a view received before the project was loaded
let pendingEvaluation = null;    // the presenter's evaluation table received before the project was loaded
let presentationSocket = null;

// The active tab, the terminals, the question, the schema options, the instructor texts, the
// position inside the tab shown (applied once the pane is shown: a hidden pane ignores its
// scroll), the counter telling that the answers changed (the table of the Evaluation tab
// comes by its own message: applyEvaluation), and the presenter's selection (pointer.js, once
// the pane and the terminal it may name are there; the pointer comes by its own message).
function applyView(view) {
  if (!view || typeof view !== 'object') {
    return;
  }
  if (!state.project || state.closed) {
    pendingView = view;
    return;
  }
  const previous = state.view;
  state.view = view;
  if (Boolean(view.instructorView) !== state.instructorView) {
    // the texts and the tabs change with the view: the project loaded again, then the view applied
    setInstructorView(Boolean(view.instructorView)).then(() => applyView(view));
    return;
  }
  if (previous && view.answers !== previous.answers) {
    load().catch(() => {});      // PUT answers are not broadcast by the agent
  }
  const listed = (id) => (state.project.tabs.includes(id) ? tab(id) : null);
  for (const id of ['schema', 'full_schema']) {
    const schema = listed(id);
    if (schema && view.schema) {
      schema.setOptions(view.schema);
    }
  }
  const questions = listed('questions');
  if (questions) {
    questions.setSelected(view.question || null);
  }
  if (view.tab) {
    selectTab(view.tab);
    const current = listed(view.tab);
    if (current && current.setScroll) {
      current.setScroll(view.scroll || null);
    }
  }
  const terminals = listed('terminals');
  if (terminals) {
    terminals.setView(view.terminals || {});
  }
  if (pointerView) {
    pointerView.setSelection(view.selection || null);
    pointerView.refresh();
  }
}

// The table of the presenter's Evaluation tab (header, rows, caption), shown as it is: the
// archive of the project holds numbers only, the presenter's own self-evaluation may be letters.
function applyEvaluation(evaluation) {
  if (!evaluation || typeof evaluation !== 'object') {
    return;
  }
  if (!state.project || state.closed) {
    pendingEvaluation = evaluation;
    return;
  }
  if (state.project.tabs.includes('evaluation')) {
    tab('evaluation').setTable(evaluation);
  }
}

// The evaluation somebody started from a page of the project and that runs (null: none), as the
// agent says it: the Evaluation tab shows it in place of its button, on every page of the project.
function applyRunningEvaluation(evaluation) {
  if (!state.project || state.closed || !state.project.tabs.includes('evaluation')) {
    return;
  }
  tab('evaluation').setRunning(evaluation || null);     // shown or not: the tab counts meanwhile
}

// -- the events socket -------------------------------------------------------------------------

let linksShown = false;     // the Networks tab is the one shown
let linksTold = false;      // what the agent was last told on this socket

// Says when the Networks tab comes on the screen or leaves it, the page in the background
// included.  A spectator's page says nothing: it gets what the presenter's page asked for.
function tellLinks() {
  const on = linksShown && !document.hidden && Boolean(state.project && state.project.link_states);
  if (!spectator && on !== linksTold && events.send({t: 'links', on})) {
    linksTold = on;
  }
}

function onEvent(ev) {
  if (state.closed) {
    return;
  }
  switch (ev.t) {
    case 'info':
      if (ev.project) {
        applyProject(ev.project);
      }
      break;
    case 'answers':
      ctx.applyAnswers(ev.answers || {});
      break;
    case 'log':
      if (tab('log')) {
        tabs.log.onLog(ev);
      }
      break;
    case 'terminals':
      state.terminals = ev.terminals || [];
      if (tabs.terminals) {
        tabs.terminals.setSessions(state.terminals);
      }
      break;
    case 'evaluated':
      // a new archived evaluation (periodic, the student's, an instructor's): the Evaluation tab
      // of a helper's page shows it; the owner's page, instructor or not, keeps the table of its
      // own evaluation (letters when the lab hides the marks, which no archive holds), and a
      // spectator's page shows the presenter's table (applyEvaluation)
      if (tabs.evaluation && ctx.helper) {
        tabs.evaluation.reload();
      }
      break;
    case 'evaluation_running':
      // an evaluation started from a page of the project begins or ends
      applyRunningEvaluation(ev.evaluation);
      if (tabs.evaluation) {
        tabs.evaluation.setSelfEvals(ev.exam_self_evals);
      }
      break;
    case 'self_evaluation':
      // a shared project: the self-evaluation somebody else on it just ran, and the wait that
      // follows for everybody
      if (!spectator && !helper && tab('evaluation')) {
        tabs.evaluation.pushed(ev);
      }
      break;
    case 'links':
      if (tab('networks')) {
        tabs.networks.setLinks(ev.states || null);
      }
      break;
    case 'removed':
      projectClosed();
      break;
    case 'exam':
      // the agent: the exam of this project ended (the owner is cut off), or its times changed
      if (ev.ended && !ctx.helper) {
        shutDown();
      }
      refreshExam();
      break;
    default:
      break;
  }
}

// -- the exam ----------------------------------------------------------------------------------

// The exam binding the student (never an instructor nor a spectator): this page is sent to the
// Projects page unless it shows an exam project during the exam; the exam project has no Close
// button; the end shuts the page down (exam.js shows the overlay); time added after the end
// (the exam resumed) loads the page again, since the project is still running.
let examShut = false;      // the page was shut down by the end of the exam

function applyExam(examState) {
  if (isInstructor || spectator || !examState) {
    return;
  }
  const exam = examState.exam;
  if (!isBound(exam)) {
    return;
  }
  if (participant) {
    window.location.assign(siteUrl('/projects'));     // no shared project during an exam
    return;
  }
  const lab = labOfRunningLabName(body.dataset.rln || '');
  const examLab = (exam.labs || []).some((entry) => entry.lab_name === lab);
  if (exam.address_allowed === false || !examLab || exam.phase === 'waiting' || exam.phase === 'starting'
      || exam.phase === 'local') {
    window.location.assign(siteUrl('/projects'));     // local: the exam is taken at a workstation, nothing to open here
    return;
  }
  closeButton.hidden = true;
  if (exam.phase === 'ended') {
    shutDown();
    examShut = true;
  } else if (examShut) {
    window.location.reload();
  }
}

const events = new ProjectEvents(ctx.url('/events'), {
  onEvent,
  onReconnect: () => {
    // the events missed while the socket was down: fetch everything again
    load().catch((e) => {
      if (e.status === 404) {
        projectClosed();
      } else {
        toast(e.message, {error: true});
      }
    });
  },
  onOpen: () => {
    linksTold = false;          // a new socket: the agent knows nothing of this page
    tellLinks();
    if (activity) {
      activity.resend();        // the gesture made while the socket was down
    }
  },
  // a participant: the portal closes their sockets with this code when the sharing ends for
  // them; a socket dropped for another reason asks whether they are still in (a 403 says no:
  // the reconnection would be refused for ever)
  onClose: (ev) => {
    if (tabs.networks) {
      tabs.networks.setLinks(null);     // nothing says the states are still those
    }
    if (ev.code === WS_EXAM_REFUSED && !state.closed) {
      // the portal closed the socket for the exam of this user: the page asks which exam now,
      // and applyExam() leaves for the Projects page or shuts this one down
      refreshExam();
    }
    if (ev.code === WS_PRESENTATION_ENDED && spectator) {
      // the portal no longer shows the presentation to this user: a new socket would be refused
      presentationEnded();
      return false;
    }
    if (!participant || state.closed) {
      return true;
    }
    if (ev.code === WS_SHARE_ENDED) {
      sharingEnded();
      return false;
    }
    api.get(ctx.url('')).catch((e) => {
      if (e.status === 403) {
        sharingEnded();
      }
    });
    return true;
  },
});

// the gestures of the students of the project on the page: its owner, the participants of a
// shared project (a spectator's page is in the owner's name when the owner presents: never that
// one; an instructor helping is not the student)
const student = isOwner || participant;
const activity = student && !spectator ? createActivityTracker({send: (frame) => events.send(frame)}) : null;

document.addEventListener('visibilitychange', tellLinks);

let touchTimer = null;

// -- corner controls ---------------------------------------------------------------------------

function setInstructorView(on) {
  state.instructorView = on;
  instructorToggle.setAttribute('aria-pressed', on ? 'true' : 'false');
  if (tabs.log) {
    tabs.log.reset();
  }
  const done = load().then(() => events.reopen(ctx.url('/events')))
                     .catch((e) => toast(e.message, {error: true}));
  if (ctx.onViewChange) {
    ctx.onViewChange();
  }
  return done;
}

function adjustFontSize(delta) {
  settings.set('content_font_size', settings.get('content_font_size') + delta);
}

function setupControls() {
  instructorToggle.addEventListener('click', () => setInstructorView(!state.instructorView));
  wrapToggle.setAttribute('aria-pressed', settings.get('word_wrap') ? 'true' : 'false');
  wrapToggle.addEventListener('click', () => {
    const wrap = !settings.get('word_wrap');
    settings.set('word_wrap', wrap);
    wrapToggle.setAttribute('aria-pressed', wrap ? 'true' : 'false');
  });
  fontMinus.addEventListener('click', () => adjustFontSize(-1));
  fontPlus.addEventListener('click', () => adjustFontSize(1));
  // Ctrl+plus / Ctrl+minus change the content font size, as in the Qt views (not in a terminal)
  document.addEventListener('keydown', (ev) => {
    const inTerminal = ev.target instanceof Element && ev.target.closest('.xterm');
    if (!ev.ctrlKey || ev.altKey || ev.metaKey || inTerminal) {
      return;
    }
    if (ev.key === '+' || ev.key === '=') {
      ev.preventDefault();
      adjustFontSize(1);
    } else if (ev.key === '-' || ev.key === '_') {
      ev.preventDefault();
      adjustFontSize(-1);
    }
  });
  // Ctrl+Shift+C / X / V outside the terminals, and the copy of a selection of the lab's text
  // when the user chose it in the Terminals tab (page_clipboard.js)
  installPageClipboard({spectator, copyOnSelect: () => settings.get('terminal_copy_on_select')});
  if (saveButton) {
    saveButton.addEventListener('click', () => openSaveDialog({url: ctx.url('/save')}));
  }
  closeButton.addEventListener('click', async () => {
    if (!window.confirm(_('Close this project? Its machines will be stopped.'))) {
      return;
    }
    closeButton.disabled = true;
    closeButton.textContent = _('closing in progress...');
    try {
      await api.del(ctx.url(''));
      projectClosed();
      window.location.href = siteUrl('/projects');
    } catch (e) {
      toast(e.message, {error: true});
      closeButton.disabled = false;
      closeButton.textContent = _('Close Project');
    }
  });
}

// -- start -------------------------------------------------------------------------------------

if (isInstructor && !spectator) {
  // the mouse and the selection of the instructor, located on the pane shown, the tab bar or a
  // terminal (pointer.js), published while presenting (present.js) or focusing (focus.js)
  pointerTracker = createPointerTracker({
    panes, tabbar: tabBar, sharedTab,
    paneOf: () => (currentTab && tabs[currentTab] ? tabs[currentTab].element : null),
    terminalAt: (element) => (tabs.terminals ? tabs.terminals.terminalAt(element) : null),
  });
}

if (pointerTracker && presentButton && presentationBar) {
  presenter = createPresenter(ctx, {
    host: body.dataset.host || '', rln: body.dataset.rln || '', login, groups: groupSourcesEnabled, getView,
    getEvaluation: () => (tabs.evaluation ? tabs.evaluation.getTable() : null),
    elements: {
      button: presentButton, bar: presentationBar,
      status: document.getElementById('presentation-status'),
      edit: document.getElementById('presentation-edit'),
      stop: document.getElementById('presentation-stop'),
    },
    tracker: pointerTracker, outgoing: presentOutgoing,
  });
}

if (spectator) {
  // the presenter's pointer (an arrow with their name) and selection drawn on this page
  pointerView = makePointerView(body.dataset.presenter || '');
}

if (leaveButton && window.parent !== window) {
  // an instructor of the audience is not kept under the presentation: the page it covers (base.js)
  // removes it when asked and shows the way back; wired here, before anything is loaded, so that
  // the button works whatever happens to the page
  leaveButton.hidden = false;
  leaveButton.addEventListener('click', () => {
    window.parent.postMessage({t: 'presentation-leave', id: presentationId}, window.location.origin);
  });
}

if (!spectator && focusLabel && (isOwner || (isInstructor && focusButton))) {
  // an instructor on a student's project leads a focus (their pointer and selection shown on the
  // student's page); the owner's page follows one
  focus = createFocus(ctx, {
    host: body.dataset.host || '', rln: body.dataset.rln || '', login, leader: isInstructor && !isOwner,
    getView: focusView, applyView: applyFocusView,
    isLoaded: () => Boolean(state.project) && !state.closed,
    elements: {button: focusButton, label: focusLabel},
    tracker: isInstructor && !isOwner ? pointerTracker : null,
    outgoing: focusOutgoing, incoming: focusIncoming, createPointerView: makePointerView,
  });
}

if (!spectator && shareButton) {
  // the Share button: who is on the project, and for the owner whom it is shared with
  sharing = createSharing({apiBase, button: shareButton, isOwner, participant, isInstructor,
                           onEnded: sharingEnded, onLeft: () => window.location.assign(siteUrl('/projects'))});
}

if (helper && talkButton) {
  // an instructor on a student's project may ask the student to talk alone (a private room of
  // the web conference); the button is shown once the project is loaded
  talk = createTalk({owner, getOwnerName: () => ownerName, host: body.dataset.host || '', rln: body.dataset.rln || '',
                     button: talkButton});
}

async function main() {
  await i18n.init();
  setupControls();
  document.addEventListener('sre-exam', (ev) => applyExam(ev.detail));
  applyExam(currentExam());
  if (spectator) {
    // the presenter's view, now and on every change, and the table of their Evaluation tab; the
    // socket is closed when the presentation is over (a closed presentation closes it at once:
    // the page ends cleanly even before the load)
    presentationSocket = new ReconnectingSocket(`/api/presentations/${encodeURIComponent(presentationId)}/ws`, {
      onMessage: (message) => {
        if (message.t === 'view' && message.view) {
          applyView(message.view);
        } else if (message.t === 'evaluation') {
          applyEvaluation(message.evaluation);
        } else if (message.t === 'pointer' && pointerView) {
          // a place of the tab bar on the button of the same tab here: the bars differ when
          // this page is not shown every tab of the presenter's (a debug project)
          pointerView.setPointer(focusIncoming(message.pointer));
        }
      },
      onClose: (ev) => {
        if (ev.code === WS_PRESENTATION_ENDED || ev.code === 4403 || ev.code === 4404) {
          presentationEnded();
          return false;
        }
        return true;
      },
    });
    presentationSocket.connect();
  }
  // the portal told this user their participation ended (sharing.js, on the presence socket)
  document.addEventListener('sre-share', (ev) => {
    const message = ev.detail || {};
    if (message.t === 'share' && message.ended && message.host === body.dataset.host
        && message.rln === body.dataset.rln) {
      sharingEnded();
    }
  });
  try {
    await load();
  } catch (e) {
    if (e.status === 404) {
      projectClosed();
      return;
    }
    if (participant && e.status === 403) {
      sharingEnded();
      return;
    }
    tabBar.hidden = true;
    panes.append(el('div', {class: 'banner error'}, e.message));
    return;
  }
  events.connect();
  if (!spectator) {
    tab('webconf');           // the Webconf tab registered as the host of a conference (webconf.js)
  }
  touchTimer = window.setInterval(() => {
    api.post(ctx.url('/touch')).catch(() => {});
  }, TOUCH_INTERVAL);
  if (sharing) {
    sharing.start();
  }
  if (presenter) {
    presenter.resume();       // a reloaded page goes on presenting
  }
  if (focus) {
    focus.resume();           // a reloaded page goes on focusing, or following
  }
}

main();
