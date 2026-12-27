// The Moodle dialog of the Archives page: the PDF reports of the selected evaluations, and the
// mark of each, put in an assignment of a Moodle server as the feedback file and the grade of
// each student — what the instructor otherwise does by hand (download the reports, rename them
// for the students of the assignment, upload them and the grading worksheet).
//
// Who talks to whom: the portal is first asked what the reports of the selection must say (who
// each one is for and with which result, from its own rows), then the reports themselves as for
// the PDF reports button, with their manifest (zip_model.js reads the zip, whose members are
// stored).  The zip and its manifest are written by one host of the pool: the manifest is read
// for which file is whose, compared with what the portal said, and a zip whose manifest says
// anything else is refused whole (moodle_model.js, reconcile).  Everything else is between this
// page and the Moodle server (moodle_client.js), with the instructor's own Moodle account.  The
// password and the token never reach the portal.
//
// Three steps, nothing sent to Moodle before the last button:
//   1. Connect: the server (those of `[moodle]` of web.toml), the login and the password; one
//      request per click, never tried again (Moodle may lock an account after wrong passwords).
//   2. Assignment: a course, one of its assignments.  Moodle's web services cannot create an
//      activity: a link opens Moodle's own form in another tab, beside the settings to choose
//      there, and Refresh lists the new assignment.  An assignment that cannot take the reports
//      says why (no feedback files, blind marking, group submission, marking workflow).
//   3. Students: one row per report with the participant of the assignment it goes to and how it
//      was found (moodle_model.js: by itself only on the exact e-mail address or user name), the
//      grade to send (the mark brought to the maximum of the assignment; it can be changed or
//      emptied: the file alone then), the grade Moodle holds now.  Send does one student at a
//      time: the PDF uploaded, the grade saved with it (the comment the student already has sent
//      back as it is), then the result read back from Moodle: a row ends verified or failed with
//      Moodle's message.  Stop ends after the student in hand, Resume sends what is not verified.
//
// A second way, "With files" (`files = true` of `[moodle]`), for a Moodle that gives no access
// for a password (single sign-on): no connection at all.  The instructor gives the grading
// worksheet downloaded from the assignment (worksheet_model.js reads it; it never leaves the
// browser), the same table of students matches each report with a participant of the worksheet
// by the same rules, and the last step hands two files to upload in Moodle by hand: the
// worksheet with the grades written in, and a zip of the reports under the names Moodle reads
// the participant from.  With both ways configured, two buttons above the steps choose.

import * as api from './api.js';
import {el, clear} from './ui.js';
import {_, format} from './i18n.js';
import {saveBlob} from './download.js';
import {readStoredZip, memberBytes, findMember, writeStoredZip} from './zip_model.js';
import * as model from './moodle_model.js';
import * as worksheet from './worksheet_model.js';
import {createMoodleClient} from './moodle_client.js';

const DIRECT = 'direct';      // the page calls Moodle with the instructor's account
const FILES = 'files';        // two files the instructor uploads in Moodle
const STEPS = {[DIRECT]: ['connect', 'assignment', 'students'], [FILES]: ['worksheet', 'students', 'files']};
const MAX_WORKSHEET = 8 * 1024 * 1024;      // bytes: a worksheet is some hundreds of short rows
const PREPARE_ATTEMPTS = 3;      // the evaluations may change between the two requests of the reports
const SHOWN_DIFFERENCES = 3;
const REPORT_HOST_HEADER = 'X-SRE-Report-Host';
const SENDING = 'sending';
const VERIFIED = 'verified';
const FAILED = 'failed';

export function createMoodleDialog({servers, files = false, login = '', clientFactory = createMoodleClient}) {
  const modes = [servers.length ? DIRECT : '', files ? FILES : ''].filter(Boolean);
  let lastMode = modes[0];    // the way of the dialog opened last on this page
  let client = null;      // the connection to Moodle: kept while the page lives, across the dialogs
  let site = null;        // what Moodle says of the connected user
  let current = null;     // the open dialog

  function stepText(step) {
    if (step === 'connect') {
      return _('Connect');
    }
    if (step === 'assignment') {
      return _('Assignment');
    }
    if (step === 'worksheet') {
      return _('Worksheet');
    }
    return step === 'files' ? _('Files') : _('Students');
  }

  function firstStep(mode) {
    return mode === FILES ? 'worksheet' : (client ? 'assignment' : 'connect');
  }

  function problemText(problem) {
    if (problem === model.PROBLEM_FEEDBACK_FILES) {
      return _('the feedback type "Feedback files" is not enabled');
    }
    if (problem === model.PROBLEM_BLIND) {
      return _('anonymous submissions are on');
    }
    if (problem === model.PROBLEM_TEAM) {
      return _('students submit in groups');
    }
    return _('the marking workflow is on');
  }

  function howText(how) {
    if (how === model.HOW_EMAIL) {
      return _('same e-mail address');
    }
    if (how === model.HOW_USERNAME) {
      return _('same user name');
    }
    if (how === model.HOW_NAME) {
      return _('same name: check, then tick');
    }
    return how === model.HOW_MANUAL ? _('chosen by hand') : '';
  }

  function errorText(e) {
    if (e && e.unreachable) {
      return format(_('The Moodle server does not answer ({error}).'), {error: e.message});
    }
    return format(_('Moodle answered: {error}'), {error: (e && e.message) || ''});
  }

  // -- the dialog ----------------------------------------------------------------------------

  function open({ids, options}) {
    if (current) {
      current.dialog.close();
    }
    const c = {
      ids, options, mode: lastMode, reports: null, zip: null, step: firstStep(lastMode), busy: false,
      courses: null, courseId: null, assignments: [], assignment: null, lab: null, participants: [], grades: new Map(),
      rows: [], rowsServer: null, running: false, stopAsked: false,
      sheet: null, sheetName: '', columns: null, outputs: null,
    };
    c.reportsStatus = el('span', {class: 'moodle-reports muted'}, _('Preparing the reports…'));
    c.reportsRetry = el('button', {type: 'button', hidden: true, onclick: () => prepare(c)}, _('Retry'));
    c.modeButtons = {
      [DIRECT]: el('button', {type: 'button', role: 'tab', dataset: {mode: DIRECT}, onclick: () => setMode(c, DIRECT)},
                   _('Direct sending')),
      [FILES]: el('button', {type: 'button', role: 'tab', dataset: {mode: FILES}, onclick: () => setMode(c, FILES)},
                  _('With files')),
    };
    c.modes = el('div', {class: 'moodle-modes', role: 'tablist', hidden: modes.length < 2},
                 c.modeButtons[DIRECT], c.modeButtons[FILES]);
    c.steps = el('ol', {class: 'moodle-steps'});
    c.error = el('p', {class: 'moodle-error error', hidden: true, role: 'alert'});
    c.panes = {connect: connectPane(c), assignment: assignmentPane(c), students: studentsPane(c),
               worksheet: worksheetPane(c), files: filesPane(c)};
    c.back = el('button', {type: 'button', onclick: () => back(c)}, _('Back'));
    c.action = el('button', {type: 'button', class: 'primary', onclick: () => act(c)});
    const close = el('button', {type: 'button'}, _('Close'));
    c.dialog = el('dialog', {class: 'modal moodle'},
      el('h2', {}, _('Send to Moodle')),
      c.modes,
      el('p', {class: 'moodle-reports-line'}, c.reportsStatus, ' ', c.reportsRetry),
      c.steps, c.error, c.panes.connect, c.panes.assignment, c.panes.worksheet, c.panes.students, c.panes.files,
      el('div', {class: 'buttons'}, c.back, el('span', {class: 'spacer'}), c.action, close));
    close.addEventListener('click', () => c.dialog.close());
    c.dialog.addEventListener('cancel', (event) => {
      if (c.running) {
        event.preventDefault();     // Escape during a sending: Stop, then Close
      }
    });
    c.dialog.addEventListener('close', () => {
      c.stopAsked = true;       // a sending in hand ends after its student
      c.dialog.remove();
      if (current === c) {
        current = null;
      }
    });
    current = c;
    document.body.append(c.dialog);
    c.dialog.showModal();
    show(c);
    prepare(c);
    if (client && c.mode === DIRECT) {
      loadCourses(c);
    }
  }

  // the other way: what the table of the students holds belongs to the way left, none of it stays
  function setMode(c, mode) {
    if (mode === c.mode || c.busy || c.running) {
      return;
    }
    c.mode = mode;
    lastMode = mode;
    c.rows = [];
    c.rowsServer = null;
    c.assignment = null;
    c.participants = [];
    c.grades = new Map();
    c.outputs = null;
    renderRows(c);
    fillAssignments(c, c.assignments);
    c.step = firstStep(mode);
    showError(c, '');
    show(c);
    if (mode === DIRECT && client && !c.courses) {
      loadCourses(c);
    }
  }

  function showError(c, text) {
    c.error.textContent = text || '';
    c.error.hidden = !text;
  }

  // the step shown, and what its buttons say and allow
  function show(c) {
    const steps = STEPS[c.mode];
    clear(c.steps);
    for (const step of steps) {
      const item = el('li', {dataset: {step}}, stepText(step));
      if (step === c.step) {
        item.setAttribute('aria-current', 'step');
      }
      c.steps.append(item);
    }
    for (const [mode, button] of Object.entries(c.modeButtons)) {
      button.setAttribute('aria-selected', mode === c.mode ? 'true' : 'false');
      button.disabled = c.busy || c.running;
    }
    for (const [step, pane] of Object.entries(c.panes)) {
      pane.hidden = step !== c.step;
    }
    c.back.hidden = c.step === steps[0];
    c.back.disabled = c.busy || c.running;
    c.action.hidden = c.step === 'files';      // the two downloads are all there is to do there
    c.connected.hidden = !client;
    c.connectForm.hidden = Boolean(client);
    if (client && site) {
      c.connectedText.textContent = format(_('Connected to {server} as {name}.'),
                                           {server: client.server.name, name: site.fullname || site.username || ''});
    }
    if (c.step === 'connect') {
      c.action.textContent = client ? _('Next') : _('Connect');
      c.action.disabled = c.busy;
    } else if (c.step === 'assignment') {
      c.action.textContent = _('Next');
      c.action.disabled = c.busy || !c.assignment || c.assignment.problems.length > 0 || !c.reports;
    } else if (c.step === 'worksheet') {
      c.action.textContent = _('Next');
      c.action.disabled = c.busy || !c.sheet || !c.reports;
    } else if (c.mode === FILES) {
      c.action.textContent = _('Next');
      c.action.disabled = c.busy || c.step !== 'students' || !toSend(c).length;
      c.labSelect.disabled = false;
    } else {
      const pending = toSend(c).length;
      const begun = c.rows.some((row) => row.status === VERIFIED || row.status === FAILED);
      c.action.textContent = c.running ? _('Stop') : (begun ? _('Resume') : _('Send'));
      c.action.disabled = c.busy || (c.running ? c.stopAsked : !pending);
      // another lab is another sending, into another assignment: not once this one began
      c.labSelect.disabled = c.running || begun;
    }
  }

  function back(c) {
    const steps = STEPS[c.mode];
    showError(c, '');
    c.step = steps[Math.max(0, steps.indexOf(c.step) - 1)];
    show(c);
  }

  function act(c) {
    showError(c, '');
    if (c.step === 'connect') {
      if (client) {
        c.step = 'assignment';
        show(c);
        if (!c.courses) {
          loadCourses(c);
        }
      } else {
        connect(c);
      }
    } else if (c.step === 'assignment') {
      loadStudents(c);
    } else if (c.step === 'worksheet') {
      sheetStudents(c);
    } else if (c.mode === FILES) {
      makeFiles(c);
    } else if (c.running) {
      c.stopAsked = true;
      show(c);
    } else {
      send(c);
    }
  }

  // a call to Moodle that failed: a token no longer accepted goes back to the first step (what
  // the dialog holds is kept), anything else is said where the instructor is
  function failed(c, e) {
    if (e && e.token) {
      client = null;
      site = null;
      c.courses = null;
      c.step = 'connect';
      showError(c, format(_('The connection to Moodle is over, connect again ({error}).'), {error: e.message}));
    } else {
      showError(c, errorText(e));
    }
    show(c);
  }

  async function busy(c, work) {
    c.busy = true;
    show(c);
    try {
      return await work();
    } finally {
      c.busy = false;
      if (current === c) {
        show(c);
      }
    }
  }

  // -- the reports ----------------------------------------------------------------------------

  // what the portal expects of the reports of the selection, then the PDF reports themselves
  // with their manifest, built by a host for the same records (the digest of the first answer
  // goes with the second request: a 409 says that the evaluations changed between the two, and
  // both are asked again); one report per student and lab whatever the page's option says (an
  // assignment holds one grade per student).  {reports, differences, zip, host}
  async function fetchReports(c) {
    const options = {...c.options, separate_instances: false};
    for (let attempt = 1; ; attempt += 1) {
      const expected = model.parseExpected(await api.post('/api/archives/report/expected', {ids: c.ids, options}));
      let response;
      try {
        response = await api.fetchRaw('POST', '/api/archives/report', {json: {
          kind: 'outline', ids: c.ids, options: {...options, manifest: true}, expected: expected.digest}});
      } catch (e) {
        if (e.status === 409 && attempt < PREPARE_ATTEMPTS) {
          continue;
        }
        throw e;
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      const members = readStoredZip(bytes);
      const manifest = new TextDecoder().decode(memberBytes(bytes, findMember(members, model.MANIFEST_NAME)));
      const told = model.parseManifest(manifest, members.map((m) => m.name));
      return {...model.reconcile(expected.reports, told), zip: {bytes, members},
              host: response.headers.get(REPORT_HOST_HEADER) || ''};
    }
  }

  function differenceText(difference) {
    if (difference.what === model.DIFFERENCE_MISSING) {
      return format(_('{login}: no report'), difference);
    }
    if (difference.what === model.DIFFERENCE_UNEXPECTED) {
      return format(_('{login}: a report that was not asked for'), difference);
    }
    return format(_('{login}: {found} instead of {expected}'), difference);
  }

  // the reports of the selection for this dialog: none is kept when the zip a host built does
  // not say what the portal expects (the line says which, and the portal is told)
  async function prepare(c) {
    c.reportsRetry.hidden = true;
    c.reportsStatus.classList.remove('error');
    c.reportsStatus.textContent = _('Preparing the reports…');
    c.reports = null;
    c.zip = null;
    let got;
    try {
      got = await fetchReports(c);
    } catch (e) {
      if (current !== c) {
        return;
      }
      c.reportsStatus.classList.add('error');
      c.reportsStatus.textContent = format(_('The reports could not be prepared: {error}'), {error: e.message});
      c.reportsRetry.hidden = false;
      return;
    }
    if (got.differences.length) {
      if (got.host) {
        api.post('/api/archives/report/disagreement', {host: got.host, count: got.differences.length}).catch(() => {});
      }
      if (current !== c) {
        return;
      }
      c.reportsStatus.classList.add('error');
      c.reportsStatus.textContent = format(
        _('The reports built by the host {host} do not say what the Archives table says, for {n} report(s) ({first}). Nothing can be sent. Try again; if it happens again, tell the administrator of the site.'),
        {host: got.host || '?', n: got.differences.length,
         first: got.differences.slice(0, SHOWN_DIFFERENCES).map(differenceText).join('; ')});
      c.reportsRetry.hidden = false;
      show(c);
      return;
    }
    if (current !== c) {
      return;
    }
    c.reports = got.reports;
    c.zip = got.zip;
    const labs = model.labsOf(c.reports);
    c.lab = labs.length ? labs[0].lab : null;
    c.reportsStatus.textContent = labs.length === 1
      ? format(_('{n} report(s) ready ({lab}).'), {n: c.reports.length, lab: labs[0].lab})
      : format(_('{n} report(s) ready, of {labs} labs.'), {n: c.reports.length, labs: labs.length});
    clear(c.labSelect);
    for (const lab of labs) {
      c.labSelect.append(el('option', {value: lab.lab}, `${lab.lab} (${lab.count})`));
    }
    c.labLine.hidden = labs.length < 2;
    show(c);
  }

  // -- step 1: connect --------------------------------------------------------------------------

  function connectPane(c) {
    c.server = el('select', {name: 'server'});
    servers.forEach((server, index) => c.server.append(el('option', {value: String(index)}, server.name)));
    c.username = el('input', {type: 'text', name: 'username', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false',
                              value: login});
    c.password = el('input', {type: 'password', name: 'password', autocomplete: 'off'});
    c.connectForm = el('form', {class: 'moodle-form'},
      el('label', {}, el('span', {}, _('Moodle server')), c.server),
      el('label', {}, el('span', {}, _('Login')), c.username),
      el('label', {}, el('span', {}, _('Password')), c.password),
      el('p', {class: 'muted'}, _('Your browser sends your password to the Moodle server only: this site never receives it, nor the access Moodle gives in return.')),
      el('p', {class: 'muted'}, _('One attempt per click: after a few wrong passwords Moodle may lock the account for a while.')));
    c.connectForm.addEventListener('submit', (event) => {
      event.preventDefault();
      if (!c.busy && !client) {
        act(c);
      }
    });
    // (a form is submitted by Enter only with a submit button in it)
    c.connectForm.append(el('button', {type: 'submit', hidden: true}));
    c.connectedText = el('span', {});
    c.connected = el('p', {class: 'moodle-connected', hidden: true}, c.connectedText, ' ',
                     el('button', {type: 'button', onclick: () => disconnect(c)}, _('Disconnect')));
    return el('div', {class: 'moodle-step', dataset: {step: 'connect'}}, c.connectForm, c.connected);
  }

  function disconnect(c) {
    if (client) {
      client.disconnect();
    }
    client = null;
    site = null;
    forget(c);
    c.step = 'connect';
    showError(c, '');
    show(c);
  }

  // what the dialog holds of a Moodle server: nothing of it is of use on another one
  function forget(c) {
    c.courses = null;
    c.courseId = null;
    c.assignment = null;
    c.rows = [];
    c.rowsServer = null;
    clear(c.course);
    fillAssignments(c, []);
  }

  async function connect(c) {
    const server = servers[Number(c.server.value)];
    const username = c.username.value.trim();
    const password = c.password.value;
    if (!server || !username || !password) {
      showError(c, _('Give your Moodle login and password.'));
      return;
    }
    const candidate = clientFactory(server);
    await busy(c, async () => {
      try {
        await candidate.login(username, password);
      } catch (e) {
        showError(c, errorText(e));
        return;
      } finally {
        c.password.value = '';
      }
      let info;
      try {
        info = await candidate.call(model.FUNCTION_SITE_INFO, {});
      } catch (e) {
        candidate.disconnect();
        showError(c, errorText(e));
        return;
      }
      const missing = model.missingFunctions(info);
      if (missing.length) {
        candidate.disconnect();
        showError(c, format(_('This Moodle server does not offer what the sending needs ({functions}).'),
                            {functions: missing.join(', ')}));
        return;
      }
      client = candidate;
      site = info || {};
      // connected again after Moodle ended the connection during a sending: the table is as it
      // was, Resume sends what is not verified; on another server everything starts again
      const resumed = c.rows.length > 0 && c.assignment && c.rowsServer === server.url;
      if (!resumed) {
        forget(c);
      }
      c.step = resumed ? 'students' : 'assignment';
    });
    if (client && current === c) {
      loadCourses(c);
    }
  }

  // -- step 2: the assignment -------------------------------------------------------------------

  function assignmentPane(c) {
    c.course = el('select', {name: 'course', onchange: () => chooseCourse(c)});
    c.assign = el('select', {name: 'assignment', onchange: () => chooseAssignment(c)});
    c.refresh = el('button', {type: 'button', onclick: () => loadAssignments(c)}, _('Refresh'));
    c.problem = el('p', {class: 'moodle-problem error', hidden: true});
    c.createLink = el('a', {target: '_blank', rel: 'noopener noreferrer'}, _('Create it in Moodle…'));
    c.create = el('div', {class: 'moodle-create', hidden: true},
      el('p', {}, _('No assignment for these reports yet?'), ' ', c.createLink, ' ',
         _('Moodle opens in another tab; come back here and use Refresh once it is saved.')),
      el('p', {class: 'muted'}, _('In the form of Moodle:')),
      el('ul', {class: 'muted'},
         el('li', {}, _('Submission types: untick everything (the students hand nothing in).')),
         el('li', {}, _('Feedback types: tick "Feedback files".')),
         el('li', {}, _('Grade: the type "Point" and the maximum you want; the marks are brought to it.')),
         el('li', {}, _('To hold the results back, hide the activity: Moodle tells a student nothing of an activity they cannot see.'))));
    return el('div', {class: 'moodle-step', dataset: {step: 'assignment'}, hidden: true},
      el('div', {class: 'moodle-form'},
         el('label', {}, el('span', {}, _('Course')), c.course),
         el('label', {}, el('span', {}, _('Assignment')), c.assign, ' ', c.refresh)),
      c.problem, c.create);
  }

  async function loadCourses(c) {
    await busy(c, async () => {
      try {
        c.courses = model.coursesOf(await client.call(model.FUNCTION_COURSES, {userid: site.userid, returnusercount: 0}));
      } catch (e) {
        failed(c, e);
        return;
      }
      clear(c.course);
      c.course.append(el('option', {value: ''}, c.courses.length ? _('Choose a course…') : _('(no course)')));
      for (const course of c.courses) {
        c.course.append(el('option', {value: String(course.id)}, course.name));
      }
      if (c.courseId !== null && c.courses.some((course) => course.id === c.courseId)) {
        c.course.value = String(c.courseId);
      } else {
        c.courseId = null;
        fillAssignments(c, []);
      }
    });
  }

  function chooseCourse(c) {
    c.courseId = c.course.value ? Number(c.course.value) : null;
    c.assignment = null;
    fillAssignments(c, []);
    if (c.courseId !== null) {
      loadAssignments(c);
    }
    show(c);
  }

  function fillAssignments(c, assignments) {
    const kept = c.assignment ? c.assignment.id : null;
    c.assignments = assignments;
    clear(c.assign);
    c.assign.append(el('option', {value: ''}, assignments.length ? _('Choose an assignment…') : _('(no assignment)')));
    for (const a of assignments) {
      c.assign.append(el('option', {value: String(a.id)},
                         a.problems.length ? `${a.name} — ${problemText(a.problems[0])}` : a.name));
    }
    c.assignment = assignments.find((a) => a.id === kept) || null;
    c.assign.value = c.assignment ? String(c.assignment.id) : '';
    c.assign.disabled = c.courseId === null;
    c.refresh.disabled = c.courseId === null;
    c.create.hidden = c.courseId === null || !client;
    if (c.courseId !== null && client) {
      c.createLink.href = model.createAssignmentUrl(client.server, c.courseId);
    }
    showProblem(c);
  }

  function showProblem(c) {
    const problems = c.assignment ? c.assignment.problems : [];
    c.problem.hidden = !problems.length;
    c.problem.textContent = problems.length
      ? format(_('This assignment cannot take the reports: {reasons}.'), {reasons: problems.map(problemText).join('; ')}) : '';
  }

  async function loadAssignments(c) {
    if (c.courseId === null) {
      return;
    }
    const courseId = c.courseId;
    await busy(c, async () => {
      let assignments;
      try {
        assignments = model.assignmentsOf(await client.call(
          model.FUNCTION_ASSIGNMENTS, {courseids: [courseId], includenotenrolledcourses: 1}));
      } catch (e) {
        failed(c, e);
        return;
      }
      if (c.courseId === courseId) {
        fillAssignments(c, assignments);
      }
    });
  }

  function chooseAssignment(c) {
    c.assignment = c.assignments.find((a) => String(a.id) === c.assign.value) || null;
    showProblem(c);
    show(c);
  }

  // -- step 3: the students ----------------------------------------------------------------------

  function studentsPane(c) {
    c.labSelect = el('select', {name: 'lab', onchange: () => {
      c.lab = c.labSelect.value;
      buildRows(c);
    }});
    c.labLine = el('label', {class: 'moodle-lab', hidden: true}, el('span', {}, _('Lab')), c.labSelect,
                   el('span', {class: 'muted'}, ' ' + _('An assignment holds one grade per student: one lab per sending.')));
    c.target = el('p', {class: 'muted'});
    c.thead = el('thead', {});
    c.tbody = el('tbody', {});
    c.table = el('table', {class: 'grid moodle-students'}, c.thead, c.tbody);
    c.counts = el('p', {class: 'muted moodle-counts'});
    c.progressLabel = el('div', {class: 'label'});
    c.progressBar = el('progress', {max: '1', value: '0'});
    c.progress = el('div', {class: 'progress-box', hidden: true}, c.progressLabel, c.progressBar);
    c.gradingLink = el('a', {target: '_blank', rel: 'noopener noreferrer'}, _('Open the assignment in Moodle'));
    c.directNote = el('p', {class: 'muted'}, _('Moodle tells each student of their grade as it always does, unless the activity is hidden from them. The feedback files a student already has in this assignment are replaced.'), ' ', c.gradingLink);
    c.filesNote = el('p', {class: 'muted', hidden: true}, _('Nothing is sent from here: the next step gives the two files to upload in Moodle. There, a feedback file of the same name is replaced and the other files of a student stay.'));
    return el('div', {class: 'moodle-step', dataset: {step: 'students'}, hidden: true},
      c.labLine, c.target, el('div', {class: 'moodle-table'}, c.table), c.counts, c.progress, c.directNote, c.filesNote);
  }

  // the head of the table: the result of each sending is a column of the direct way alone
  function renderHead(c) {
    const direct = c.mode === DIRECT;
    clear(c.thead);
    c.thead.append(el('tr', {},
      el('th', {class: 'select', title: _('Send this report')}, ''),
      el('th', {}, _('Student')),
      el('th', {}, _('Participant in Moodle')),
      el('th', {}, _('Grade to send')),
      el('th', {title: direct ? _('The grade Moodle holds now') : _('The grade of the worksheet')}, _('In Moodle')),
      direct ? el('th', {}, _('Result')) : ''));
    c.directNote.hidden = !direct;
    c.filesNote.hidden = direct;
  }

  // what the reports go into: the assignment (its name and its maximum)
  function describeTarget(c) {
    const assignment = c.assignment;
    const target = assignment.max === null
      ? format(_('{assignment}: no grade in points there, the files alone are sent.'), {assignment: assignment.name})
      : format(_('{assignment}: graded out of {max}.'), {assignment: assignment.name, max: model.formatGrade(assignment.max)});
    c.target.textContent = c.options.separate_instances
      ? target + ' ' + _('One report per student is sent, whatever the option of the page.') : target;
  }

  async function loadStudents(c) {
    const assignment = c.assignment;
    await busy(c, async () => {
      try {
        c.participants = model.participantsOf(await client.call(model.FUNCTION_PARTICIPANTS, {
          assignid: assignment.id, groupid: 0, filter: '', skip: 0, limit: 0, onlyids: 0, includeenrolments: 0}));
        c.grades = model.existingGrades(await client.call(model.FUNCTION_GRADES, {assignmentids: [assignment.id]}),
                                        assignment.id);
      } catch (e) {
        failed(c, e);
        return;
      }
      c.step = 'students';
      c.rowsServer = client.server.url;
      c.gradingLink.href = model.gradingUrl(client.server, assignment.cmid);
      describeTarget(c);
      buildRows(c);
    });
  }

  // the rows of the lab chosen: who each report goes to and with which grade
  function buildRows(c) {
    const reports = c.reports.filter((report) => report.lab_name === c.lab);
    c.rows = model.matchReports(reports, c.participants).map((match) => {
      const proposed = model.proposedGrade(match.report, c.assignment.max);
      return {report: match.report, participantId: match.participant !== null ? match.participant : match.proposed,
              how: match.how, automatic: match.participant !== null, send: match.participant !== null,
              gradeText: model.formatGrade(proposed.value), reason: proposed.reason, status: '', message: ''};
    });
    c.progress.hidden = true;
    renderHead(c);
    renderRows(c);
    show(c);
  }

  function participantOf(c, id) {
    return c.participants.find((p) => p.id === id) || null;
  }

  function participantLabel(participant) {
    return participant.email ? `${participant.fullname} <${participant.email}>` : participant.fullname;
  }

  function participantCell(c, row, index) {
    const locked = c.running || row.status === VERIFIED;
    if (row.automatic || locked) {
      const participant = participantOf(c, row.participantId);
      return el('td', {}, participant ? participant.fullname : '', ' ',
                el('span', {class: 'muted'}, row.how ? `(${howText(row.how)})` : ''));
    }
    const chosen = c.rows.map((r) => r.participantId);
    const select = el('select', {'aria-label': _('Participant in Moodle')}, el('option', {value: ''}, _('— nobody —')));
    for (const participant of model.freeParticipants(c.participants, chosen, index)) {
      select.append(el('option', {value: String(participant.id)}, participantLabel(participant)));
    }
    select.value = row.participantId === null ? '' : String(row.participantId);
    select.addEventListener('change', () => {
      row.participantId = select.value ? Number(select.value) : null;
      row.how = row.participantId === null ? '' : model.HOW_MANUAL;
      row.send = row.participantId !== null;      // the instructor's own choice: sent
      renderRows(c);
      show(c);
    });
    return el('td', {}, select, ' ', el('span', {class: 'muted'}, row.how ? `(${howText(row.how)})` : ''));
  }

  function gradeCell(c, row) {
    if (c.assignment.max === null) {
      return el('td', {class: 'muted'}, _('the file alone'));
    }
    const input = el('input', {type: 'text', inputmode: 'decimal', size: '6', value: row.gradeText,
                               'aria-label': _('Grade to send'), disabled: c.running || row.status === VERIFIED});
    const note = el('span', {class: 'muted'});
    const check = () => {
      const parsed = model.parseGrade(row.gradeText, c.assignment.max);
      input.classList.toggle('invalid', !parsed.valid);
      if (!parsed.valid) {
        note.textContent = format(_('a number from 0 to {max}'), {max: model.formatGrade(c.assignment.max)});
      } else if (parsed.value !== null) {
        note.textContent = '';
      } else if (row.reason === model.OUT_OF_RANGE) {
        note.textContent = _('mark out of its range: the file alone');
      } else {
        note.textContent = _('no mark: the file alone');
      }
    };
    input.addEventListener('input', () => {
      row.gradeText = input.value;
      check();
      show(c);
    });
    check();
    return el('td', {class: 'moodle-grade'}, input, ` / ${model.formatGrade(c.assignment.max)} `, note);
  }

  function resultCell(row) {
    if (row.status === SENDING) {
      return el('td', {class: 'muted'}, _('Sending…'));
    }
    if (row.status === VERIFIED) {
      return el('td', {class: 'moodle-verified'}, _('Sent and verified'));
    }
    if (row.status === FAILED) {
      return el('td', {class: 'error'}, format(_('Failed: {error}'), {error: row.message}));
    }
    return el('td', {}, '');
  }

  function renderRow(c, row, index) {
    const box = el('input', {type: 'checkbox', 'aria-label': _('Send this report'),
                             disabled: row.participantId === null || c.running || row.status === VERIFIED});
    box.checked = row.send && row.participantId !== null;
    box.addEventListener('change', () => {
      row.send = box.checked;
      renderCounts(c);
      show(c);
    });
    const held = row.participantId === null ? undefined : c.grades.get(row.participantId);
    return el('tr', {dataset: {login: row.report.login, status: row.status}},
      el('td', {class: 'select'}, box),
      el('td', {title: row.report.email}, row.report.fullname ? `${row.report.fullname} (${row.report.login})` : row.report.login),
      participantCell(c, row, index),
      gradeCell(c, row),
      el('td', {class: 'num'}, held === undefined ? '' : model.formatGrade(held)),
      c.mode === DIRECT ? resultCell(row) : '');
  }

  function renderRows(c) {
    clear(c.tbody);
    c.rows.forEach((row, index) => c.tbody.append(renderRow(c, row, index)));
    if (!c.rows.length) {
      c.tbody.append(el('tr', {}, el('td', {colspan: c.mode === DIRECT ? '6' : '5', class: 'muted'}, _('No report.'))));
    }
    renderCounts(c);
  }

  function renderCounts(c) {
    const ticked = c.rows.filter((row) => row.send && row.participantId !== null).length;
    const nobody = c.rows.filter((row) => row.participantId === null).length;
    const given = new Set(c.rows.map((row) => row.participantId).filter((id) => id !== null));
    const without = c.participants.filter((p) => !given.has(p.id)).length;
    c.counts.textContent = [
      format(_('{n} of {total} report(s) ticked'), {n: ticked, total: c.rows.length}),
      nobody ? format(_('{n} without participant'), {n: nobody}) : '',
      without ? format(_('{n} participant(s) of the assignment without report'), {n: without}) : '',
    ].filter(Boolean).join(' · ');
  }

  // the rows a click on Send would send: ticked, with a participant, not verified yet
  function toSend(c) {
    return c.rows.filter((row) => row.send && row.participantId !== null && row.status !== VERIFIED);
  }

  // one student: the PDF in a draft area, the grade saved with it (the comment already there
  // sent back as it is stored, and the grade already there kept when none is sent), then what
  // Moodle shows read back
  async function sendOne(c, row) {
    const assignment = c.assignment;
    const data = memberBytes(c.zip.bytes, findMember(c.zip.members, row.report.file));
    const ids = {assignid: assignment.id, userid: row.participantId};
    const before = model.feedbackOf(await client.call(model.FUNCTION_STATUS, ids, {raw: true}));
    const typed = model.parseGrade(row.gradeText, assignment.max);
    const grade = typed.value !== null ? typed.value : (before.grade !== null ? before.grade : model.NO_GRADE);
    const draftId = await client.upload(new Blob([data], {type: 'application/pdf'}), row.report.file);
    await client.call(model.FUNCTION_SAVE_GRADE, model.saveGradeParams({
      assignId: assignment.id, userId: row.participantId, grade, draftId,
      comment: assignment.comments ? before.comment : null}));
    const after = model.feedbackOf(await client.call(model.FUNCTION_STATUS, ids));
    if (after.grade === null) {
      c.grades.delete(row.participantId);
    } else {
      c.grades.set(row.participantId, after.grade);
    }
    const wrong = model.checkSent(after, {name: row.report.file, size: data.byteLength, grade});
    if (wrong === model.MISSING_FILE) {
      throw new Error(_('Moodle does not show the file'));
    }
    if (wrong) {
      throw new Error(after.grade === null ? _('Moodle holds no grade')
        : format(_('Moodle holds the grade {grade}'), {grade: model.formatGrade(after.grade)}));
    }
  }

  async function send(c) {
    const rows = toSend(c);
    const chosen = c.rows.filter((row) => row.send || row.status === VERIFIED).map((row) => row.participantId);
    if (model.givenTwice(chosen).size) {
      showError(c, _('Two reports go to the same participant: change one of them.'));
      return;
    }
    if (rows.some((row) => !model.parseGrade(row.gradeText, c.assignment.max).valid)) {
      showError(c, _('A grade to send is not a number the assignment accepts.'));
      return;
    }
    c.running = true;
    c.stopAsked = false;
    c.progress.hidden = false;
    c.progressBar.max = String(rows.length);
    let done = 0;
    const progress = () => {
      c.progressBar.value = String(done);
      c.progressLabel.textContent = format(_('{done} of {total} sent'), {done, total: rows.length});
    };
    progress();
    renderRows(c);
    show(c);
    let stopped = null;
    for (const row of rows) {
      if (c.stopAsked || current !== c) {
        break;
      }
      row.status = SENDING;
      row.message = '';
      renderRows(c);
      try {
        await sendOne(c, row);
        row.status = VERIFIED;
      } catch (e) {
        row.status = FAILED;
        row.message = e.message || '';
        if (e.token || e.unreachable) {      // nobody answers, or not to us: the next ones would fail the same
          stopped = e;
        }
      }
      done += 1;
      progress();
      if (stopped) {
        break;
      }
    }
    c.running = false;
    if (current !== c) {
      return;
    }
    const verified = c.rows.filter((row) => row.status === VERIFIED).length;
    const failures = c.rows.filter((row) => row.status === FAILED).length;
    c.progressLabel.textContent = failures
      ? format(_('{verified} sent and verified, {failed} failed'), {verified, failed: failures})
      : format(_('{verified} sent and verified'), {verified});
    renderRows(c);
    if (stopped) {
      failed(c, stopped);
    } else {
      show(c);
    }
  }

  // -- with files, step 1: the grading worksheet -------------------------------------------------

  function worksheetPane(c) {
    c.sheetInput = el('input', {type: 'file', name: 'worksheet', accept: '.csv,text/csv'});
    c.sheetInput.addEventListener('change', () => readSheet(c));
    c.sheetSummary = el('p', {class: 'moodle-sheet-summary'});
    c.sheetColumns = el('div', {class: 'moodle-form'});
    c.sheetBox = el('div', {class: 'moodle-sheet', hidden: true}, c.sheetSummary,
                    el('p', {class: 'muted'}, _('The columns of the worksheet the students are found and graded with:')),
                    c.sheetColumns);
    return el('div', {class: 'moodle-step', dataset: {step: 'worksheet'}, hidden: true},
      el('p', {}, _('For a Moodle you sign in to through your institution, where no password can be given here: the grades and the reports go through two files that you upload in Moodle yourself.')),
      el('ol', {class: 'muted'},
         el('li', {}, _('The assignment in Moodle needs the feedback types "Feedback files" and "Offline grading worksheet" (and no submission type when the students hand nothing in).')),
         el('li', {}, _('On the page of its submissions, choose "Download grading worksheet" and give that file here as Moodle wrote it.'))),
      el('div', {class: 'moodle-form'}, el('label', {}, el('span', {}, _('Grading worksheet')), c.sheetInput)),
      el('p', {class: 'muted'}, _('The worksheet stays in your browser: this site does not receive it.')),
      c.sheetBox);
  }

  function sheetError(e) {
    if (!(e instanceof worksheet.WorksheetError)) {
      return format(_('The worksheet cannot be read: {error}'), {error: (e && e.message) || ''});
    }
    if (e.code === worksheet.NOT_TEXT) {
      return _('This file is not a worksheet as Moodle writes it (a CSV text in UTF-8): download it again from the assignment and give it without opening it in a spreadsheet.');
    }
    if (e.code === worksheet.IRREGULAR) {
      return format(_('The row {row} of this file has not the columns of the first one: it is not a worksheet as Moodle writes it.'),
                    {row: e.detail});
    }
    return _('This file is not the grading worksheet of a Moodle assignment: no column of participant identifiers in it.');
  }

  // the file the instructor chose, read here and nowhere else
  async function readSheet(c) {
    const file = c.sheetInput.files && c.sheetInput.files[0];
    c.sheet = null;
    c.columns = null;
    c.sheetBox.hidden = true;
    showError(c, '');
    show(c);
    if (!file) {
      return;
    }
    let sheet;
    try {
      if (file.size > MAX_WORKSHEET) {
        throw new worksheet.WorksheetError(worksheet.NOT_WORKSHEET);
      }
      sheet = worksheet.readWorksheet(worksheet.decodeWorksheet(new Uint8Array(await file.arrayBuffer())));
    } catch (e) {
      if (current === c && c.sheetInput.files[0] === file) {
        showError(c, sheetError(e));
      }
      return;
    }
    if (current !== c || c.sheetInput.files[0] !== file) {
      return;
    }
    c.sheet = sheet;
    c.sheetName = file.name;
    c.columns = worksheet.guessColumns(sheet);
    clear(c.sheetColumns);
    for (const [key, label] of [['fullname', _('Column of the names')], ['email', _('Column of the e-mail addresses')],
                                ['username', _('Column of the user names')], ['grade', _('Column of the grades')]]) {
      const select = el('select', {name: `column-${key}`}, el('option', {value: String(worksheet.NO_COLUMN)}, _('— none —')));
      sheet.header.forEach((name, index) => {
        if (index !== sheet.id) {
          select.append(el('option', {value: String(index)}, name || `#${index + 1}`));
        }
      });
      select.value = String(c.columns[key]);
      select.addEventListener('change', () => {
        c.columns[key] = Number(select.value);
        summarizeSheet(c);
      });
      c.sheetColumns.append(el('label', {}, el('span', {}, label), select));
    }
    c.sheetBox.hidden = false;
    summarizeSheet(c);
    show(c);
  }

  function summarizeSheet(c) {
    const max = worksheet.maximumOf(c.sheet, c.columns.grade);
    c.sheetSummary.textContent = max === null
      ? format(_('{n} participant(s) in the worksheet; no grade in points there: the zip of the reports alone is made.'),
               {n: c.sheet.records.length})
      : format(_('{n} participant(s) in the worksheet, graded out of {max}.'),
               {n: c.sheet.records.length, max: model.formatGrade(max)});
  }

  // the table of the students from the worksheet: its participants, the grades it holds
  function sheetStudents(c) {
    c.participants = worksheet.participantsOf(c.sheet, c.columns);
    c.grades = worksheet.gradesOf(c.sheet, c.columns);
    c.assignment = {id: null, cmid: null, name: c.sheetName, max: worksheet.maximumOf(c.sheet, c.columns.grade),
                    comments: false, problems: []};
    c.step = 'students';
    describeTarget(c);
    buildRows(c);
  }

  // -- with files, step 3: the two files to upload in Moodle --------------------------------------

  function filesPane(c) {
    c.filesSummary = el('p', {class: 'moodle-files-summary'});
    c.saveSheet = el('button', {type: 'button', dataset: {file: 'worksheet'},
                                onclick: () => saveBlob(c.outputs.sheet, c.outputs.sheetName, c.dialog)},
                     _('Download the worksheet with the grades'));
    c.saveZip = el('button', {type: 'button', dataset: {file: 'zip'},
                              onclick: () => saveBlob(c.outputs.zip, c.outputs.zipName, c.dialog)},
                   _('Download the zip of the reports'));
    c.sheetUpload = el('li', {}, _('On the page of the submissions of the assignment, choose "Upload grading worksheet", give the worksheet downloaded here and tick "Allow updating records that have been modified more recently in Moodle than in the spreadsheet"; Moodle shows the grades it is about to change: confirm.'));
    return el('div', {class: 'moodle-step', dataset: {step: 'files'}, hidden: true},
      c.filesSummary,
      el('p', {class: 'moodle-downloads'}, c.saveSheet, ' ', c.saveZip),
      el('p', {}, _('Then, in Moodle:')),
      el('ol', {}, c.sheetUpload,
         el('li', {}, _('On the same page, choose "Upload feedback files in a zip" and give the zip; Moodle lists each file with its student: confirm.'))),
      el('p', {class: 'muted'}, _('The worksheet first: once feedback files are there, Moodle no longer takes the grades of a worksheet downloaded before them, unless that box is ticked. Moodle tells each student of their grade as it always does, unless the activity is hidden from them.')));
  }

  // the two files of the ticked rows: the reports under the names Moodle reads their participant
  // from, and the worksheet as it was given with the grades of these rows written in
  function makeFiles(c) {
    const rows = toSend(c);
    if (model.givenTwice(rows.map((row) => row.participantId)).size) {
      showError(c, _('Two reports go to the same participant: change one of them.'));
      return;
    }
    if (rows.some((row) => !model.parseGrade(row.gradeText, c.assignment.max).valid)) {
      showError(c, _('A grade to send is not a number the assignment accepts.'));
      return;
    }
    const grades = new Map();
    const entries = [];
    try {
      for (const row of rows) {
        const member = findMember(c.zip.members, row.report.file);
        entries.push({name: worksheet.feedbackFileName(participantOf(c, row.participantId), row.report.file),
                      data: memberBytes(c.zip.bytes, member), crc: member.crc});
        const typed = model.parseGrade(row.gradeText, c.assignment.max);
        if (typed.value !== null) {
          grades.set(row.participantId, typed.value);
        }
      }
      const filled = grades.size ? worksheet.encodeWorksheet(worksheet.fillWorksheet(c.sheet, c.columns, grades)) : null;
      c.outputs = {
        zip: new Blob([writeStoredZip(entries)], {type: 'application/zip'}),
        zipName: `feedback-${rows[0].report.lab.replace(/[^\w.-]+/g, '_') || 'reports'}.zip`,
        sheet: filled ? new Blob([filled], {type: 'text/csv'}) : null,
        sheetName: `${c.sheetName.replace(/\.[^.]*$/, '')}-grades.csv`,
      };
    } catch (e) {
      showError(c, format(_('The files could not be made: {error}'), {error: (e && e.message) || ''}));
      return;
    }
    c.filesSummary.textContent = grades.size
      ? format(_('{grades} grade(s) written in the worksheet, {files} report(s) in the zip.'),
               {grades: grades.size, files: entries.length})
      : format(_('{files} report(s) in the zip; no grade to write: the worksheet is not needed.'), {files: entries.length});
    c.saveSheet.hidden = !grades.size;
    c.sheetUpload.hidden = !grades.size;
    c.step = 'files';
    show(c);
  }

  return {open};
}
