// The Moodle dialog of the Archives page: the PDF reports of the selected evaluations, and the
// mark of each, put in an assignment of a Moodle server as the feedback file and the grade of
// each student — what the instructor otherwise does by hand (download the reports, rename them
// for the students of the assignment, upload them and the grading worksheet).
//
// Who talks to whom: the reports are asked to the portal as for the PDF reports button, with
// their manifest (who each PDF is for and with which result; zip_model.js reads the zip, whose
// members are stored); everything else is between this page and the Moodle server
// (moodle_client.js), with the instructor's own Moodle account.  The password and the token
// never reach the portal.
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

import * as api from './api.js';
import {el, clear} from './ui.js';
import {_, format} from './i18n.js';
import {readStoredZip, memberBytes, findMember} from './zip_model.js';
import * as model from './moodle_model.js';
import {createMoodleClient} from './moodle_client.js';

const STEPS = ['connect', 'assignment', 'students'];
const SENDING = 'sending';
const VERIFIED = 'verified';
const FAILED = 'failed';

export function createMoodleDialog({servers, login = '', clientFactory = createMoodleClient}) {
  let client = null;      // the connection to Moodle: kept while the page lives, across the dialogs
  let site = null;        // what Moodle says of the connected user
  let current = null;     // the open dialog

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
      ids, options, reports: null, zip: null, step: client ? 'assignment' : 'connect', busy: false,
      courses: null, courseId: null, assignments: [], assignment: null, lab: null, participants: [], grades: new Map(),
      rows: [], rowsServer: null, running: false, stopAsked: false,
    };
    c.reportsStatus = el('span', {class: 'moodle-reports muted'}, _('Preparing the reports…'));
    c.reportsRetry = el('button', {type: 'button', hidden: true, onclick: () => prepare(c)}, _('Retry'));
    c.steps = el('ol', {class: 'moodle-steps'},
                 el('li', {dataset: {step: 'connect'}}, _('Connect')),
                 el('li', {dataset: {step: 'assignment'}}, _('Assignment')),
                 el('li', {dataset: {step: 'students'}}, _('Students')));
    c.error = el('p', {class: 'moodle-error error', hidden: true, role: 'alert'});
    c.panes = {connect: connectPane(c), assignment: assignmentPane(c), students: studentsPane(c)};
    c.back = el('button', {type: 'button', onclick: () => back(c)}, _('Back'));
    c.action = el('button', {type: 'button', class: 'primary', onclick: () => act(c)});
    const close = el('button', {type: 'button'}, _('Close'));
    c.dialog = el('dialog', {class: 'modal moodle'},
      el('h2', {}, _('Send to Moodle')),
      el('p', {class: 'moodle-reports-line'}, c.reportsStatus, ' ', c.reportsRetry),
      c.steps, c.error, c.panes.connect, c.panes.assignment, c.panes.students,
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
    if (client) {
      loadCourses(c);
    }
  }

  function showError(c, text) {
    c.error.textContent = text || '';
    c.error.hidden = !text;
  }

  // the step shown, and what its buttons say and allow
  function show(c) {
    for (const item of c.steps.children) {
      if (item.dataset.step === c.step) {
        item.setAttribute('aria-current', 'step');
      } else {
        item.removeAttribute('aria-current');
      }
    }
    for (const step of STEPS) {
      c.panes[step].hidden = step !== c.step;
    }
    c.back.hidden = c.step === 'connect';
    c.back.disabled = c.busy || c.running;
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
    showError(c, '');
    c.step = STEPS[Math.max(0, STEPS.indexOf(c.step) - 1)];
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

  // the PDF reports of the selection asked to the portal with their manifest; one report per
  // student and lab whatever the page's option says (an assignment holds one grade per student)
  async function prepare(c) {
    c.reportsRetry.hidden = true;
    c.reportsStatus.classList.remove('error');
    c.reportsStatus.textContent = _('Preparing the reports…');
    try {
      const response = await api.fetchRaw('POST', '/api/archives/report', {json: {
        kind: 'outline', ids: c.ids, options: {...c.options, separate_instances: false, manifest: true}}});
      const bytes = new Uint8Array(await response.arrayBuffer());
      const members = readStoredZip(bytes);
      const manifest = new TextDecoder().decode(memberBytes(bytes, findMember(members, model.MANIFEST_NAME)));
      c.reports = model.parseManifest(manifest, members.map((m) => m.name));
      c.zip = {bytes, members};
    } catch (e) {
      if (current !== c) {
        return;
      }
      c.reportsStatus.classList.add('error');
      c.reportsStatus.textContent = format(_('The reports could not be prepared: {error}'), {error: e.message});
      c.reportsRetry.hidden = false;
      return;
    }
    if (current !== c) {
      return;
    }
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
    c.tbody = el('tbody', {});
    c.table = el('table', {class: 'grid moodle-students'},
      el('thead', {}, el('tr', {},
         el('th', {class: 'select', title: _('Send this report')}, ''),
         el('th', {}, _('Student')),
         el('th', {}, _('Participant in Moodle')),
         el('th', {}, _('Grade to send')),
         el('th', {title: _('The grade Moodle holds now')}, _('In Moodle')),
         el('th', {}, _('Result')))),
      c.tbody);
    c.counts = el('p', {class: 'muted moodle-counts'});
    c.progressLabel = el('div', {class: 'label'});
    c.progressBar = el('progress', {max: '1', value: '0'});
    c.progress = el('div', {class: 'progress-box', hidden: true}, c.progressLabel, c.progressBar);
    c.gradingLink = el('a', {target: '_blank', rel: 'noopener noreferrer'}, _('Open the assignment in Moodle'));
    return el('div', {class: 'moodle-step', dataset: {step: 'students'}, hidden: true},
      c.labLine, c.target, el('div', {class: 'moodle-table'}, c.table), c.counts, c.progress,
      el('p', {class: 'muted'}, _('Moodle tells each student of their grade as it always does, unless the activity is hidden from them. The feedback files a student already has in this assignment are replaced.'), ' ', c.gradingLink));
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
      const target = assignment.max === null
        ? format(_('{assignment}: no grade in points there, the files alone are sent.'), {assignment: assignment.name})
        : format(_('{assignment}: graded out of {max}.'), {assignment: assignment.name, max: model.formatGrade(assignment.max)});
      c.target.textContent = c.options.separate_instances
        ? target + ' ' + _('One report per student is sent, whatever the option of the page.') : target;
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
      resultCell(row));
  }

  function renderRows(c) {
    clear(c.tbody);
    c.rows.forEach((row, index) => c.tbody.append(renderRow(c, row, index)));
    if (!c.rows.length) {
      c.tbody.append(el('tr', {}, el('td', {colspan: '6', class: 'muted'}, _('No report.'))));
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

  return {open};
}
