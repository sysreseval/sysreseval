// What the Moodle dialog of the Archives page computes without a page nor a server: the reports
// read from the manifest of the zip, the students of an assignment each report goes to, the grade
// sent for a mark, the parameters of Moodle's web services and what their answers say.  Pure
// functions (no DOM, no request): tested under a JavaScript runtime.
//
// The one rule that matters here: a report goes by itself only to the participant whose e-mail
// address, or whose user name, is exactly the one of the student of the report.  A same full name
// is only proposed (the instructor ticks it), anything else is the instructor's own choice, and a
// participant never gets two reports.

export const MANIFEST_NAME = 'manifest.json';
export const MANIFEST_VERSION = 1;

// the service of Moodle's mobile app: the one a teacher gets a token for with a password
export const MOBILE_SERVICE = 'moodle_mobile_app';
export const FUNCTION_SITE_INFO = 'core_webservice_get_site_info';
export const FUNCTION_COURSES = 'core_enrol_get_users_courses';
export const FUNCTION_ASSIGNMENTS = 'mod_assign_get_assignments';
export const FUNCTION_PARTICIPANTS = 'mod_assign_list_participants';
export const FUNCTION_SAVE_GRADE = 'mod_assign_save_grade';
export const FUNCTION_GRADES = 'mod_assign_get_grades';
export const FUNCTION_STATUS = 'mod_assign_get_submission_status';
export const REQUIRED_FUNCTIONS = [FUNCTION_COURSES, FUNCTION_ASSIGNMENTS, FUNCTION_PARTICIPANTS, FUNCTION_SAVE_GRADE,
                                   FUNCTION_GRADES, FUNCTION_STATUS];

// how a report was given its participant
export const HOW_EMAIL = 'email';
export const HOW_USERNAME = 'username';
export const HOW_NAME = 'name';          // proposed only: the same full name
export const HOW_MANUAL = 'manual';      // chosen by the instructor

// why an assignment cannot receive the reports
export const PROBLEM_FEEDBACK_FILES = 'feedback_files';
export const PROBLEM_BLIND = 'blind';
export const PROBLEM_TEAM = 'team';
export const PROBLEM_WORKFLOW = 'workflow';

// why a report has no grade to send (the file alone is sent then)
export const NO_MARK = 'no_mark';
export const OUT_OF_RANGE = 'range';

// how a report of the zip differs from the one the portal expects (reconcile)
export const DIFFERENCE_MISSING = 'missing';          // expected, and no file of the zip is for it
export const DIFFERENCE_UNEXPECTED = 'unexpected';    // a file of the zip nobody asked for
export const DIFFERENCE_MARK = 'mark';
export const DIFFERENCE_GRADE = 'grade';
export const DIFFERENCE_EMAIL = 'email';
export const DIFFERENCE_NAME = 'fullname';

// what the read-back of a sending found wrong
export const MISSING_FILE = 'file';
export const WRONG_GRADE = 'grade';

export const NO_GRADE = -1;              // the grade Moodle keeps for "not graded"
const GRADE_DECIMALS = 2;
const GRADE_TOLERANCE = 0.005;
const FORMAT_HTML = 1;

export class ModelError extends Error {}

// -- the reports -------------------------------------------------------------------------------

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function number(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

// the reports of the manifest of a zip (its text) whose members are `names`: one entry per PDF
// with the student it is about and the result of the best evaluation
export function parseManifest(manifestText, names) {
  let manifest;
  try {
    manifest = JSON.parse(manifestText);
  } catch (e) {
    throw new ModelError('the manifest of the reports cannot be read');
  }
  if (!manifest || manifest.version !== MANIFEST_VERSION || !Array.isArray(manifest.reports)) {
    throw new ModelError('the manifest of the reports is of another version');
  }
  const members = new Set(names);
  const seen = new Set();
  return manifest.reports.map((entry) => {
    const file = text(entry && entry.file);
    const login = text(entry && entry.login);
    if (!file || !login || !members.has(file) || seen.has(file)) {
      throw new ModelError('the manifest of the reports does not match the files');
    }
    seen.add(file);
    return {file, login, fullname: text(entry.fullname), email: text(entry.email), lab: text(entry.lab),
            lab_name: text(entry.lab_name), hostname: text(entry.hostname), grade: number(entry.grade),
            max_grade: number(entry.max_grade), mark: number(entry.mark), maximum_mark: number(entry.maximum_mark),
            eval_date: text(entry.eval_date)};
  });
}

// -- what the portal expects of the reports -------------------------------------------------------
//
// The manifest of the zip is written by the host that built the reports; who each report is for
// and its result are the portal's to say, from its own rows.  The page asks the portal first
// (POST /api/archives/report/expected), then the zip for the same records, and keeps the reports
// only when the manifest says the same: the values used are the portal's, the manifest tells
// which file is whose.

function reportKey(labName, login) {
  return `${labName}\n${login}`;
}

// the answer of the portal, {reports: [{login, fullname, email, lab_name, grade, max_grade, mark,
// maximum_mark}], digest}: the same fields, cleaned as those of a manifest are, and the digest
// the request of the zip gives back
export function parseExpected(answer) {
  if (!answer || !Array.isArray(answer.reports) || typeof answer.digest !== 'string' || !answer.digest) {
    throw new ModelError('the expected reports cannot be read');
  }
  const seen = new Set();
  const reports = answer.reports.map((entry) => {
    const login = text(entry && entry.login);
    const labName = text(entry && entry.lab_name);
    const key = reportKey(labName, login);
    if (!login || seen.has(key)) {
      throw new ModelError('the expected reports cannot be read');
    }
    seen.add(key);
    return {login, fullname: text(entry.fullname), email: text(entry.email), lab_name: labName,
            grade: number(entry.grade), max_grade: number(entry.max_grade), mark: number(entry.mark),
            maximum_mark: number(entry.maximum_mark)};
  });
  return {reports, digest: answer.digest};
}

function sameNumber(a, b) {
  if (a === null || b === null) {
    return a === b;
  }
  return Math.abs(a - b) <= 1e-9 * Math.max(1, Math.abs(a), Math.abs(b));
}

function outOf(value, max) {
  const shown = (v) => (v === null ? '-' : String(v));
  return `${shown(value)} / ${shown(max)}`;
}

// how the report `found` of a manifest differs from the `wanted` one, or null: the mark first
// (it is what is sent), then the total, the e-mail and the name (they choose the student)
function differenceOf(wanted, found) {
  const said = (what, expected, got) => ({login: wanted.login, lab_name: wanted.lab_name, what, expected, found: got});
  if (!sameNumber(wanted.mark, found.mark) || !sameNumber(wanted.maximum_mark, found.maximum_mark)) {
    return said(DIFFERENCE_MARK, outOf(wanted.mark, wanted.maximum_mark), outOf(found.mark, found.maximum_mark));
  }
  if (!sameNumber(wanted.grade, found.grade) || !sameNumber(wanted.max_grade, found.max_grade)) {
    return said(DIFFERENCE_GRADE, outOf(wanted.grade, wanted.max_grade), outOf(found.grade, found.max_grade));
  }
  if (wanted.email !== found.email) {
    return said(DIFFERENCE_EMAIL, wanted.email || '-', found.email || '-');
  }
  if (wanted.fullname !== found.fullname) {
    return said(DIFFERENCE_NAME, wanted.fullname || '-', found.fullname || '-');
  }
  return null;
}

// the reports of a zip as the portal tells them: `expected` (parseExpected) each with the file
// the manifest (`manifestReports`, parseManifest) gives the same lab and login.
// {reports, differences}: one difference per report that is missing, was not asked, or that the
// manifest tells otherwise, [{login, lab_name, what, expected, found}] (the two values as texts);
// with a difference there is no report at all: a host that writes one report wrong is not
// believed for the files of the others
export function reconcile(expected, manifestReports) {
  const differences = [];
  const files = new Map();
  for (const report of manifestReports) {
    const key = reportKey(report.lab_name, report.login);
    if (files.has(key)) {
      differences.push({login: report.login, lab_name: report.lab_name, what: DIFFERENCE_UNEXPECTED, expected: '', found: ''});
    } else {
      files.set(key, report);
    }
  }
  const reports = [];
  for (const wanted of expected) {
    const key = reportKey(wanted.lab_name, wanted.login);
    const found = files.get(key);
    if (!found) {
      differences.push({login: wanted.login, lab_name: wanted.lab_name, what: DIFFERENCE_MISSING, expected: '', found: ''});
      continue;
    }
    files.delete(key);
    const difference = differenceOf(wanted, found);
    if (difference) {
      differences.push(difference);
    }
    reports.push({...wanted, file: found.file, lab: wanted.lab_name.slice(wanted.lab_name.lastIndexOf('/') + 1)});
  }
  for (const report of files.values()) {
    differences.push({login: report.login, lab_name: report.lab_name, what: DIFFERENCE_UNEXPECTED, expected: '', found: ''});
  }
  return {reports: differences.length ? [] : reports, differences};
}

// the labs of the reports, [{lab, count}], the one with the most reports first: a sending is of
// one lab (an assignment holds one grade per student)
export function labsOf(reports) {
  const counts = new Map();
  for (const report of reports) {
    counts.set(report.lab_name, (counts.get(report.lab_name) || 0) + 1);
  }
  return Array.from(counts, ([lab, count]) => ({lab, count}))
    .sort((a, b) => b.count - a.count || a.lab.localeCompare(b.lab));
}

// -- the web services ----------------------------------------------------------------------------

// the parameters of a function as the pairs of a form, the way Moodle's REST server reads them:
// {ids: [3, 4], data: {a: 1}} gives ids[0]=3, ids[1]=4, data[a]=1
export function flatten(params, prefix = '') {
  const pairs = [];
  for (const [key, value] of Object.entries(params || {})) {
    const name = prefix ? `${prefix}[${key}]` : key;
    if (value === undefined || value === null) {
      continue;
    }
    if (typeof value === 'object') {
      pairs.push(...flatten(value, name));
    } else if (typeof value === 'boolean') {
      pairs.push([name, value ? '1' : '0']);
    } else {
      pairs.push([name, String(value)]);
    }
  }
  return pairs;
}

// the functions the dialog needs that the service of the site does not offer
export function missingFunctions(siteInfo) {
  const offered = new Set(((siteInfo && siteInfo.functions) || []).map((f) => f && f.name));
  return REQUIRED_FUNCTIONS.filter((name) => !offered.has(name));
}

// the courses of the answer of core_enrol_get_users_courses, by name
export function coursesOf(answer) {
  return (Array.isArray(answer) ? answer : [])
    .filter((course) => course && Number.isInteger(course.id))
    .map((course) => ({id: course.id, name: text(course.fullname) || text(course.shortname) || String(course.id),
                       shortname: text(course.shortname)}))
    .sort((a, b) => a.name.localeCompare(b.name));
}

function pluginEnabled(assignment, subtype, plugin) {
  return ((assignment && assignment.configs) || []).some(
    (c) => c && c.subtype === subtype && c.plugin === plugin && c.name === 'enabled' && String(c.value) === '1');
}

// the assignments of the answer of mod_assign_get_assignments: {id, cmid, name, max (the maximum
// grade in points, null for a scale or no grade), comments (the feedback comments are enabled:
// the comment of a student is then sent back with their grade), problems}
export function assignmentsOf(answer) {
  const found = [];
  for (const course of (answer && answer.courses) || []) {
    for (const a of (course && course.assignments) || []) {
      if (!a || !Number.isInteger(a.id)) {
        continue;
      }
      const problems = [];
      if (!pluginEnabled(a, 'assignfeedback', 'file')) {
        problems.push(PROBLEM_FEEDBACK_FILES);
      }
      if (a.blindmarking) {
        problems.push(PROBLEM_BLIND);
      }
      if (a.teamsubmission) {
        problems.push(PROBLEM_TEAM);
      }
      if (a.markingworkflow) {
        problems.push(PROBLEM_WORKFLOW);
      }
      const grade = Number(a.grade);
      found.push({id: a.id, cmid: a.cmid, name: text(a.name) || String(a.id),
                  max: Number.isFinite(grade) && grade > 0 ? grade : null,
                  comments: pluginEnabled(a, 'assignfeedback', 'comments'), problems});
    }
  }
  return found.sort((a, b) => a.name.localeCompare(b.name));
}

// the participants of the answer of mod_assign_list_participants (the address and the user name
// only when Moodle shows them to this teacher)
export function participantsOf(answer) {
  return (Array.isArray(answer) ? answer : [])
    .filter((p) => p && Number.isInteger(p.id))
    .map((p) => ({id: p.id, fullname: text(p.fullname), email: text(p.email), username: text(p.username),
                  idnumber: text(p.idnumber)}))
    .sort((a, b) => a.fullname.localeCompare(b.fullname) || a.id - b.id);
}

function gradeValue(value) {
  const grade = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  return typeof grade === 'number' && Number.isFinite(grade) && grade >= 0 ? grade : null;
}

// the grade Moodle holds for each student of the assignment `assignId` (the answer of
// mod_assign_get_grades): Map user id -> grade, the one of the last attempt, none when not graded
export function existingGrades(answer, assignId) {
  const last = new Map();
  for (const assignment of (answer && answer.assignments) || []) {
    if (!assignment || assignment.assignmentid !== assignId) {
      continue;
    }
    for (const g of assignment.grades || []) {
      const known = last.get(g.userid);
      if (!known || (g.attemptnumber || 0) >= known.attempt) {
        last.set(g.userid, {attempt: g.attemptnumber || 0, grade: gradeValue(g.grade)});
      }
    }
  }
  const grades = new Map();
  for (const [userId, entry] of last) {
    if (entry.grade !== null) {
      grades.set(userId, entry.grade);
    }
  }
  return grades;
}

// what the answer of mod_assign_get_submission_status says of the feedback of a student:
// {grade (null when not graded), files: [{name, size}], comment: {text, format}}
export function feedbackOf(status) {
  const feedback = (status && status.feedback) || {};
  const found = {grade: gradeValue(feedback.grade && feedback.grade.grade), files: [], comment: {text: '', format: FORMAT_HTML}};
  for (const plugin of feedback.plugins || []) {
    if (plugin && plugin.type === 'file') {
      for (const area of plugin.fileareas || []) {
        for (const file of (area && area.files) || []) {
          found.files.push({name: text(file.filename), size: number(file.filesize)});
        }
      }
    }
    if (plugin && plugin.type === 'comments') {
      for (const field of plugin.editorfields || []) {
        if (field && field.name === 'comments') {
          found.comment = {text: typeof field.text === 'string' ? field.text : '',
                           format: Number.isInteger(field.format) ? field.format : FORMAT_HTML};
        }
      }
    }
  }
  return found;
}

// the parameters of mod_assign_save_grade for one student: the draft area holding the PDF becomes
// the feedback files, `grade` is a number of points or NO_GRADE; `comment` ({text, format}: the
// comment the student already has, sent back as it is) only when the assignment has comments
export function saveGradeParams({assignId, userId, grade, draftId, comment}) {
  const plugindata = {files_filemanager: draftId};
  if (comment) {
    plugindata.assignfeedbackcomments_editor = {text: comment.text, format: comment.format};
  }
  return {assignmentid: assignId, userid: userId, grade, attemptnumber: -1, addattempt: 0, workflowstate: '',
          applytoall: 0, plugindata};
}

// what the feedback read back after a sending (feedbackOf) lacks: '' when the file is there with
// its size and the grade is the one sent, else MISSING_FILE or WRONG_GRADE
export function checkSent(feedback, {name, size, grade}) {
  if (!feedback.files.some((file) => file.name === name && file.size === size)) {
    return MISSING_FILE;
  }
  const held = feedback.grade === null ? NO_GRADE : feedback.grade;
  return Math.abs(held - grade) <= GRADE_TOLERANCE ? '' : WRONG_GRADE;
}

function trimmed(url) {
  return String(url || '').replace(/\/+$/, '');
}

// the page of Moodle that creates an assignment in a course, and the grading page of one
export function createAssignmentUrl(server, courseId) {
  return `${trimmed(server.url)}/course/modedit.php?add=assign&course=${encodeURIComponent(courseId)}&section=0`;
}

export function gradingUrl(server, cmid) {
  return `${trimmed(server.url)}/mod/assign/view.php?id=${encodeURIComponent(cmid)}&action=grading`;
}

// -- the grades ----------------------------------------------------------------------------------

function rounded(value) {
  const factor = 10 ** GRADE_DECIMALS;
  return Math.round(value * factor) / factor;
}

// the grade proposed for a report in an assignment graded out of `max` points: the mark of the
// best evaluation brought to that maximum.  {value, reason}: no value without a mark (a letter
// mark, a lab without marks) or for a mark outside its own range (a bonus above the maximum):
// Moodle drops a grade out of range without a word, so none is sent
export function proposedGrade(report, max) {
  if (max === null || report.mark === null || report.maximum_mark === null || report.maximum_mark <= 0) {
    return {value: null, reason: NO_MARK};
  }
  const value = rounded(report.mark / report.maximum_mark * max);
  if (value < 0 || value > max) {
    return {value: null, reason: OUT_OF_RANGE};
  }
  return {value, reason: ''};
}

// a grade as the instructor typed it: {value, valid}; nothing typed is no grade (the file alone),
// a comma is a decimal point, a number outside 0..max is refused
export function parseGrade(typed, max) {
  const cleaned = String(typed === null || typed === undefined ? '' : typed).trim().replace(',', '.');
  if (cleaned === '') {
    return {value: null, valid: true};
  }
  if (max === null || !/^\d+(\.\d+)?$/.test(cleaned)) {
    return {value: null, valid: false};
  }
  const value = rounded(Number(cleaned));
  return value <= max ? {value, valid: true} : {value: null, valid: false};
}

export function formatGrade(value) {
  return value === null || value === undefined ? '' : String(rounded(value));
}

// -- who each report goes to ---------------------------------------------------------------------

export function normalizeEmail(value) {
  return text(value).toLowerCase();
}

// a full name compared without case, accents nor repeated spaces
export function normalizeName(value) {
  return text(value).normalize('NFKD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/\s+/g, ' ');
}

// the values that name exactly one participant: Map value -> participant id
function uniqueIndex(participants, key) {
  const index = new Map();
  const twice = new Set();
  for (const participant of participants) {
    const value = key(participant);
    if (!value) {
      continue;
    }
    if (index.has(value)) {
      twice.add(value);
    }
    index.set(value, participant.id);
  }
  for (const value of twice) {
    index.delete(value);
  }
  return index;
}

// the participant of each report: [{report, participant, how, proposed}].  `participant` (an id)
// is set only by the exact e-mail address or by the user name equal to the login, and only when
// both agree and no other report claims the same participant; `proposed` is the one participant
// of the same full name, among those nobody was given, when no other report has that name
export function matchReports(reports, participants) {
  const byEmail = uniqueIndex(participants, (p) => normalizeEmail(p.email));
  const byUsername = uniqueIndex(participants, (p) => p.username.toLowerCase());
  const rows = reports.map((report) => {
    const email = byEmail.get(normalizeEmail(report.email));
    const username = byUsername.get(report.login.toLowerCase());
    if (email !== undefined && username !== undefined && email !== username) {
      return {report, participant: null, how: '', proposed: null};      // two different students: neither
    }
    if (email !== undefined) {
      return {report, participant: email, how: HOW_EMAIL, proposed: null};
    }
    if (username !== undefined) {
      return {report, participant: username, how: HOW_USERNAME, proposed: null};
    }
    return {report, participant: null, how: '', proposed: null};
  });
  const claims = new Map();
  for (const row of rows) {
    if (row.participant !== null) {
      claims.set(row.participant, (claims.get(row.participant) || 0) + 1);
    }
  }
  for (const row of rows) {
    if (row.participant !== null && claims.get(row.participant) > 1) {
      row.participant = null;
      row.how = '';
    }
  }
  const taken = new Set(rows.map((row) => row.participant).filter((id) => id !== null));
  const byName = uniqueIndex(participants.filter((p) => !taken.has(p.id)), (p) => normalizeName(p.fullname));
  const names = new Map();
  for (const row of rows) {
    if (row.participant === null) {
      const name = normalizeName(row.report.fullname);
      names.set(name, (names.get(name) || 0) + 1);
    }
  }
  for (const row of rows) {
    const name = normalizeName(row.report.fullname);
    if (row.participant === null && name && names.get(name) === 1 && byName.has(name)) {
      row.proposed = byName.get(name);
      row.how = HOW_NAME;
    }
  }
  return rows;
}

// the participants a row of the dialog may still be given: those no other row holds
// (`chosen`: the participant id of each row, null for none)
export function freeParticipants(participants, chosen, index) {
  const taken = new Set(chosen.filter((id, i) => i !== index && id !== null));
  return participants.filter((p) => !taken.has(p.id));
}

// the participant ids given to more than one row (never sent: a participant gets one report)
export function givenTwice(chosen) {
  const seen = new Set();
  const twice = new Set();
  for (const id of chosen) {
    if (id === null) {
      continue;
    }
    if (seen.has(id)) {
      twice.add(id);
    }
    seen.add(id);
  }
  return twice;
}
