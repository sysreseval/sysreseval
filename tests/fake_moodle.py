"""A fake Moodle server for the tests of the Moodle dialog of the Archives page: an aiohttp
server on a loopback port answering what the browser asks a real one (``web/static/js/
moodle_client.js``): ``login/token.php``, ``webservice/rest/server.php`` with the functions of
the mobile service the dialog uses, ``webservice/upload.php``.  It answers as Moodle does where it
matters to the dialog (read in the source of Moodle 4.5 and 5.2):

- every answer has ``Access-Control-Allow-Origin: *`` and the status 200, errors included (an
  object with ``exception`` / ``errorcode`` / ``message``, or ``error`` / ``errorcode`` for the
  token and the upload);
- the parameters come flattened the PHP way (``plugindata[files_filemanager]``), an unknown or
  a missing one is an ``invalidparameter`` error;
- ``mod_assign_save_grade``: the draft area replaces the feedback files of the student; a grade
  out of the range of the assignment is **not saved and nothing says so**; with the feedback
  comments enabled, a call without the comment is a database error; the comment is stored as sent;
- ``mod_assign_get_submission_status`` gives the feedback only once there is something to show,
  and the comment as it is shown (formatted, always HTML) unless the call asks for the raw text
  (``moodlewssettingraw=1``).

Knobs for the tests: ``hide`` (the identity fields a teacher is not shown), ``revoke()`` (the
tokens no longer accepted), ``drop_grades`` (no grade is ever saved, silently), ``delay`` (seconds
before every answer), ``functions`` (those of the service).  ``issued``: every token it gave,
the private ones included.  ``calls`` keeps every request:
``{'path', 'function', 'params', 'headers'}``; ``preflights`` the OPTIONS requests (there must be
none: the browser sends plain forms).

**The files a teacher moves by hand** (the files mode of the dialog, for a Moodle without password
login; no request: three methods on the content of the fake, written from the source of
``mod/assign/gradingtable.php``, ``feedback/offline`` and ``feedback/file``):

- ``worksheet(assignment, lang)``: the grading worksheet as it is downloaded, a CSV in UTF-8 with
  a byte order mark, its column names and its decimal sign in the language of the teacher, the
  identifier of a row made of a word and of the participant number (``unique_id()``, which is
  **not** the user id);
- ``import_worksheet(assignment, data, lang, ignore_modified)``: the columns found back by their
  names in that language; a row that has not the cells of the first one, or a missing column,
  refuses the file; a grade is read with the decimal sign of the language (a comma elsewhere cuts
  the number: ``12,5`` is 12); a row is passed over without a word when its grade is empty, the
  one Moodle holds, out of range, or when the grade record changed after the date of the row — a
  date that only the English one can be read back from, so that in another language any existing
  record is "changed since" unless *ignore_modified*; a comment cell that differs is stored;
- ``import_feedback_zip(assignment, data)``: a member named ``<text>_<participant number>_
  <subtype>_<plugin>_<file name>`` is a feedback file of that participant (a same name replaced,
  the others kept); a hidden file, another name, an unknown participant or plugin are passed
  over; the grade record is created or touched, which is what makes a worksheet downloaded before
  stale."""
import asyncio
import csv
import datetime
import io
import re
import secrets
import time
import zipfile

from aiohttp import web
from aiohttp.test_utils import TestServer

TOKEN_PATH = '/login/token.php'
REST_PATH = '/webservice/rest/server.php'
UPLOAD_PATH = '/webservice/upload.php'
MOBILE_SERVICE = 'moodle_mobile_app'
NO_GRADE = -1.0
FORMAT_HTML, FORMAT_PLAIN = 1, 2

FUNCTIONS = ('core_webservice_get_site_info', 'core_enrol_get_users_courses', 'mod_assign_get_assignments',
             'mod_assign_list_participants', 'mod_assign_save_grade', 'mod_assign_get_grades',
             'mod_assign_get_submission_status')

#: The parameters of each function: ``{name: required}``.
PARAMETERS = {
    'core_webservice_get_site_info': {'serviceshortnames': False},
    'core_enrol_get_users_courses': {'userid': True, 'returnusercount': False},
    'mod_assign_get_assignments': {'courseids': False, 'capabilities': False, 'includenotenrolledcourses': False},
    'mod_assign_list_participants': {'assignid': True, 'groupid': True, 'filter': True, 'skip': False, 'limit': False,
                                     'onlyids': False, 'includeenrolments': False, 'tablesort': False},
    'mod_assign_save_grade': {'assignmentid': True, 'userid': True, 'grade': True, 'attemptnumber': True,
                              'addattempt': True, 'workflowstate': True, 'applytoall': True, 'plugindata': False,
                              'advancedgradingdata': False},
    'mod_assign_get_grades': {'assignmentids': True, 'since': False},
    'mod_assign_get_submission_status': {'assignid': True, 'userid': False, 'groupid': False},
}
SETTINGS = ('moodlewssettingraw', 'moodlewssettingfileurl', 'moodlewssettingfilter', 'moodlewssettinglang')

#: The words of a grading worksheet (Moodle's language packs, 4.5 and 5.2) and the decimal sign.
WORDS = {
    'en': {'recordid': 'Identifier', 'hiddenuser': 'Participant ', 'fullname': 'Full name', 'email': 'Email address',
           'username': 'Username', 'idnumber': 'ID number', 'status': 'Status', 'nosubmission': 'No submission',
           'grade': 'Grade', 'maxgrade': 'Maximum grade', 'scale': 'Scale', 'gradecanbechanged': 'Grade can be changed',
           'yes': 'Yes', 'lastmodifiedgrade': 'Last modified (grade)', 'comments': 'Feedback comments', 'decsep': '.'},
    'fr': {'recordid': 'Identifiant', 'hiddenuser': 'Participant', 'fullname': 'Nom complet',
           'email': 'Adresse de courriel', 'username': 'Nom d\u2019utilisateur', 'idnumber': 'Num\u00e9ro d\u2019identification',
           'status': 'Statut', 'nosubmission': 'Pas de travail remis', 'grade': 'Note', 'maxgrade': 'Note maximale',
           'scale': 'Bar\u00e8me', 'gradecanbechanged': 'La note peut \u00eatre modifi\u00e9e', 'yes': 'Oui',
           'lastmodifiedgrade': 'Derni\u00e8re modification (note)', 'comments': 'Feedback par commentaires', 'decsep': ','},
    'de': {'recordid': 'ID', 'hiddenuser': 'Teilnehmer/in', 'fullname': 'Vollst\u00e4ndiger Name', 'email': 'E-Mail-Adresse',
           'username': 'Anmeldename', 'idnumber': 'ID-Nummer', 'status': 'Status', 'nosubmission': 'Keine Abgabe',
           'grade': 'Bewertung', 'maxgrade': 'Bestwertung', 'scale': 'Skala',
           'gradecanbechanged': 'Bewertung kann ge\u00e4ndert werden', 'yes': 'Ja',
           'lastmodifiedgrade': 'Zuletzt ge\u00e4ndert (Bewertung)', 'comments': 'Feedback als Kommentar', 'decsep': ','},
}
#: The date of a grade in a worksheet: only the English one is read back by PHP's strtotime().
DATE_FORMATS = {'en': '%A, %d %B %Y, %I:%M %p', 'fr': '%A %d %B %Y, %H:%M', 'de': '%A, %d. %B %Y, %H:%M'}
DAYS = {'fr': ('lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi', 'dimanche'),
        'de': ('Montag', 'Dienstag', 'Mittwoch', 'Donnerstag', 'Freitag', 'Samstag', 'Sonntag')}
MONTHS = {'fr': ('janvier', 'f\u00e9vrier', 'mars', 'avril', 'mai', 'juin', 'juillet', 'ao\u00fbt', 'septembre', 'octobre',
                 'novembre', 'd\u00e9cembre'),
          'de': ('Januar', 'Februar', 'M\u00e4rz', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober',
                 'November', 'Dezember')}
EN_DAYS = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
EN_MONTHS = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October',
             'November', 'December')
#: The plugins of an assignment a feedback file may be named after: ``(subtype, type)``.
PLUGINS = {('assignsubmission', 'file'), ('assignsubmission', 'onlinetext'), ('assignsubmission', 'comments'),
           ('assignfeedback', 'file'), ('assignfeedback', 'comments'), ('assignfeedback', 'offline'),
           ('assignfeedback', 'editpdf')}
BOM = '\ufeff'
_PHP_FLOAT_RE = re.compile(r'[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?')
_KEY_RE = re.compile(r'^([^\[\]]+)((?:\[[^\[\]]*\])*)$')


class MoodleFailure(Exception):
    def __init__(self, errorcode: str, message: str, exception: str = 'moodle_exception'):
        super().__init__(message)
        self.errorcode, self.message, self.exception = errorcode, message, exception


def php_params(pairs) -> dict:
    """The parameters of a form as PHP reads them: ``a[b][0]=1`` gives ``{'a': {'b': {'0': '1'}}}``."""
    params = {}
    for key, value in pairs:
        match = _KEY_RE.match(key)
        if not match:
            raise MoodleFailure('invalidparameter', f'Invalid parameter name: {key}', 'invalid_parameter_exception')
        names = [match.group(1), *re.findall(r'\[([^\[\]]*)\]', match.group(2))]
        node = params
        for name in names[:-1]:
            node = node.setdefault(name, {})
            if not isinstance(node, dict):
                raise MoodleFailure('invalidparameter', f'Invalid parameter name: {key}', 'invalid_parameter_exception')
        node[names[-1]] = value
    return params


def as_list(value) -> list:
    """A PHP array of the parameters as a list (its keys are the indices)."""
    if value is None:
        return []
    if not isinstance(value, dict):
        raise MoodleFailure('invalidparameter', 'Invalid parameter value detected: an array is expected',
                            'invalid_parameter_exception')
    return [value[k] for k in sorted(value, key=lambda k: int(k) if k.isdigit() else 0)]


def number(value, what: str):
    try:
        return float(value)
    except (TypeError, ValueError):
        raise MoodleFailure('invalidparameter', f'Invalid parameter value detected: {what}',
                            'invalid_parameter_exception') from None


def grade_text(grade: float) -> str:
    return f'{grade:.5f}'


def format_float(value: float, lang: str) -> str:
    """``format_float($value, 2)``: two decimals, the decimal sign of the language, no other sign."""
    return f'{value:.2f}'.replace('.', WORDS[lang]['decsep'])


def php_float(text: str) -> float:
    """``(float)`` of a string: the number it starts with, 0 without one."""
    match = _PHP_FLOAT_RE.match(text.lstrip())
    return float(match.group(0)) if match else 0.0


def unformat_float(text: str, lang: str):
    """``unformat_float()``: None for an empty text; else the spaces removed, the decimal sign of
    the language made a point, and whatever number the text then starts with."""
    text = text.strip()
    if text == '':
        return None
    return php_float(text.replace(' ', '').replace(WORDS[lang]['decsep'], '.'))


def is_numeric(text: str) -> bool:
    return bool(re.fullmatch(r'\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?\s*', text))


def userdate(timestamp: float, lang: str) -> str:
    """A date as a worksheet shows it, in the language of the teacher."""
    moment = datetime.datetime.fromtimestamp(timestamp)
    days, months = DAYS.get(lang, EN_DAYS), MONTHS.get(lang, EN_MONTHS)
    text = DATE_FORMATS[lang].replace('%A', days[moment.weekday()]).replace('%B', months[moment.month - 1])
    text = text.replace('%d', str(moment.day)).replace('%Y', str(moment.year)).replace('%H', f'{moment.hour:02d}')
    text = text.replace('%I', f'{(moment.hour % 12) or 12:02d}').replace('%M', f'{moment.minute:02d}')
    return text.replace('%p', 'AM' if moment.hour < 12 else 'PM')


def strtotime(text: str):
    """What PHP reads back from a date of a worksheet: the English date alone; None (PHP's false)
    for the placeholder of a row without grade and for a date in another language."""
    match = re.fullmatch(r'(\w+), (\d+) (\w+) (\d+), (\d+):(\d+) (AM|PM)', text.strip())
    if not match or match.group(1) not in EN_DAYS or match.group(3) not in EN_MONTHS:
        return None
    hour = int(match.group(5)) % 12 + (12 if match.group(7) == 'PM' else 0)
    return datetime.datetime(int(match.group(4)), EN_MONTHS.index(match.group(3)) + 1, int(match.group(2)), hour,
                             int(match.group(6))).timestamp()


def spreadsheet_cell(value: str) -> str:
    """``escape_spreadsheet_formula()``: a text a spreadsheet would run gets a quote before it;
    the lone dash of an empty cell is left."""
    return "'" + value if value != '-' and value.lstrip()[:1] in ('=', '+', '-', '@') else value


def csv_line(cells: list) -> str:
    """One row as PHP's ``fputcsv`` writes it: a cell in quotes when it holds a comma, a quote, a
    line end, a tab or a space."""
    return ','.join('"' + cell.replace('"', '""') + '"' if re.search(r'[,"\n\r\t ]', cell) else cell
                    for cell in cells) + '\n'


class FakeMoodle:
    def __init__(self, *, username='prof', password='moodle-password', fullname='Prof Essor'):
        self.username, self.password, self.fullname = username, password, fullname
        self.userid = 2
        self.functions = list(FUNCTIONS)
        self.tokens = set()
        self.issued = []              # every token ever given, private ones included (none may reach the portal)
        self.wrong_passwords = 0
        self.hide = set()             # among 'email', 'username', 'idnumber': not shown to the teacher
        self.identity = ['email']     # the identity fields a grading worksheet has a column for
        self.clock = time.time        # the time of a change of a grade record
        self.unique_ids = {}          # (assignment id, user id) -> the participant number of the worksheet
        self._numbers = iter(range(70001, 99999, 13))
        self.drop_grades = False
        self.delay = 0.0
        self.users = {}               # id -> {'id', 'fullname', 'email', 'username', 'idnumber'}
        self.courses = {}             # id -> {'id', 'shortname', 'fullname'}
        self.assignments = {}         # id -> the assignment (see add_assignment)
        self.records = {}             # (assignment id, user id) -> {'grade', 'files', 'comment', 'format', 'saves'}
        self.drafts = {}              # item id -> [{'filename', 'content'}]
        self.calls = []
        self.preflights = []
        self.server = None
        self.url = None
        self._ids = iter(range(1000, 100000))

    # -- the content of the site -----------------------------------------------------------------

    def add_user(self, fullname: str, *, email: str = '', username: str = '', idnumber: str = '') -> int:
        user_id = next(self._ids)
        self.users[user_id] = {'id': user_id, 'fullname': fullname, 'email': email, 'username': username,
                               'idnumber': idnumber}
        return user_id

    def add_course(self, fullname: str, shortname: str = '') -> int:
        course_id = next(self._ids)
        self.courses[course_id] = {'id': course_id, 'fullname': fullname, 'shortname': shortname or fullname}
        return course_id

    def add_assignment(self, course: int, name: str, participants, *, grade=20, feedback_files=True, comments=False,
                       blindmarking=False, teamsubmission=False, markingworkflow=False) -> int:
        """*grade*: the maximum in points, a negative number for a scale, 0 for no grade."""
        assign_id = next(self._ids)
        self.assignments[assign_id] = {
            'id': assign_id, 'cmid': next(self._ids), 'course': course, 'name': name, 'grade': grade,
            'feedback_files': feedback_files, 'comments': comments, 'blindmarking': blindmarking,
            'teamsubmission': teamsubmission, 'markingworkflow': markingworkflow, 'participants': list(participants)}
        return assign_id

    def set_feedback(self, assignment: int, user: int, *, grade=NO_GRADE, files=(), comment='', comment_format=FORMAT_HTML):
        """What a student already has in an assignment: *files* = ``[(name, content)]``."""
        self.records[(assignment, user)] = {
            'grade': float(grade), 'files': [{'filename': n, 'content': c} for n, c in files], 'comment': comment,
            'format': comment_format, 'saves': 0, 'modified': self.clock()}

    def feedback(self, assignment: int, user: int) -> dict | None:
        return self.records.get((assignment, user))

    def revoke(self):
        """No token is accepted any more (the teacher's session ended, an administrator's act)."""
        self.tokens.clear()

    def called(self, function: str) -> list:
        """The parameters of the calls of *function*, in order."""
        return [call['params'] for call in self.calls if call['function'] == function]

    # -- the files a teacher moves by hand -------------------------------------------------------

    def unique_id(self, assignment: int, user: int) -> int:
        """The participant number of a student in an assignment: what a worksheet shows and a
        feedback file is named after, never the user id."""
        key = (assignment, user)
        if key not in self.unique_ids:
            self.unique_ids[key] = next(self._numbers)
        return self.unique_ids[key]

    def _record(self, assignment: int, user: int) -> dict:
        """The grade record of a student, made when there is none (``get_user_grade(..., true)``)."""
        return self.records.setdefault((assignment, user), {'grade': NO_GRADE, 'files': [], 'comment': '',
                                                            'format': FORMAT_HTML, 'saves': 0, 'modified': self.clock()})

    def worksheet(self, assignment: int, lang: str = 'en') -> bytes:
        """The grading worksheet of an assignment as a teacher using Moodle in *lang* downloads it."""
        a, words = self.assignments[assignment], WORDS[lang]
        fields = [key for key in self.identity if key not in self.hide]
        points = a['grade'] > 0
        header = [words['recordid'], words['fullname'], *[words[key] for key in fields], words['status'], words['grade']]
        if a['grade'] != 0:
            header.append(words['maxgrade'] if points else words['scale'])
        header += [words['gradecanbechanged'], words['lastmodifiedgrade']]
        if a['comments']:
            header.append(words['comments'])
        rows = [header]
        for user_id in a['participants']:
            user, record = self.users[user_id], self.records.get((assignment, user_id))
            graded = record is not None and record['grade'] != NO_GRADE
            row = [words['hiddenuser'] + str(self.unique_id(assignment, user_id)), user['fullname'],
                   *[user[key] for key in fields], words['nosubmission'],
                   format_float(record['grade'], lang) if graded and points else '']
            if a['grade'] != 0:
                row.append(format_float(a['grade'], lang) if points else 'A, B, C')
            row += [words['yes'], userdate(record['modified'], lang) if record is not None else '-']
            if a['comments']:
                row.append(record['comment'] if record is not None else '')
            rows.append([spreadsheet_cell(cell) for cell in row])
        return (BOM + ''.join(csv_line(row) for row in rows)).encode('utf-8')

    def import_worksheet(self, assignment: int, data: bytes, lang: str = 'en', *, ignore_modified: bool = False) -> dict:
        """A grading worksheet uploaded by a teacher using Moodle in *lang*:
        ``{'grades': n, 'comments': n}`` (the two counts Moodle shows), or a ``MoodleFailure``."""
        a, words = self.assignments[assignment], WORDS[lang]
        try:
            content = data.decode('utf-8')
        except UnicodeDecodeError:
            raise MoodleFailure('invalidgradeimport', 'Moodle could not read the uploaded worksheet.') from None
        content = re.sub(r'\r\n?', '\n', content.removeprefix(BOM)).strip()
        rows = [row for row in csv.reader(io.StringIO(content, newline=''), delimiter=',', quotechar='"') if row]
        if not rows or any(len(row) != len(rows[0]) for row in rows):
            raise MoodleFailure('csvweirdcolumns', 'CSV file format is invalid: the number of columns is not constant.')
        header = rows[0]
        if not all(words[key] in header for key in ('grade', 'recordid', 'lastmodifiedgrade')):
            raise MoodleFailure('invalidgradeimport', 'Moodle could not read the uploaded worksheet.')
        # (a name written twice: the last column of that name, as the loop of Moodle leaves it)
        grade_at, id_at, modified_at = (len(header) - 1 - header[::-1].index(words[key])
                                        for key in ('grade', 'recordid', 'lastmodifiedgrade'))
        comment_at = header.index(words['comments']) if a['comments'] and words['comments'] in header else None
        by_number = {self.unique_id(assignment, user_id): user_id for user_id in a['participants']}
        updated = {'grades': 0, 'comments': 0}
        for row in rows[1:]:
            number_text = row[id_at][len(words['hiddenuser']):]
            user_id = by_number.get(int(number_text)) if number_text.strip().isdigit() else None
            if user_id is None:
                continue
            existing = self.records.get((assignment, user_id))
            grade = unformat_float(row[grade_at], lang) if a['grade'] >= 0 else None
            modified = strtotime(row[modified_at])
            stale = existing is not None and existing['modified'] > (modified or 0) + 60
            skip = ((existing is not None and grade is not None and existing['grade'] == grade)
                    or grade is None or grade < 0
                    or (not ignore_modified and stale)
                    or grade > a['grade'])
            if not skip and not self.drop_grades:
                record = self._record(assignment, user_id)
                record['grade'], record['modified'] = grade, self.clock()
                updated['grades'] += 1
            if comment_at is not None and (ignore_modified or not stale):
                if row[comment_at] != (existing['comment'] if existing is not None else ''):
                    record = self._record(assignment, user_id)
                    record['comment'], record['modified'] = row[comment_at], self.clock()
                    updated['comments'] += 1
        return updated

    def import_feedback_zip(self, assignment: int, data: bytes) -> dict:
        """A zip of feedback files uploaded by a teacher: ``{'users': n, 'added': n, 'updated': n}``."""
        a = self.assignments[assignment]
        if not a['feedback_files']:
            raise MoodleFailure('nopermissions', 'the feedback files are not enabled in this assignment')
        by_number = {self.unique_id(assignment, user_id): user_id for user_id in a['participants']}
        found = {'users': set(), 'added': 0, 'updated': 0}
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if archive.testzip() is not None:
                raise MoodleFailure('cannotunzipfile', 'Cannot unzip file')
            for info in archive.infolist():
                parts = info.filename.split('/')
                if info.is_dir() or parts[-1][:1] in ('.', '~'):
                    continue
                parts = ['', 'import', *parts]
                while parts:
                    pieces = parts.pop(0).split('_', 4)
                    if len(pieces) < 4 or not is_numeric(pieces[1]):
                        continue
                    user_id = by_number.get(php_float(pieces[1]))
                    if user_id is None or (pieces[2], pieces[3]) not in PLUGINS:
                        continue
                    name = '/'.join([pieces[4] if len(pieces) > 4 else '', *parts])
                    content = archive.read(info)
                    existing = self.records.get((assignment, user_id))
                    if pieces[2] == 'assignfeedback' and existing is not None and any(
                            f['filename'] == name and f['content'] == content for f in existing['files']):
                        break                       # the same file is there already: not a change
                    record = self._record(assignment, user_id)
                    same = [f for f in record['files'] if f['filename'] == name]
                    if same:
                        same[0]['content'] = content
                        found['updated'] += 1
                    else:
                        record['files'].append({'filename': name, 'content': content})
                        found['added'] += 1
                    record['modified'] = self.clock()
                    found['users'].add(user_id)
                    break
        return {**found, 'users': len(found['users'])}

    # -- the server ------------------------------------------------------------------------------

    async def start(self) -> str:
        app = web.Application(client_max_size=64 * 1024 * 1024)
        app.router.add_route('POST', TOKEN_PATH, self._token)
        app.router.add_route('POST', REST_PATH, self._rest)
        app.router.add_route('POST', UPLOAD_PATH, self._upload)
        app.router.add_route('OPTIONS', '/{tail:.*}', self._preflight)
        self.server = TestServer(app, host='127.0.0.1')
        await self.server.start_server()
        self.url = f'http://127.0.0.1:{self.server.port}'
        return self.url

    async def close(self):
        if self.server is not None:
            await self.server.close()

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, *exc):
        await self.close()

    def _answer(self, data) -> web.Response:
        return web.json_response(data, headers={'Access-Control-Allow-Origin': '*'})

    async def _preflight(self, request):
        self.preflights.append(request.path)
        return web.Response(status=403)

    def _note(self, request, function: str, params: dict):
        self.calls.append({'path': request.path, 'function': function, 'params': params,
                           'headers': {k.lower(): v for k, v in request.headers.items()}})

    async def _token(self, request):
        form = await request.post()
        self._note(request, 'token', dict(form))
        if self.delay:
            await asyncio.sleep(self.delay)
        if form.get('service') != MOBILE_SERVICE:
            return self._answer({'error': 'Web service is not available', 'errorcode': 'servicenotavailable'})
        if form.get('username') != self.username or form.get('password') != self.password:
            self.wrong_passwords += 1
            return self._answer({'error': 'Invalid login, please try again', 'errorcode': 'invalidlogin'})
        token, private = secrets.token_hex(16), secrets.token_hex(32)
        self.tokens.add(token)
        self.issued += [token, private]
        return self._answer({'token': token, 'privatetoken': private})

    async def _upload(self, request):
        form = await request.post()
        files = [(name, value) for name, value in form.items() if isinstance(value, web.FileField)]
        self._note(request, 'upload', {name: value for name, value in form.items() if not isinstance(value, web.FileField)})
        if self.delay:
            await asyncio.sleep(self.delay)
        if form.get('token') not in self.tokens:
            return self._answer({'error': 'Invalid token - token not found', 'errorcode': 'invalidtoken'})
        try:
            item_id = int(form.get('itemid') or 0)
        except ValueError:
            item_id = 0
        if item_id <= 0:
            item_id = next(self._ids)
        results = []
        for _, field in files:
            content = field.file.read()
            self.drafts.setdefault(item_id, []).append({'filename': field.filename, 'content': content})
            results.append({'component': 'user', 'contextid': 5, 'userid': self.userid, 'filearea': 'draft',
                            'filename': field.filename, 'filepath': form.get('filepath', '/'), 'itemid': item_id,
                            'license': 'unknown', 'author': self.fullname, 'source': '', 'filesize': len(content)})
        return self._answer(results)

    async def _rest(self, request):
        form = await request.post()
        pairs = list(form.items())
        function = str(form.get('wsfunction', ''))
        try:
            params = php_params([(k, v) for k, v in pairs
                                 if k not in ('wstoken', 'wsfunction', 'moodlewsrestformat', *SETTINGS)])
        except MoodleFailure as e:
            params, failure = {}, e
        else:
            failure = None
        self._note(request, function, {**params, **{k: form[k] for k in ('wstoken', *SETTINGS) if k in form}})
        if self.delay:
            await asyncio.sleep(self.delay)
        try:
            if failure:
                raise failure
            if form.get('moodlewsrestformat') != 'json':
                raise MoodleFailure('invalidformat', 'the fake answers JSON only')
            if form.get('wstoken') not in self.tokens:
                raise MoodleFailure('invalidtoken', 'Invalid token - token not found')
            if function not in self.functions or function not in PARAMETERS:
                raise MoodleFailure('accessexception', 'Access control exception', 'webservice_access_exception')
            known = PARAMETERS[function]
            unknown = sorted(set(params) - set(known))
            if unknown:
                raise MoodleFailure('invalidparameter', 'Invalid parameter value detected: Unexpected keys '
                                    f"({', '.join(unknown)}) detected in parameter array.", 'invalid_parameter_exception')
            missing = sorted(name for name, required in known.items() if required and name not in params)
            if missing:
                raise MoodleFailure('invalidparameter', f'Invalid parameter value detected: Missing required key in '
                                    f'single structure: {missing[0]}', 'invalid_parameter_exception')
            raw = form.get('moodlewssettingraw') in ('1', 'true')
            return self._answer(getattr(self, '_' + function)(params, raw))
        except MoodleFailure as e:
            return self._answer({'exception': e.exception, 'errorcode': e.errorcode, 'message': e.message})

    # -- the functions ---------------------------------------------------------------------------

    def _assignment(self, value) -> dict:
        assignment = self.assignments.get(int(number(value, 'assignment id')))
        if assignment is None:
            raise MoodleFailure('invalidrecord', "Can't find data record in database table assign.", 'dml_missing_record_exception')
        return assignment

    def _participant(self, assignment: dict, value) -> int:
        user_id = int(number(value, 'user id'))
        if user_id not in assignment['participants']:
            raise MoodleFailure('nopermissions', 'Sorry, but you do not currently have permissions to do that (Grade).',
                                'required_capability_exception')
        return user_id

    def _core_webservice_get_site_info(self, params, raw):
        return {'sitename': 'Fake Moodle', 'username': self.username, 'firstname': '', 'lastname': '',
                'fullname': self.fullname, 'lang': 'en', 'userid': self.userid, 'siteurl': self.url, 'release': '5.2 (fake)',
                'version': '2026042000', 'functions': [{'name': name, 'version': '2026042000'} for name in self.functions]}

    def _core_enrol_get_users_courses(self, params, raw):
        if int(number(params['userid'], 'user id')) != self.userid:
            return []
        return [{'id': c['id'], 'shortname': c['shortname'], 'fullname': c['fullname'], 'visible': 1}
                for c in self.courses.values()]

    def _mod_assign_get_assignments(self, params, raw):
        wanted = [int(number(v, 'course id')) for v in as_list(params.get('courseids'))]
        courses = []
        for course in self.courses.values():
            if wanted and course['id'] not in wanted:
                continue
            assignments = []
            for a in self.assignments.values():
                if a['course'] != course['id']:
                    continue
                configs = [{'plugin': plugin, 'subtype': 'assignfeedback', 'name': 'enabled', 'value': '1' if on else '0'}
                           for plugin, on in (('comments', a['comments']), ('file', a['feedback_files']))]
                assignments.append({'id': a['id'], 'cmid': a['cmid'], 'course': a['course'], 'name': a['name'],
                                    'grade': a['grade'], 'blindmarking': int(a['blindmarking']),
                                    'teamsubmission': int(a['teamsubmission']), 'markingworkflow': int(a['markingworkflow']),
                                    'nosubmissions': 1, 'configs': configs})
            courses.append({'id': course['id'], 'fullname': course['fullname'], 'shortname': course['shortname'],
                            'timemodified': 0, 'assignments': assignments})
        return {'courses': courses, 'warnings': []}

    def _mod_assign_list_participants(self, params, raw):
        assignment = self._assignment(params['assignid'])
        participants = []
        for user_id in assignment['participants']:
            user = self.users[user_id]
            entry = {'id': user_id, 'fullname': user['fullname'], 'submitted': False, 'requiregrading': False,
                     'grantedextension': False, 'blindmarking': False, 'allowsubmissionsfromdate': 0, 'duedate': 0,
                     'cutoffdate': 0, 'duedatestr': '', 'groupid': 0, 'groupname': ''}
            for key in ('email', 'username', 'idnumber'):
                if user[key] and key not in self.hide:
                    entry[key] = user[key]
            participants.append(entry)
        return participants

    def _mod_assign_get_grades(self, params, raw):
        answer = []
        for value in as_list(params['assignmentids']):
            assignment = self._assignment(value)
            grades = [{'id': 1, 'userid': user_id, 'attemptnumber': 0, 'timecreated': 0, 'timemodified': 0, 'grader': self.userid,
                       'grade': grade_text(record['grade'])}
                      for (assign_id, user_id), record in self.records.items() if assign_id == assignment['id']]
            if grades:
                answer.append({'assignmentid': assignment['id'], 'grades': grades})
        return {'assignments': answer, 'warnings': []}

    def _mod_assign_save_grade(self, params, raw):
        assignment = self._assignment(params['assignmentid'])
        user_id = self._participant(assignment, params['userid'])
        grade = number(params['grade'], 'grade')
        plugindata = params.get('plugindata') or {}
        if not isinstance(plugindata, dict):
            raise MoodleFailure('invalidparameter', 'Invalid parameter value detected: plugindata', 'invalid_parameter_exception')
        unknown = sorted(set(plugindata) - {'files_filemanager', 'assignfeedbackcomments_editor'})
        if unknown:
            raise MoodleFailure('invalidparameter', 'Invalid parameter value detected: Unexpected keys '
                                f"({', '.join(unknown)}) detected in parameter array.", 'invalid_parameter_exception')
        record = self._record(assignment['id'], user_id)
        if assignment['comments']:
            editor = plugindata.get('assignfeedbackcomments_editor')
            if not isinstance(editor, dict) or 'text' not in editor or 'format' not in editor:
                # the comments plugin reads the editor of the form without a test: a null text
                raise MoodleFailure('dmlwriteexception', 'Error writing to database', 'dml_write_exception')
            record['comment'], record['format'] = editor['text'], int(number(editor['format'], 'format'))
        if assignment['feedback_files']:
            draft = plugindata.get('files_filemanager')
            files = self.drafts.get(int(number(draft, 'draft id')), []) if draft is not None else []
            record['files'] = [dict(f) for f in files]         # the draft area replaces the files of the student
        # a grade out of range is not saved, and nothing is said (assign::update_grade returns false)
        maximum = assignment['grade']
        in_range = grade == NO_GRADE or (maximum > 0 and 0 <= grade <= maximum)
        if in_range and not self.drop_grades:
            record['grade'] = grade
        record['saves'] += 1
        record['modified'] = self.clock()
        return None

    def _mod_assign_get_submission_status(self, params, raw):
        assignment = self._assignment(params['assignid'])
        user_id = self._participant(assignment, params.get('userid', self.userid))
        status = {'warnings': []}
        record = self.records.get((assignment['id'], user_id))
        empty = record is None or (not record['files'] and not record['comment'])
        if record is None or (record['grade'] == NO_GRADE and empty):
            return status
        plugins = []
        if assignment['comments']:
            text, text_format = record['comment'], record['format']
            if not raw:                 # as it is shown: formatted, always HTML
                text, text_format = f'<div class="text_to_html">{text}</div>', FORMAT_HTML
            plugins.append({'type': 'comments', 'name': 'Feedback comments', 'fileareas': [{'area': 'feedback', 'files': []}],
                            'editorfields': [{'name': 'comments', 'description': 'Feedback comments', 'text': text,
                                              'format': text_format}]})
        if assignment['feedback_files']:
            files = [{'filename': f['filename'], 'filepath': '/', 'filesize': len(f['content']),
                      'fileurl': f"{self.url}/webservice/pluginfile.php/7/assignfeedback_file/feedback_files/1/{f['filename']}",
                      'timemodified': int(time.time()), 'mimetype': 'application/pdf', 'isexternalfile': False}
                     for f in record['files']]
            plugins.append({'type': 'file', 'name': 'Feedback files', 'fileareas': [{'area': 'feedback_files', 'files': files}]})
        status['feedback'] = {
            'grade': {'id': 1, 'assignment': assignment['id'], 'userid': user_id, 'attemptnumber': 0, 'timecreated': 0,
                      'timemodified': 0, 'grader': self.userid, 'grade': grade_text(record['grade'])},
            'gradefordisplay': '' if record['grade'] == NO_GRADE else f"{record['grade']:.2f}",
            'gradeddate': int(time.time()), 'plugins': plugins}
        return status
