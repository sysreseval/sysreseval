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
none: the browser sends plain forms)."""
import asyncio
import re
import secrets
import time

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


class FakeMoodle:
    def __init__(self, *, username='prof', password='moodle-password', fullname='Prof Essor'):
        self.username, self.password, self.fullname = username, password, fullname
        self.userid = 2
        self.functions = list(FUNCTIONS)
        self.tokens = set()
        self.issued = []              # every token ever given, private ones included (none may reach the portal)
        self.wrong_passwords = 0
        self.hide = set()             # among 'email', 'username', 'idnumber': not shown to the teacher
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
            'format': comment_format, 'saves': 0}

    def feedback(self, assignment: int, user: int) -> dict | None:
        return self.records.get((assignment, user))

    def revoke(self):
        """No token is accepted any more (the teacher's session ended, an administrator's act)."""
        self.tokens.clear()

    def called(self, function: str) -> list:
        """The parameters of the calls of *function*, in order."""
        return [call['params'] for call in self.calls if call['function'] == function]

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
        record = self.records.setdefault((assignment['id'], user_id), {'grade': NO_GRADE, 'files': [], 'comment': '',
                                                                       'format': FORMAT_HTML, 'saves': 0})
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
