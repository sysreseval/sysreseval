// The calls of the browser to a Moodle server, for the Moodle dialog of the Archives page: the
// token asked with the instructor's password, the functions of the mobile service, the upload of
// a file into a draft area.
//
// The password and the token belong to the instructor and to that Moodle server: THIS MODULE
// NEVER CALLS THE PORTAL (it does not import api.js), and nothing else may hold them.  The
// password is given to login() and forgotten when it returns; the token lives in a variable of
// one client until disconnect() or the end of the page: never in a URL, a cookie nor a storage.
// Every request is a plain form POST to the server named by the configuration of the portal,
// without the cookies of any site, without Referer, and refusing a redirect (a form posted again
// elsewhere would carry the secret there); the security policy of the Archives page allows the
// page to reach these servers and no other.

import {flatten, MOBILE_SERVICE} from './moodle_model.js';

const TOKEN_PATH = '/login/token.php';
const REST_PATH = '/webservice/rest/server.php';
const UPLOAD_PATH = '/webservice/upload.php';
const UPLOAD_FIELD = 'file_1';
// the error codes of Moodle that mean the token is not (or no longer) accepted
const TOKEN_ERRORS = ['invalidtoken', 'accessexception'];

export class MoodleError extends Error {
  // code: the errorcode of Moodle ('' when the server could not be reached or did not answer as
  // Moodle does: `unreachable`); token: the token is not accepted (connect again)
  constructor(message, {code = '', unreachable = false, token = false} = {}) {
    super(message);
    this.code = code;
    this.unreachable = unreachable;
    this.token = token;
  }
}

// a client of the server {name, url} (url without trailing slash, as the page is given it)
export function createMoodleClient(server, {fetch: fetchFunction} = {}) {
  const send = fetchFunction || ((url, options) => fetch(url, options));
  let token = '';

  // one POST of a form (URLSearchParams or FormData: neither asks for a preflight), the JSON
  // answer; Moodle answers its errors with the status 200
  async function post(path, body) {
    let response;
    try {
      response = await send(server.url + path, {
        method: 'POST', body, mode: 'cors', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
        cache: 'no-store',
      });
    } catch (e) {
      throw new MoodleError(e.message || 'network error', {unreachable: true});
    }
    let data;
    try {
      data = JSON.parse(await response.text());
    } catch (e) {
      throw new MoodleError(`HTTP ${response.status}`, {unreachable: true});
    }
    return data;
  }

  function raise(data) {
    const code = String(data.errorcode || '');
    throw new MoodleError(String(data.message || data.error || code || 'error'),
                          {code, token: TOKEN_ERRORS.includes(code)});
  }

  return {
    server,

    connected() {
      return Boolean(token);
    },

    // one request, never tried again here: Moodle may lock an account after a few wrong passwords
    async login(username, password) {
      const body = new URLSearchParams();
      body.set('username', username);
      body.set('password', password);
      body.set('service', MOBILE_SERVICE);
      const data = await post(TOKEN_PATH, body);
      if (!data || typeof data.token !== 'string' || !data.token) {
        raise(data && typeof data === 'object' ? data : {});
      }
      token = data.token;
    },

    disconnect() {
      token = '';
    },

    // a function of the service with its parameters (an object, see flatten()); `raw` asks for
    // the texts as they are stored, not as they are shown (a comment to send back unchanged)
    async call(name, params, {raw = false} = {}) {
      if (!token) {
        throw new MoodleError('not connected', {token: true});
      }
      const body = new URLSearchParams();
      body.set('wstoken', token);
      body.set('wsfunction', name);
      body.set('moodlewsrestformat', 'json');
      if (raw) {
        body.set('moodlewssettingraw', '1');
        body.set('moodlewssettingfileurl', '0');
      }
      for (const [key, value] of flatten(params)) {
        body.append(key, value);
      }
      const data = await post(REST_PATH, body);
      if (data && typeof data === 'object' && !Array.isArray(data) && (data.exception || data.errorcode)) {
        if (TOKEN_ERRORS.includes(String(data.errorcode || ''))) {
          token = '';
        }
        raise(data);
      }
      return data;
    },

    // a file put in a new draft area of the instructor: the id of the area
    async upload(blob, name) {
      if (!token) {
        throw new MoodleError('not connected', {token: true});
      }
      const body = new FormData();
      body.set('token', token);
      body.set('itemid', '0');
      body.set('filepath', '/');
      body.set(UPLOAD_FIELD, blob, name);
      const data = await post(UPLOAD_PATH, body);
      const first = Array.isArray(data) ? data[0] : null;
      const itemid = first && !first.error ? Number(first.itemid) : NaN;
      if (!Number.isInteger(itemid) || itemid <= 0) {
        const failure = first && typeof first === 'object' ? first : (data && typeof data === 'object' ? data : {});
        if (TOKEN_ERRORS.includes(String(failure.errorcode || ''))) {
          token = '';
        }
        raise(failure);
      }
      return itemid;
    },
  };
}
