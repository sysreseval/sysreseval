// The Logout button of the header bar.  Before the session ends, the user's running projects
// (GET /api/projects: their own, on every host of the pool) are listed in a dialog asking
// whether to close them.  "Close the projects and log out" closes each one through the request
// of the Close button of the Projects page (DELETE /api/projects/{host}/{rln}: the last
// evaluation when the lab asks for it, then sre stop), waits for every answer, then logs out;
// "Log out" leaves them running; with no running project (or when the list cannot be fetched)
// the logout comes at once, as before.  The projects of an exam (the rows carrying `exam`) are
// never closed: a student cannot close them, the instructor does.  Every text of the dialog
// comes from the template (base.html): no catalog is loaded here.
//
// The logout itself: POST /api/logout ends the session and says where the site sends who logs
// out (logout_url: the logout address of the reverse proxy or of a single sign-on, '' for the
// sign-in page of the portal), and the page goes there.  The form of the button would do the
// same by a redirect, but a browser checks the redirect that answers a form against the
// form-action of the policy of the pages, every hop of it (Chrome): a logout address of another
// site that redirects once more would leave the user on the page, logged out without knowing.
// The form is submitted only when the request fails.

import * as api from './api.js';
import {siteUrl} from './base_path.js';
import {clear, el} from './ui.js';
import {resolveText} from './i18n.js';

// i18n.init() is not called on this path: the page language is given explicitly
function projectLabel(project) {
  const title = resolveText(project.title, document.documentElement.lang) || project.lab_name
                || project.running_lab_name;
  return `${title} (${project.host})`;
}

function projectUrl(project) {
  return `/api/projects/${encodeURIComponent(project.host)}/${encodeURIComponent(project.running_lab_name)}`;
}

export function setupLogout() {
  const form = document.querySelector('form[action$="/logout"]');   // the action carries the sub-path of the site
  const dialog = document.getElementById('logout-dialog');
  if (!form || !dialog) {
    return;
  }
  const list = document.getElementById('logout-projects');
  const error = document.getElementById('logout-error');
  const progress = document.getElementById('logout-progress');
  const buttons = [
    document.getElementById('logout-cancel'),
    document.getElementById('logout-keep'),
    document.getElementById('logout-close'),
  ];
  const [cancel, keep, close] = buttons;
  let projects = [];        // the running projects still to close
  let items = new Map();    // running_lab_name -> li
  let busy = false;         // the list is being fetched or the projects closed

  const logout = async () => {
    busy = false;
    let answer;
    try {
      answer = await api.post('/api/logout');
    } catch (e) {
      form.submit();          // submit() fires no submit event: no second dialog
      return;
    }
    const target = answer && typeof answer.logout_url === 'string' ? answer.logout_url : '';
    window.location.assign(target || siteUrl('/login'));
  };

  function setBusy(value) {
    busy = value;
    for (const button of buttons) {
      button.disabled = value;
    }
    progress.hidden = !value;
  }

  function show(found) {
    projects = found;
    clear(list);
    items = new Map();
    for (const project of projects) {
      const item = el('li', {}, projectLabel(project));
      items.set(project.running_lab_name, item);
      list.append(item);
    }
    error.hidden = true;
    setBusy(false);
    if (!dialog.open) {
      dialog.showModal();
    }
  }

  async function closeOne(project) {
    try {
      await api.del(projectUrl(project));
    } catch (e) {
      if (!(e instanceof api.ApiError) || e.status !== 404) {   // 404: already gone
        throw e;
      }
    }
  }

  async function closeAll() {
    setBusy(true);
    error.hidden = true;
    for (const project of projects) {
      const item = items.get(project.running_lab_name);
      item.className = '';
      item.textContent = projectLabel(project);
    }
    const results = await Promise.allSettled(projects.map(closeOne));
    const failed = [];
    results.forEach((result, i) => {
      const project = projects[i];
      const item = items.get(project.running_lab_name);
      if (result.status === 'fulfilled') {
        item.className = 'closed';
      } else {
        failed.push(project);
        item.className = 'failed';
        const reason = result.reason;
        item.textContent = `${projectLabel(project)}: ${reason && reason.message ? reason.message : reason}`;
      }
    });
    if (failed.length === 0) {
      logout();
      return;
    }
    projects = failed;    // the red button retries those
    error.hidden = false;
    setBusy(false);
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    let found;
    try {
      found = await api.get('/api/projects');
    } catch (e) {
      logout();     // the list is unknown: the plain logout, as before
      return;
    }
    found = Array.isArray(found) ? found.filter((project) => !project.exam) : [];   // the exam projects stay
    if (found.length === 0) {
      logout();
      return;
    }
    show(found);
  });
  cancel.addEventListener('click', () => dialog.close());
  keep.addEventListener('click', logout);
  close.addEventListener('click', () => { closeAll(); });
  dialog.addEventListener('cancel', (ev) => {   // Escape: not while the projects are being closed
    if (busy) {
      ev.preventDefault();
    }
  });
}
