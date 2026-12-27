// The Projects tab of a user (the Users page).  Running: their running projects with the
// columns of the Watch page (the lab, the host, whether the web or the local GUI runs it, its
// start, the last action, the last evaluation with its grade, mark and errors, the
// self-evaluations, the hints, the sharing, the clients of the owner on it); Open goes to the
// project page, a click on a row opens its last evaluation.  Shared with this user: the
// projects of other students they take part in, or asked to join.  Saved projects: theirs, as
// the Saved projects page lists them (a site with saved projects).  Nothing is changed from
// here: closing a project, the sharing and the saves are those of the Watch and Saved projects
// pages, which the tab links to.

import {_, resolveText} from '../i18n.js';
import {el, clear, formatTimestamp, formatNumber} from '../ui.js';
import {projectUrl} from '../creation.js';
import {siteUrl} from '../base_path.js';
import {watchHintsText, gradeWithoutHints, withoutHintsText, withoutHintsTitle} from '../hints_model.js';
import {watchSharingText, watchSharingTitle} from '../sharing_model.js';
import {formatSize, labLabel, groupsLabel} from '../saves_model.js';
import {labPath} from '../users_model.js';
import {isoText, numCell, ageText, gridTable, message, section, unanswered, refused} from './common.js';

function actionAge(row) {
  const action = row.last_action;
  return action && typeof action.age_s === 'number' ? action.age_s : null;
}

function modeText(row) {
  const parts = [row.managed ? _('web') : _('local')];
  if (row.debug_project) {
    parts.push(_('debug'));
  }
  if (row.instructor_mode) {
    parts.push(_('instructor mode'));
  }
  return parts.join(', ');
}

// the lab of a running lab name (timestamp@@@lab@@@login) as a path
function labOf(rln) {
  const parts = String(rln || '').split('@@@');
  return parts.length >= 3 ? labPath(parts.slice(1, -1).join('@@@')) : String(rln || '');
}

export function createProjectsTab(ctx) {
  const running = gridTable('user-projects striped', [
    {text: _('Lab')}, {text: _('Host')}, {text: _('Mode')}, {text: _('Started')},
    {text: _('Last action'), title: _('The last time the student did something on the project: a key, a click or a scroll on its page, an answer, an evaluation')},
    {text: _('Last evaluation')}, {text: _('Grade')}, {text: _('Mark')},
    {text: _('Grade without hints'), key: 'without', hidden: true,
     title: _('What the last evaluation would have given if the student had taken no hint (a lab whose hints cost points)')},
    {text: _('Errors')},
    {text: _('Self-evaluations'), title: _('The number of self-evaluations the student has run')},
    {text: _('Hints'), key: 'hints', hidden: true, title: _('The levels of hints the student has taken, of those the lab offers')},
    {text: _('Terminals')},
    {text: _('Clients'), title: _('The clients of the owner on the project: their browsers showing its page, and their local GUI on the host')},
    {text: _('Sharing'), hidden: !ctx.sharingEnabled},
    {text: _('Exam')},
    {text: _('Actions')}]);
  const runningNote = el('p', {class: 'user-note'},
    el('a', {href: siteUrl('/watch'), title: _('Closing a project and its sharing are those of the Watch page')},
       _('The Watch page')));
  const shared = gridTable('user-shares striped', [
    {text: _('Owner')}, {text: _('Lab')}, {text: _('Host')}, {text: _('Since')}]);
  const sharedSection = section(_('Shared with this user'), shared.table);
  const saves = gridTable('user-saves striped', [
    {text: _('Lab')}, {text: _('Comment')}, {text: _('Saved')}, {text: _('Size')}, {text: _('Shared with')}]);
  const savesSection = section(_('Saved projects'), saves.table,
    el('p', {class: 'user-note'}, el('a', {href: siteUrl('/saves')}, _('The Saved projects page'))));
  const element = el('div', {class: 'user-pane'}, section(_('Running projects'), running.table, runningNote),
                     sharedSection, savesSection);

  function runningRow(row) {
    const last = row.last_eval;
    const errors = last ? (last.warnings ? `${last.errors} (${last.warnings} ~)` : String(last.errors)) : '';
    const age = actionAge(row);
    const tr = el('tr', {class: last && last.errors > 0 ? 'row-errors' : '', dataset: {rln: row.running_lab_name}},
      el('td', {title: labPath(row.lab_name)}, ctx.projectTitle(row)),
      el('td', {}, row.host || ''),
      el('td', {}, modeText(row)),
      el('td', {class: 'ts', title: row.running_lab_name}, formatTimestamp(row.started_at)),
      el('td', {}, age === null ? '' : ageText(age)),
      el('td', {title: last ? last.eval_date : ''}, last ? ageText(last.age_s) : _('never')),
      numCell(last ? `${formatNumber(last.grade)} / ${formatNumber(last.max_grade)}` : ''),
      numCell(last && last.mark !== null && last.mark !== undefined
        ? `${formatNumber(last.mark)} / ${formatNumber(last.maximum_mark)}` : ''),
      numCell(withoutHintsText(last, formatNumber),
              {hidden: running.header('without').hidden, title: withoutHintsTitle(last, formatNumber)}),
      numCell(errors),
      numCell(typeof row.auto_eval_count === 'number' ? row.auto_eval_count : ''),
      numCell(watchHintsText(row.hints), {hidden: running.header('hints').hidden}),
      numCell(row.terminals || 0),
      numCell(typeof row.clients === 'number' ? row.clients : '',
              {title: row.client_local ? _('The local GUI of the owner is one of them') : null}),
      el('td', {hidden: !ctx.sharingEnabled, title: watchSharingTitle(row.sharing)}, watchSharingText(row.sharing)),
      el('td', {}, row.exam ? _('Yes') : ''),
      el('td', {class: 'actions'}, el('a', {class: 'button primary', href: projectUrl(row.host, row.running_lab_name)},
                                      _('Open'))));
    tr.addEventListener('click', (event) => {
      if (!event.target.closest('a, button')) {
        ctx.openProject(row);
      }
    });
    return tr;
  }

  function renderRunning() {
    const live = ctx.live();
    if (unanswered(live)) {
      message(running, _('Loading…'));
      return;
    }
    if (refused(live)) {
      message(running, live.error, 'error');
      return;
    }
    const rows = Array.isArray(live.projects) ? live.projects : [];
    running.header('hints').hidden = !rows.some((row) => watchHintsText(row.hints));
    running.header('without').hidden = !rows.some((row) => gradeWithoutHints(row.last_eval) !== null);
    if (!rows.length) {
      message(running, _('No running project.'));
      return;
    }
    clear(running.body);
    for (const row of rows) {
      running.body.append(runningRow(row));
    }
  }

  // the projects of others: those they take part in, then those they asked to join
  function renderShared() {
    const live = ctx.live();
    const shares = live && !live.error ? live.shares : null;
    const joined = shares && Array.isArray(shares.joined) ? shares.joined : [];
    const requested = shares && Array.isArray(shares.requested) ? shares.requested : [];
    sharedSection.hidden = !joined.length && !requested.length;
    clear(shared.body);
    for (const [list, asked] of [[joined, false], [requested, true]]) {
      for (const share of list) {
        const owner = share.owner || {};
        shared.body.append(el('tr', {},
          el('td', {title: owner.login || ''}, owner.fullname ? `${owner.fullname} (${owner.login})` : (owner.login || '')),
          el('td', {title: share.rln || ''}, resolveText(share.title) || labPath(share.lab_name) || labOf(share.rln)),
          el('td', {}, share.host || ''),
          el('td', {class: 'ts'}, asked ? _('asked to join') : isoText(share.since))));
      }
    }
  }

  function renderSaves() {
    const data = ctx.saves();
    savesSection.hidden = Boolean(data && !data.error && !data.enabled);
    if (unanswered(data)) {
      message(saves, _('Loading…'));
      return;
    }
    if (refused(data)) {
      message(saves, data.error, 'error');
      return;
    }
    const rows = Array.isArray(data.saves) ? data.saves : [];
    if (!rows.length) {
      message(saves, _('No saved project.'));
      return;
    }
    clear(saves.body);
    for (const save of rows.slice().sort((a, b) => String(b.saved_at).localeCompare(String(a.saved_at)))) {
      saves.body.append(el('tr', {},
        el('td', {title: save.lab || ''}, labLabel(save)),
        el('td', {class: 'description', title: save.comment || ''}, save.comment || ''),
        el('td', {class: 'ts', title: `${save.saved_at} — ${save.host}`}, isoText(save.saved_at)),
        numCell(formatSize(save.size)),
        el('td', {title: (save.shared_with || []).join('\n')}, groupsLabel(save))));
    }
  }

  function render() {
    renderRunning();
    renderShared();
    renderSaves();
  }

  return {
    element,
    show: render,
    changed: (what) => {
      if (what === 'live' || what === 'saves') {
        render();
      }
    },
    reset: () => {
      clear(running.body);
      clear(shared.body);
      clear(saves.body);
      sharedSection.hidden = true;
    },
  };
}
