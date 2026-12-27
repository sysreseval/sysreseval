// The Groups and exams tab of a user (the Users page), from what the card of the user tells
// (GET /api/user/{login}).  Groups: their department, their groups of the directory and the
// custom groups they are a member of (who added them, and when); the Groups page changes them.
// Group priorities: the associations of the pool that name them or one of their groups (the
// hosts their projects go to first, reserved or not); the Pool page changes them.  Exams: the
// exams of the web site whose audience includes them or that keep a record of them (the title,
// the status, the labs, the window, where they are in it, their start and their end, their
// extra minutes; the last client address the exam saw them from for an administrator alone);
// the Exams page runs them.

import {_, format} from '../i18n.js';
import {el, clear} from '../ui.js';
import {siteUrl} from '../base_path.js';
import {KIND_DEPARTMENT, KIND_DIRECTORY, parseKey} from '../groups_model.js';
import {timeText, isoText, numCell, gridTable, message, section, unanswered, refused} from './common.js';

function statusText(status) {
  const labels = {scheduled: _('scheduled'), running: _('running'), past: _('past')};
  return labels[status] || status || '';
}

function phaseText(exam) {
  const member = exam.member;
  if (exam.phase === 'local' && member && member.local) {
    return format(_('at {host}'), {host: member.local});
  }
  const labels = {scheduled: _('not yet'), waiting: _('waiting'), starting: _('starting'), active: _('in progress'),
                  ended: _('ended'), done: _('ended'), past: _('did not take part'), local: _('at a machine')};
  return labels[exam.phase] || exam.phase || '';
}

export function createGroupsTab(ctx) {
  const identity = el('table', {class: 'grid stats totals user-totals'});
  const custom = gridTable('user-custom striped', [
    {text: _('Name')}, {text: _('Description')}, {text: _('Added by')}, {text: _('Added')}]);
  const customNote = el('p', {class: 'user-note'}, el('a', {href: siteUrl('/groups')}, _('The Groups page')));
  const customSection = section(_('Custom groups'), custom.table);
  const priorities = gridTable('user-priorities striped', [
    {text: _('Hosts'), title: _('The hosts the projects of the user go to first')}, {text: _('Users')},
    {text: _('Groups')}, {text: _('Reserved'), title: _('Nobody else gets a project on these hosts automatically')},
    {text: _('Created by')}]);
  const prioritiesSection = section(_('Group priorities'), priorities.table,
    el('p', {class: 'user-note'}, el('a', {href: siteUrl('/pool')}, _('The Pool page'))));
  const exams = gridTable('user-exams striped', [
    {text: _('Title')}, {text: _('Status')}, {text: _('Labs')}, {text: _('Start')}, {text: _('End')},
    {text: _('Phase'), title: _('Where the user is in the exam')}, {text: _('Started')}, {text: _('Ended')},
    {text: _('Extra'), title: _('The extra minutes of the user')},
    {text: _('Address'), hidden: !ctx.administrator}]);
  const examsSection = section(_('Exams'), exams.table,
    el('p', {class: 'user-note'}, el('a', {href: siteUrl('/exams')}, _('The Exams page'))));
  const element = el('div', {class: 'user-pane'}, section(_('Groups'), identity, customNote), customSection,
                     prioritiesSection, examsSection);

  function line(label, value) {
    return el('tr', {}, el('th', {}, label), el('td', {}, value || ''));
  }

  function renderIdentity(data) {
    clear(identity);
    const groups = Array.isArray(data.groups) ? data.groups : [];
    const names = (kind) => groups.filter((group) => group.kind === kind).map((group) => group.name).join(', ');
    identity.append(el('tbody', {},
      line(_('Department'), names(KIND_DEPARTMENT) || data.group),
      line(_('Directory groups'), names(KIND_DIRECTORY)),
      line(_('In the directory'), data.directory ? _('Yes') : _('No'))));
  }

  function renderCustom(data) {
    // null: the site has no database of the custom groups, or it does not answer
    customSection.hidden = !Array.isArray(data.custom);
    clear(custom.body);
    if (!Array.isArray(data.custom)) {
      return;
    }
    if (!data.custom.length) {
      message(custom, _('In no custom group.'));
      return;
    }
    for (const group of data.custom) {
      custom.body.append(el('tr', {},
        el('td', {}, group.name),
        el('td', {class: 'description'}, group.description || ''),
        el('td', {}, group.added_by || ''),
        el('td', {class: 'ts', title: group.added_at || null}, isoText(group.added_at))));
    }
  }

  function renderPriorities(data) {
    const rows = Array.isArray(data.priorities) ? data.priorities : [];
    prioritiesSection.hidden = !rows.length;
    clear(priorities.body);
    for (const entry of rows) {
      priorities.body.append(el('tr', {},
        el('td', {}, (entry.hosts || []).join(', ')),
        el('td', {}, (entry.logins || []).join(', ')),
        el('td', {title: (entry.groups || []).join('\n')}, (entry.groups || []).map((key) => parseKey(key).name).join(', ')),
        el('td', {}, entry.restricted ? _('Yes') : _('No')),
        el('td', {title: timeText(entry.created_at)}, entry.created_by || '')));
    }
  }

  function renderExams(data) {
    const rows = Array.isArray(data.exams) ? data.exams : [];
    examsSection.hidden = !rows.length;
    clear(exams.body);
    for (const exam of rows.slice().sort((a, b) => (b.start_after || 0) - (a.start_after || 0))) {
      const member = exam.member || {};
      exams.body.append(el('tr', {class: exam.phase === 'active' || exam.phase === 'starting' ? 'row-open' : '',
                                  dataset: {id: String(exam.id)}},
        el('td', {}, exam.title || ''),
        el('td', {}, statusText(exam.status)),
        el('td', {}, (exam.labs || []).map((lab) => lab.lab).join(', ')),
        el('td', {class: 'ts'}, timeText(exam.start_after)),
        el('td', {class: 'ts'}, timeText(exam.ended_at || exam.end_before)),
        el('td', {title: exam.included ? null : _('Not in the audience of the exam any more')}, phaseText(exam)),
        el('td', {class: 'ts'}, timeText(member.started_at)),
        el('td', {class: 'ts'}, timeText(member.ended_at || member.end_at)),
        numCell(member.extra_minutes || ''),
        el('td', {hidden: !ctx.administrator}, member.address || '')));
    }
  }

  function render() {
    const data = ctx.card();
    if (unanswered(data) || refused(data)) {
      clear(identity);
      identity.append(el('tbody', {}, el('tr', {}, el('td', {class: refused(data) ? 'error' : 'muted'},
                                                      refused(data) ? data.error : _('Loading…')))));
      customSection.hidden = true;
      prioritiesSection.hidden = true;
      examsSection.hidden = true;
      return;
    }
    renderIdentity(data);
    renderCustom(data);
    renderPriorities(data);
    renderExams(data);
  }

  return {
    element,
    show: render,
    changed: (what) => {
      if (what === 'card') {
        render();
      }
    },
    reset: () => {
      clear(identity);
      customSection.hidden = true;
      prioritiesSection.hidden = true;
      examsSection.hidden = true;
    },
  };
}
