// The Group priority dialog of the Pool page: the hosts associated with users and user groups
// (GET /api/pool/group-priorities, read by pool.js at each of its polls and given here).  A new
// project of one of these users goes to these hosts first — among them to the one the
// priorities and the load of the pool choose — and to another host of the pool when none of
// them can take it; an association may reserve its hosts: the pool then gives them to nobody
// else (an instructor may still name such a host on the Open page), and neither wakes them nor
// powers them off by itself.
//  - the dialog lists the associations (their users, their hosts, whether the hosts are
//    reserved, who made each and when) with Edit and Remove for each, New…, Remove all (asked
//    again in a <dialog>: the browser tests have no handler for window.confirm) and Close; it is
//    drawn again only when what it shows changed (a poll that brings nothing new leaves the
//    focus alone);
//  - the form of an association: the logins (the picker of the Groups page), the user groups
//    (those of GET /api/groups; none without a directory or a database: logins only), the hosts
//    (the checkboxes of the exam form, one line per room; the hosts selected in the table of the
//    page are ticked in a new association) and the reservation, sent with POST
//    /api/pool/group-priorities or PUT …/{id}; what the portal refuses is shown in the form.
// `sre-web-tool group-priorities` lists them and `remove-group-priorities` removes them (all of
// them from a nightly cron, for example).  The texts of an association are in
// pool_groups_model.js.

import * as api from './api.js';
import {el, clear, toast} from './ui.js';
import {_, format} from './i18n.js';
import {createLoginPicker} from './login_picker.js';
import {fillGroupsSelect, renderHostChoices, hostsText} from './exams_form.js';
import {parseKey} from './groups_model.js';
import {unknownGroups, missingHosts} from './pool_groups_model.js';

const API = '/api/pool/group-priorities';

// getRows(): the rows of the pool as the page holds them now; getSelected(): the names of the
// hosts selected in its table; onChanged(): an association was made, changed or removed (the
// page reads the pool again and gives the new list to setEntries)
export function createGroupPriorities({getRows, getSelected, onChanged = async () => {}}) {
  let entries = [];       // the associations, as pool_groups_model.entriesOf gives them
  let catalog = [];       // the user groups of GET /api/groups, read at each opening of the dialog
  let catalogRead = Promise.resolve();      // settled once that catalog is there (never rejected)
  let current = null;     // the open dialog: {dialog, body, clearButton, signature}
  let busy = false;       // a removal is in progress

  async function loadCatalog() {
    try {
      const data = await api.get('/api/groups');
      catalog = Array.isArray(data.groups) ? data.groups : [];
    } catch (e) {
      catalog = [];       // no group source, or it does not answer: the logins still work
    }
    renderList();
  }

  async function changed() {
    try {
      await onChanged();
    } catch (e) {
      toast(e.message, {error: true});
    }
  }

  // -- the form of one association ---------------------------------------------------------------

  // entry: the association to change, or null for a new one.  The form is built once the user
  // groups asked at the opening of the dialog are there (it offers them)
  async function openForm(entry) {
    await catalogRead;
    if (!current || document.querySelector('dialog.pool-group-form')) {
      return;       // the dialog was closed meanwhile, or a second click while the groups were read
    }
    const editing = Boolean(entry);
    const picker = createLoginPicker({datalistId: 'pool-group-people'});
    picker.set(editing ? entry.logins : []);
    const groupsSelect = el('select', {name: 'groups', multiple: true, size: '6'});
    fillGroupsSelect(groupsSelect, catalog, editing ? entry.groups : []);
    const hostsBox = el('div', {class: 'exam-hosts'});
    const hostChoices = renderHostChoices(hostsBox, getRows(), editing ? entry.hosts : getSelected());
    const reserve = el('input', {type: 'checkbox', name: 'restricted'});
    reserve.checked = editing && entry.restricted;
    const error = el('p', {class: 'form-error', hidden: true});
    const cancel = el('button', {type: 'button'}, _('Cancel'));
    const save = el('button', {type: 'submit', class: 'primary'}, editing ? _('Save') : _('Create'));
    const form = el('form', {},
      el('fieldset', {},
        el('legend', {}, _('Users')),
        el('div', {class: 'group-add'}, el('span', {class: 'label'}, _('Logins')), ...picker.nodes),
        groupsSelect.options.length
          ? el('label', {}, _('User groups'), groupsSelect)
          : el('p', {class: 'muted'}, _('No user group is known here: name the users by their login.')),
        el('span', {class: 'muted'}, _('The users listed and every member of the user groups chosen. Hold Ctrl (or Cmd) to choose several groups.'))),
      el('fieldset', {},
        el('legend', {}, _('Hosts')),
        hostsBox,
        el('span', {class: 'muted'},
           _('A new project of these users goes to these hosts first: among them to the one the priorities and the load of the pool choose, and to another host of the pool when none of them can take it.'))),
      el('fieldset', {},
        el('legend', {}, _('Reservation')),
        el('label', {class: 'reserve'}, reserve, ' ', _('Reserve these hosts for these users')),
        el('span', {class: 'muted'},
           _('Nobody else gets a project there automatically; an instructor may still name such a host on the "Open a lab" page. A reserved host is neither woken nor powered off automatically: it stays on until the reservation is removed, and the Wake button wakes it.'))),
      error,
      el('div', {class: 'buttons'}, cancel, el('span', {class: 'spacer'}), save));
    const dialog = el('dialog', {class: 'modal pool-group-form'},
      el('h2', {}, editing ? _('Change a group priority') : _('New group priority')), form);

    const showError = (text) => {
      error.textContent = text || '';
      error.hidden = !text;
    };
    cancel.addEventListener('click', () => dialog.close());
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      picker.take();
      const spec = {logins: picker.logins(),
                    groups: Array.from(groupsSelect.selectedOptions).map((option) => option.value),
                    hosts: hostChoices.selection(), restricted: reserve.checked};
      if (!spec.logins.length && !spec.groups.length) {
        showError(_('Name at least one user or one user group.'));
        return;
      }
      if (!spec.hosts.length) {
        showError(_('Choose at least one host.'));
        return;
      }
      showError('');
      save.disabled = true;
      try {
        if (editing) {
          await api.put(`${API}/${encodeURIComponent(entry.id)}`, spec);
        } else {
          await api.post(API, spec);
        }
      } catch (e) {
        showError(e.message);
        save.disabled = false;
        return;
      }
      dialog.close();
      await changed();
    });
    dialog.addEventListener('close', () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    picker.input.focus();
  }

  // -- the list ----------------------------------------------------------------------------------

  // the confirmation of Remove all: resolves with true when it is confirmed
  function confirmClear(count) {
    return new Promise((resolve) => {
      let confirmed = false;
      const cancel = el('button', {type: 'button'}, _('Cancel'));
      const remove = el('button', {type: 'button', class: 'danger'}, _('Remove all'));
      const dialog = el('dialog', {class: 'modal pool-groups-clear'},
        el('h2', {}, _('Remove all')),
        el('p', {}, format(_('Remove every group priority ({n})? The projects of everybody are then placed on the hosts of the pool by their priority and their load alone, and no host is reserved.'),
                           {n: count})),
        el('div', {class: 'buttons'}, cancel, el('span', {class: 'spacer'}), remove));
      cancel.addEventListener('click', () => dialog.close());
      remove.addEventListener('click', () => {
        confirmed = true;
        dialog.close();
      });
      dialog.addEventListener('close', () => {
        dialog.remove();
        resolve(confirmed);
      });
      document.body.append(dialog);
      dialog.showModal();
      cancel.focus();
    });
  }

  // one removal (send: the call), the buttons of the list disabled meanwhile
  async function remove(send) {
    if (busy) {
      return;
    }
    busy = true;
    renderList();
    try {
      await send();
    } catch (e) {
      toast(e.message, {error: true});
    }
    busy = false;
    await changed();
    renderList();
  }

  async function removeAll() {
    if (!entries.length || busy || !(await confirmClear(entries.length))) {
      return;
    }
    await remove(() => api.del(API));
  }

  // the Users cell: the names of the user groups, then the logins; a group the Groups page does
  // not list is marked
  function usersCell(entry) {
    const unknown = new Set(unknownGroups(entry, catalog));
    const cell = el('td', {class: 'users'});
    const parts = [
      ...entry.groups.map((key) => el('span', {
        class: unknown.has(key) ? 'group unknown' : 'group',
        title: unknown.has(key) ? _('not among the user groups of the Groups page: nobody is a member of it') : key,
      }, parseKey(key).name)),
      ...entry.logins.map((login) => el('span', {class: 'login'}, login)),
    ];
    parts.forEach((part, index) => cell.append(index ? ', ' : '', part));
    return cell;
  }

  // the Hosts cell: every name up to six of them, else their number per room; all of them in
  // the tooltip, with those the pool no longer has
  function hostsCell(entry, rows) {
    const missing = missingHosts(entry, rows);
    const lines = [entry.hosts.join(', ')];
    if (missing.length) {
      lines.push(format(_('not in the pool any more: {names}'), {names: missing.join(', ')}));
    }
    return el('td', {class: missing.length ? 'hosts missing' : 'hosts', title: lines.join('\n')},
              hostsText(entry.hosts));
  }

  function renderList() {
    const c = current;
    if (!c) {
      return;
    }
    const rows = getRows();
    const signature = JSON.stringify([entries, catalog.map((group) => group.key), rows.map((row) => row.name), busy]);
    if (signature === c.signature) {
      return;
    }
    c.signature = signature;
    c.clearButton.disabled = busy || !entries.length;
    clear(c.body);
    if (!entries.length) {
      c.body.append(el('tr', {}, el('td', {colspan: '6', class: 'muted'}, _('No group priority yet.'))));
      return;
    }
    for (const entry of entries) {
      const edit = el('button', {type: 'button', onclick: () => openForm(entry)}, _('Edit'));
      const drop = el('button', {type: 'button', class: 'danger',
                                 onclick: () => remove(() => api.del(`${API}/${encodeURIComponent(entry.id)}`))},
                      _('Remove'));
      edit.disabled = busy;
      drop.disabled = busy;
      c.body.append(el('tr', {dataset: {id: entry.id}},
        usersCell(entry),
        hostsCell(entry, rows),
        el('td', {class: 'reserved'}, entry.restricted ? _('Yes') : _('No')),
        el('td', {class: 'by'}, entry.created_by),
        el('td', {class: 'since'}, entry.created_at ? new Date(entry.created_at * 1000).toLocaleString() : ''),
        el('td', {class: 'actions'}, edit, drop)));
    }
  }

  function open() {
    if (current) {
      return;
    }
    const body = el('tbody', {});
    const create = el('button', {type: 'button', class: 'primary', onclick: () => openForm(null)}, _('New…'));
    const clearButton = el('button', {type: 'button', class: 'danger', onclick: removeAll}, _('Remove all'));
    const close = el('button', {type: 'button'}, _('Close'));
    const dialog = el('dialog', {class: 'modal pool-groups'},
      el('h2', {}, _('Group priority')),
      el('p', {class: 'muted'},
         _('Hosts associated with users and user groups: a new project of one of these users goes to these hosts first, and to another host of the pool when none of them can take it. Reserved hosts take the projects of these users alone.')),
      el('table', {class: 'grid watch pool-groups'},
        el('thead', {}, el('tr', {},
          el('th', {}, _('Users')), el('th', {}, _('Hosts')), el('th', {}, _('Reserved')),
          el('th', {}, _('Created by')), el('th', {}, _('Created')), el('th', {}, _('Actions')))),
        body),
      el('div', {class: 'buttons'}, create, clearButton, el('span', {class: 'spacer'}), close));
    close.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => {
      dialog.remove();
      current = null;
    });
    current = {dialog, body, clearButton, signature: ''};
    document.body.append(dialog);
    dialog.showModal();
    renderList();
    catalogRead = loadCatalog();
  }

  return {
    open,
    // the associations the page just read (and its rows: a host gone is marked)
    setEntries(list) {
      entries = Array.isArray(list) ? list : [];
      renderList();
    },
  };
}
