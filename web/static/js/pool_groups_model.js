// The group priorities of the Pool page (its Group priority button): the hosts associated with
// users and user groups, as GET /api/pool/group-priorities lists them — {id, logins, groups (the
// keys "kind:name" of groups_model.js), hosts, restricted, created_by, created_at (seconds)}.  A
// new project of one of these users goes to these hosts first, and to another host of the pool
// when none of them can take it; with `restricted` the hosts are reserved: the pool gives them
// to nobody else.  Here: what the page says of them (the cells of the dialog, the flags of a
// host and the lines of their tooltip).  Pure (no document): tests/test_web_templates.py runs
// it under node or bun.

import {_, format} from './i18n.js';
import {parseKey} from './groups_model.js';

function strings(value) {
  return Array.isArray(value) ? value.filter((v) => typeof v === 'string' && v) : [];
}

// the associations of an answer of the portal, each with the fields the page reads (anything
// else is dropped: an answer that is not a list gives none)
export function entriesOf(answer) {
  const list = answer && Array.isArray(answer.group_priorities) ? answer.group_priorities : [];
  return list.filter((entry) => entry && typeof entry === 'object' && typeof entry.id === 'string' && entry.id)
    .map((entry) => ({
      id: entry.id,
      logins: strings(entry.logins),
      groups: strings(entry.groups),
      hosts: strings(entry.hosts),
      restricted: entry.restricted === true,
      created_by: typeof entry.created_by === 'string' ? entry.created_by : '',
      created_at: typeof entry.created_at === 'number' && Number.isFinite(entry.created_at) ? entry.created_at : 0,
    }));
}

// the users of an association as they read: the names of its user groups, then its logins
export function usersText(entry) {
  return [...entry.groups.map((key) => parseKey(key).name), ...entry.logins].join(', ');
}

// the user groups of an association the Groups page does not list (a custom group renamed or
// deleted since: nobody is a member of it any more); none while no group is known (catalog: the
// groups of GET /api/groups, [] without a directory or a database: nothing can be said then)
export function unknownGroups(entry, catalog) {
  const known = new Set((catalog || []).map((group) => group.key));
  return known.size ? entry.groups.filter((key) => !known.has(key)) : [];
}

// the hosts of an association the pool no longer has
export function missingHosts(entry, rows) {
  const names = new Set((rows || []).map((row) => row.name));
  return entry.hosts.filter((name) => !names.has(name));
}

// the associations that list a host, in the order they were made
export function ofHost(entries, name) {
  return (entries || []).filter((entry) => entry.hosts.includes(name));
}

// the flag of a host in the Flags cell of the Pool page: reserved for the users of its
// associations, or where their projects go first ('' for a host without association, and for a
// portal that says nothing)
export function hostFlag(row) {
  if (row && row.group_restricted === true) {
    return _('reserved for groups');
  }
  return row && Array.isArray(row.group_priority) && row.group_priority.length ? _('group priority') : '';
}

// the lines of the tooltip of that flag, one per association of the host: whose projects go
// there first.  On a reserved host the users of all its associations are the ones it takes
export function hostLines(entries, row) {
  if (!row || !hostFlag(row)) {
    return [];
  }
  const text = row.group_restricted === true ? _('reserved for: {users}') : _('first for: {users}');
  return ofHost(entries, row.name).map((entry) => format(text, {users: usersText(entry)}));
}

// what the Host select of the Open page adds for a host ('' for none): an instructor who names
// a reserved host still gets it
export function hostDetail(row) {
  return row && row.group_restricted === true ? _('reserved for user groups') : '';
}
