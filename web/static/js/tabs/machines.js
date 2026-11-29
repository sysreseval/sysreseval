// The Machines tab: one row per visible machine, like the Qt table: Name, NAT network to host
// (Yes / No, green / red), Connection (a green Connect button opening a terminal of the machine
// in a floating window over the page, like the external xterm of the Qt GUI, or an empty red
// cell when the lab forbids it), Ports.

import {el, clear} from '../ui.js';
import {_} from '../i18n.js';
import {paneScroll} from '../scroll.js';
import {withoutRows} from '../pointer_model.js';

const ROWS_PATH = [0, 1];     // the rows from the pane: the table, its tbody

export function createMachinesTab(ctx) {
  const table = el('table', {class: 'grid machines'});
  const pane = el('div', {class: 'pane'}, table);
  let hiddenRows = [];        // the rows of the hidden machines (a debug project)

  function render(project) {
    clear(table);
    table.append(el('thead', {}, el('tr', {},
      el('th', {}, _('Name')), el('th', {}, _('NAT network to host')),
      el('th', {}, _('Connection')), el('th', {}, _('Ports')))));
    const body = el('tbody');
    hiddenRows = (project.machines || []).flatMap((machine, row) => (machine.hidden ? [row] : []));
    for (const machine of project.machines || []) {
      const connection = el('td');
      if (machine.allow_connection) {
        if (!ctx.spectator) {      // a spectator of a presentation opens nothing
          const button = el('button', {type: 'button', class: 'connect'}, _('Connect'));
          button.addEventListener('click', () => ctx.openTerminal(machine.name));
          connection.append(button);
        }
      } else {
        connection.className = 'closed';
      }
      const name = el('td', {}, machine.name);
      if (machine.hidden) {
        name.className = 'hidden-device';
      }
      body.append(el('tr', {},
        name,
        el('td', {class: machine.bridged ? 'yes' : 'no'}, machine.bridged ? _('Yes') : _('No')),
        connection,
        el('td', {}, machine.ports_text || '')));
    }
    table.append(body);
  }

  return {
    id: 'machines',
    element: pane,
    show() {},
    hide() {},
    update: render,
    // a place of this pane (a path of child indices, pointer_model.js) as the students watching
    // a presentation have it: their table has no row for the hidden machines
    spectatorPath: (path) => withoutRows(path, ROWS_PATH, hiddenRows),
    ...paneScroll(pane),     // the spectators of a presentation follow the presenter's scroll
  };
}
