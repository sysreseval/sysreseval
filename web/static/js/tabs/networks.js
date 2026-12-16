// The Networks tab: the networks of the project seen as switches: Name, Type (Hub, Switch,
// Manageable switch; red when a manageable switch is closed to the students) and, for a
// manageable switch open to the students, a Connect button opening its management console in a
// floating window over the page (in a debug project a closed switch gets an orange button all
// the same, like the Qt view).  A cable is listed with the type Cable; a cable-hub too, but in a
// debug project, where it is a Cable-hub (the agent tells it as a cable to who does not see the
// hidden machines).  A network only hidden machines use is drawn like the hidden devices.

import {el, clear} from '../ui.js';
import {_} from '../i18n.js';
import {paneScroll} from '../scroll.js';
import {withoutRows} from '../pointer_model.js';

const ROWS_PATH = [0, 1];     // the rows from the pane: the table, its tbody
const MODE_MANAGED = 'managed';
const MODE_SWITCH = 'switch';
const MODE_CABLE = 'cable';
const MODE_CABLE_HUB = 'cable-hub';

function modeLabel(mode) {
  if (mode === MODE_MANAGED) {
    return _('Manageable switch');
  }
  if (mode === MODE_SWITCH) {
    return _('Switch');
  }
  if (mode === MODE_CABLE) {
    return _('Cable');
  }
  if (mode === MODE_CABLE_HUB) {
    return _('Cable-hub');
  }
  return _('Hub');
}

export function createNetworksTab(ctx) {
  const table = el('table', {class: 'grid networks'});
  const pane = el('div', {class: 'pane'}, table);
  // the rows of the networks the students are not shown (a debug project): those only hidden
  // machines use
  let hiddenRows = [];

  function render(project) {
    clear(table);
    table.append(el('thead', {}, el('tr', {},
      el('th', {}, _('Name')), el('th', {}, _('Type')), el('th', {}, _('Connection')))));
    const body = el('tbody');
    hiddenRows = (project.switches || []).flatMap((network, row) => (network.hidden ? [row] : []));
    for (const network of project.switches || []) {
      const managed = network.mode === MODE_MANAGED;
      const allowed = Boolean(network.allow_connection);
      const type = el('td', {class: 'center' + (managed && !allowed ? ' closed' : '')}, modeLabel(network.mode));
      const connection = el('td');
      if (managed && (allowed || project.debug_project) && !ctx.spectator) {
        const button = el('button', {type: 'button', class: 'connect' + (allowed ? '' : ' debug')}, _('Connect'));
        button.addEventListener('click', () => ctx.openTerminal(network.name));
        connection.append(button);
      }
      const name = el('td', {}, network.name);
      if (network.hidden) {
        name.className = 'hidden-device';      // like the hidden machines: the students do not see it
      }
      body.append(el('tr', {}, name, type, connection));
    }
    table.append(body);
  }

  return {
    id: 'networks',
    element: pane,
    show() {},
    hide() {},
    update: render,
    // a place of this pane as the students watching a presentation have it (see machines.js)
    spectatorPath: (path) => withoutRows(path, ROWS_PATH, hiddenRows),
    ...paneScroll(pane),     // the spectators of a presentation follow the presenter's scroll
  };
}
