// The Networks tab: the networks of the project seen as switches: Name, Type (Hub, Switch,
// Manageable switch; red when a manageable switch is closed to the students) and, for a
// manageable switch open to the students, a Connect button opening its management console in a
// floating window over the page (in a debug project a closed switch gets an orange button all
// the same, like the Qt view).  A cable is listed with the type Cable; a cable-hub too, but in a
// debug project, where it is a Cable-hub (the agent tells it as a cable to who does not see the
// hidden machines).  A network only hidden machines use is drawn like the hidden devices.
// The last column, Link state, has a line per machine of the network: its name, its interface and
// the state of its link (up, no carrier, down, missing) as the machine itself sees it.  The agent
// sends the states while a page shows this tab (ctx.watchLinks), and those its user may know only:
// the line of another machine (closed to the students) has no state, nor has any line before the
// first states.  The lines have the same elements with a state and without: a place of the
// presenter's page is the same one on the pages of the spectators.

import {el, clear} from '../ui.js';
import {_} from '../i18n.js';
import {paneScroll} from '../scroll.js';
import {withoutRows} from '../pointer_model.js';

const ROWS_PATH = [0, 1];     // the rows from the pane: the table, its tbody
const MODE_MANAGED = 'managed';
const MODE_SWITCH = 'switch';
const MODE_CABLE = 'cable';
const MODE_CABLE_HUB = 'cable-hub';
const LINK_COLUMN = 3;
const LINES_IN_CELL = 0;       // the lines, the only child of the cell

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

// 'up' alone is in the catalogs the word of a host of the pool that is switched on, another one in
// the other languages: the link has its own entry, and English says 'up' for both.
function upLabel() {
  const text = _('up (link)');
  return text === 'up (link)' ? 'up' : text;
}

function linkLabel(linkState) {
  switch (linkState) {
    case 'up': return upLabel();
    case 'no-carrier': return _('no carrier');
    case 'down': return _('down');
    case 'missing': return _('missing');
    default: return '';
  }
}

// The lines of the cell of a network: [{machine, interface, hidden}], in the order of the machines.
function linkLines(project, network) {
  return (project.machines || []).flatMap((machine) => (machine.interfaces || [])
    .filter((item) => item.network === network)
    .map((item) => ({machine: machine.name, interface: item.interface_name, hidden: Boolean(machine.hidden)})));
}

export function createNetworksTab(ctx) {
  const table = el('table', {class: 'grid networks'});
  const pane = el('div', {class: 'pane'}, table);
  // the rows of the networks the students are not shown (a debug project): those only hidden
  // machines use
  let hiddenRows = [];
  let hiddenLines = [];       // by row: the lines of the hidden machines in the cell of the links
  let states = null;          // {machine: {interface: state} | null} as the agent last said
  let stateCells = [];        // [{machine, interface, cell}], the words of the column

  function renderStates() {
    for (const {machine, interface: name, cell} of stateCells) {
      const ofMachine = (states && states[machine]) || {};
      const linkState = ofMachine[name] || '';
      cell.className = 'link-state' + (linkLabel(linkState) ? ' ' + linkState : '');
      cell.textContent = linkLabel(linkState);
    }
  }

  function linksCell(lines) {
    const list = el('div', {class: 'links'});
    for (const line of lines) {
      const cell = el('span', {class: 'link-state'});
      stateCells.push({...line, cell});
      list.append(el('div', {class: 'link'}, el('span', {class: line.hidden ? 'hidden-device' : ''}, line.machine),
        el('span', {}, line.interface), cell));
    }
    return el('td', {}, list);
  }

  // a place in the column of the links, then in the rows: the spectators have no line for a
  // hidden machine, and no row for a network only hidden machines use
  function spectatorPath(path) {
    const row = Array.isArray(path) ? path[ROWS_PATH.length] : undefined;
    const inCell = withoutRows(path, [...ROWS_PATH, row, LINK_COLUMN, LINES_IN_CELL], hiddenLines[row] || []);
    return inCell && withoutRows(inCell, ROWS_PATH, hiddenRows);
  }

  function render(project) {
    clear(table);
    table.append(el('thead', {}, el('tr', {},
      el('th', {}, _('Name')), el('th', {}, _('Type')), el('th', {}, _('Connection')),
      project.link_states ? el('th', {}, _('Link state')) : null)));
    const body = el('tbody');
    stateCells = [];
    hiddenLines = [];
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
      const row = el('tr', {}, name, type, connection);
      if (project.link_states) {
        const lines = linkLines(project, network.name);
        hiddenLines.push(lines.flatMap((line, index) => (line.hidden ? [index] : [])));
        row.append(linksCell(lines));
      }
      body.append(row);
    }
    table.append(body);
    renderStates();
  }

  return {
    id: 'networks',
    element: pane,
    show() { ctx.watchLinks(true); },
    hide() { ctx.watchLinks(false); },
    update: render,
    // the `links` event of the agent; null: the states are no longer followed
    setLinks(value) {
      states = value;
      renderStates();
    },
    // a place of this pane as the students watching a presentation have it (see machines.js)
    spectatorPath,
    ...paneScroll(pane),     // the spectators of a presentation follow the presenter's scroll
  };
}
