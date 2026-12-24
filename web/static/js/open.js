// The Open page: the lab tree (GET /api/labs; every lab of the host, the exam-only and draft
// ones included, while an instructor picks the debug mode: GET /api/labs?all=1), the start of a
// lab (POST /api/projects, an NDJSON stream of progress events), the Flavor form a lab may ask
// before starting and, for the instructors, the project mode (standard, instructor mode, debug
// mode), the Host select (any host of the pool, or the automatic placement) and the Engine
// select (the container engine of the project, or the one the host chooses), which only offer
// what the selected lab can run with (placement.js).
// Under the tree, the README of the directory being browsed (README.md / README.<lang>.md of
// the lab directory, rendered by the agent: tree.js), hidden when that directory has none.
// The Lab costs button of the instructors (not pressed at first, and never remembered) shows
// beside each lab what one of its projects is counted for on a host (GET /api/pool/costs, asked
// while they are shown; lab_costs.js); the Costs table… button next to it opens the table of
// every lab the pool heard of, in a dialog (lab_costs_dialog.js).  The Open a shared lab… button
// of the students opens the dialog of the running projects other students share with them
// (shared_labs.js), which names each lab by its title of the tree.
// The Details button of every user shows beside each lab its details: the languages it exists
// in, and a word on a lab whose projects can be saved and restored (tree.js draws them, the
// class "with-details" of the tree shows them); it is as the user left it (settings.js: not
// pressed the first time), and hidden while the list tells no detail of any lab (an older host,
// titles.json files without them).

import './base.js';
import * as api from './api.js';
import * as i18n from './i18n.js';
import * as settings from './settings.js';
import {_, resolveText} from './i18n.js';
import {el, clear} from './ui.js';
import {setLabHtml} from './lab_html.js';
import {buildTree, languageCodes, savable} from './tree.js';
import {ProgressBox, runCreation, projectUrl, flavorDialog} from './creation.js';
import {costColumns, costCells, costNote, costRowOf, NOTE_SEPARATOR} from './lab_costs.js';
import {createCostsDialog} from './lab_costs_dialog.js';
import {createSharedLabsDialog} from './shared_labs.js';
import {enginesOf, acceptedBy, hostFits, engineOffered} from './placement.js';
import {hostDetail} from './pool_groups_model.js';

const treeElement = document.getElementById('labs');
const readmeElement = document.getElementById('lab-readme');
const selectedElement = document.getElementById('selected-lab');
const startButton = document.getElementById('start-button');
const progress = new ProgressBox(document.getElementById('progress'));
// the lab costs: the three elements of an instructor's page (a student's has none)
const costsToggle = document.getElementById('costs-toggle');
const costsNoteElement = document.getElementById('lab-costs-note');
const costsTableButton = document.getElementById('costs-table');
const sharedButton = document.getElementById('open-shared');    // a student's page, on a site with the shared projects
const detailsToggle = document.getElementById('details-toggle');
const labTitles = new Map();    // lab name -> its title, as the last list gave them (the shared labs dialog)
// the choices of an instructor: the hosts listed in the Host select (rows of GET /api/pool) and
// the engines of the labs that restrict them, as the last list gave them
const placement = {rows: [], labEngines: new Map()};

let selectedLab = null;
let starting = false;
let flavor = null;   // {lab, dialog} of the Flavor form being filled (creation.js flavorDialog)
let labsRequest = 0; // the number of the last request of the lab list: an older answer is dropped
// the costs beside the labs: shown or not, and the number of the last request of the costs (an
// older answer is dropped)
const costs = {shown: false, request: 0};

// The project mode an instructor chose: 'standard', 'instructor' or 'debug' (the students have no
// radios: 'standard').
function currentMode() {
  const checked = document.querySelector('input[name="mode"]:checked');
  return checked ? checked.value : 'standard';
}

function setBusy(busy) {
  starting = busy;
  startButton.disabled = busy || !selectedLab;
  for (const button of treeElement.querySelectorAll('button.lab')) {
    button.disabled = busy;
  }
  for (const radio of document.querySelectorAll('input[name="mode"]')) {
    radio.disabled = busy;
  }
}

// Show the README of a directory of the tree (node.readme: html rendered by the agent of a pool
// host from the lab markdown, like the Informations text of a project; lab_html.js rebuilds what
// is kept of it) under the tree, or hide the pane when the directory has none (node null: no
// tree).  The same text stays as it is, its scroll position too; a link opens in another tab,
// the page keeps its selection.
let shownReadme = '';
function showReadme(node) {
  const html = (node && node.readme) || '';
  if (!readmeElement || html === shownReadme) {
    return;
  }
  shownReadme = html;
  setLabHtml(readmeElement, html);
  for (const link of readmeElement.querySelectorAll('a[href]')) {
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
  }
  readmeElement.hidden = !html;
  readmeElement.scrollTop = 0;
}

// Show the Flavor form of a lab: the chunks of the result (first time), or the same form again
// with the error message of a refused flavor (the values are kept).
function showFlavorForm(lab, result) {
  if (!flavor || flavor.lab !== lab || result.status === 'flavor_form') {
    if (flavor) {
      flavor.dialog.remove();
    }
    const dialog = flavorDialog(result, {
      onSubmit: (answers) => start(lab, answers),
      onCancel: () => progress.hide(),
    });
    flavor = {lab, dialog};
  }
  flavor.dialog.setError(result.status === 'flavor_error' ? (result.message || _('This flavor is not allowed.')) : '');
  flavor.dialog.show();
}

async function start(lab, flavorAnswers = null) {
  if (starting) {
    return;
  }
  setBusy(true);
  const body = flavorAnswers ? {lab, flavor: flavorAnswers} : {lab};
  const mode = currentMode();
  if (mode === 'instructor') {
    body.instructor_mode = true;   // an instructor's own project in instructor mode (privileged start)
  } else if (mode === 'debug') {
    body.debug_project = true;     // ... or in debug mode (sre start --debug-web-project)
  }
  const hostSelect = document.getElementById('host');
  if (hostSelect && hostSelect.value) {
    body.host = hostSelect.value;  // an instructor's choice: this host, not the automatic placement
  }
  const engineSelect = document.getElementById('engine');
  if (engineSelect && engineSelect.value) {
    body.engine = engineSelect.value;   // ... and this container engine, not the one the host chooses
  }
  const result = await runCreation(progress, _('Starting…'), 'POST', '/api/projects', {json: body});
  setBusy(false);
  if (result.status === 'created') {
    progress.label.textContent = _('Project created, opening it…');
    window.location.href = projectUrl(result.host, result.running_lab_name);
  } else if (result.status === 'flavor_form' || result.status === 'flavor_error') {
    progress.hide();
    showFlavorForm(lab, result);
  } else {
    progress.showError(result.message || _('The start failed.'),
                       {onRetry: () => start(lab, flavorAnswers), retryAfter: result.retry_after || 0});
  }
}

// Whether a host takes a new project now: up, and not full (its max_projects, or no memory for
// one more project with [pool] project_memory_mb, or, with [pool] capacity = "resources", no
// memory or no processor for one more).
function hostAvailable(row) {
  const full = row.projects >= row.max_projects || row.memory_room === 0 || row.cpu_room === 0;
  return row.state === 'up' && !full;
}

// The Host and Engine selects of the instructors (students have none), both automatic by
// default.  Host: one option per enabled host of the pool, with its state and its projects (a
// host reserved for instructors, or for user groups, is said so); the label stays hidden for a
// pool without host.
// Engine: one option per container engine a host allows; the label stays hidden unless the
// hosts allow two engines at least (a pool with one engine has nothing to choose).
async function fillHosts() {
  const select = document.getElementById('host');
  if (!select) {
    return;
  }
  let rows;
  try {
    rows = await api.get('/api/pool');
  } catch (e) {
    return;
  }
  placement.rows = (Array.isArray(rows) ? rows : []).filter((row) => row && row.name && row.enabled !== false);
  for (const row of placement.rows) {
    const detail = [row.reachable ? `${row.state}, ${row.projects}/${row.max_projects}` : row.state];
    if (row.instructors_only) {
      detail.push(_('reserved for instructors'));
    }
    const reserved = hostDetail(row);     // Group priority… of the Pool page: named here, it is still given
    if (reserved) {
      detail.push(reserved);
    }
    select.append(el('option', {value: row.name}, `${row.name} (${detail.join(', ')})`));
  }
  if (placement.rows.length) {
    document.getElementById('host-option').hidden = false;
  }
  const engineSelect = document.getElementById('engine');
  const engines = enginesOf(placement.rows);
  if (engineSelect && engines.length > 1) {
    for (const engine of engines) {
      engineSelect.append(el('option', {value: engine}, engine));
    }
    document.getElementById('engine-option').hidden = false;
  }
  for (const element of [select, engineSelect]) {
    if (element) {
      element.addEventListener('change', updatePlacement);
    }
  }
  updatePlacement();
}

// Grey what the selected lab cannot run with: an engine the lab does not accept or the chosen
// host does not allow, a host that is not available or allows none of the engines left.  A
// choice that became impossible (another lab was selected) goes back to automatic.
function updatePlacement() {
  const hostSelect = document.getElementById('host');
  if (!hostSelect) {
    return;
  }
  const engineSelect = document.getElementById('engine');
  const accepted = selectedLab ? placement.labEngines.get(selectedLab) || null : null;
  const rowOf = (name) => placement.rows.find((row) => row.name === name) || null;
  if (engineSelect) {
    for (const option of engineSelect.options) {
      if (option.value) {
        option.disabled = !engineOffered(option.value, rowOf(hostSelect.value), accepted, placement.rows);
      }
    }
    if (engineSelect.selectedOptions.length && engineSelect.selectedOptions[0].disabled) {
      engineSelect.value = '';
    }
  }
  const engine = engineSelect ? engineSelect.value : '';
  for (const option of hostSelect.options) {
    if (option.value) {
      const row = rowOf(option.value);
      option.disabled = !row || !hostAvailable(row) || !hostFits(row, accepted, engine);
    }
  }
  if (hostSelect.selectedOptions.length && hostSelect.selectedOptions[0].disabled) {
    hostSelect.value = '';
    updatePlacement();    // the engines of every host are offered again
  }
}

// Take the costs off the tree: the row of the titles and the cells of every lab.
function clearCosts() {
  for (const old of treeElement.querySelectorAll('.lab-costs-head, li.leaf > .lab-costs')) {
    old.remove();
  }
}

// Draw the answer of GET /api/pool/costs on the tree: the titles of the columns at its top (they
// stay there while it scrolls) and, after the button of each lab, its six cells, the columns of
// the costs table (lab_costs.js).  A lab the pool knows nothing of has the default cost (costRowOf).
function drawCosts(data) {
  clearCosts();
  const leaves = treeElement.querySelectorAll('li.leaf');
  if (!leaves.length) {
    return;   // no tree: a message
  }
  treeElement.prepend(el('div', {class: 'lab-costs-head'}, el('span', {class: 'lab-costs'},
    ...costColumns().map((column) => el('span', {class: column.numeric ? 'num' : 'source', title: column.tip},
                                        column.title)))));
  for (const leaf of leaves) {
    const button = leaf.querySelector('button.lab');
    const row = costRowOf(data, button ? button.dataset.lab : '');
    const cells = costCells(row);
    const source = cells.pop();
    leaf.append(el('span', {class: 'lab-costs'},
                   ...cells.map((text) => el('span', {class: 'num'}, text)),
                   el('span', {class: `source ${row.source || ''}`}, source)));
  }
}

// Ask the costs and draw them, while they are shown: when the button is pressed, and after
// every build of the tree (which drops the cells; and the lab list it was built from has just
// told the pool the weights of its labs).  Never drawn from an older answer.
async function refreshCosts() {
  if (!costs.shown) {
    return;
  }
  const request = ++costs.request;
  let data = null;
  let error = '';
  try {
    data = await api.get('/api/pool/costs');
  } catch (e) {
    error = e.message;
  }
  if (request !== costs.request || !costs.shown) {
    return;   // a newer request is on its way, or the costs were hidden meanwhile
  }
  costsNoteElement.className = error ? 'lab-costs-note error' : 'lab-costs-note muted';
  costsNoteElement.textContent = error || costNote(data).join(NOTE_SEPARATOR);
  if (error) {
    clearCosts();
  } else {
    drawCosts(data);
  }
}

// The two buttons of the instructors: Lab costs (the columns beside the labs) and Costs table…
// (the dialog of every lab the pool heard of); a student's page has neither, and never asks the
// costs.
function setupCosts() {
  if (!costsToggle || !costsNoteElement || !costsTableButton) {
    return;
  }
  const table = createCostsDialog();
  costsTableButton.addEventListener('click', () => table.open());
  costsToggle.addEventListener('click', () => {
    costs.shown = !costs.shown;
    costsToggle.setAttribute('aria-pressed', String(costs.shown));
    treeElement.classList.toggle('with-costs', costs.shown);
    costsNoteElement.hidden = !costs.shown;
    if (costs.shown) {
      costsNoteElement.textContent = '';
      refreshCosts();
    } else {
      clearCosts();
    }
  });
}

// The Details button: pressed, the details of each lab (its languages, whether its projects
// can be saved) show beside it.  The state is the user's setting, read when the page loads and
// written at each click.
function showDetails(shown) {
  detailsToggle.setAttribute('aria-pressed', String(shown));
  treeElement.classList.toggle('with-details', shown);
}

function setupDetails() {
  if (!detailsToggle) {
    return;
  }
  showDetails(settings.get('lab_details'));
  detailsToggle.addEventListener('click', () => {
    const shown = !settings.get('lab_details');
    settings.set('lab_details', shown);
    showDetails(shown);
  });
}

// The button is offered while the list just fetched tells a detail of a lab at least, its
// languages or that it can be saved (labs null: no list).
function offerDetails(labs) {
  if (detailsToggle) {
    detailsToggle.hidden = !(labs || []).some(
      (lab) => lab.kind !== 'dir' && (languageCodes(lab.languages).length || savable(lab)));
  }
}

// The Open a shared lab… button of the students: the dialog names a lab by its title of the tree
// (a running lab name writes the path of the lab with @).
function setupShared() {
  if (!sharedButton) {
    return;
  }
  const shared = createSharedLabsDialog({
    titleOf: (labName) => labTitles.get(String(labName || '').replaceAll('@', '/')) || '',
  });
  sharedButton.addEventListener('click', () => shared.open());
}

// The lab tree: the student catalog, or every lab of the host (the exam-only and draft ones too)
// in debug mode; the lab selected stays selected when the new list holds it.
async function loadLabs() {
  const request = ++labsRequest;
  const all = currentMode() === 'debug';
  let labs;
  try {
    labs = await api.get(all ? '/api/labs?all=1' : '/api/labs');
  } catch (e) {
    if (request === labsRequest) {
      clear(treeElement);
      treeElement.append(el('p', {class: 'error'}, e.message));
      showReadme(null);
      offerDetails(null);
    }
    return;
  }
  if (request !== labsRequest) {
    return;   // a newer list is on its way
  }
  offerDetails(labs);
  labTitles.clear();
  placement.labEngines.clear();
  for (const lab of labs) {
    if (lab.name && lab.kind !== 'dir') {
      labTitles.set(lab.name, resolveText(lab.title) || '');
      const accepted = acceptedBy(lab);     // an instructor's list alone names them
      if (accepted) {
        placement.labEngines.set(lab.name, accepted);
      }
    }
  }
  if (selectedLab && !labs.some((lab) => lab.name === selectedLab)) {
    selectedLab = null;
    selectedElement.textContent = '';
    startButton.disabled = true;
  }
  if (!labs.some((lab) => lab.name)) {   // nothing, or the README of the top directory alone
    clear(treeElement);
    treeElement.append(el('p', {class: 'muted'}, _('No lab is available.')));
    showReadme(null);
    updatePlacement();
    return;
  }
  buildTree(treeElement, labs, {
    selected: selectedLab,
    onDirectory: showReadme,
    onSelect: (name) => {
      selectedLab = name;
      selectedElement.textContent = name;
      startButton.disabled = starting;
      updatePlacement();
    },
    onOpen: (name) => {
      selectedLab = name;
      selectedElement.textContent = name;
      updatePlacement();    // before the start: a choice this lab cannot run with is dropped
      start(name);
    },
  });
  updatePlacement();
  refreshCosts();   // the new tree has no cell
}

async function main() {
  await i18n.init();
  fillHosts();
  setupCosts();
  setupDetails();
  setupShared();
  startButton.addEventListener('click', () => {
    if (selectedLab) {
      start(selectedLab);
    }
  });
  // the list changes between the debug mode and the two others only
  let allLabs = currentMode() === 'debug';
  for (const radio of document.querySelectorAll('input[name="mode"]')) {
    radio.addEventListener('change', () => {
      const all = currentMode() === 'debug';
      if (all !== allLabs) {
        allLabs = all;
        loadLabs();
      }
    });
  }
  await loadLabs();
}

main();
