// The lab tree of the Open page, built from the entries of GET /api/labs in their order, the
// display order of the CLI (`sre list --with-titles`: a directory entry right before its content,
// the sub-directories of a directory before its labs, each group in the "name" or "manual" order
// of its titles.json); the "title" mode is sorted here, by label in the language of the page.
// The directories are collapsible (<details>, closed at first like the Qt dialog); a directory
// or a lab shows its title, else its name (without ".py" for a lab).
//
// In the "manual" mode the titles.json of a directory may cut its entries into groups headed by a
// subtitle: the first entry of such a group carries it (subtitle: a text or {language: text}),
// a row of that text is drawn right before the entry, and the sub-directories and the labs of
// the directory come in the order of the entries, group after group, no longer the
// sub-directories first.
//
// A directory entry may carry the README of its directory (readme_html: {language: html}, ""
// being README.md, rendered by the agent), and the entry without name is the top of the lab
// directory, kept for its README only: the Open page shows the README of the directory being
// browsed under the tree (buildTree onDirectory).
//
// A lab entry may carry the details of the lab, told by the titles.json of its directory: the
// languages the lab exists in (languages: [code, ...], the lab's own language first) and
// whether its projects can be saved and restored (save_restore: true; the portal leaves the key
// out for a user who cannot save a project on the site).  They are drawn after the lab, in
// elements the style sheet only shows in a tree with the class "with-details" (the Details
// button of the Open page).

import {el} from './ui.js';
import {_, resolveText, currentLanguage} from './i18n.js';

const KIND_DIR = 'dir';
const KIND_LAB = 'lab';
const SORT_TITLE = 'title';
const SORT_MANUAL = 'manual';
const SUBTITLE_KEY = 'subtitle';
const README_KEY = 'readme_html';
const README_DEFAULT = '';        // the language of README.md
const README_FALLBACK = 'en';
const LANGUAGES_KEY = 'languages';
const LANGUAGES_SEPARATOR = ' ';
const SAVE_RESTORE_KEY = 'save_restore';

function newNode(kind, segment, name, label) {
  return {kind, segment, name, label, titled: false, childSort: 'name', readme: '', subtitle: '',
          languages: [], saveRestore: false, dirs: [], leaves: [], children: []};
}

// Whether a lab entry says the projects of the lab can be saved and restored: true itself,
// nothing else (an older host, a titles.json without the option, a user who cannot save).  Pure.
export function savable(entry) {
  return Boolean(entry) && entry[SAVE_RESTORE_KEY] === true;
}

// The languages of a lab entry as they are shown: the texts of its list, in their order; nothing
// for an entry that tells none (an older host, a titles.json without them).  Pure.
export function languageCodes(value) {
  return Array.isArray(value) ? value.filter((code) => typeof code === 'string' && code) : [];
}

// The README a user of the language lang reads among {language: html} (the rule of
// SRE.common.resolve_readme with the languages [lang, "en"]): the variant of their language,
// else README.md, else the English variant, else any variant (by language code); '' without
// any text.  README.md comes before the other variants: it is the text of everybody without a
// variant of their own.  Pure.
export function pickReadme(readme, lang = currentLanguage()) {
  if (!readme || typeof readme !== 'object') {
    return '';
  }
  const text = (key) => (typeof readme[key] === 'string' ? readme[key] : '');
  for (const key of [lang, README_DEFAULT, README_FALLBACK, ...Object.keys(readme).sort()]) {
    if (typeof key === 'string' && text(key)) {
      return text(key);
    }
  }
  return '';
}

// The tree of the entries: {kind, segment, name, label, titled, childSort, readme, subtitle,
// languages: [code] (a lab: the languages it exists in, [] when its entry tells none),
// saveRestore: bool (a lab: its entry says its projects can be saved and restored),
// dirs: [node], leaves: [node], children: [node]}, the lists in display order: children is the
// content of a directory as it is drawn, its sub-directories (dirs) then its labs (leaves), or,
// in the "manual" mode, both in the order of the entries.  readme: the html of the README of a
// directory (the root included: the entry without name) in the language lang, '' without one;
// subtitle: the text of the row drawn right before the node, '' without one; lang: the
// language of the "title" sort and of the README (the page's by default).
// Pure: importable without a document.
export function labTree(labs, lang = currentLanguage()) {
  const root = newNode(KIND_DIR, '', '', '');
  const dirOf = (node, segment, name) => {
    let dir = node.dirs.find((d) => d.segment === segment);
    if (!dir) {
      dir = newNode(KIND_DIR, segment, name, segment);
      node.dirs.push(dir);
      node.children.push(dir);
    }
    return dir;
  };
  for (const entry of labs) {
    if (!entry.name) {
      root.readme = pickReadme(entry[README_KEY], lang);   // the top of the lab directory: no node
      continue;
    }
    const parts = entry.name.split('/');
    let node = root;
    for (let i = 0; i < parts.length - 1; i++) {
      node = dirOf(node, parts[i], parts.slice(0, i + 1).join('/'));
    }
    const segment = parts[parts.length - 1];
    const title = resolveText(entry.title);
    node.childSort = entry.sort || 'name';
    const subtitle = entry.sort === SORT_MANUAL ? resolveText(entry[SUBTITLE_KEY]) : '';
    if (entry.kind === KIND_DIR) {
      const dir = dirOf(node, segment, entry.name);
      dir.label = title || segment;
      dir.titled = Boolean(title);
      dir.readme = pickReadme(entry[README_KEY], lang);
      dir.subtitle = subtitle;
    } else {
      const leaf = newNode(KIND_LAB, segment, entry.name, title || segment.replace(/\.py$/, ''));
      leaf.titled = Boolean(title);
      leaf.subtitle = subtitle;
      leaf.languages = languageCodes(entry[LANGUAGES_KEY]);
      leaf.saveRestore = savable(entry);
      node.leaves.push(leaf);
      node.children.push(leaf);
    }
  }
  orderNodes(root, lang);
  return root;
}

function orderNodes(node, lang) {
  if (node.childSort === SORT_TITLE) {
    const byLabel = (a, b) => a.label.localeCompare(b.label, lang, {sensitivity: 'base', numeric: true})
                              || a.name.localeCompare(b.name);
    node.dirs.sort(byLabel);
    node.leaves.sort(byLabel);
  }
  if (node.childSort !== SORT_MANUAL) {
    node.children = [...node.dirs, ...node.leaves];   // "manual": the order of the entries
  }
  for (const dir of node.dirs) {
    orderNodes(dir, lang);
  }
}

// labs: [{name, title, kind, sort, readme_html?}]; onSelect(name) on a click, onOpen(name) on a
// double click; selected: the name of the lab drawn selected from the start (the selection kept
// across a rebuild of the tree), its directories opened, when the list holds it.
// A lab is `li.leaf > button.lab[data-lab=<its name>]`: what the Open page hangs the costs of
// the lab on (open.js); a lab that tells its languages has `span.lab-languages` (their codes)
// right after its button, and, in a list where a lab at least can be saved and restored, every
// lab then has `span.lab-save`: the word of that mark, which shows on the labs that have the
// feature only (the others carry it with the class "none", invisible and hidden from a screen
// reader: the same width on every row, so that what stands at its left and at its right lines
// up whatever the language of the page).  Both are hidden by the style sheet outside a tree
// `.with-details`.  A subtitle is `li.subtitle`, a row of text right before the first entry of
// its group: nothing to click.
// onDirectory(node) (optional) follows the directory being browsed, node being its node of
// labTree (node.readme: the html of its README, '' without one): the root when the tree is
// built (the directory of the lab drawn selected when there is one), a directory when it is
// opened, the directory holding it when it is closed, the directory of a lab when the lab is
// clicked.
export function buildTree(container, labs, {onSelect, onOpen, selected: initial = null, onDirectory = null}) {
  let selected = null;
  let browsed = null;      // the directory of the lab drawn selected
  const saveMarks = labs.some((lab) => lab && lab.kind !== KIND_DIR && savable(lab));
  const saveMark = (leaf) => {
    if (!saveMarks) {
      return null;
    }
    return leaf.saveRestore
      ? el('span', {class: 'lab-save', title: _('A project of this lab can be saved, and restored later')}, _('save'))
      : el('span', {class: 'lab-save none', 'aria-hidden': 'true'}, _('save'));
  };
  const browse = (node) => {
    if (onDirectory) {
      onDirectory(node);
    }
  };
  const renderDir = (node, dir) => {
    const summary = el('summary', {}, dir.label, dir.titled ? el('small', {}, ' ' + dir.segment) : null);
    const details = el('details', {}, summary, render(dir));
    // on the click, not on "toggle": that event comes later, and also for the directories
    // opened below for the lab drawn selected; details.open is still the state before the click
    summary.addEventListener('click', () => browse(details.open ? node : dir));
    return el('li', {class: 'dir'}, details);
  };
  const renderLeaf = (node, leaf) => {
    const button = el('button', {type: 'button', class: 'lab', title: leaf.name, dataset: {lab: leaf.name}},
                      leaf.label, leaf.titled ? el('small', {}, ' ' + leaf.segment.replace(/\.py$/, '')) : null);
    if (initial !== null && leaf.name === initial) {
      selected = button;
      browsed = node;
      button.setAttribute('aria-selected', 'true');
    }
    button.addEventListener('click', () => {
      if (selected) {
        selected.removeAttribute('aria-selected');
      }
      selected = button;
      button.setAttribute('aria-selected', 'true');
      onSelect(leaf.name);
      browse(node);
    });
    button.addEventListener('dblclick', () => onOpen(leaf.name));
    return el('li', {class: 'leaf'}, button,
              leaf.languages.length
                ? el('span', {class: 'lab-languages'}, leaf.languages.join(LANGUAGES_SEPARATOR)) : null,
              saveMark(leaf));
  };
  function render(node) {
    const list = el('ul');
    for (const child of node.children) {
      if (child.subtitle) {
        list.append(el('li', {class: 'subtitle'}, child.subtitle));
      }
      list.append(child.kind === KIND_DIR ? renderDir(node, child) : renderLeaf(node, child));
    }
    return list;
  }
  const root = labTree(labs);
  container.textContent = '';
  container.append(render(root));
  for (let details = selected ? selected.closest('details') : null; details;
       details = details.parentElement ? details.parentElement.closest('details') : null) {
    details.open = true;
  }
  browse(browsed || root);
}
