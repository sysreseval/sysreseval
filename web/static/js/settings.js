// The settings of the user, kept in localStorage (the Qt GUI keeps them in ~/.config/sysreseval):
// the content font size (Informations, Questions, Log), the terminal font size and colours,
// the keys that copy and paste in the terminals and the copy on selection, the schema options,
// the word wrap, the details of the labs shown or not on the Open page.
// (The theme of the pages is not one of them: the portal keeps it in a cookie, theme.js.)
// The content font size is applied through the CSS variable --content-font-size; the other
// values are read by the views through get() / onChange().

import {COPY_KEYS} from './terminal_keys.js';

const STORAGE_KEY = 'sreweb.settings';
const MIN_FONT_SIZE = 6;
const MAX_FONT_SIZE = 48;

const DEFAULTS = {
  content_font_size: 12,
  terminal_font_size: 12,
  // the colours of the terminals: 'theme' (black on white on a light page, white on black on a
  // dark one), or one of the two schemes whatever the theme: 'black_on_white', 'white_on_black'
  terminal_colors: 'theme',
  // the keys that copy and paste in a terminal, a Mac apart (terminal_keys.js): 'shift'
  // (Ctrl+Shift+C / Ctrl+Shift+V), or 'plain' (Ctrl+C with a selection and Ctrl+V as well)
  terminal_copy_keys: 'shift',
  terminal_copy_on_select: false,             // the text selected with the mouse in a terminal copied at once
  word_wrap: true,
  schema_curved: false,
  schema_sep: 3,
  schema_icons: false,
  lab_details: false,                         // the Details button of the Open page, as the user left it
};

// A setting stored under another name before: read from it until the new name is stored (the
// Details button of the Open page was its Languages button at first).
const FORMER_NAMES = {lab_details: 'lab_languages'};

const FONT_SIZES = ['content_font_size', 'terminal_font_size'];
const TERMINAL_COLORS = ['theme', 'black_on_white', 'white_on_black'];
// The settings that are one word of a list: another value, stored or given, is the default.
const CHOICES = {terminal_colors: TERMINAL_COLORS, terminal_copy_keys: COPY_KEYS};
// Before the themes the colours of the terminals were the setting terminal_color_scheme, black
// on white unless the user chose white on black.  Only that choice is carried over: a stored
// black on white cannot be told from the default of then (every setting is stored as soon as
// one changes), and following the theme is black on white on a light page anyway.
const FORMER_TERMINAL_SCHEME = 'terminal_color_scheme';

let values = {...DEFAULTS};
const listeners = {};   // name -> [callback]

function load() {
  try {
    const stored = JSON.parse(window.localStorage.getItem(STORAGE_KEY) || '{}');
    if (stored && typeof stored === 'object') {
      for (const name of Object.keys(DEFAULTS)) {
        const key = name in stored ? name : FORMER_NAMES[name];
        if (key in stored && typeof stored[key] === typeof DEFAULTS[name]) {
          values[name] = stored[key];
        }
      }
      for (const name of Object.keys(CHOICES)) {
        if (!CHOICES[name].includes(values[name])) {
          values[name] = DEFAULTS[name];
        }
      }
      if (!('terminal_colors' in stored) && stored[FORMER_TERMINAL_SCHEME] === 'white_on_black') {
        values.terminal_colors = 'white_on_black';
      }
    }
  } catch (e) {
    values = {...DEFAULTS};
  }
}

function store() {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(values));
  } catch (e) {
    // private browsing: the settings last for the page only
  }
}

export function get(name) {
  return values[name];
}

export function set(name, value) {
  if (!(name in DEFAULTS)) {
    throw new Error(`unknown setting ${name}`);
  }
  if (FONT_SIZES.includes(name)) {
    value = Math.max(MIN_FONT_SIZE, Math.min(MAX_FONT_SIZE, Number(value) || DEFAULTS[name]));
  }
  if (name in CHOICES && !CHOICES[name].includes(value)) {
    value = DEFAULTS[name];
  }
  if (values[name] === value) {
    return;
  }
  values[name] = value;
  store();
  if (name === 'content_font_size') {
    applyCssVariables();
  }
  for (const callback of listeners[name] || []) {
    callback(value);
  }
}

// The colour scheme of the terminals ('black_on_white' or 'white_on_black') on a page drawn
// dark or not: the one the user chose, else the one that fits the theme of the page.
export function terminalScheme(dark) {
  if (values.terminal_colors !== 'theme') {
    return values.terminal_colors;
  }
  return dark ? 'white_on_black' : 'black_on_white';
}

// Called with the new value every time the setting changes.
export function onChange(name, callback) {
  (listeners[name] = listeners[name] || []).push(callback);
}

export function applyCssVariables() {
  document.documentElement.style.setProperty('--content-font-size', values.content_font_size + 'px');
}

load();
applyCssVariables();
