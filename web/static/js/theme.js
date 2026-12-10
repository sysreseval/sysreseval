// The theme of the pages: light (the look of before the themes, the default), dark, or the
// colour scheme the browser prefers ("system").  The choice is the browser's, kept by the portal
// in the cookie sreweb_theme (POST /api/theme, no identity needed: the sign-in page offers it
// too), and the page is drawn in it from its first paint without any script: the portal writes
// <html data-theme> and the media of the <link id="theme-dark"> of the dark sheet (sre-dark.css,
// the dark value of every colour variable of sre.css), "not all" / "all" /
// "(prefers-color-scheme: dark)".  Choosing another theme (the select of the top bar) changes
// that media: no reload, the terminals and the rest of the page stay as they are.  The other
// pages of the browser (other tabs, the iframe of a presentation) are told through a
// BroadcastChannel and follow at once; a page opened later reads the cookie.
//
// What CSS cannot follow asks here: isDark() is what the page is drawn in now, onChange(callback)
// is called with it when it changes (another theme chosen, or the colour scheme of the browser
// while the theme follows it): the terminals of a page whose colours follow the theme, the
// schema, which the agent draws for one theme.  No _() here: the labels of the select are the
// template's.

import * as api from './api.js';
import {toast} from './ui.js';

export const THEMES = ['light', 'dark', 'system'];
// The media of the dark sheet for each theme (portal/session.py THEME_MEDIA).
export const MEDIA = {light: 'not all', dark: 'all', system: '(prefers-color-scheme: dark)'};
const CHANNEL = 'sreweb.theme';

const listeners = [];
let watched = null;     // the media query of the theme, listened to
let drawn = null;       // isDark() as the listeners last heard it
let channel = null;

const sheet = () => document.getElementById('theme-dark');

// The theme chosen: 'light', 'dark' or 'system'.
export function current() {
  const name = document.documentElement.dataset.theme;
  return THEMES.includes(name) ? name : 'light';
}

// Whether the page is drawn dark now: the dark sheet applies.  A page without that sheet (served
// by a portal of before the themes) is light.
export function isDark() {
  const link = sheet();
  return Boolean(link) && window.matchMedia(link.media || 'all').matches;
}

// Called with isDark() every time it changes.
export function onChange(callback) {
  listeners.push(callback);
}

function notify() {
  const dark = isDark();
  if (dark === drawn) {
    return;
  }
  drawn = dark;
  for (const callback of listeners) {
    callback(dark);
  }
}

// The colour scheme of the browser may change while the theme follows it.
function watch() {
  if (watched) {
    watched.removeEventListener('change', notify);
  }
  watched = window.matchMedia(MEDIA[current()]);
  watched.addEventListener('change', notify);
}

// The page takes the theme *name*; an unknown name is ignored.
export function apply(name) {
  if (!THEMES.includes(name)) {
    return;
  }
  document.documentElement.dataset.theme = name;
  const link = sheet();
  if (link) {
    link.media = MEDIA[name];
  }
  const select = document.getElementById('theme-select');
  if (select) {
    select.value = name;
  }
  watch();
  notify();
}

// The user chose *name*: this page and the other pages of the browser take it now, the portal
// keeps it for the pages to come.
export async function choose(name) {
  if (!THEMES.includes(name)) {
    return;
  }
  apply(name);
  if (channel) {
    channel.postMessage(name);
  }
  try {
    await api.post('/api/theme', {theme: name});
  } catch (e) {
    toast(e.message, {error: true});
  }
}

// Wires the select of the top bar and the other pages of the browser, once, when the module
// loads (base.js imports it on every page; the tabs that ask isDark() import it too).
function setup() {
  drawn = isDark();
  watch();
  if (typeof window.BroadcastChannel === 'function') {
    channel = new window.BroadcastChannel(CHANNEL);
    channel.addEventListener('message', (event) => apply(event.data));
  }
  const select = document.getElementById('theme-select');
  if (select) {
    select.addEventListener('change', () => choose(select.value));
  }
}

if (typeof document !== 'undefined') {
  setup();
}
