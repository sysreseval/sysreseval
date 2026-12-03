// The Data tab of a debug project, for an instructor: the Data of the lab for this project (the
// fields of its data.json: addresses, secrets, the values drawn), as indented JSON, the way
// `sre cat --data` prints the Data of an archive and the Archives page shows it.  Read once when
// the tab is first shown (GET {api_base}/data): the file is written when the project starts and
// never again.  The servers decide who is sent it (the portal and the agent: instructors only, a
// debug project only); the tab is listed for nobody else.  Nothing of this pane is told to the
// spectators of a presentation: the tab reports no scroll position (it has none of the two scroll
// functions of the other tabs), and project.js publishes neither the pointer nor a selection of
// this tab (presentOutgoing).

import * as api from '../api.js';
import {el} from '../ui.js';
import {pretty} from '../archive_file_view.js';

export function createDataTab(ctx) {
  const view = el('pre', {class: 'log-view data-view'});
  const pane = el('div', {class: 'pane no-scroll'}, view);
  let loaded = false;
  let loading = false;

  async function load() {
    if (loaded || loading) {
      return;
    }
    loading = true;
    try {
      const answer = await api.get(ctx.url('/data'));
      view.textContent = pretty(answer.data);
      loaded = true;
    } catch (e) {
      view.textContent = e.message;     // asked again the next time the tab is shown
    } finally {
      loading = false;
    }
  }

  return {
    id: 'data',
    element: pane,
    show() {
      load();
    },
    hide() {},
    update() {},
    reset() {
      loaded = false;
      view.textContent = '';
    },
  };
}
