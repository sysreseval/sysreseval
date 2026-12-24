// The Evaluation tab: a "Start evaluation" button (POST {api_base}/eval) and the table of the
// grades the agent lays out (header labels and rows with their colours, from
// SRE/evaluation_table.py).  As in the Qt view, the button is hidden from the click until a new
// evaluation is allowed: "Evaluation started at {time}, running for {n} s" stands in its place
// while the evaluation runs, then the countdown "Next evaluation allowed in {n} s" while the
// lab's cooldown runs (render(), from the state alone).  Every open page of the project shows
// the evaluation that runs, not only the page that started it: the agent tells them (the
// `evaluation_running` event, the `evaluation` of the project for a page opened meanwhile:
// setRunning), with who started it; an older agent tells nothing and the page that clicked
// still shows its own.  An instructor on somebody
// else's project (ctx.helper) first sees the last archived evaluation of the project
// (GET {api_base}/evaluation), whoever ran it, and again after each evaluation (reload).  The
// owner, instructor or not, gets the student's tab: nothing loaded before the button, and the
// table its self-evaluation gives is kept (the letters of a lab hiding the marks, which no
// archive holds).  A spectator of a presentation (ctx.spectator, no button) shows the table of
// the presenter's page as it is (setTable: header, rows, caption), whichever of the two it is:
// the presenter's page calls ctx.onEvaluated() after each change of its table (present.js
// publishes getTable()).  The spectators follow the presenter's scroll (scroll.js), applied
// again once the table arrives.  On a shared project a self-evaluation spends the cooldown of
// everybody: the agent pushes the one somebody else ran (the `self_evaluation` event) and the tab
// shows it as its own, naming who ran it (pushed).  During an exam whose lab allows a number of
// self-evaluations, the button says how many are left and is gone with the last one
// (setSelfEvals: what the agent says with the project, with each evaluation and in its answer).
// For a lab with hints, between the bar and the table: what the lab says of its hints and of
// what they cost (the hints_text_html of the project, written by its lab file), or how many
// were taken when it says nothing (showHints); nothing for a lab without hints.

import * as api from '../api.js';
import {el, clear, toast} from '../ui.js';
import {_, format} from '../i18n.js';
import {renderEvaluationTable} from '../evaluation_table.js';
import {runningFrom, runningText, nextTick, selfEvalsFrom, startText} from '../evaluation_model.js';
import {paneScroll} from '../scroll.js';
import {hintsOfProject, hintsNote, hintsElsewhere, hintsElsewhereNote} from '../hints_model.js';
import {setLabHtml} from '../lab_html.js';

export function createEvaluationTab(ctx) {
  const button = el('button', {type: 'button', class: 'primary'}, _('Start evaluation'));
  // in place of the button: the evaluation that runs, then the countdown
  const status = el('span', {class: 'evaluation-status', hidden: true});
  const caption = el('p', {class: 'evaluation-caption muted', hidden: true});
  // the hints of the lab: its own text about them, or the count; hidden for a lab without hints
  const hints = el('div', {class: 'evaluation-hints content', hidden: true});
  const table = el('table', {class: 'grid evaluation'});
  const pane = el('div', {class: 'pane'}, el('div', {class: 'evaluation-bar'}, button, status), hints, caption, table);
  const scroll = paneScroll(pane);
  let columns = 3;
  let deadline = null;   // ms timestamp of the end of the cooldown
  let running = null;    // {since, by}: the evaluation that runs, as this page shows it
  let told = null;       // the same as the agent last said it (setRunning), null: none runs
  let selfEvals = null;  // {max, left}: the self-evaluations of the exam, null outside one
  let own = false;       // this page started an evaluation and waits for its answer
  let timer = null;
  let lastLoaded = false;
  let shown = false;
  let wantedScroll = null;   // a spectator: the presenter's scroll, applied again when the table arrives
  let current = null;        // {header, rows, caption, title}: the table shown, published to the spectators
  const spectator = Boolean(ctx.spectator);
  if (spectator) {
    button.hidden = true;
  }

  // the table and its caption (none: hidden), kept for the spectators of a presentation (getTable)
  function showTable(header, rows, captionText = '', title = '') {
    columns = renderEvaluationTable(table, header, rows);
    caption.textContent = captionText;
    caption.title = title;
    caption.hidden = !captionText;
    current = {header, rows, caption: captionText, title};
  }

  // the presenter's page: the spectators get the table as it is now
  function published() {
    if (ctx.onEvaluated) {
      ctx.onEvaluated();
    }
  }

  function errorRow(message) {
    clear(table);
    table.append(el('tbody', {}, el('tr', {}, el('td', {colspan: columns, class: 'error'},
                                                 format(_('Error: {error}'), {error: message})))));
  }

  function setDelay(seconds) {
    deadline = Date.now() + seconds * 1000;
    render();
  }

  // The button, or in its place the evaluation that runs with the seconds it has run for, the end
  // of those the exam allows, or the countdown of the cooldown: decided from the state alone
  // (running, selfEvals, deadline), and again at each second while one of them counts.  A
  // spectator has no button, and reads the rest.
  function render() {
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    const now = Date.now();
    if (running) {
      showStatus(runningText(running, now, ctx.login));
      timer = window.setTimeout(render, nextTick(running, now) + 5);
      return;
    }
    if (selfEvals && selfEvals.left === 0) {
      showStatus(_('No evaluation left in this exam'));
      return;
    }
    const remaining = deadline === null ? 0 : Math.ceil((deadline - now) / 1000);
    if (remaining > 0) {
      showStatus(format(_('Next evaluation allowed in {n} s'), {n: remaining}));
      timer = window.setTimeout(render, 1000);
      return;
    }
    deadline = null;
    status.hidden = true;
    button.textContent = startText(selfEvals);
    button.hidden = spectator;
  }

  // The hints of the project as its description tells them: the text of the lab (rendered by
  // the agent), which may tell the number taken and what it costs; without it, the count.
  function showHints(project) {
    const counts = hintsOfProject(project);
    hints.hidden = !counts.levels;
    clear(hints);
    if (!counts.levels) {
      return;
    }
    if (typeof project.hints_text_html === 'string' && project.hints_text_html) {
      setLabHtml(hints, project.hints_text_html);
    } else {
      hints.textContent = hintsNote(counts);
    }
    // the levels the student took in another project of this lab, which this one was given
    const elsewhere = hintsElsewhereNote(hintsElsewhere(project));
    if (elsewhere) {
      hints.append(el('p', {class: 'hints-elsewhere'}, elsewhere));
    }
  }

  function showStatus(text) {
    button.hidden = true;
    status.textContent = text;
    status.hidden = false;
  }

  // The evaluation that runs on the project as the agent says it ({elapsed, by}, null once it is
  // over).  While this page waits for the answer of its own evaluation it shows that one, from
  // its click: the agent's word is kept for the moment the answer comes (another evaluation that
  // took the project first, which the answer of this page's then says: "busy").
  function setRunning(evaluation) {
    told = runningFrom(evaluation, Date.now());
    if (!own) {
      running = told;
      render();
    }
  }

  // The self-evaluations of the exam as the agent says them; undefined (an answer of an older
  // agent, or one that does not tell them) changes nothing.
  function setSelfEvals(count) {
    if (count !== undefined) {
      selfEvals = selfEvalsFrom(count);
      render();
    }
  }

  // a helper: the last archived evaluation, with its date and the errors of the run
  async function loadLast() {
    lastLoaded = true;
    let data;
    try {
      data = await api.get(ctx.url('/evaluation'));
    } catch (e) {
      if (e.status === 404) {
        showTable([], [], _('No archived evaluation yet.'));
        published();
      } else if (e.status !== 403) {
        errorRow(e.message);
      }
      return;
    }
    const when = data.eval_date ? new Date(data.eval_date).toLocaleString() : '';
    let text = format(_('Last archived evaluation: {date}'), {date: when});
    if (data.error_count || data.warning_count) {
      text += ' — ' + format(_('{errors} error(s), {warnings} warning(s)'),
                             {errors: data.error_count || 0, warnings: data.warning_count || 0});
    }
    showTable(data.header || [], data.rows || [], text,
              (data.errors || []).map((e) => `${e.category}: ${e.text}`).join('\n'));
    scroll.setScroll(wantedScroll);
    published();
  }

  async function start() {
    if (own || running) {
      return;      // one evaluation at a time, whatever the button shows
    }
    own = true;
    running = {since: Date.now(), by: null};
    render();
    let data;
    let failure = null;
    try {
      data = await api.post(ctx.url('/eval'));
    } catch (e) {
      failure = e;
    }
    // the answer came: what runs now is what the agent last said (nothing, as a rule)
    own = false;
    running = told;
    if (failure) {
      if (failure.status === 429 && failure.data.retry_after) {
        deadline = Date.now() + Number(failure.data.retry_after) * 1000;
      } else if (failure.status === 409) {
        toast(_('The project is busy, try again later.'), {error: true});
      } else {
        errorRow(failure.message);
      }
      render();
      return;
    }
    setSelfEvals(data.exam_self_evals);
    const result = data.result || {};
    if (result.grades !== null && result.grades !== undefined) {
      showTable(data.header || [], data.rows || []);
      published();
    }
    // grades null: still in the cooldown, the previous table stays.  The wait is the agent's
    // word when it gives one, 0 included (an instructor's evaluation of somebody else's project
    // is followed by none, whatever delay of the lab sre prints in its result); the result is
    // read only for an agent that says nothing
    const said = data.delay_before_self_grade;
    const delay = Number((said === null || said === undefined ? result.delay_before_self_grade : said) || 0);
    if (delay > 0) {
      deadline = Date.now() + delay * 1000;
    }
    render();
  }

  button.addEventListener('click', start);
  return {
    id: 'evaluation',
    element: pane,
    show() {
      shown = true;
      if (ctx.helper && !lastLoaded) {
        loadLast();
      }
    },
    hide() {
      shown = false;
    },
    update(project) {
      setSelfEvals(project.exam_self_evals);
      showHints(project);
    },
    // the last archived evaluation again: a helper's page on the `evaluated` event (a periodic
    // evaluation, the student's, another instructor's); never the owner's page (project.js),
    // whose own table stays, nor a spectator's, which shows the presenter's table (setTable)
    reload() {
      lastLoaded = false;
      if (shown) {
        loadLast();
      }
    },
    // a shared project: the self-evaluation the owner or another participant just ran, as the
    // agent pushes it (the answer of POST eval in this page's language, and who ran it); the
    // cooldown that follows is the same for everybody
    pushed(ev) {
      const result = ev.result || {};
      const by = ev.by || {};
      if (result.grades !== null && result.grades !== undefined) {
        showTable(ev.header || [], ev.rows || [],
                  format(_('Evaluation run by {name}'), {name: by.fullname || by.login || ''}));
        published();
      }
      const delay = Number(ev.delay_before_self_grade || 0);
      if (delay > 0) {
        setDelay(delay);
      }
    },
    setRunning,
    setSelfEvals,
    // the presenter's page: the table shown, or null before any (published by present.js)
    getTable() {
      return current;
    },
    // a spectator's page: the table of the presenter's page, as it is
    setTable(t) {
      if (!t || typeof t !== 'object') {
        return;
      }
      showTable(t.header || [], t.rows || [], t.caption || '', t.title || '');
      scroll.setScroll(wantedScroll);
    },
    getScroll: scroll.getScroll,
    setScroll(anchor) {
      wantedScroll = anchor;
      scroll.setScroll(anchor);
    },
  };
}
