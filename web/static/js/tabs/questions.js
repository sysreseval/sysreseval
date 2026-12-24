// The Questions tab: the titles on the left (in the order of the lab), the current question on
// the right: its description, then a text area (text question), the form of its chunks (form
// question) or nothing (a display-only question).  The answers are saved 500 ms after the last
// change (PUT {api_base}/answers); an answers event (a state applied, a save of another page of
// the project: the instructor helping writes the student's answers too) refreshes the current
// widget without saving again, the changes not sent yet kept on top.  A spectator of a
// presentation (ctx.spectator) reads the answers (ctx.answersReadonly(): nothing is saved) and
// cannot choose the question either: the presenter's choice is applied (setSelected), and on
// the presenter's page every choice calls ctx.onViewChange().  The spectators follow the
// presenter's scroll of the description (or the form) and of the list of titles (scroll.js).
//
// The hints of a question (hint() texts of the lab): a question that has some tells how many
// levels (`hints`) and how many its student took (`hints_used`), and its text holds the levels
// taken and no other.  Above the question a button takes the next level (POST {api_base}/hints
// {question, level}; the agent has sre write it, then the project comes back with the text),
// after a question when the lab says what its hints cost (hint_dialog.js).  The students of
// the project take its hints: its owner and the participants of a shared project; the button is
// shown disabled to an instructor helping and to a spectator, who read how many were taken.
// The panel is drawn again at each new description of the project (a hint taken on another
// page of it): the field that had the keyboard keeps it, with its caret, and the text of the
// question stays where it was scrolled.

import * as api from '../api.js';
import * as settings from '../settings.js';
import {el, clear, toast} from '../ui.js';
import {_, format} from '../i18n.js';
import {Form} from '../form.js';
import {setLabHtml} from '../lab_html.js';
import {scrollAnchor, applyScrollAnchor} from '../scroll.js';
import {hintsOf, hintsOfProject, hintButtonText, hintCostOf} from '../hints_model.js';
import {confirmHint} from '../hint_dialog.js';

const TYPE_DUMMY = 0;
const TYPE_TEXT = 1;
const TYPE_FORM = 2;
const SAVE_DELAY = 500;   // ms

export function createQuestionsTab(ctx) {
  const list = el('ul', {class: 'question-list'});
  const panel = el('div', {class: 'question-panel'});
  const pane = el('div', {class: 'pane no-scroll'}, el('div', {class: 'questions'}, list, panel));

  let questions = [];
  let currentHash = null;
  let answers = {};          // hash -> stored value (a string; JSON text for a form)
  let pending = {};          // hash -> value to send (a string, or the object of a form)
  let timer = null;
  let saving = null;         // the promise of the PUT in progress
  let widget = null;         // {kind: 'text', textarea} | {kind: 'form', form} | null
  let wordWrap = settings.get('word_wrap');
  const spectator = Boolean(ctx.spectator);
  let wanted = null;         // a spectator: the presenter's question, until the list holds it
  let hintsTextHtml = '';    // what the lab says of its hints: the question asked before one is taken
  let taking = false;        // a hint is being asked for (one at a time)
  let hintError = null;      // {hash, message}: the refusal of the last hint asked, shown with its question
  let hintBar = null;        // the bar of the hints of the question shown, null when it has none

  settings.onChange('word_wrap', (wrap) => {
    wordWrap = wrap;
    const text = panel.querySelector('.question-text');
    if (text) {
      text.classList.toggle('nowrap', !wrap);
    }
    if (widget && widget.kind === 'text') {
      widget.textarea.classList.toggle('nowrap', !wrap);
      if (wrap) {
        widget.textarea.removeAttribute('wrap');
      } else {
        widget.textarea.setAttribute('wrap', 'off');
      }
    } else if (widget && widget.kind === 'form') {
      widget.form.setWordWrap(wrap);
    }
  });

  // -- saving -----------------------------------------------------------------------------
  function changed(hash, value) {
    if (ctx.answersReadonly && ctx.answersReadonly()) {
      return;
    }
    // value: the string of a text question, the answers object of a form
    answers[hash] = typeof value === 'string' ? value : JSON.stringify(value);
    pending[hash] = value;
    if (timer) {
      window.clearTimeout(timer);
    }
    timer = window.setTimeout(flush, SAVE_DELAY);
  }

  async function flush() {
    timer = null;
    if (saving) {
      // a PUT is running: the next one goes after it
      timer = window.setTimeout(flush, SAVE_DELAY);
      return;
    }
    const patch = pending;
    pending = {};
    if (!Object.keys(patch).length) {
      return;
    }
    saving = ctx.putAnswers(patch);
    try {
      await saving;
    } catch (e) {
      toast(e.message, {error: true});
      pending = {...patch, ...pending};   // sent again with the next change
    } finally {
      saving = null;
    }
  }

  // The answers of the server with the changes not sent yet on top (ours win).
  function withPending(values) {
    const merged = {...(values || {})};
    for (const [hash, value] of Object.entries(pending)) {
      merged[hash] = typeof value === 'string' ? value : JSON.stringify(value);
    }
    return merged;
  }

  // -- display ------------------------------------------------------------------------------
  function parsedForm(hash) {
    try {
      const value = JSON.parse(answers[hash] || '{}');
      return value && typeof value === 'object' ? value : {};
    } catch (e) {
      return {};
    }
  }

  function renderCurrent() {
    clear(panel);
    widget = null;
    hintBar = null;
    const question = questions.find((q) => q.question_hash === currentHash);
    if (!question) {
      return;
    }
    renderQuestion(question);
    drawHintBar();
  }

  function renderQuestion(question) {
    const type = question.question_type;
    const hash = question.question_hash;
    if (type === TYPE_FORM) {
      const container = el('div', {class: 'question-text content'});
      panel.append(container);
      const form = new Form(container, question.chunks || [], {
        wordWrap,
        onChange: (values) => changed(hash, values),
      });
      form.setAnswers(parsedForm(hash));
      widget = {kind: 'form', form};
      setReadonly(container);
      return;
    }
    const text = el('div', {class: 'question-text content' + (wordWrap ? '' : ' nowrap')});
    setLabHtml(text, question.description_html);
    panel.append(text);
    if (type === TYPE_DUMMY) {
      return;
    }
    const textarea = el('textarea', {class: 'answer' + (wordWrap ? '' : ' nowrap'),
                                     placeholder: _('Write your answer here...')});
    if (!wordWrap) {
      textarea.setAttribute('wrap', 'off');
    }
    textarea.value = answers[hash] || '';
    textarea.addEventListener('input', () => changed(hash, textarea.value));
    panel.append(textarea);
    setReadonly(panel);
    widget = {kind: 'text', textarea};
  }

  // a spectator reads the answers: every control of the question is disabled
  function setReadonly(container) {
    if (!(ctx.answersReadonly && ctx.answersReadonly())) {
      return;
    }
    for (const control of container.querySelectorAll('input, select, textarea, button')) {
      control.disabled = true;
    }
  }

  // -- hints ------------------------------------------------------------------------------
  // The hints are taken by the students of the project: its owner and, when it is shared, its
  // participants.  Not by an instructor helping (the agent refuses: what a hint costs is the
  // student's to decide), nor by who watches a presentation.
  function mayTakeHints() {
    return !spectator && !ctx.helper && !(ctx.answersReadonly && ctx.answersReadonly());
  }

  // The bar of the question shown, above its text, from the state alone: the level its button
  // takes (or that none is left), disabled while a hint is asked for, what that level costs
  // when the hints of the question cost points (`hint_cost`, a text of the agent), and the
  // refusal of the last one asked for this question.  Nothing for a question without hints.
  function drawHintBar() {
    if (hintBar) {
      hintBar.remove();
      hintBar = null;
    }
    const question = questions.find((q) => q.question_hash === currentHash);
    const counts = hintsOf(question);
    if (!question || !counts.levels) {
      return;
    }
    const hash = question.question_hash;
    const left = counts.taken < counts.levels;
    const button = el('button', {type: 'button', class: 'hint-button',
                                 title: left && !mayTakeHints() ? _('The hints of a project are taken by its student.') : null},
                      hintButtonText(counts));
    button.disabled = !left || taking || !mayTakeHints();
    button.addEventListener('click', () => takeHint(hash, counts.taken + 1, counts.levels));
    const message = hintError && hintError.hash === hash ? hintError.message : '';
    const cost = hintCostOf(question);
    hintBar = el('div', {class: 'hint-bar'}, button, el('span', {class: 'hint-cost', hidden: !cost}, cost),
                 el('span', {class: 'hint-error error', hidden: !message}, message));
    panel.prepend(hintBar);
  }

  async function takeHint(hash, level, total) {
    if (taking || !mayTakeHints()) {
      return;
    }
    taking = true;
    hintError = null;
    drawHintBar();
    try {
      const asked = questions.find((q) => q.question_hash === hash);
      if (hintsTextHtml && !(await confirmHint({level, total, html: hintsTextHtml, cost: hintCostOf(asked)}))) {
        return;
      }
      const data = await api.post(ctx.url('/hints'), {question: hash, level});
      // the project with the text of the level: applied without waiting for the event of the
      // agent, unless that event came first with more (the hints of a project only grow)
      if (data && data.project && ctx.projectChanged
          && hintsOfProject(data.project).taken >= hintsOfProject({questions}).taken) {
        ctx.projectChanged(data.project);
      }
    } catch (e) {
      hintError = {hash, message: format(_('The hint could not be shown: {error}'), {error: e.message})};
    } finally {
      taking = false;
      drawHintBar();
      // the button was replaced while it had the keyboard: the next level is one key away
      const next = hintBar ? hintBar.querySelector('button:not(:disabled)') : null;
      if (next && (!document.activeElement || document.activeElement === document.body)) {
        next.focus({preventScroll: true});
      }
    }
  }

  // -- the panel drawn again ----------------------------------------------------------------
  // What has the keyboard in the tab, to give it back once the list and the panel are drawn
  // again: a title of the list, the answer field (with its caret and its scroll), the button
  // of the hints.
  function focusMark() {
    const active = document.activeElement;
    if (!active || !pane.contains(active)) {
      return null;
    }
    if (list.contains(active)) {
      return {title: active.dataset.hash};
    }
    if (hintBar && hintBar.contains(active)) {
      return {hint: true};
    }
    let field = null;
    if (widget && widget.kind === 'text' && active === widget.textarea) {
      field = '';
    } else if (widget && widget.kind === 'form') {
      for (const [name, input] of Object.entries(widget.form.inputs)) {
        if (input === active) {
          field = name;
        }
      }
    }
    if (field === null) {
      return null;
    }
    return {field, start: active.selectionStart, end: active.selectionEnd, direction: active.selectionDirection,
            scroll: active.scrollTop};
  }

  function giveFocusBack(mark) {
    if (!mark) {
      return;
    }
    let target = null;
    if (mark.title !== undefined) {
      target = [...list.querySelectorAll('button')].find((button) => button.dataset.hash === mark.title);
    } else if (mark.hint) {
      target = hintBar ? hintBar.querySelector('button') : null;
    } else if (widget && widget.kind === 'text' && mark.field === '') {
      target = widget.textarea;
    } else if (widget && widget.kind === 'form') {
      target = widget.form.inputs[mark.field];
    }
    if (!target || target.disabled) {
      return;
    }
    target.focus({preventScroll: true});
    if (typeof mark.start === 'number' && typeof mark.end === 'number') {
      try {
        target.setSelectionRange(mark.start, mark.end, mark.direction || 'none');
      } catch (e) {
        // a field without a caret (a checkbox, a select)
      }
    }
    if (mark.scroll) {
      target.scrollTop = mark.scroll;
    }
  }

  function select(hash) {
    currentHash = hash;
    for (const button of list.querySelectorAll('button')) {
      button.setAttribute('aria-selected', button.dataset.hash === hash ? 'true' : 'false');
    }
    renderCurrent();
    if (ctx.onViewChange) {
      ctx.onViewChange();
    }
  }

  function renderList() {
    clear(list);
    for (const question of questions) {
      const button = el('button', {type: 'button', dataset: {hash: question.question_hash}},
                        question.title || _('Untitled'));
      button.disabled = spectator;     // the presenter chooses the question
      button.addEventListener('click', () => select(question.question_hash));
      list.append(el('li', {}, button));
    }
  }

  const known = (hash) => hash !== null && questions.some((q) => q.question_hash === hash);

  return {
    id: 'questions',
    element: pane,
    show() {},
    hide() {},
    update(project) {
      // the question shown stays as its reader left it: the keyboard, and the scroll of its text
      const before = currentHash;
      const mark = focusMark();
      const shownText = panel.querySelector('.question-text');
      const scrolled = shownText ? shownText.scrollTop : 0;
      hintsTextHtml = typeof project.hints_text_html === 'string' ? project.hints_text_html : '';
      questions = [...(project.questions || [])].sort((a, b) => (a.order || 0) - (b.order || 0));
      answers = withPending(ctx.getAnswers());
      renderList();
      let hash = known(currentHash) ? currentHash : (questions.length ? questions[0].question_hash : null);
      if (known(wanted)) {
        hash = wanted;
        wanted = null;
      }
      select(hash);
      if (hash !== before) {
        return;
      }
      const text = panel.querySelector('.question-text');
      if (text && scrolled) {
        text.scrollTop = scrolled;
      }
      giveFocusBack(mark);
    },
    // a spectator: the presenter's question (kept until the list holds it)
    setSelected(hash) {
      if (!hash || hash === currentHash) {
        return;
      }
      if (known(hash)) {
        select(hash);
      } else {
        wanted = hash;
      }
    },
    getSelected() {
      return currentHash;
    },
    // the presenter's position in the tab: the description (or the form) of the question, which
    // renderCurrent() creates anew with every question, and the list of titles
    getScroll() {
      return {text: scrollAnchor(panel.querySelector('.question-text')), list: scrollAnchor(list)};
    },
    setScroll(position) {
      if (!position || typeof position !== 'object') {
        return;
      }
      applyScrollAnchor(panel.querySelector('.question-text'), position.text);
      applyScrollAnchor(list, position.list);
    },
    // the answers changed on the server (a state applied, another tab of the browser)
    setAnswers(values) {
      answers = withPending(values);
      if (!widget || currentHash === null) {
        return;
      }
      if (widget.kind === 'text') {
        if (widget.textarea.value !== (answers[currentHash] || '')) {
          widget.textarea.value = answers[currentHash] || '';
        }
      } else {
        widget.form.setAnswers(parsedForm(currentHash));
      }
    },
  };
}
