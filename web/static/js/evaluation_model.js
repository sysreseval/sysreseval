// The evaluation that runs on a project, as the Evaluation tab says it in place of its button:
// "Evaluation started at 14:03:22, running for 12 s", the words of the Qt GUI, with who started
// it when that is somebody else.  Pure (i18n.js only): tabs/evaluation.js keeps the state and
// the timer, the texts and the seconds are computed here.

import {_, format} from './i18n.js';

// A time of the clock of the browser as HH:MM:SS on 24 hours, as the Qt GUI writes it
// (toLocaleTimeString gives "2:03:22 PM" in some browsers).
export function clockTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

// What the agent says of the evaluation that runs ({elapsed: seconds, by: {login, fullname}}, the
// `evaluation_running` event and the `evaluation` of the project) as the page keeps it:
// {since: ms on the clock of the page, by}.  The agent gives the seconds it has run for, not a
// date: the clock of the browser may differ from the clock of the host.  null for anything else.
export function runningFrom(evaluation, now) {
  if (!evaluation || typeof evaluation !== 'object') {
    return null;
  }
  const elapsed = Number(evaluation.elapsed);
  const who = evaluation.by && typeof evaluation.by === 'object' ? evaluation.by : null;
  return {
    since: now - (Number.isFinite(elapsed) && elapsed > 0 ? elapsed * 1000 : 0),
    by: who ? {login: typeof who.login === 'string' ? who.login : '',
               fullname: typeof who.fullname === 'string' ? who.fullname : ''} : null,
  };
}

// The whole seconds an evaluation has run for.
export function runningSeconds(running, now) {
  return Math.max(0, Math.floor((now - running.since) / 1000));
}

// The milliseconds until that count changes: the next tick of the display.
export function nextTick(running, now) {
  return 1000 - (Math.max(0, now - running.since) % 1000);
}

// The message: `by` is named unless it is the user of the page (`login`) or unknown.
export function runningText(running, now, login) {
  const values = {time: clockTime(new Date(running.since)), n: runningSeconds(running, now)};
  const by = running.by;
  if (by && by.login && by.login !== login) {
    return format(_('Evaluation started at {time} by {name}, running for {n} s'),
                  {...values, name: by.fullname || by.login});
  }
  return format(_('Evaluation started at {time}, running for {n} s'), values);
}

// The self-evaluations the lab allows during an exam ({max, used, left}, the `exam_self_evals` of
// the project, of the `evaluation_running` event and of the answer of POST eval), null outside an
// exam and for anything else.  Only what is shown: the agent decides.
export function selfEvalsFrom(count) {
  if (!count || typeof count !== 'object' || !Number.isInteger(count.max) || !Number.isInteger(count.left)) {
    return null;
  }
  return {max: count.max, left: Math.max(0, count.left)};
}

// The text of the button: with what is left during an exam.
export function startText(selfEvals) {
  return selfEvals ? format(_('Start evaluation ({left} of {max} left)'), selfEvals) : _('Start evaluation');
}
