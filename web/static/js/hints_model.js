// The hints of a lab as the pages count and name them, computed without the page (run by the
// tests under a JS runtime).  A question of the project view that has hints tells how many levels
// it has (`hints`) and how many its student took (`hints_used`); the text of the question holds
// the levels taken and no other: the agent never sends the text of a level before it is taken.
// An archive lists the hints taken when it was written ([{question, level, at, title, levels}],
// the title as the lab gives it: a text or a table of translations); the key is missing for a
// lab without hints.

import {_, format} from './i18n.js';

// a count of the API: a whole number above 0, else 0
function count(value) {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : 0;
}

// {levels, taken} of a question; {levels: 0, taken: 0} for a question without hints
export function hintsOf(question) {
  const q = question && typeof question === 'object' ? question : {};
  const levels = count(q.hints);
  return {levels, taken: Math.min(count(q.hints_used), levels)};
}

// the same over the questions of a project
export function hintsOfProject(project) {
  const questions = project && Array.isArray(project.questions) ? project.questions : [];
  const total = {levels: 0, taken: 0};
  for (const question of questions) {
    const one = hintsOf(question);
    total.levels += one.levels;
    total.taken += one.taken;
  }
  return total;
}

// How many of the levels taken in a project its student took in another project of the same lab
// (`hints_transferred` of a question, which its host gave it then: never more than the question
// has taken); 0 for a project view that does not tell.
export function hintsElsewhere(project) {
  const questions = project && Array.isArray(project.questions) ? project.questions : [];
  let total = 0;
  for (const question of questions) {
    const q = question && typeof question === 'object' ? question : {};
    total += Math.min(count(q.hints_transferred), hintsOf(q).taken);
  }
  return total;
}

// the sentence of the Evaluation tab that says so; '' when there is none
export function hintsElsewhereNote(elsewhere) {
  return count(elsewhere)
    ? format(_('Taken in another project of this lab: {count}'), {count: elsewhere})
    : '';
}

// What the next hint of a question costs and what those taken cost, as the agent wrote it in
// the language of the user (`hint_cost`); '' for a question whose hints are free, and for the
// project view of an agent that does not tell.
export function hintCostOf(question) {
  const q = question && typeof question === 'object' ? question : {};
  return typeof q.hint_cost === 'string' ? q.hint_cost : '';
}

// the button of the hints of a question: the level a click takes, or that none is left
export function hintButtonText({levels, taken}) {
  return taken < levels
    ? format(_('Show hint {level} of {total}'), {level: taken + 1, total: levels})
    : _('All hints shown');
}

// what the Evaluation tab says of the hints of a lab that says nothing of them itself
export function hintsNote({levels, taken}) {
  return format(_('Hints taken: {taken} of {total}'), {taken, total: levels});
}

// The hints of a row of the Watch page ({used, levels}, null for a lab without hints, missing
// from the row of an older agent): the text of its cell and the value its column sorts on.
export function watchHintsText(hints) {
  if (!hints || typeof hints !== 'object' || !count(hints.levels)) {
    return '';
  }
  return `${Math.min(count(hints.used), hints.levels)} / ${hints.levels}`;
}

export function watchHintsRank(hints) {
  return watchHintsText(hints) ? Math.min(count(hints.used), hints.levels) : -1;
}

// The hints taken as a list tells them (an archive, or the agent for the last evaluation of a
// project): [{question, title, level, of, at, elsewhere}] in the order taken, `title` through
// resolve() (a text or a table of translations; the hash of the question when the list names
// none), `of` the "2 / 3" of the level among those of the question (the level alone when the
// list does not tell how many), `at` the time as the host wrote it, date and time apart,
// `elsewhere` whether the hint was taken in another project of the lab and given to this one (the
// entry then names that project: `from`).  null when *hints* is no list: a lab without hints.
export function hintEntries(hints, resolve) {
  if (!Array.isArray(hints)) {
    return null;
  }
  const entries = [];
  for (const hint of hints) {
    if (!hint || typeof hint !== 'object' || !count(hint.level)) {
      continue;
    }
    const question = typeof hint.question === 'string' ? hint.question : '';
    const title = hint.title === undefined || hint.title === null ? '' : resolve(hint.title);
    const levels = count(hint.levels);
    entries.push({question, title: title || question, level: hint.level,
                  of: levels ? `${hint.level} / ${levels}` : String(hint.level),
                  at: typeof hint.at === 'string' ? hint.at.replace('T', ' ') : '',
                  elsewhere: typeof hint.from === 'string' && hint.from !== ''});
  }
  return entries;
}
