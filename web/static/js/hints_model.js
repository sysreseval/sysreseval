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

// a number of levels taken as the API tells it: a whole number from 0, else null
function taken(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null;
}

// How many levels of hints the student had taken when an archived evaluation ran: `hints_taken`
// of a row of the Archives page (the portal counts the list of the archive).  null for the
// evaluation of a lab without hints, and for a row that does not tell.  An archive lists the
// hints taken and not how many its lab offers: there is no "of 5" here.
export function evaluationHintsTaken(row) {
  return row && typeof row === 'object' ? taken(row.hints_taken) : null;
}

// the text of its cell: "3", "0" for a lab with hints none of which was taken, '' when it tells none
export function evaluationHintsText(row) {
  const number = evaluationHintsTaken(row);
  return number === null ? '' : String(number);
}

// The same number from the list of an archive (the details of a row: hintEntries below, so that
// the number is the one of the rows the dialog of the evaluation lists); null for no list.
export function listHintsTaken(hints) {
  const entries = hintEntries(hints, () => '');
  return entries === null ? null : entries.length;
}

// The hints of an entry of a lab summary: {used, levels} as a row of the Watch page tells them
// (the levels taken now, of those the lab offers), or {used} alone (an archived evaluation: the
// levels taken then).  {taken, levels} with levels 0 when the entry does not tell how many the
// lab offers; null for an entry that tells nothing (a lab without hints).
export function summaryHints(hints) {
  if (!hints || typeof hints !== 'object') {
    return null;
  }
  const levels = count(hints.levels);
  const used = taken(hints.used);
  if (levels) {
    return {taken: Math.min(used === null ? 0 : used, levels), levels};
  }
  return used === null ? null : {taken: used, levels: 0};
}

// the text of its cell: "2 / 5", "3" when the levels of the lab are not known, '' for none
export function summaryHintsText(hints) {
  const told = summaryHints(hints);
  if (told === null) {
    return '';
  }
  return told.levels ? `${told.taken} / ${told.levels}` : String(told.taken);
}

// The statistics of that column over the hints of the entries of a summary: `max`, the most
// levels a project is offered (null when no entry tells), and `average`, the mean of the levels
// taken over the entries that tell their hints (null when none does).
export function summaryHintsStats(list) {
  const told = (Array.isArray(list) ? list : []).map(summaryHints).filter((hints) => hints !== null);
  const levels = told.map((hints) => hints.levels).filter((number) => number > 0);
  return {max: levels.length ? Math.max(...levels) : null,
          average: told.length ? told.reduce((sum, hints) => sum + hints.taken, 0) / told.length : null};
}

// What an evaluation would have given without any hint: `grade_without_hints` and
// `mark_without_hints` beside its `max_grade` and `maximum_mark` (the last evaluation of a row of
// the Watch page, a row of the Archives page).  An evaluation tells them only when the hints of
// its lab cost points; they are for instructors, no page of a student gets them.
function finite(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

// the grade without hints of *evaluation*, or null when it tells none
export function gradeWithoutHints(evaluation) {
  return evaluation && typeof evaluation === 'object' ? finite(evaluation.grade_without_hints) : null;
}

// the text of its cell ("15.6 / 20"), '' when the evaluation tells none; number(value): how a
// grade is written (formatNumber of ui.js)
export function withoutHintsText(evaluation, number) {
  const grade = gradeWithoutHints(evaluation);
  if (grade === null) {
    return '';
  }
  const max = finite(evaluation.max_grade);
  return max === null ? number(grade) : `${number(grade)} / ${number(max)}`;
}

// the tooltip of that cell: the mark without hints, null when the evaluation tells none
export function withoutHintsTitle(evaluation, number) {
  const mark = gradeWithoutHints(evaluation) === null ? null : finite(evaluation.mark_without_hints);
  if (mark === null) {
    return null;
  }
  const maximum = finite(evaluation.maximum_mark);
  return maximum === null
    ? format(_('Mark without hints: {mark}'), {mark: number(mark)})
    : format(_('Mark without hints: {mark} / {maximum}'), {mark: number(mark), maximum: number(maximum)});
}

// the value its column sorts on: the share of the maximum, below everything when it tells none
export function withoutHintsRank(evaluation) {
  const grade = gradeWithoutHints(evaluation);
  if (grade === null) {
    return -Infinity;
  }
  const max = finite(evaluation.max_grade);
  return max ? grade / max : grade;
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
