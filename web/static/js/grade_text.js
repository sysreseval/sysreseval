// How the tables of the instructors write the result of a stored evaluation (a row of the
// archives table: the Archives page, the Evaluations tab of the Users page): its grade, its
// mark and its counts of errors and warnings.  Nothing here touches the DOM nor runs at module
// load.

import {formatNumber} from './ui.js';

// "12.5 / 20"
export function gradeText(row) {
  return `${formatNumber(row.grade)} / ${formatNumber(row.max_grade)}`;
}

// "14 / 20", the mark alone for a lab without a maximum, '' for a lab without a mark
export function markText(row) {
  if (row.mark === null || row.mark === undefined) {
    return '';
  }
  return row.maximum_mark === null || row.maximum_mark === undefined
    ? formatNumber(row.mark) : `${formatNumber(row.mark)} / ${formatNumber(row.maximum_mark)}`;
}

// "errors / warnings", '' for a run without either
export function errorsText(row) {
  return row.errors || row.warnings ? `${row.errors || 0} / ${row.warnings || 0}` : '';
}
