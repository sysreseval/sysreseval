// The grading worksheet of a Moodle assignment, for the files mode of the Moodle dialog of the
// Archives page: a Moodle where no password can be given to the page (single sign-on).  The
// instructor downloads the worksheet from the assignment ("Download grading worksheet": one row
// per participant) and gives it to the dialog, which sends it nowhere; the dialog gives back the
// same worksheet with the grades written in, and a zip of the PDF reports named so that Moodle
// hands each to its student ("Upload grading worksheet", "Upload feedback files in a zip").
// Pure functions (no DOM, no request): tested under a JavaScript runtime.
//
// What Moodle does with the two files (read in its source, 4.5 and main):
// - the worksheet is a CSV text in UTF-8, separated by commas, whose first row names the columns
//   in the language of the teacher; Moodle finds its own columns back by these names when the
//   file is uploaded, and a row that has not the cells of the first one refuses the whole file.
//   So nothing but grade cells is touched: the text given back is the text received with those
//   cells replaced, the same character for character everywhere else;
// - a grade is read with the decimal sign of the teacher's language, where a point is accepted
//   in every language and a comma only where it is the sign (elsewhere "12,5" is read 12): the
//   grades are written with a point;
// - an empty grade cell leaves the grade of the student as it is;
// - the identifier of a row is a word and a number ("Participant 4711"), and that number is what
//   Moodle reads in the name of a feedback file: <text without _>_<number>_<plugin: two words>_
//   <file name>, the text before the number being ignored.

import {formatGrade} from './moodle_model.js';

// why a file is not taken (WorksheetError.code)
export const NOT_TEXT = 'text';              // not a UTF-8 text
export const NOT_WORKSHEET = 'worksheet';    // no table, or no column of participant identifiers
export const IRREGULAR = 'irregular';        // a row without the cells of the first one (detail: its number)

export const NO_COLUMN = -1;
// the plugin a feedback file is named after: the files Moodle gives a teacher to annotate and
// send back are named so, and the import stores a file named so as a feedback file
export const FEEDBACK_PLUGIN = 'assignsubmission_file';

const BOM = '﻿';
const QUOTE = '"';
const DELIMITERS = [',', ';', '\t'];
const MIN_COLUMNS = 3;
const IDENTIFIER = /^(\D*?)\s*(\d+)$/;
const NUMBER = /^\d+(?:[.,]\d+)?$/;
const EMAIL = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

// the names Moodle gives the columns in English, French and German (compared without case nor
// accents); a worksheet in another language is read by what its columns hold
const KNOWN = {
  id: ['identifier', 'identifiant', 'id'],
  fullname: ['full name', 'nom complet', 'vollstandiger name'],
  email: ['email address', 'adresse de courriel', 'e-mail-adresse'],
  username: ['username', "nom d'utilisateur", 'anmeldename'],
  grade: ['grade', 'note', 'bewertung'],
};

export class WorksheetError extends Error {
  constructor(code, detail = '') {
    super(code);
    this.code = code;
    this.detail = detail;
  }
}

// the text of a worksheet file (a Uint8Array); its byte order mark stays the first character,
// so that encodeWorksheet() gives the bytes back
export function decodeWorksheet(bytes) {
  try {
    return new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes);
  } catch (e) {
    throw new WorksheetError(NOT_TEXT);
  }
}

export function encodeWorksheet(text) {
  return new TextEncoder().encode(text);
}

// the rows of a CSV text: [[{text, start, end}]], `start` and `end` being the place of the cell
// in the text, its quotes included.  Read as Moodle reads it: a cell in quotes may hold the
// separator, line ends and doubled quotes; an empty line is no row
export function parseCsv(text, delimiter) {
  const rows = [];
  const length = text.length;
  const ends = (at) => at >= length || text[at] === delimiter || text[at] === '\n' || text[at] === '\r';
  let at = text.startsWith(BOM) ? 1 : 0;
  let row = [];
  while (at <= length) {
    const start = at;
    let value = '';
    if (text[at] === QUOTE) {
      at += 1;
      for (;;) {
        const close = text.indexOf(QUOTE, at);
        if (close < 0) {                    // never closed: up to the end of the text
          value += text.slice(at);
          at = length;
          break;
        }
        value += text.slice(at, close);
        at = close + 1;
        if (text[at] !== QUOTE) {
          break;
        }
        value += QUOTE;
        at += 1;
      }
    }
    const rest = at;
    while (!ends(at)) {
      at += 1;
    }
    row.push({text: value + text.slice(rest, at), start, end: at});
    if (at < length && text[at] === delimiter) {
      at += 1;
      continue;
    }
    if (row.length > 1 || row[0].end > row[0].start) {
      rows.push(row);
    }
    row = [];
    at += text[at] === '\r' && text[at + 1] === '\n' ? 2 : 1;
  }
  return rows;
}

function normalized(name) {
  return name.normalize('NFKD').replace(/[̀-ͯ]/g, '').replace(/[’ʼ]/g, "'").toLowerCase()
    .replace(/\s+/g, ' ').trim();
}

function isKnown(key, name) {
  return KNOWN[key].includes(normalized(name));
}

function column(sheet, index) {
  return sheet.records.map((record) => record[index].text.trim());
}

// a number as Moodle writes one in a worksheet, with the decimal sign of either kind
export function parseNumber(value) {
  const cleaned = String(value).trim();
  return NUMBER.test(cleaned) ? Number(cleaned.replace(',', '.')) : null;
}

// the column of the participant identifiers: in every row the same word then a number, each
// number once.  A column of plain numbers (a student number) is one only under Moodle's name
function identifierColumn(sheet) {
  const candidates = [];
  for (let index = 0; index < sheet.header.length; index += 1) {
    const parts = column(sheet, index).map((value) => IDENTIFIER.exec(value));
    if (parts.every((part) => part && Number.isSafeInteger(Number(part[2])))
        && new Set(parts.map((part) => part[1])).size === 1
        && new Set(parts.map((part) => Number(part[2]))).size === parts.length) {
      candidates.push({index, word: parts[0][1], known: isKnown('id', sheet.header[index])});
    }
  }
  const found = candidates.find((c) => c.known) || candidates.find((c) => c.word !== '');
  return found ? found.index : NO_COLUMN;
}

// the worksheet of a text: {text, delimiter, header: [names], records: [[cell]], id (the column
// of the identifiers), numbers (the participant number of each record)}; a WorksheetError when
// the text is not one
export function readWorksheet(text) {
  let best = null;
  for (const delimiter of DELIMITERS) {
    const rows = parseCsv(text, delimiter);
    const width = rows.length ? rows[0].length : 0;
    if (width >= MIN_COLUMNS && (!best || width > best.width)) {
      best = {delimiter, rows, width};
    }
  }
  if (!best || best.rows.length < 2) {
    throw new WorksheetError(NOT_WORKSHEET);
  }
  const odd = best.rows.findIndex((row) => row.length !== best.width);
  if (odd >= 0) {
    throw new WorksheetError(IRREGULAR, String(odd + 1));
  }
  const [header, ...records] = best.rows;
  const sheet = {text, delimiter: best.delimiter, header: header.map((cell) => cell.text.trim()), records};
  sheet.id = identifierColumn(sheet);
  if (sheet.id === NO_COLUMN) {
    throw new WorksheetError(NOT_WORKSHEET);
  }
  sheet.numbers = column(sheet, sheet.id).map((value) => Number(IDENTIFIER.exec(value)[2]));
  return sheet;
}

// the maximum of the grades when `grade` is the grade column: Moodle writes it in the next
// column, the same number in every row.  null when that column holds anything else (the
// assignment is graded with a scale, or not at all)
export function maximumOf(sheet, grade) {
  if (grade < 0 || grade + 1 >= sheet.header.length) {
    return null;
  }
  const values = column(sheet, grade + 1).map(parseNumber);
  return values.every((value) => value !== null && value > 0 && value === values[0]) ? values[0] : null;
}

function looksLikeGrades(sheet, index) {
  const max = maximumOf(sheet, index);
  return max !== null && column(sheet, index).every((value) => {
    const grade = value === '' ? 0 : parseNumber(value);
    return grade !== null && grade <= max;
  });
}

// the columns of a worksheet the dialog uses, {fullname, email, username, grade}: an index, or
// NO_COLUMN.  By Moodle's names where they are known; else the addresses are where most cells
// are addresses, the grades are before a column holding one number, the names follow the
// identifiers.  A user name is never guessed: a report goes by itself to the student of that name
export function guessColumns(sheet) {
  const width = sheet.header.length;
  const named = (key) => sheet.header.findIndex((name, index) => index !== sheet.id && isKnown(key, name));
  let email = named('email');
  if (email === NO_COLUMN) {
    let most = 0;
    for (let index = 0; index < width; index += 1) {
      const values = index === sheet.id ? [] : column(sheet, index).filter(Boolean);
      const addresses = values.filter((value) => EMAIL.test(value)).length;
      if (addresses > most && addresses * 2 >= values.length) {
        most = addresses;
        email = index;
      }
    }
  }
  let grade = named('grade');
  for (let index = 0; grade === NO_COLUMN && index + 1 < width; index += 1) {
    if (index !== sheet.id && index !== email && looksLikeGrades(sheet, index)) {
      grade = index;
    }
  }
  const username = named('username');
  let fullname = named('fullname');
  const next = sheet.id + 1;
  if (fullname === NO_COLUMN && next < width && ![email, grade, username].includes(next)
      && column(sheet, next).every((value) => value !== '' && parseNumber(value) === null)) {
    fullname = next;
  }
  return {fullname, email, username, grade};
}

// the participants of the worksheet as the dialog matches them: [{id (the participant number),
// fullname, email, username}], by name
export function participantsOf(sheet, columns) {
  const cell = (record, index) => (index >= 0 ? record[index].text.trim() : '');
  return sheet.records
    .map((record, row) => ({id: sheet.numbers[row], fullname: cell(record, columns.fullname),
                            email: cell(record, columns.email), username: cell(record, columns.username), idnumber: ''}))
    .sort((a, b) => a.fullname.localeCompare(b.fullname) || a.id - b.id);
}

// the grade each participant has in the worksheet: Map participant number -> grade
export function gradesOf(sheet, columns) {
  const grades = new Map();
  if (columns.grade >= 0) {
    sheet.records.forEach((record, row) => {
      const grade = parseNumber(record[columns.grade].text);
      if (grade !== null) {
        grades.set(sheet.numbers[row], grade);
      }
    });
  }
  return grades;
}

// the text of the worksheet with the grades of `grades` (Map participant number -> points)
// written in the grade cell of their rows, with a point as the decimal sign; every other
// character is the one of the text read
export function fillWorksheet(sheet, columns, grades) {
  let filled = '';
  let at = 0;
  sheet.records.forEach((record, row) => {
    const grade = grades.get(sheet.numbers[row]);
    if (grade === undefined || columns.grade < 0) {
      return;
    }
    const cell = record[columns.grade];
    filled += sheet.text.slice(at, cell.start) + formatGrade(grade);
    at = cell.end;
  });
  return filled + sheet.text.slice(at);
}

// the signs a name loses in the name of a file: the ASCII ones but the point and the hyphen (an
// underscore would move the participant number, the others are those file systems and Moodle
// refuse or rewrite), the control characters, the curly apostrophes
const NAME_SIGNS = /[\u0000-\u001f\u007f!"#$%&'()*+,/:;<=>?@[\\\]^_`{|}~\u2018\u2019]/g;

// the name of the feedback file `file` of a participant in the zip given to Moodle.  Moodle
// reads the participant number between the first two underscores and ignores what is before:
// the name of the student is there for the instructor, as letters, digits, spaces, points and
// hyphens (a name starting with a point or a tilde is passed over as a hidden file)
export function feedbackFileName(participant, file) {
  const name = String(participant.fullname || '').normalize('NFC').replace(NAME_SIGNS, ' ')
    .replace(/\s+/g, ' ').trim().replace(/^[.\s]+/, '');
  return `${name || 'student'}_${participant.id}_${FEEDBACK_PLUGIN}_${file}`;
}
