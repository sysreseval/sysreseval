// What the script of a lab adjusted when the project of an evaluation started: the record
// kept in each archive of that project ({attributes: {name: value}, flavor, script}), read
// for the dialogs of an evaluation (adjusted_parameters.js).  Pure: no page, no translation.

function isTable(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// The value of a parameter as it is shown: the JSON text of it (true, 1, ["20%","30%"], "4h").
export function adjustedValue(value) {
  const text = JSON.stringify(value);
  return text === undefined ? '' : text;
}

// [{name, value}] of *record*: its attributes in the order of their names, then the flavor
// when the project started with the one of the script; null when there is no record (a
// project whose lab names no script, or whose script adjusted nothing), [] for a record
// that adjusts nothing.
export function adjustedEntries(record) {
  if (!isTable(record)) {
    return null;
  }
  const attributes = isTable(record.attributes) ? record.attributes : {};
  const entries = Object.keys(attributes).sort()
    .map((name) => ({name, value: adjustedValue(attributes[name])}));
  if (record.flavor !== undefined && record.flavor !== null) {
    entries.push({name: 'flavor', value: adjustedValue(record.flavor)});
  }
  return entries;
}

// The script that answered, '' when the record does not name it.
export function adjustedScript(record) {
  return isTable(record) && typeof record.script === 'string' ? record.script : '';
}
