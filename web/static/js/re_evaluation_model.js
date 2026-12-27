// The re-evaluations (`sre re-eval --update-web`) as the Archives page tells them: in the dialog
// of an evaluation, whether its results are those of a re-evaluation, since when and from which
// pool host; in the notice of the page, the hosts whose re-evaluations the portal refused.
// Pure: no page, no translation.

function isTable(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// The date `sre re-eval` writes in an archive (2026-11-10T09:00:00.123456: the clock of its
// host, no zone) read as a local time, in milliseconds since the epoch; null for anything else.
function localTime(text) {
  const found = typeof text === 'string' ? /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)/.exec(text) : null;
  if (!found) {
    return null;
  }
  const [year, month, day, hours, minutes, seconds] = found.slice(1).map(Number);
  const time = new Date(year, month - 1, day, hours, minutes, seconds).getTime();
  return Number.isFinite(time) ? time : null;
}

// {at, host} of the details of a stored evaluation whose results were replaced by those of a
// re-evaluation; null for one that never was.  `host`: the pool host the re-evaluation came
// from, as the portal wrote it (`updated_from`); '' for a row replaced before the portal wrote
// it.  `at`, in milliseconds since the epoch: when the portal replaced the row (`updated_at`),
// else when the host says it graded again (`re_eval_date`); null when neither can be read.
export function reEvaluationOf(details) {
  if (!isTable(details)) {
    return null;
  }
  const host = typeof details.updated_from === 'string' ? details.updated_from : '';
  const applied = typeof details.updated_at === 'number' && Number.isFinite(details.updated_at)
    && details.updated_at > 0 ? details.updated_at * 1000 : null;
  if (!host && applied === null && !details.re_eval_date) {
    return null;
  }
  return {at: applied !== null ? applied : localTime(details.re_eval_date), host};
}

// [{host, count}] of the state of the table as GET /api/archives gives it (`database`): the
// hosts whose re-evaluations were refused lately, because a host replaces the evaluations of
// another one only when the site names it; [] when there is none, or a portal that tells none.
export function refusedHosts(status) {
  const refused = isTable(status) && isTable(status.collector) ? status.collector.refused : null;
  if (!Array.isArray(refused)) {
    return [];
  }
  return refused
    .filter((entry) => isTable(entry) && typeof entry.host === 'string' && entry.host !== ''
            && typeof entry.count === 'number' && Number.isFinite(entry.count) && entry.count > 0)
    .map((entry) => ({host: entry.host, count: entry.count}));
}

// These hosts in one line: a02 (3), b01 (1).
export function refusedText(hosts) {
  return hosts.map((entry) => `${entry.host} (${entry.count})`).join(', ');
}
