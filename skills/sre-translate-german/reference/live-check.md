# Live check on a test host

Optional: the offline build of the tests already renders every German text. Worth it when the user offers a test
host, or when the code edits touched more than texts (a refactored solution helper). Count ~16 minutes for 12 routing
labs, one at a time.

1. **The host**: only one the user named for it, a Linux host with `sre` installed in `/opt/sre`. Look before touching
   anything: `hostname; who; docker ps -q | wc -l; ls -d /var/tmp/sre-*` (other people's stages and projects: leave
   them alone, and never run `sre wipe`). The images the labs use must be there (`docker images | grep <image>`);
   never prune or retag images you did not build.
2. **The stage** (on your machine, from the repository root):
   `venv/bin/python <skill>/scripts/stage.py <scratch>/stage.tgz /var/tmp/sre-run-de <lab.py>...` — the committed
   HEAD of src / lib / sbin, your lab files, `live_de.py`, a `params.py` pointing into the run directory.
3. **On the host** (as root, the tarball copied to `/var/tmp/sre-stage-de.tgz`; an unknown host key: ask the user,
   then accept it once with `-o StrictHostKeyChecking=accept-new`, never `=no` for a known host whose key changed):
   ```
   test ! -e /var/tmp/sre-stage-de && test ! -e /var/tmp/sre-run-de
   mkdir /var/tmp/sre-stage-de && tar -xzf /var/tmp/sre-stage-de.tgz -C /var/tmp/sre-stage-de
   chown -R root:root /var/tmp/sre-stage-de && ln -s /opt/sre/venv /var/tmp/sre-stage-de/venv
   mkdir -p /var/tmp/sre-run-de/pub/projects /var/tmp/sre-run-de/home /var/tmp/sre-run-de/archives
   chown -R sre: /var/tmp/sre-run-de && chmod 755 /var/tmp/sre-run-de/pub/projects && chmod 700 /var/tmp/sre-run-de/archives
   /var/tmp/sre-stage-de/sbin/sre check /var/tmp/sre-stage-de/lab/<path of one lab>
   ```
   (`sre check` takes the lab path as its argument; `-p` is for `start`.)
4. **The run**: a background command on your machine holding the ssh session —
   `ssh -o ServerAliveInterval=30 root@<host> 'cd /var/tmp/sre-stage-de && venv/bin/python live_de.py <lab path under lab/>...' > <scratch>/live.jsonl 2> <scratch>/live.log`
   — and wait for its end (no polling, no waiting loop on the host). For a run longer than the ssh
   connection may last, start it as a unit of the host instead (`systemd-run --unit sre-live-de --working-directory=/var/tmp/sre-stage-de …`
   writing into the run directory) and read the files afterwards. A unit has no `LOGNAME`, from which sre takes the
   user: `live_de.py` gives `LOGNAME` / `USER` / `HOME` the account's values when they are missing.
5. **Reading**: one JSON line per lab: `total` = (grade, max, bonus, bonus max), `evaluations` (routing labs may need
   a second or third evaluation to converge after `final`, as ospf and bgp did), `below` (elements under their
   maximum), `language.problems` (texts of `info.json` without German or equal to another language).
6. **Cleanup**, guarded on the empty projects directory (never on `ps … | grep <path>`, which matches its own command
   line): `test -z "$(ls -A /var/tmp/sre-run-de/pub/projects)" && rm -rf /var/tmp/sre-stage-de /var/tmp/sre-run-de`,
   then the tarball. Tell the user what was left (a host key now known, nothing else).
