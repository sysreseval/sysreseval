"""Continuous integration and deployment: a forge, its pipelines, a registry and two Docker hosts.

The students are Alice, a developer of Acme. One network ``lan`` (a switch):

- ``git``: Forgejo 15 (web interface, Git over HTTP, Actions, container registry) at ``http://git:3000/``,
  organisation ``acme`` (owner ``alice``, team ``developers`` with ``bob``), the accounts ``alice`` (the
  student), ``bob`` (reviewer and release manager) and ``ci-bot`` (a machine account); the action
  ``actions/checkout`` is mirrored there (``DEFAULT_ACTIONS_URL = self``: the lab has no Internet access);
- ``runner``: forgejo-runner (label ``docker`` → the job image ``sre/ci-job:13``: Debian 13 with git,
  node, python3, pytest, flake8, the Docker client) and its own Docker daemon, whose socket the jobs get;
- ``staging``, ``prod``: Docker hosts deployed to over SSH, account ``deploy`` (group docker);
- ``dev``: the student's workstation (git, ssh, curl, Firefox).

The five are ``sysreseval/devops13`` 1.42 (Forgejo, forgejo-runner, the job root filesystem and the
checkout bundle came with it); git, runner, staging and prod run systemd, privileged.

Parts (100 + 6), each on its own repository of ``acme``, so that each stands alone: 1 ``handbook`` the
Git workflow on a forge (protected branch, pull request, review, merge) 12 · 2 ``calc`` a first workflow
(lint and tests on push and pull request, a required check, a red pull request) 16 · 3 ``api`` an image
built and pushed to the registry, tagged with the commit 16 · 4 ``deploy-staging`` deployment over SSH
with a deploy key, smoke test 16 · 5 ``shop`` production on protected tags, a failed release and its
rollback by a manual run 16 · 6 ``notify`` a token leaked in the history: revoked, replaced by a secret,
history rewritten 12 · 7 ``inventory`` a red pipeline to repair 12 · bonus ``toolkit`` a release with its
artifact made by the pipeline 6.

States: ``initial`` sets the forge up (``lib/forgejo_tool.py init`` / ``setup``: accounts, organisation,
repositories with a history of fixed dates, the leaked token of ci-bot, the secrets of ``shop``, the
mirror of the checkout action, the runner's registration), starts the runner, pushes the images
``acme/web`` 1.0 / 1.1 and ``acme/shop`` v1.0.0 / v1.1.0 (whose ``/health`` answers 500).  Each
``solve_partN`` writes its actions (commits, pull requests, reviews, tags, tokens, secrets...) and runs them
with the tool as alice, bob or ci-bot, waiting for the runs; ``final`` does all of them.

Grading: one snapshot of the forge (``forgejo_tool.py snapshot``: refs, files, workflows, protections, pull
requests and reviews, commit statuses with their author, secrets, runs and jobs from the database with the
lines of their logs matching a few patterns, packages, image labels from the registry, releases and their
assets, the tokens of ci-bot, the status of the leaked token) and a probe of staging and prod (containers,
the application, the SSH logins of ``deploy`` from the runner's address).  Helpers: ``lib/forgejo.py``.

Written in English first (``default_language = "en"``); the French is in ``_TRANSLATIONS['fr']``, keyed by the
English texts (the code blocks and the texts written on the machines stay English).
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from forgejo import (CHECKOUT_BUNDLE, IMPORT_JOB_IMAGE_CMD, SUCCESS, FAILURE, deploy_probe_cmd, git_blob_sha,
                     init_forge, install_tool, parse_deploy_probe, parse_snapshot, run_actions, setup_forge,
                     snapshot_cmd, start_runner, status_pattern_matches)
from docker_helpers import start_docker, load_images
from ips import random_ipv4networks
from net_config import set_net_config_entry
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from utils import random_password

default_language = "en"
tr = make_tr(default_language)

title = tr("CI/CD: continuous integration and deployment with Forgejo Actions",
           fr="CI/CD : intégration et déploiement continus avec Forgejo Actions")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

IMAGE = sre_docker_image("devops13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# memory (docker stats: usage - inactive_file) on x07 after the solutions: git 180 MiB, runner 174 MiB idle and up
# to ~650 MiB while it builds images, staging 148, prod 176, dev 3 (about MiB / 4, like the other DevOps labs)
GIT_WEIGHT = 45
RUNNER_WEIGHT = 100
HOST_WEIGHT = 45
MACHINES = ("git", "runner", "staging", "prod", "dev")

ORG = "acme"
ADMIN = "sre-admin"
FORGE_URL = "http://git:3000"
REGISTRY = "git:3000"
APP_PORT = 8080
DEPLOY_USER = "deploy"
DAVE = "Dave Moreau <dave@acme.test>"
ALICE = "Alice Martin <alice@acme.test>"
BOB = "Bob Lee <bob@acme.test>"

R_HANDBOOK, R_CALC, R_API, R_STAGING, R_SHOP, R_NOTIFY, R_INVENTORY, R_TOOLKIT = (
    f"{ORG}/handbook", f"{ORG}/calc", f"{ORG}/api", f"{ORG}/deploy-staging", f"{ORG}/shop", f"{ORG}/notify",
    f"{ORG}/inventory", f"{ORG}/toolkit")
REPOS = (R_HANDBOOK, R_CALC, R_API, R_STAGING, R_SHOP, R_NOTIFY, R_INVENTORY, R_TOOLKIT)

CONTRIBUTING_LINE = "Every change to main goes through a reviewed pull request."
WEB_TAGS = ("1.0", "1.1")
SHOP_TAGS = ("v1.0.0", "v1.1.0")
CALC_TESTS = 4
INVENTORY_TESTS = 4
LEAK_FILE = "notify.ini"
LEAK_AUTHOR = "dave@acme.test"
TOOLKIT_TAG = "v0.3.0"

# ---------------------------------------------------------------------------
# the content of the repositories (English: what the machines hold)
# ---------------------------------------------------------------------------

HANDBOOK_README = """# Acme handbook

How the Acme team works: onboarding, releases, contributions.
"""
HANDBOOK_ONBOARDING = """# Onboarding

1. Ask for an account on the forge (http://git:3000/).
2. Clone the repositories of the organisation acme.
3. Read the release process (releases.md).
"""
HANDBOOK_RELEASES = """# Releases

A release is a tag vMAJOR.MINOR.PATCH on main. Only the release manager creates them.
"""
CONTRIBUTING = f"""# Contributing

{CONTRIBUTING_LINE}
"""

SETUP_CFG_CALC = """[flake8]
max-line-length = 100
exclude = .git,__pycache__

[tool:pytest]
pythonpath = .
testpaths = tests
"""
CALC_PY = '''"""Small helpers of the Acme shop: sums, means and prices."""


def add(a, b):
    return a + b


def mean(values):
    if not values:
        raise ValueError("mean of an empty list")
    return sum(values) / len(values)


def round_price(value):
    """Round a price to the cent, halves away from zero (0.125 -> 0.13)."""
    cents = int(abs(value) * 100 + 0.5)
    return (cents if value >= 0 else -cents) / 100
'''
CALC_PY_BROKEN = '''"""Small helpers of the Acme shop: sums, means and prices."""


def add(a, b):
    return a + b


def mean(values):
    if not values:
        raise ValueError("mean of an empty list")
    return sum(values) / len(values)


def round_price(value):
    """Round a price to the cent with the built-in round()."""
    return round(value, 2)
'''
CALC_TESTS_PY = '''import pytest

from calc import add, mean, round_price


def test_add():
    assert add(2, 3) == 5


def test_mean():
    assert mean([1, 2, 3, 4]) == 2.5


def test_mean_of_nothing():
    with pytest.raises(ValueError):
        mean([])


def test_round_price():
    assert round_price(0.125) == 0.13
    assert round_price(-0.125) == -0.13
    assert round_price(2.5) == 2.5
'''
CALC_README = """# calc

Helpers of the shop. Tests: `python3 -m pytest`, style: `flake8`.
"""

API_PY = '''"""The Acme API: a JSON document on /, 200 on /health."""
import http.server
import json
import os

VERSION = os.environ.get("APP_VERSION", "dev")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = {"status": "ok"}
        else:
            body = {"app": "api", "version": VERSION}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
'''
API_DOCKERFILE = """FROM python:alpine
WORKDIR /app
COPY app.py .
ENV PORT=8080
EXPOSE 8080
CMD ["python3", "app.py"]
"""
API_README = """# api

The Acme API. `docker build -t api .` then `docker run -p 8080:8080 api`.
"""

STAGING_COMPOSE = f"""services:
  web:
    image: {REGISTRY}/{ORG}/web:${{WEB_TAG}}
    ports:
      - "{APP_PORT}:{APP_PORT}"
    restart: unless-stopped
"""
STAGING_ENV_GIVEN = f"WEB_TAG={WEB_TAGS[0]}\n"
STAGING_ENV_SOLVED = f"WEB_TAG={WEB_TAGS[1]}\n"
STAGING_README = f"""# deploy-staging

The staging environment: `compose.yaml` and `.env` (the version of the image) are copied to
`{DEPLOY_USER}@staging:app/` and started there with `docker compose up -d --wait`.
"""

SHOP_COMPOSE = f"""services:
  shop:
    image: {REGISTRY}/{ORG}/shop:${{SHOP_VERSION:-{SHOP_TAGS[0]}}}
    ports:
      - "{APP_PORT}:{APP_PORT}"
    restart: unless-stopped
"""
SHOP_README = f"""# shop

The shop in production on `prod`. A release is a tag `vX.Y.Z`; its image is
`{REGISTRY}/{ORG}/shop:<tag>`. Copy `compose.yaml` to `{DEPLOY_USER}@prod:shop/` and run
`SHOP_VERSION=<tag> docker compose up -d --wait` there.
"""

NOTIFY_PY = '''"""Post a commit status "notify" for the commit being built."""
import configparser
import json
import os
import urllib.request


def settings():
    conf = configparser.ConfigParser()
    conf.read("notify.ini")
    forge = conf["forge"] if conf.has_section("forge") else {}
    return {
        "url": os.environ.get("GITHUB_SERVER_URL") or forge.get("url", "http://git:3000"),
        "repo": os.environ.get("GITHUB_REPOSITORY") or forge.get("repo", "acme/notify"),
        "sha": os.environ.get("GITHUB_SHA", ""),
        "token": os.environ.get("BOT_TOKEN") or forge.get("token", ""),
    }


def main():
    s = settings()
    if not s["token"] or not s["sha"]:
        raise SystemExit("notify: BOT_TOKEN and GITHUB_SHA are needed")
    body = json.dumps({"state": "success", "context": "notify", "description": "the notifier ran"}).encode()
    request = urllib.request.Request(f"{s['url']}/api/v1/repos/{s['repo']}/statuses/{s['sha']}", data=body,
                                     method="POST", headers={"Authorization": "token " + s["token"],
                                                             "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        print("notify: status posted,", response.status)


if __name__ == "__main__":
    main()
'''
NOTIFY_INI = """[forge]
url = http://git:3000
repo = acme/notify
token = @@token:leaked@@
"""
NOTIFY_README = """# notify

Posts a commit status `notify` (as the account ci-bot) for each commit of main.
Run by the pipeline: `python3 notify.py` with the token of ci-bot in `BOT_TOKEN`.
"""
NOTIFY_README_2 = NOTIFY_README + """
The token is never written in the repository.
"""

INVENTORY_INIT = '"""Stock levels of the Acme warehouse."""\n'
INVENTORY_CORE = '''"""Stock levels: parse, total, low stock."""
import json
import os


def load(text):
    """Parse a JSON stock list: [{"sku": "A-1", "qty": 3}, ...]."""
    return {item["sku"]: int(item["qty"]) for item in json.loads(text)}


def total(stock):
    return sum(stock.values())


def low_stock(stock, threshold=5):
    return sorted(sku for sku, qty in stock.items() if qty < threshold)
'''
INVENTORY_CORE_FIXED = INVENTORY_CORE.replace("import json\nimport os\n", "import json\n")
INVENTORY_TESTS_PY = '''from inventory.core import load, low_stock, total

STOCK = '[{"sku": "A-1", "qty": 3}, {"sku": "B-2", "qty": 12}, {"sku": "C-3", "qty": "4"}]'


def test_load():
    assert load(STOCK) == {"A-1": 3, "B-2": 12, "C-3": 4}


def test_total():
    assert total(load(STOCK)) == 19


def test_low_stock():
    assert low_stock(load(STOCK)) == ["A-1", "C-3"]


def test_low_stock_threshold():
    assert low_stock(load(STOCK), threshold=20) == ["A-1", "B-2", "C-3"]
'''
INVENTORY_SETUP_CFG = """[flake8]
max-line-length = 100
exclude = .git,__pycache__
"""
INVENTORY_README = """# inventory

Stock levels of the warehouse. `flake8 inventory tests`, `python3 -m pytest`.
"""
INVENTORY_CI_BROKEN = """name: ci
on:
  push:
    branches: [main]
  pull_request:
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: flake8
        run: flake8 inventory tests
  test:
    runs-on: docker
    needs: linter
    steps:
      - uses: actions/checkout@v4
      - name: unit tests
        working-directory: tests
        run: python3 -m pytest -v
"""
INVENTORY_CI_FIXED = """name: ci
on:
  push:
    branches: [main]
  pull_request:
jobs:
  lint:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: flake8
        run: flake8 inventory tests
  test:
    runs-on: docker
    needs: lint
    steps:
      - uses: actions/checkout@v4
      - name: unit tests
        run: python3 -m pytest -v
"""

TOOLKIT_INIT = '"""Text helpers of Acme."""\n__version__ = "0.3.0"\n'
TOOLKIT_TEXT = '''"""Text helpers."""


def slug(text):
    return "-".join(text.lower().split())
'''
TOOLKIT_README = """# toolkit

Text helpers. A release is a tag `vX.Y.Z`.
"""

# The application of the images web and shop (built by `initial` on the runner).
APP_PY = '''import http.server, json, os
NAME, VERSION, BROKEN = os.environ.get("APP_NAME", "app"), os.environ.get("APP_VERSION", "dev"), os.environ.get("BROKEN")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 500 if self.path == "/health" and BROKEN else 200
        data = json.dumps({"app": NAME, "version": VERSION, "path": self.path}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 8080), Handler).serve_forever()
'''
GIVEN_IMAGES = (("web", WEB_TAGS[0], False), ("web", WEB_TAGS[1], False),
                ("shop", SHOP_TAGS[0], False), ("shop", SHOP_TAGS[1], True))
IMAGES_DIR = "/root/acme-images"

# ---------------------------------------------------------------------------
# the reference solutions (written to the forge by the solve states, shown by instructor())
# ---------------------------------------------------------------------------

CALC_CI = """name: ci
on:
  push:
  pull_request:
jobs:
  lint:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: flake8
        run: flake8 .
  test:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: pytest
        run: python3 -m pytest -v
"""
CALC_REQUIRED_CONTEXT = "ci / test (pull_request)"

API_WORKFLOW = f"""name: image
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: build
        run: >-
          docker build
          --label org.opencontainers.image.revision=${{{{ github.sha }}}}
          --label org.opencontainers.image.source=${{{{ github.server_url }}}}/${{{{ github.repository }}}}
          -t {REGISTRY}/{ORG}/api:${{{{ github.sha }}}} -t {REGISTRY}/{ORG}/api:latest .
      - name: push
        run: |
          echo "${{{{ secrets.REGISTRY_TOKEN }}}}" | docker login {REGISTRY} -u alice --password-stdin
          docker push {REGISTRY}/{ORG}/api:${{{{ github.sha }}}}
          docker push {REGISTRY}/{ORG}/api:latest
"""

STAGING_WORKFLOW = f"""name: deploy
on:
  push:
    branches: [main]
jobs:
  staging:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: ssh key
        run: |
          install -d -m 700 ~/.ssh
          echo "${{{{ secrets.STAGING_SSH_KEY }}}}" > ~/.ssh/id_ed25519
          chmod 600 ~/.ssh/id_ed25519
          echo "${{{{ secrets.STAGING_KNOWN_HOSTS }}}}" > ~/.ssh/known_hosts
      - name: deploy
        run: |
          scp compose.yaml .env {DEPLOY_USER}@staging:app/
          ssh {DEPLOY_USER}@staging 'cd app && docker compose pull --quiet && docker compose up -d --wait'
      - name: smoke test
        run: curl -fsS --retry 5 --retry-connrefused --retry-delay 2 http://staging:{APP_PORT}/health
"""

SHOP_WORKFLOW = f"""name: production
on:
  push:
    tags: ['v*']
  workflow_dispatch:
    inputs:
      version:
        description: the tag to deploy
        required: true
jobs:
  deploy:
    runs-on: docker
    env:
      VERSION: ${{{{ inputs.version || github.ref_name }}}}
    steps:
      - uses: actions/checkout@v4
      - name: ssh key
        run: |
          install -d -m 700 ~/.ssh
          echo "${{{{ secrets.PROD_SSH_KEY }}}}" > ~/.ssh/id_ed25519
          chmod 600 ~/.ssh/id_ed25519
          echo "${{{{ secrets.PROD_KNOWN_HOSTS }}}}" > ~/.ssh/known_hosts
      - name: deploy
        run: |
          scp compose.yaml {DEPLOY_USER}@prod:shop/
          ssh {DEPLOY_USER}@prod "cd shop && SHOP_VERSION=$VERSION docker compose up -d --wait"
      - name: smoke test
        run: curl -fsS --retry 3 --retry-delay 2 http://prod:{APP_PORT}/health
"""

NOTIFY_WORKFLOW = """name: notify
on:
  push:
    branches: [main]
jobs:
  notify:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: notify
        env:
          BOT_TOKEN: ${{ secrets.BOT_TOKEN }}
        run: python3 notify.py
"""

TOOLKIT_WORKFLOW = """name: release
on:
  push:
    tags: ['v*']
jobs:
  release:
    runs-on: docker
    steps:
      - uses: actions/checkout@v4
      - name: package
        run: git archive --format=tar.gz --prefix=toolkit-${{ github.ref_name }}/ -o toolkit-${{ github.ref_name }}.tar.gz HEAD
      - name: release
        env:
          TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          api="${{ github.api_url }}/repos/${{ github.repository }}"
          id=$(curl -fsS -X POST -H "Authorization: token $TOKEN" -H 'Content-Type: application/json' \\
               -d '{"tag_name": "${{ github.ref_name }}", "name": "toolkit ${{ github.ref_name }}"}' "$api/releases" | jq .id)
          curl -fsS -X POST -H "Authorization: token $TOKEN" \\
               -F "attachment=@toolkit-${{ github.ref_name }}.tar.gz" "$api/releases/$id/assets"
"""

TOKEN_RE = re.compile(r"\b[0-9a-f]{40}\b")
WORKFLOW_DIR = ".forgejo/workflows"


def _ed25519_keypair(comment: str):
    """``(private key in the OpenSSH format, public key line)`` of a new ed25519 key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode()
    return private, f"{public} {comment}"


def _code(text, lang: str = "") -> str:
    """A fenced block for a solution text."""
    if isinstance(text, (list, tuple)):
        text = "\n".join(text)
    return f"\n```{lang}\n{text if text.endswith(chr(10)) else text + chr(10)}```\n"


def _commit(message, author, date, files, branch=None, branch_from=None):
    c = {"message": message, "author": author, "date": date, "files": files}
    if branch:
        c["branch"] = branch
    if branch_from is not None:
        c["branch_from"] = branch_from
    return c


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    alice_password: str = ""
    bob_password: str = ""
    bot_password: str = ""
    admin_password: str = ""
    runner_secret: str = ""
    # the deploy key of prod, given (secret PROD_SSH_KEY of acme/shop)
    prod_private_key: str = ""
    prod_public_key: str = ""
    # the deploy key of staging of the reference solution (part 4)
    staging_private_key: str = ""
    staging_public_key: str = ""

    @classmethod
    def generate(cls):
        prod_private, prod_public = _ed25519_keypair("ci-deploy@prod")
        staging_private, staging_public = _ed25519_keypair("ci-deploy@staging")
        data = cls(alice_password=random_password(12), bob_password=random_password(12),
                   bot_password=random_password(12), admin_password=random_password(24),
                   runner_secret="%040x" % random.getrandbits(160),
                   prod_private_key=prod_private, prod_public_key=prod_public,
                   staging_private_key=staging_private, staging_public_key=staging_public)
        lan = random_ipv4networks(masks=24, from_network=IPv4Network("10.0.0.0/8"),
                                  exclude=[IPv4Network("10.0.0.0/16")])[0]
        data.nets.lan = lan
        for name, host in (("git", 10), ("runner", 20), ("staging", 30), ("prod", 40), ("dev", 100)):
            setattr(data.ips, name, IPv4Interface(f"{lan.network_address + host}/24"))
        return data

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "git": {**INIT, "color": "lightyellow", "weight": GIT_WEIGHT},
        "runner": {**INIT, "color": "lightblue", "weight": RUNNER_WEIGHT},
        "staging": {**INIT, "color": "lightgreen", "weight": HOST_WEIGHT},
        "prod": {**INIT, "color": "lightsalmon", "weight": HOST_WEIGHT},
        "dev": {"image": IMAGE, "color": "lightgrey", "weight": 1},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Continuous integration, delivery and deployment"), tag="cicd")
            + tr("""
**Continuous integration** (CI): every change pushed to the shared repository is built and tested
automatically, within minutes, so that a mistake is found while its author still remembers the change.
Developers integrate small changes often, on a main branch that always builds.

**Continuous delivery**: every change that passes the pipeline produces an artifact (a package, an
image) ready to be deployed; putting it in production is a decision, one click away. **Continuous
deployment** goes one step further: every change that passes is deployed, with no human step.

A **pipeline** is the chain of these automatic steps: checkout, lint, tests, build, publication of
the artifact, deployment to a test environment, checks, deployment to production. It is written in
the repository itself (*pipeline as code*), reviewed and versioned like the code. Its rules:

- **fail fast**: the cheap checks first (style, unit tests), the slow ones later;
- **build once**: the artifact tested is the artifact deployed, never rebuilt for production;
- every artifact names its source (the commit it was built from);
- what can be checked by a machine is not left to a human (but a human still decides what goes to
  production when the stakes are high).
""")
            + info_subtitle(tr("The forge: branches, pull requests, reviews"), tag="forge")
            + tr("""
A **forge** (Forgejo, Gitea, GitLab, GitHub) hosts the Git repositories and what surrounds them:
accounts, organisations and teams, pull requests, reviews, issues, CI, packages, releases. Forgejo
is a single Go program with an SQLite database; its web interface, its Git over HTTP and its API
share one port (`http://git:3000/` here). The API (`/api/v1/...`, documented at `/api/swagger`)
does everything the interface does, with a **token** or a password:

```
curl -u alice http://git:3000/api/v1/repos/acme/handbook
```

**Branching.** Work is done on a short-lived branch (`feature/...`, `fix/...`) created from `main`;
it comes back to `main` through a **pull request** (PR, *merge request* on GitLab): the diff, a
discussion, the results of the pipeline on the branch, the **reviews** (approve, request changes,
comment). Merging a PR adds its commits to `main` (merge commit, squash or rebase, as the repository
allows). Forgejo also takes a PR with no branch on the server, from the command line (*AGit flow*):

```
git push origin HEAD:refs/for/main -o topic=my-change -o title="My change"
```

**Protected branches** (*Settings → Branches*, or `POST /repos/<owner>/<repo>/branch_protections`)
enforce the rules on the server, for every account; an administrator of the repository may still merge a PR
that lacks an approval or a check, unless the rule forbids it (*Enforce this rule for repository admins*):

- *disable push*: no direct push to the branch, changes come through PRs (`git push` is refused
  with `Not allowed to push to protected branch main`);
- *required approvals*: a PR needs N approving reviews from accounts with write access (the author
  cannot approve their own PR) before it can be merged;
- *required status checks*: a PR can be merged only when the named checks of its last commit
  succeeded (@@ref:checks@@);
- also: dismiss approvals when new commits are pushed, block on rejected reviews, protected files.
""")
            + info_subtitle(tr("Forgejo Actions: workflows"), tag="actions")
            + tr("""
Forgejo Actions runs the **workflow** files of a repository, YAML files under `.forgejo/workflows/`
(`.github/workflows/` is read too when the first directory does not exist). The syntax is GitHub
Actions':

```yaml
name: ci                       # the name of the workflow (in the statuses)
on:                            # the events that start it
  push:
    branches: [main]           # a filter: only pushes to main
  pull_request:                # a PR opened or updated
jobs:
  lint:                        # a job: its id
    runs-on: docker            # the label of the runners that may run it
    steps:
      - uses: actions/checkout@v4      # an action: clones the commit of the event
      - name: flake8
        run: flake8 .                  # a shell command (bash -e: the first error fails the step)
  test:
    runs-on: docker
    needs: lint                # after lint, and only if lint succeeded
    steps:
      - uses: actions/checkout@v4
      - run: python3 -m pytest -v
        working-directory: .   # the directory of the command
        env:
          TZ: UTC              # environment variables of the step (also at job or workflow level)
```

- **Events**: `push` (filters `branches`, `tags`, `paths`), `pull_request`, `workflow_dispatch`
  (started by hand from the interface or the API, with `inputs`), `schedule` (cron), `release`.
- **Jobs** run in parallel, each in a new container, unless `needs` orders them; a job whose `needs`
  failed is skipped. A job is a sequence of **steps**: an action (`uses`) or a command (`run`); the
  first failing step (exit status other than 0) fails the job, and the job fails the run.
- **Expressions** `${{ ... }}` are replaced before the step runs: `github.sha` (the commit),
  `github.ref` (`refs/heads/main`, `refs/tags/v1.2.0`), `github.ref_name` (`main`, `v1.2.0`),
  `github.event_name`, `github.repository` (`acme/calc`), `github.server_url`, `github.api_url`,
  `github.actor`, `inputs.<name>`, `secrets.<NAME>`, `env.<NAME>`; operators `==`, `&&`, `||`,
  `!`; a step or a job can have a condition `if: github.ref == 'refs/heads/main'`. The same values
  are in the environment of the commands: `GITHUB_SHA`, `GITHUB_REF_NAME`, `GITHUB_REPOSITORY`...
- **YAML traps**: indentation with spaces only; `on:` is a key like the others in the workflow, but a
  bare `on` may be read as *true* by some YAML tools; quote what YAML could misread (`'v*'`, `"8080:8080"`).
- **Actions** (`uses: owner/repo@ref`) are fetched from a Git repository: by default from
  `data.forgejo.org`; here the forge itself (`DEFAULT_ACTIONS_URL = self`) holds `actions/checkout`,
  so `uses: actions/checkout@v4` works without the Internet. An action written in JavaScript needs
  `node` in the job container.

Every run, its jobs, their steps and logs are in the **Actions** tab of the repository; a run can be
re-run, a running one cancelled. A workflow file with an error (unknown job in `needs`, bad YAML)
gives a failed run with the message of the error, at once.
""")
            + info_subtitle(tr("Runners"), tag="runners")
            + tr("""
The forge does not run the jobs: a **runner** (`forgejo-runner`), on another machine, asks the forge
for jobs, runs them and sends back the logs and the result. A runner is **registered** once (a token
or a shared secret: `forgejo-runner register` / `create-runner-file`), and declares **labels**; a
job runs on a runner that has the label of its `runs-on`. A label also says *how* to run the job:

```yaml
runner:
  capacity: 2                                  # jobs at the same time
  labels: ["docker:docker://sre/ci-job:13"]    # runs-on: docker → a container of this image
container:
  docker_host: automount                       # the Docker socket given to the jobs
```

With the `docker://` executor each job runs in a fresh container of the image, on the runner's
Docker daemon: nothing is left from one job to the next (a job starts from a clean state), and what
a job needs must be in the image or installed by the job. A `host` label runs the commands on the
runner itself (simpler, but jobs see each other's files). **A job whose label no runner has waits
forever** (*Waiting*): the Actions tab shows it, nothing fails.

Giving the Docker socket to the jobs lets them build and push images (`docker build`), but a job
can then do anything with the runner's daemon (start a privileged container, read the other jobs'
containers): only trusted repositories may use such a runner. The alternatives build without a
daemon (buildah, kaniko) or in a Docker daemon of the job (*Docker in Docker*).
""")
            + info_subtitle(tr("Statuses and required checks"), tag="checks")
            + tr("""
Each job of a run puts a **commit status** on its commit: a **context** (its name), a state
(*pending*, *success*, *failure*, *error*) and a link to its log. Forgejo names the context of a job
`<workflow name> / <job name> (<event>)`: `ci / test (push)`, `ci / test (pull_request)`. External
tools post statuses with the API, with their own context:

```
curl -X POST -H "Authorization: token <token>" -H 'Content-Type: application/json' \\
     -d '{"state": "success", "context": "notify"}' \\
     http://git:3000/api/v1/repos/acme/notify/statuses/<sha>
```

A **required status check** of a protected branch names contexts (globs allowed:
`ci / * (pull_request)`): a PR can be merged only when every named check of its last commit
succeeded. A check named with a typo never arrives, and nothing can be merged any more.

For a `pull_request` event, Forgejo reads the workflow files **of the PR's head commit**: a branch
created before the workflow existed runs nothing. Bring the base into the branch (*Update branch*
on the PR page, or `git merge main` and push): the PR is then tested with the workflow.
""")
            + info_subtitle(tr("Images, tags and registries"), tag="images")
            + tr("""
The artifact of a containerised application is its **image**, built once by the pipeline and pushed
to a **registry**. Forgejo has one per owner: the image `acme/api` lives at `git:3000/acme/api`
(*Packages* tab of the organisation; the package can be linked to its repository).

**Tags**: an image is named `<registry>/<owner>/<name>:<tag>`. A tag is a mutable pointer to a
digest (`sha256:...`, immutable). Conventions:

- the **commit**: `api:3f1c9e0...` (`github.sha`): every image says where it comes from, and a
  deployment names an exact build;
- the **version** of a release: `shop:v1.2.0` (`github.ref_name` on a tag);
- `latest` or `main`: moves with the last build, convenient, never what production names.

**Labels** describe the image (`docker build --label k=v`, or `LABEL` in the Dockerfile); the OCI
names: `org.opencontainers.image.revision` (the commit), `.source` (the repository), `.version`,
`.created`. `docker inspect -f '{{json .Config.Labels}}' <image>` shows them.

**Authentication**: pushing needs an account; a pipeline uses a **token** with the scope
`write:package` (*Settings → Applications*, or `POST /api/v1/users/<user>/tokens`), given to the job
as a secret and to `docker login` on its standard input, never on the command line:

```
echo "$TOKEN" | docker login git:3000 -u alice --password-stdin
docker push git:3000/acme/api:$GITHUB_SHA
```

The packages of a public organisation are pulled without authentication. The registry here speaks
plain HTTP: the Docker daemons that use it list it in `insecure-registries` (`/etc/docker/daemon.json`).
""")
            + info_subtitle(tr("Deploying over SSH"), tag="deploy")
            + tr("""
**Environments**: the same artifact goes first to **staging** (a copy of production, for tests and
demonstrations), then to **production**. The pipeline deploys; nobody copies files by hand.

Two ways: the pipeline **pushes** the new version to the hosts (SSH, an API), or an agent on the
hosts **pulls** what the repository describes (*GitOps*: Argo CD, Flux). A push over SSH:

- a **deploy key**: a key pair made for this use only (`ssh-keygen -t ed25519 -N '' -f deploy`),
  the public key in `~deploy/.ssh/authorized_keys` of the host, for an account that can do the
  deployment and nothing more (here `deploy`, in the group `docker`); options in front of the key
  restrict it further (`from="192.0.2.20"`, `restrict`, `command="..."`);
- the private key is a **secret** of the repository, written to a file by the job (mode 600);
- the **host key** of the target is pinned: `ssh-keyscan staging` once, by someone who can check
  it, stored as a secret and written to `~/.ssh/known_hosts` by the job. `StrictHostKeyChecking=no`
  would send the key to whoever answers at that address;
- the job then copies the description of the service and starts it:

```
scp compose.yaml .env deploy@staging:app/
ssh deploy@staging 'cd app && docker compose pull --quiet && docker compose up -d --wait'
```

A deployment is **idempotent** (run twice, same result) and ends with a **smoke test**: a quick check
that the service answers as expected, which fails the pipeline otherwise:

```
curl -fsS --retry 5 --retry-connrefused --retry-delay 2 http://staging:8080/health
```

`curl -f` exits with a non-zero status on an HTTP error (4xx, 5xx), `--retry` absorbs the seconds
the service needs to start.
""")
            + info_subtitle(tr("Releases, approvals and rollback"), tag="releases")
            + tr("""
A **release** is a version number on a commit: a tag `vMAJOR.MINOR.PATCH` (*semantic versioning*:
MAJOR for incompatible changes, MINOR for new features, PATCH for fixes). Production is deployed
from tags only (`on: push: tags: ['v*']`), so what runs in production is always a named, reviewed
version.

**Approval**: deploying to production is a decision. A forge enforces it with its permissions:
**protected tags** (*Settings → Tags*: the pattern `v*` and the accounts or teams allowed) let only
the release manager create a version, so a developer's push never reaches production by itself
(separation of duties; GitHub and GitLab also offer *environments* that wait for a reviewer's
approval). Forgejo refuses the tag to the others: `Tag v1.2.0 is protected`.

**Rollback**: when a release fails its smoke test, production goes back to the previous version:
**the previous artifact is deployed again**, not rebuilt. A workflow with `workflow_dispatch` and
an input lets someone start that deployment by hand (interface: *Actions → the workflow → Run
workflow*; API: `POST /repos/<owner>/<repo>/actions/workflows/<file>/dispatches` with
`{"ref": "main", "inputs": {"version": "v1.1.0"}}`):

```yaml
on:
  push:
    tags: ['v*']
  workflow_dispatch:
    inputs:
      version:
        required: true
jobs:
  deploy:
    runs-on: docker
    env:
      VERSION: ${{ inputs.version || github.ref_name }}   # the input, else the tag
```

Then the fix comes as a new version (*roll forward*). A **release** of the forge (*Releases* tab, API
`POST /repos/<owner>/<repo>/releases`) adds notes and files (*assets*) to a tag; a pipeline creates it
with the automatic token of the run, `secrets.GITHUB_TOKEN`, valid for the repository during the run
only.
""")
            + info_subtitle(tr("Secrets"), tag="secrets")
            + tr("""
A pipeline needs credentials: registry tokens, deploy keys, API tokens. They never go in the
repository: every clone, every fork, every backup would hold them forever. They are **secrets** of
the repository or of the organisation (*Settings → Actions → Secrets*, or
`PUT /repos/<owner>/<repo>/actions/secrets/<NAME>`): stored encrypted, write-only (nobody reads them
back), given to the jobs as `${{ secrets.NAME }}`, and replaced by `***` in the logs. Pass them to a
command through an environment variable (`env: TOKEN: ${{ secrets.TOKEN }}`) or its standard input,
not its arguments (`ps` shows them).

A token has **scopes** (`write:repository`, `write:package`, `read:user`...): give a pipeline the
least it needs, and a **machine account** of its own (here `ci-bot`) rather than a person's.

**A secret committed by mistake** stays in the history even when a later commit removes the file:
`git log -p`, `git log --all -S <text>` or `git grep <text> $(git rev-list --all)` find it. Then, in
this order:

1. **revoke or rotate it at once** (*Settings → Applications → Delete* for a token): it must be
   considered known, by anyone who cloned the repository;
2. create a new one and store it as a secret;
3. rewrite the history to remove it (`git filter-repo --invert-paths --path notify.ini`, or
   `--replace-text`), then force-push every branch (`git push --force --all`) and ask everyone to
   clone again. The rewrite changes the ids of the rewritten commits and the ones after them.

Rewriting alone is not enough: the old clones and the caches still have the secret. Revoking alone
leaves a dead credential in the history, which tools will keep reporting.
""")
            + info_subtitle(tr("Repairing a red pipeline"), tag="debug")
            + tr("""
A red pipeline is read from the top: the run, the failed job, the failed step, its log, the first
error message (the next ones often follow from it). Frequent causes:

- the workflow is invalid (YAML, an unknown job in `needs`): the run fails at once, with the error;
- the job waits forever: no runner has its `runs-on` label (`ubuntu-latest` has no meaning here);
- the command runs elsewhere than on the developer's machine: another directory
  (`working-directory`), environment variables, a tool or a version missing from the job image,
  no network;
- the code is wrong: a test or the linter found something, which is what the pipeline is for.

Reproduce the failing command in a clean clone, on a machine that has the tools of the job; here only the
job image has `flake8` and `pytest` (`dev` has neither): push the correction, and the next run tells. Repair
the cause, never the symptom: a failing test is not deleted, a linter is not switched off to make the
pipeline green.
""")
        )

    # -- the forge spec ---------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        return "127.0.0.1\tlocalhost\n" + "".join(f"{d.ip(m)}\t{m}\n" for m in MACHINES)

    def forge_spec(self) -> dict:
        d = self.data
        d1, d2, d3, d4 = ("2026-03-02T09:15:00+01:00", "2026-03-03T14:20:00+01:00", "2026-03-04T10:05:00+01:00",
                          "2026-03-09T16:40:00+01:00")
        repos = [
            {"name": R_HANDBOOK, "as": "alice", "description": "How the Acme team works",
             "commits": [_commit("Start the handbook", DAVE, d1, {"README.md": HANDBOOK_README,
                                                                  "docs/onboarding.md": HANDBOOK_ONBOARDING}),
                         _commit("Describe the release process", ALICE, d2, {"docs/releases.md": HANDBOOK_RELEASES})]},
            {"name": R_CALC, "as": "alice", "description": "Helpers of the shop",
             "commits": [_commit("First version of calc", DAVE, d1, {"calc.py": CALC_PY, "tests/test_calc.py": CALC_TESTS_PY,
                                                                     "setup.cfg": SETUP_CFG_CALC, "README.md": CALC_README}),
                         _commit("Use the built-in round() for prices", BOB, d3, {"calc.py": CALC_PY_BROKEN},
                                 branch="feature/rounding", branch_from=0)]},
            {"name": R_API, "as": "alice", "description": "The Acme API",
             "commits": [_commit("First version of the API", DAVE, d1, {"app.py": API_PY, "Dockerfile": API_DOCKERFILE,
                                                                        "README.md": API_README})]},
            {"name": R_STAGING, "as": "alice", "description": "The staging environment",
             "commits": [_commit("Describe the staging environment", ALICE, d2,
                                 {"compose.yaml": STAGING_COMPOSE, ".env": STAGING_ENV_GIVEN,
                                  "README.md": STAGING_README})]},
            {"name": R_SHOP, "as": "alice", "description": "The shop in production",
             "commits": [_commit("Describe the production of the shop", ALICE, d2,
                                 {"compose.yaml": SHOP_COMPOSE, "README.md": SHOP_README})],
             "secrets": {"PROD_SSH_KEY": d.prod_private_key + ("" if d.prod_private_key.endswith("\n") else "\n"),
                         "PROD_KNOWN_HOSTS": {"keyscan": "prod"}}},
            {"name": R_NOTIFY, "as": "alice", "description": "The commit notifier", "collaborators": {"ci-bot": "write"},
             "commits": [_commit("First version of the notifier", DAVE, "2026-02-10T11:00:00+01:00",
                                 {"notify.py": NOTIFY_PY, "README.md": NOTIFY_README}),
                         _commit("Configure the notifier", DAVE, "2026-02-11T09:30:00+01:00", {LEAK_FILE: NOTIFY_INI}),
                         _commit("Remove the configuration file from the repository", DAVE,
                                 "2026-02-12T17:45:00+01:00", {LEAK_FILE: None, ".gitignore": LEAK_FILE + "\n"}),
                         _commit("Document the notifier", ALICE, d4, {"README.md": NOTIFY_README_2})]},
            {"name": R_INVENTORY, "as": "alice", "description": "Stock levels of the warehouse",
             "commits": [_commit("Inventory and its pipeline", DAVE, d1,
                                 {"inventory/__init__.py": INVENTORY_INIT, "inventory/core.py": INVENTORY_CORE,
                                  "tests/test_core.py": INVENTORY_TESTS_PY, "setup.cfg": INVENTORY_SETUP_CFG,
                                  "README.md": INVENTORY_README, f"{WORKFLOW_DIR}/ci.yml": INVENTORY_CI_BROKEN})]},
            {"name": R_TOOLKIT, "as": "alice", "description": "Text helpers",
             "commits": [_commit("Toolkit 0.3.0", DAVE, d3, {"toolkit/__init__.py": TOOLKIT_INIT,
                                                             "toolkit/text.py": TOOLKIT_TEXT,
                                                             "README.md": TOOLKIT_README})]},
        ]
        return {
            "forge": {"app_name": "Acme forge", "domain": "git"},
            "admin": {"name": ADMIN, "password": d.admin_password, "email": "sre-admin@acme.test"},
            "users": [{"name": "alice", "password": d.alice_password, "email": "alice@acme.test",
                       "full_name": "Alice Martin"},
                      {"name": "bob", "password": d.bob_password, "email": "bob@acme.test", "full_name": "Bob Lee"},
                      {"name": "ci-bot", "password": d.bot_password, "email": "ci-bot@acme.test",
                       "full_name": "CI bot"}],
            "orgs": [{"name": ORG, "owner": "alice", "visibility": "public", "full_name": "Acme",
                      "teams": [{"name": "developers", "permission": "write", "members": ["bob"]}]}],
            "tokens": [{"user": "ci-bot", "name": "notifier", "scopes": ["write:repository"], "record": "leaked"}],
            "repos": repos,
            "mirror": {"bundle": CHECKOUT_BUNDLE, "repo": "actions/checkout", "main": "v4", "pusher": ADMIN},
            "runner": {"secret": d.runner_secret, "name": "runner", "labels": ["docker"]},
            "snapshot": {
                "repos": list(REPOS),
                "files": [".forgejo/workflows/*", ".gitea/workflows/*", ".github/workflows/*", ".env",
                          "CONTRIBUTING.md", "calc.py", "compose.yaml"],
                "log_patterns": [r"\b\d+ (passed|failed)\b", r"/health"],
                "history": {R_NOTIFY: {"leaked_token": {"token": "leaked"}},
                            R_STAGING: {"private_key": "PRIVATE KEY"}},
                "package_owners": [ORG],
                "images": [{"image": f"{ORG}/api", "repo": R_API, "tags": ["latest"]}],
                "releases": [R_TOOLKIT],
                "token_users": ["ci-bot"],
                "old_tokens": {"leaked": f"/repos/{R_NOTIFY}"},
            },
        }

    # -- states --------------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m in MACHINES:
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=[([getattr(d.ips, m)], [])])
            self.file(m, "/etc/hosts", self.hosts_content())
            # no DNS in the lab: fail at once (the embedded DNS of Docker forwards unknown names to it)
            self.file(m, "/etc/resolv.conf", "nameserver 127.0.0.1\n")
        # the forge
        self.cmd("git", WAIT_FOR_SYSTEMD_CMD, timeout=40)
        install_tool(self, "git")
        init_forge(self, "git", self.forge_spec())
        # the Docker hosts: the forge's registry over plain HTTP
        for m in ("runner", "staging", "prod"):
            self.file(m, "/etc/docker/daemon.json", '{"insecure-registries": ["%s"]}\n' % REGISTRY)
            start_docker(self, m)
        for m in ("staging", "prod"):
            self.cmd(m, f"id {DEPLOY_USER} >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "
                        f"--groups docker {DEPLOY_USER}; install -d -m 700 -o {DEPLOY_USER} -g {DEPLOY_USER} "
                        f"/home/{DEPLOY_USER}/.ssh; install -d -o {DEPLOY_USER} -g {DEPLOY_USER} "
                        f"/home/{DEPLOY_USER}/app /home/{DEPLOY_USER}/shop")
            keys = d.prod_public_key + "\n" if m == "prod" else ""
            self.file(m, f"/home/{DEPLOY_USER}/.ssh/authorized_keys", keys, permissions=0o600,
                      owner=f"{DEPLOY_USER}:{DEPLOY_USER}")
            self.cmd(m, "systemctl start ssh")
        self.cmd("dev", "git config --global user.name 'Alice Martin' && git config --global user.email "
                        "alice@acme.test && git config --global init.defaultBranch main")
        # step 2: the content of the forge (prod's host key for the secrets of acme/shop), the runner's images
        setup_forge(self, "git", step=2)
        load_images(self, "runner", ["python"], step=2)
        self.cmd("runner", IMPORT_JOB_IMAGE_CMD, step=2, timeout=240)
        # step 3: the runner registered by the forge at step 2; the images of parts 4 and 5
        start_runner(self, "runner", FORGE_URL, d.runner_secret, "runner",
                     {m: d.ip(m) for m in ("git", "staging", "prod")}, step=3)
        self.file("runner", f"{IMAGES_DIR}/app.py", APP_PY, step=3)
        builds = []
        for name, tag, broken in GIVEN_IMAGES:
            self.file("runner", f"{IMAGES_DIR}/{name}-{tag}/Dockerfile",
                      f"FROM python:alpine\nCOPY app.py /app/app.py\nENV APP_NAME={name} APP_VERSION={tag}"
                      f"{' BROKEN=1' if broken else ''}\nLABEL org.opencontainers.image.version={tag}\n"
                      'CMD ["python3", "/app/app.py"]\n', step=3)
            image = f"{REGISTRY}/{ORG}/{name}:{tag}"
            builds.append(f"cp app.py {name}-{tag}/ && docker build -q -t {image} {name}-{tag} >/dev/null "
                          f"&& docker push -q {image} >/dev/null")
        self.cmd("runner", f"cd {IMAGES_DIR} && printf '%s' '{d.admin_password}' | docker login {REGISTRY} -u {ADMIN} "
                           f"--password-stdin >/dev/null && " + " && ".join(builds)
                 + f"; status=$?; docker logout {REGISTRY} >/dev/null 2>&1; exit $status", step=3, timeout=300)

    # The solve helpers: the actions of one part, run by the forge tool as alice, bob or ci-bot.

    def _actions_part1(self):
        return [
            {"do": "protect_branch", "repo": R_HANDBOOK, "user": "alice",
             "rule": {"rule_name": "main", "enable_push": False, "required_approvals": 1}},
            {"do": "commit", "repo": R_HANDBOOK, "user": "alice", "branch": "docs/contributing", "from": "main",
             "files": {"CONTRIBUTING.md": CONTRIBUTING}, "message": "Add the contribution rules", "author": ALICE},
            {"do": "pull", "repo": R_HANDBOOK, "user": "alice", "head": "docs/contributing", "base": "main",
             "title": "Add the contribution rules"},
            {"do": "review", "repo": R_HANDBOOK, "user": "bob", "event": "APPROVED", "body": "Looks good."},
            {"do": "merge", "repo": R_HANDBOOK, "user": "alice", "style": "merge"},
        ]

    def _actions_part2(self):
        return [
            {"do": "commit", "repo": R_CALC, "user": "alice", "files": {f"{WORKFLOW_DIR}/ci.yml": CALC_CI},
             "message": "Lint and test on every push and pull request", "author": ALICE},
            {"do": "wait", "repo": R_CALC, "sha": "$last"},
            {"do": "protect_branch", "repo": R_CALC, "user": "alice",
             "rule": {"rule_name": "main", "enable_push": True, "enable_status_check": True,
                      "status_check_contexts": [CALC_REQUIRED_CONTEXT]}},
            {"do": "pull", "repo": R_CALC, "user": "alice", "head": "feature/rounding", "base": "main",
             "title": "Use the built-in round() for prices"},
            {"do": "update_pull", "repo": R_CALC, "user": "alice"},
            {"do": "wait", "repo": R_CALC, "sha": "$pull_head"},
        ]

    def _actions_part3(self):
        return [
            {"do": "token", "user": "alice", "name": "ci-registry", "scopes": ["write:package"],
             "secrets": [{"repo": R_API, "name": "REGISTRY_TOKEN", "as": "alice"}]},
            {"do": "commit", "repo": R_API, "user": "alice", "files": {f"{WORKFLOW_DIR}/image.yml": API_WORKFLOW},
             "message": "Build and push the image", "author": ALICE},
            {"do": "wait", "repo": R_API, "sha": "$last", "timeout": 300},
        ]

    def _actions_part4(self):
        d = self.data
        key = d.staging_private_key + ("" if d.staging_private_key.endswith("\n") else "\n")
        return [
            {"do": "secret", "repo": R_STAGING, "user": "alice", "name": "STAGING_SSH_KEY", "value": key},
            {"do": "secret", "repo": R_STAGING, "user": "alice", "name": "STAGING_KNOWN_HOSTS",
             "value": {"keyscan": "staging"}},
            {"do": "commit", "repo": R_STAGING, "user": "alice",
             "files": {f"{WORKFLOW_DIR}/deploy.yml": STAGING_WORKFLOW, ".env": STAGING_ENV_SOLVED},
             "message": "Deploy to staging from the pipeline, web 1.1", "author": ALICE},
            {"do": "wait", "repo": R_STAGING, "sha": "$last", "timeout": 300},
        ]

    def _staging_key(self, step: int = 1):
        """Part 4 on staging: the public deploy key accepted by the account deploy."""
        key = self.data.staging_public_key
        self.cmd("staging", f"f=/home/{DEPLOY_USER}/.ssh/authorized_keys; grep -qxF '{key}' $f 2>/dev/null "
                            f"|| echo '{key}' >> $f; chown {DEPLOY_USER}:{DEPLOY_USER} $f; chmod 600 $f", step=step)

    def _actions_part5(self):
        return [
            {"do": "protect_tag", "repo": R_SHOP, "user": "alice", "pattern": "v*", "users": ["bob"]},
            {"do": "commit", "repo": R_SHOP, "user": "alice", "files": {f"{WORKFLOW_DIR}/production.yml": SHOP_WORKFLOW},
             "message": "Deploy the tags to production", "author": ALICE},
            {"do": "tag", "repo": R_SHOP, "user": "bob", "tag": SHOP_TAGS[0], "ref": "main"},
            {"do": "wait", "repo": R_SHOP, "since_last": True, "event": "push", "timeout": 300},
            {"do": "tag", "repo": R_SHOP, "user": "bob", "tag": SHOP_TAGS[1], "ref": "main"},
            {"do": "wait", "repo": R_SHOP, "since_last": True, "event": "push", "timeout": 300},
            {"do": "dispatch", "repo": R_SHOP, "user": "alice", "workflow": "production.yml", "ref": "main",
             "inputs": {"version": SHOP_TAGS[0]}},
            {"do": "wait", "repo": R_SHOP, "since_last": True, "event": "workflow_dispatch", "timeout": 300},
        ]

    def _actions_part6(self):
        return [
            {"do": "revoke", "user": "ci-bot", "name": "notifier"},
            {"do": "rewrite", "repo": R_NOTIFY, "user": "alice", "remove_paths": [LEAK_FILE]},
            {"do": "token", "user": "ci-bot", "name": "notify-ci", "scopes": ["write:repository"],
             "secrets": [{"repo": R_NOTIFY, "name": "BOT_TOKEN", "as": "alice"}]},
            {"do": "commit", "repo": R_NOTIFY, "user": "alice", "files": {f"{WORKFLOW_DIR}/notify.yml": NOTIFY_WORKFLOW},
             "message": "Notify from the pipeline", "author": ALICE},
            {"do": "wait", "repo": R_NOTIFY, "sha": "$last"},
        ]

    def _actions_part7(self):
        return [
            {"do": "commit", "repo": R_INVENTORY, "user": "alice",
             "files": {f"{WORKFLOW_DIR}/ci.yml": INVENTORY_CI_FIXED, "inventory/core.py": INVENTORY_CORE_FIXED},
             "message": "Repair the pipeline", "author": ALICE},
            {"do": "wait", "repo": R_INVENTORY, "sha": "$last"},
        ]

    def _actions_bonus(self):
        return [
            {"do": "commit", "repo": R_TOOLKIT, "user": "alice",
             "files": {f"{WORKFLOW_DIR}/release.yml": TOOLKIT_WORKFLOW},
             "message": "Release the tags with their archive", "author": ALICE},
            {"do": "tag", "repo": R_TOOLKIT, "user": "alice", "tag": TOOLKIT_TAG, "ref": "main"},
            {"do": "wait", "repo": R_TOOLKIT, "since_last": True, "event": "push", "timeout": 300},
        ]

    @sre_state(user_allowed=False,
               description=tr("Part 1: solution (main protected, a reviewed pull request merged)",
                              fr="Partie 1 : solution (main protégée, une pull request relue fusionnée)"))
    def solve_part1(self):
        run_actions(self, "git", "part1", self._actions_part1())

    @sre_state(user_allowed=False,
               description=tr("Part 2: solution (the workflow, the required check, the red pull request)",
                              fr="Partie 2 : solution (le workflow, la vérification obligatoire, la pull request rouge)"))
    def solve_part2(self):
        run_actions(self, "git", "part2", self._actions_part2())

    @sre_state(user_allowed=False,
               description=tr("Part 3: solution (the image built and pushed by the pipeline)",
                              fr="Partie 3 : solution (l'image construite et poussée par le pipeline)"))
    def solve_part3(self):
        run_actions(self, "git", "part3", self._actions_part3())

    @sre_state(user_allowed=False,
               description=tr("Part 4: solution (deploy key, secrets, deployment to staging)",
                              fr="Partie 4 : solution (clé de déploiement, secrets, déploiement en préproduction)"))
    def solve_part4(self):
        self._staging_key(step=1)
        run_actions(self, "git", "part4", self._actions_part4(), step=2)

    @sre_state(user_allowed=False,
               description=tr("Part 5: solution (protected tags, two releases, the rollback)",
                              fr="Partie 5 : solution (tags protégés, deux releases, le retour arrière)"))
    def solve_part5(self):
        run_actions(self, "git", "part5", self._actions_part5())

    @sre_state(user_allowed=False,
               description=tr("Part 6: solution (token revoked and replaced, history rewritten, the form)",
                              fr="Partie 6 : solution (jeton révoqué et remplacé, historique réécrit, le formulaire)"))
    def solve_part6(self):
        run_actions(self, "git", "part6", self._actions_part6())

    @sre_state(user_allowed=False,
               description=tr("Part 7: solution (the pipeline repaired)",
                              fr="Partie 7 : solution (le pipeline réparé)"))
    def solve_part7(self):
        run_actions(self, "git", "part7", self._actions_part7())

    @sre_state(user_allowed=False,
               description=tr("Bonus: solution (a release with its archive made by the pipeline)",
                              fr="Bonus : solution (une release et son archive faites par le pipeline)"))
    def solve_bonus(self):
        run_actions(self, "git", "bonus", self._actions_bonus())

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and the bonus, the form filled.",
                              fr="Solution de référence : toutes les parties et le bonus, formulaire rempli."))
    def final(self):
        """Every grade element at its maximum, bonus included (the form through cheat_answers)."""
        self._staging_key(step=1)
        actions = (self._actions_part1() + self._actions_part2() + self._actions_part3() + self._actions_part4()
                   + self._actions_part5() + self._actions_part6() + self._actions_part7() + self._actions_bonus())
        run_actions(self, "git", "final", actions, step=2, timeout=1800)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return " ".join(str(value or "").split()).lower()


def _env_value(text: str, name: str) -> str:
    m = re.search(rf"^\s*{re.escape(name)}\s*=\s*(\S+)", text or "", re.M)
    return m.group(1).strip("'\"") if m else ""


class Grade(Grade0):
    def _element(self, part, key, points, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(key), max_grade=points, grade=points * int(bool(ok)), grade_part=part,
                               description=description, bonus=bonus)

    def grade(self):
        d = self.get_data()
        # every probe registered on every pass; the results are combined afterwards
        forge_out, _ = self.test("git", snapshot_cmd(), timeout=120, allow_error=True)
        staging_out, _ = self.test("staging", deploy_probe_cmd(APP_PORT, DEPLOY_USER), timeout=30, allow_error=True)
        prod_out, _ = self.test("prod", deploy_probe_cmd(APP_PORT, DEPLOY_USER), timeout=30, allow_error=True)
        snap = parse_snapshot(forge_out)
        staging = parse_deploy_probe(staging_out)
        prod = parse_deploy_probe(prod_out)

        self._session(d)
        self._part1(snap.repo(R_HANDBOOK))
        self._part2(snap.repo(R_CALC))
        self._part3(snap, snap.repo(R_API))
        self._part4(d, snap.repo(R_STAGING), staging)
        self._part5(snap.repo(R_SHOP), prod)
        self._part6(snap, snap.repo(R_NOTIFY))
        self._part7(snap.repo(R_INVENTORY))
        self._bonus(snap.repo(R_TOOLKIT))

    # -- the session ---------------------------------------------------------------------------

    def _session(self, d):
        self.question_dummy(
            title=tr("How the lab works"),
            hash="ce45d2480d7a417a",
            description=tr("""
Read the **Informations** tab first. You are Alice, a developer of Acme. The machines of your
instance, on one network:

| machine | address | role |
|---------|---------|------|
| `git` | {git} | Forgejo: web interface, Git over HTTP, API and container registry, at `http://git:3000/` |
| `runner` | {runner} | the runner `runner` (label `docker`) and its Docker daemon |
| `staging` | {staging} | the Docker host of the staging environment, account `deploy` |
| `prod` | {prod} | the Docker host of production, account `deploy` |
| `dev` | {dev} | your workstation: `git`, `ssh`, `curl`, `firefox http://git:3000/ &` |

The accounts of the forge (`git` is the only machine that knows them):

| account | password | role |
|---------|----------|------|
| `alice` | `{alice}` | you: owner of the organisation `acme` |
| `bob` | `{bob}` | a colleague (team `developers`, write access): reviewer and release manager |
| `ci-bot` | `{bot}` | the machine account of the notifier (part 6) |

To act as bob, open a private window of Firefox (`firefox --private-window http://git:3000/ &`) or
use his password with `curl -u bob`. Clone with `git clone http://git:3000/acme/<repository>.git`
(user `alice` and her password; `git config --global credential.helper store` keeps them).

Each part has its own repository of `acme`, so the parts can be done in any order:

| part | repository |
|------|------------|
| 1 | `handbook` |
| 2 | `calc` |
| 3 | `api` |
| 4 | `deploy-staging` |
| 5 | `shop` |
| 6 | `notify` |
| 7 | `inventory` |
| bonus | `toolkit` |

Given: the runner is registered with the label `docker` (its jobs run in the image `sre/ci-job:13`:
git, node, python3, pytest, flake8, the Docker client, curl, ssh, jq; they get the Docker socket of
the runner and the names `git`, `staging`, `prod`); the action `actions/checkout@v4` is on the forge;
the registry holds the images `git:3000/acme/web` (tags `1.0`, `1.1`) and `git:3000/acme/shop`
(tags `v1.0.0`, `v1.1.0`); the repository `shop` has the secrets `PROD_SSH_KEY` and
`PROD_KNOWN_HOSTS` (a key that `deploy@prod` accepts, and the host key of `prod`). The lab has no
Internet access: a job cannot install anything.
""").format(git=d.ip("git"), runner=d.ip("runner"), staging=d.ip("staging"), prod=d.ip("prod"), dev=d.ip("dev"),
            alice=d.alice_password, bob=d.bob_password, bot=d.bot_password)
            + instructor(tr("""
**For the instructor.** `initial` writes the forge (`lib/forgejo_tool.py init` and `setup` on `git`:
accounts, organisation, the eight repositories with a history of fixed dates, the token `notifier` of
ci-bot written in an old commit of `notify`, the secrets of `shop`, the mirror of `actions/checkout`,
the runner's registration), starts the runner and pushes the four images. Each `solve_*` state writes
its actions to the forge and waits for the runs (a minute or two; `final` does them all). The
evaluation reads one snapshot of the forge (refs, files, workflows, protections, pull requests and
reviews, commit statuses with their author, secrets, runs and jobs with a few lines of their logs,
packages, image labels, releases, tokens) and probes `staging` and `prod` (containers, the
application, the SSH logins of `deploy` coming from the runner's address). The administrator of the
forge is `sre-admin`, password `{admin}`.
""").format(admin=d.admin_password)),
        )

    # -- part 1 --------------------------------------------------------------------------------

    def _part1(self, repo):
        part = self.add_grade_part(no_tr("part1"), tr("Part 1 — The Git workflow on a forge"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A protected branch and a reviewed pull request"),
            hash="d813dee3cb3ae335",
            description=tr("""
Repository `acme/handbook`. The team wants every change to `main` reviewed by someone else
(section @@ref:forge@@).

1. Protect the branch `main` (*Settings → Branches → Add new rule*, or the API): direct pushes
   disabled, one approving review required. Check that a `git push` of a commit to `main` is now
   refused.
2. On a new branch, add the file `CONTRIBUTING.md` holding the line
   `{line}`
3. Open a pull request of this branch into `main` (web interface, or
   `git push origin HEAD:refs/for/main -o topic=contributing` without any branch on the server).
4. As `bob`, approve the pull request; then, as `alice`, merge it.
""").format(line=CONTRIBUTING_LINE)
            + hint(tr("""
**Hint 1.** What a protected branch refuses, what a required approval is and the `git push` that
opens a pull request are in section @@ref:forge@@. The calls of the API are listed at
`http://git:3000/api/swagger`.
"""))
            + hint(tr("""
**Hint 2.**

- The refusal only shows with a commit to push: without one, `git push origin main` answers
  `Everything up-to-date`, protected or not. The refused commit stays in your clone, and
  `git switch -c <branch>` takes it along: it can be the one of step 2.
- `Does not have enough approvals`: the approval must come from bob's session. Alice cannot approve her
  own pull request, and a review of bob sent as *Comment* does not count: he must choose *Approve*.
- The forge offers alice, who owns `acme`, to merge without waiting
  (`As an administrator, you may still merge this pull request`): do not take this way out, the merged
  pull request must hold bob's approval.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`, the rule, the file and the pull request:

```
git clone http://git:3000/acme/handbook.git && cd handbook
curl -u alice:{alice} --json '{{"rule_name": "main", "enable_push": false, "required_approvals": 1}}' \\
     http://git:3000/api/v1/repos/acme/handbook/branch_protections
git switch -c docs/contributing
printf '# Contributing\\n\\n{line}\\n' > CONTRIBUTING.md
git add CONTRIBUTING.md && git commit -m 'Add the contribution rules'
git push origin HEAD:refs/for/main -o topic=contributing
```

The last command prints the address of the pull request, which ends with its number. Bob approves it in
his private window (*Files changed → Finish review → Approve*), then alice merges it
(*Create merge commit*); or, with the number in place of `1`:

```
pr=http://git:3000/api/v1/repos/acme/handbook/pulls/1
curl -u bob:{bob} --json '{{"event": "APPROVED"}}' $pr/reviews
curl -u alice:{alice} --json '{{"Do": "merge"}}' $pr/merge
```
""").format(alice=self.get_data().alice_password, bob=self.get_data().bob_password,
                  line=CONTRIBUTING_LINE), level=3)
            + instructor(tr("""
**Solution.** On `dev`:

```
git clone http://git:3000/acme/handbook.git && cd handbook
curl -u alice -X POST -H 'Content-Type: application/json' \\
     -d '{{"rule_name": "main", "enable_push": false, "required_approvals": 1}}' \\
     http://git:3000/api/v1/repos/acme/handbook/branch_protections
git switch -c docs/contributing
printf '# Contributing\\n\\n{line}\\n' > CONTRIBUTING.md
git add CONTRIBUTING.md && git commit -m 'Add the contribution rules'
git push -u origin docs/contributing
```

Then *New pull request* (`docs/contributing` → `main`) in the interface; bob (private window):
*Files changed → Finish review → Approve*; alice: *Create merge commit*. A direct `git push origin main` is
refused with `Not allowed to push to protected branch main`; the merge before bob's approval is
refused (`Does not have enough approvals`; the page still offers it to alice, an administrator of `acme`:
it must not be used), and alice cannot approve her own pull request.
""").format(line=CONTRIBUTING_LINE)),
        )
        rule = repo.rule("main")
        merged = repo.merged_pulls("main")
        contributing = repo.files.get("CONTRIBUTING.md", "")
        self._element(part, "main_push_disabled", 3, rule is not None and rule.get("enable_push") is False,
                      tr("main: direct pushes disabled"))
        self._element(part, "main_requires_approval", 3,
                      rule is not None and int(rule.get("required_approvals") or 0) >= 1,
                      tr("main: one approval required"))
        self._element(part, "pull_merged", 2, bool(merged), tr("a pull request merged into main"))
        self._element(part, "bob_approved", 2, any(p.approved_by("bob") for p in merged),
                      tr("the merged pull request approved by bob"))
        self._element(part, "contributing_merged", 2, bool(merged) and CONTRIBUTING_LINE in contributing,
                      tr("CONTRIBUTING.md on main"))

    # -- part 2 --------------------------------------------------------------------------------

    def _part2(self, repo):
        part = self.add_grade_part(no_tr("part2"), tr("Part 2 — A first workflow"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Lint and tests on every push and pull request"),
            hash="7736a9c2f5f6d544",
            description=tr("""
Repository `acme/calc`: `calc.py`, its tests in `tests/`, `setup.cfg` (sections @@ref:actions@@ and
@@ref:checks@@).

1. Write a workflow `.forgejo/workflows/ci.yml`, started by every `push` and every `pull_request`,
   with two jobs on the runners of label `docker`: `lint` runs `flake8` and `test` runs the tests
   (`python3 -m pytest`). Push it to `main`: its run must be green.
2. Make the job of the tests a **required status check** of `main` (protection of `main`, *Enable
   status check*, the context of the job for pull requests).
3. The branch `feature/rounding` of a colleague changes `round_price()`. Open its pull request into
   `main`, bring the workflow into the branch (*Update branch*), and check that the pull request is
   red and cannot be merged. Do not merge it.
""")
            + hint(tr("""
**Hint 1.** The workflow of section @@ref:actions@@ has almost the same two jobs. The way the forge
names the context of a job, and what to do with a branch created before the workflow, are in section
@@ref:checks@@. `setup.cfg` already tells `flake8` and pytest what to read.
"""))
            + hint(tr("""
**Hint 2.**

- A run that fails at once, with no log: the file itself is refused. The page of the run says why
  (`found character that cannot start any token`: a tab in the YAML).
- Each job needs its own `actions/checkout`: without it the directory is empty, `flake8` succeeds
  because it has nothing to read, and pytest fails with `collected 0 items`.
- Write the name of the check as the list *Status checks found in the last week* of the protection shows
  it. On the page of the pull request, `Some required checks are missing` means that no check has this
  name yet: a typing error, or a branch that does not have the workflow. The state to reach is
  `Some required checks were not successful`.
- The page still lets alice merge as an administrator: leave the pull request open.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
git clone http://git:3000/acme/calc.git && cd calc
mkdir -p .forgejo/workflows
```

then, in `.forgejo/workflows/ci.yml`:
{workflow}
Push it, wait until its run is green, then make the check required, open the pull request and bring
`main` into the branch (`1`: the number of the pull request; the same in the interface:
*Settings → Branches*, *New pull request*, *Update branch by merge*):

```
git add .forgejo && git commit -m 'Lint and test' && git push origin main
r=http://git:3000/api/v1/repos/acme/calc
curl -u alice:{alice} --json '{{"rule_name": "main", "enable_push": true, "enable_status_check": true,
     "status_check_contexts": ["{context}"]}}' $r/branch_protections
curl -u alice:{alice} --json '{{"head": "feature/rounding", "base": "main", "title": "Rounding"}}' $r/pulls
curl -u alice:{alice} -X POST "$r/pulls/1/update?style=merge"
```
""").format(alice=self.get_data().alice_password, workflow=_code(CALC_CI, 'yaml'),
                  context=CALC_REQUIRED_CONTEXT), level=3)
            + instructor(tr("""
**Solution.** `.forgejo/workflows/ci.yml` (pushed to `main` from `dev`):
{workflow}
The contexts of its jobs are `ci / lint (push)`, `ci / test (push)`, `ci / lint (pull_request)`,
`ci / test (pull_request)`. Protection of `main`: *Enable status check*, pattern `{context}` (or the
API: `{{"rule_name": "main", "enable_status_check": true, "status_check_contexts": ["{context}"]}}`).
Then *New pull request* `feature/rounding` → `main`, *Update branch by merge* (the branch was created
before the workflow: without it the pull request runs nothing): `test_round_price` fails
(`round(0.125, 2)` gives 0.12, Python rounds halves to even), and bob cannot merge
(`Not all required status checks successful`). The page still offers the merge to alice, an administrator of
`acme`: it must not be used.
""").format(workflow=_code(CALC_CI, "yaml"), context=CALC_REQUIRED_CONTEXT)),
        )
        events_ok = any({"push", "pull_request"} <= set(repo.workflow_events(path)) for path in repo.workflows)
        lint_names = {job.get("name") or jid for _, jid, job in repo.jobs_running(r"\bflake8\b")}
        test_names = {job.get("name") or jid for _, jid, job in repo.jobs_running(r"\bpytest\b")}
        head_jobs = repo.head_jobs("push")
        lint_ok = any(j.name in lint_names and j.status == SUCCESS for j in head_jobs)
        tests_ok = any(j.name in test_names and j.status == SUCCESS
                       and any(int(m.group(1)) >= CALC_TESTS for m in j.log_match(r"\b(\d+) passed\b"))
                       for j in head_jobs)
        contexts = repo.status_contexts()
        test_contexts = [c for c in contexts if any(f"/ {name} (" in c for name in test_names)]
        rule = repo.rule("main")
        patterns = list((rule or {}).get("status_check_contexts") or [])
        required_ok = (rule is not None and bool(rule.get("enable_status_check")) and bool(patterns)
                       and all(any(status_pattern_matches(p, c) for c in contexts) for p in patterns)
                       and any(status_pattern_matches(p, c) for p in patterns for c in test_contexts))
        pulls = repo.pulls_from("feature/rounding", "main")
        red_ok = (bool(pulls) and not any(p.merged for p in pulls)
                  and repo.tree.get("calc.py") == git_blob_sha(CALC_PY)
                  and any(s.get("state") == FAILURE and s.get("context") in test_contexts
                          for p in pulls if p.state == "open" for s in repo.statuses_of(p.head_sha)))
        self._element(part, "workflow_events", 2, events_ok, tr("a workflow on push and pull_request"))
        self._element(part, "lint_job_green", 3, lint_ok, tr("a job running flake8, green on main"))
        self._element(part, "test_job_green", 3, tests_ok, tr("a job running the tests, green on main"))
        self._element(part, "required_check", 4, required_ok, tr("the tests a required check of main"))
        self._element(part, "pull_request_red", 4, red_ok,
                      tr("the pull request of feature/rounding red and not merged"))

    # -- part 3 --------------------------------------------------------------------------------

    def _part3(self, snap, repo):
        part = self.add_grade_part(no_tr("part3"), tr("Part 3 — An image built by the pipeline"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Build the image, tag it with the commit, push it"),
            hash="3ebf6f54337e0dc9",
            description=tr("""
Repository `acme/api`: an application and its `Dockerfile` (section @@ref:images@@).

1. Create a token of alice with the scope `write:package` and store it as a secret of the
   repository (*Settings → Actions → Secrets*).
2. Write a workflow that, on every push to `main`, builds the image with the label
   `org.opencontainers.image.revision` set to the commit, and pushes it to the registry of the
   forge as `git:3000/acme/api:<the full id of the commit>` and `git:3000/acme/api:latest`.
3. Check the package `api` in the *Packages* tab of `acme`, and its labels
   (`docker pull` then `docker inspect` on `runner`, for example).
""")
            + hint(tr("""
**Hint 1.** Section @@ref:images@@ has the option of `docker build` for a label, the login of a
pipeline to the registry and the `docker push`. The commit of the event is an expression of section
@@ref:actions@@; how a job reads a secret is in section @@ref:secrets@@.
"""))
            + hint(tr("""
**Hint 2.**

- The forge shows the value of a token once, when it is created: copy it at once into the secret.
- Two errors look alike: `no basic auth credentials`, there was no `docker login` in **this** job;
  `Cannot perform an interactive login from a non TTY device`, the login received an empty token: the
  name of the secret in the workflow is not the one of the settings, and nothing else says so.
- `Login Succeeded`, then a push that ends with `401 Unauthorized`: the token may read the packages, not
  write them.
- `docker push git:3000/acme/api` alone only pushes the tag `latest`: push each tag. Give both tags to
  the same `docker build`, with the label, so that they name one image.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`, the token goes straight from its creation to the secret `REGISTRY_TOKEN`:

```
git clone http://git:3000/acme/api.git && cd api
mkdir -p .forgejo/workflows
curl -s -u alice:{alice} --json '{{"name": "ci-registry", "scopes": ["write:package"]}}' \\
     http://git:3000/api/v1/users/alice/tokens | jq '{{data: .sha1}}' |
  curl -u alice:{alice} -X PUT --json @- http://git:3000/api/v1/repos/acme/api/actions/secrets/REGISTRY_TOKEN
```

In `.forgejo/workflows/image.yml`:
{workflow}
then:

```
git add .forgejo && git commit -m 'Build and push the image' && git push origin main
```
""").format(alice=self.get_data().alice_password, workflow=_code(API_WORKFLOW, 'yaml')), level=3)
            + instructor(tr("""
**Solution.** The token: alice → *Settings → Applications → Generate token*, scope *package: Read
and write*; the secret `REGISTRY_TOKEN` of `acme/api`. Then `.forgejo/workflows/image.yml`:
{workflow}
The token goes to `docker login` on its standard input; the job uses the Docker daemon of the runner
(its socket), so the image is built there and pushed from there.
""").format(workflow=_code(API_WORKFLOW, "yaml"))),
        )
        versions = snap.package_versions(ORG, "api")
        head = repo.head
        text = repo.workflow_text()
        secret_ok = bool(repo.secrets) and "secrets." in text and not TOKEN_RE.search(text)
        sha_tag = versions.get(head.lower()) if head else None
        latest = versions.get("latest")
        labels = snap.image(f"{ORG}/api", head).get("labels") or {} if head else {}
        self._element(part, "registry_secret", 2, secret_ok, tr("the registry token is a secret"))
        self._element(part, "build_run_green", 3, repo.head_green("push"), tr("the run of the head of main green"))
        self._element(part, "image_commit_tag", 5, sha_tag is not None,
                      tr("the image tagged with the commit of the head of main"))
        self._element(part, "image_latest", 2, sha_tag is not None and latest is not None
                      and latest.get("manifests") == sha_tag.get("manifests"),
                      tr("latest is the same image"))
        self._element(part, "image_revision_label", 4,
                      bool(head) and labels.get("org.opencontainers.image.revision") == head,
                      tr("the label org.opencontainers.image.revision"))

    # -- part 4 --------------------------------------------------------------------------------

    def _part4(self, d, repo, staging):
        part = self.add_grade_part(no_tr("part4"), tr("Part 4 — Deploying to staging"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A deployment over SSH with a deploy key"),
            hash="2dd477554017653c",
            description=tr("""
Repository `acme/deploy-staging`: `compose.yaml` runs the image `git:3000/acme/web` on port
{port}; `.env` sets `WEB_TAG`, its tag (section @@ref:deploy@@).

1. Make a deploy key (a key pair of its own, without passphrase). Its public half goes to
   `~deploy/.ssh/authorized_keys` on `staging`; its private half to a secret of the repository.
   Store the host key of `staging` in a secret too (`ssh-keyscan staging`).
2. Write a workflow that, on every push to `main`, copies `compose.yaml` and `.env` to
   `deploy@staging:app/`, starts them there with `docker compose`, then checks the deployment with
   a smoke test on `http://staging:{port}/health` that fails the run when the service does not answer.
3. Deploy the version `1.1`: change `.env` and push. `curl http://staging:{port}/` from `dev` must
   answer `"version": "1.1"`.

No private key in the repository, no `StrictHostKeyChecking=no`.
""").format(port=APP_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:deploy@@ has, in this order, the key pair, what the job does with the two
secrets, the copy and the smoke test. The `README.md` of the repository says where the files go on
`staging`.
"""))
            + hint(tr("""
**Hint 2.**

- Try the key by hand before writing the workflow: `ssh -i deploy_key deploy@staging docker ps` from
  `dev` must ask for no password.
- In the log of the job, the message names the half that is wrong. `Host key verification failed`: no
  host key in `~/.ssh/known_hosts`. `Load key ... error in libcrypto`: the secret does not hold the
  whole file, `BEGIN` and `END` lines included. `UNPROTECTED PRIVATE KEY FILE`: the `chmod 600` is
  missing. `Permission denied (publickey,password)` alone: the public half is not in `authorized_keys`.
- `scp *` leaves out `.env`, whose name starts with a dot. On `staging`, Compose then prints
  `The "WEB_TAG" variable is not set`.
- `Could not connect to server` in the smoke test: nothing answers on the port yet.
  `--retry-connrefused` gives the application the time to start; if the error lasts, look at
  `docker compose ps` in `/home/deploy/app` on `staging`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`, the key pair (outside the clone, so that it is never committed) and the two
secrets:

```
ssh-keygen -t ed25519 -N '' -C ci-deploy -f deploy_key
s=http://git:3000/api/v1/repos/acme/deploy-staging/actions/secrets
jq -Rs '{{data: .}}' deploy_key | curl -u alice:{alice} -X PUT --json @- $s/STAGING_SSH_KEY
ssh-keyscan staging | jq -Rs '{{data: .}}' | curl -u alice:{alice} -X PUT --json @- $s/STAGING_KNOWN_HOSTS
cat deploy_key.pub
```

On `staging`, add the line that `cat` printed at the end of `/home/deploy/.ssh/authorized_keys`. Back on
`dev`:

```
git clone http://git:3000/acme/deploy-staging.git && cd deploy-staging
mkdir -p .forgejo/workflows
echo 'WEB_TAG=1.1' > .env
```

In `.forgejo/workflows/deploy.yml`:
{workflow}
then:

```
git add .env .forgejo && git commit -m 'Deploy to staging, web 1.1' && git push origin main
```
""").format(alice=d.alice_password, workflow=_code(STAGING_WORKFLOW, 'yaml')), level=3)
            + instructor(tr("""
**Solution.** On `dev`: `ssh-keygen -t ed25519 -N '' -C ci-deploy -f deploy_key`; on `staging` (as
root): append `deploy_key.pub` to `/home/deploy/.ssh/authorized_keys`; secrets of
`acme/deploy-staging`: `STAGING_SSH_KEY` = the content of `deploy_key`, `STAGING_KNOWN_HOSTS` = the
output of `ssh-keyscan staging`. `.forgejo/workflows/deploy.yml`:
{workflow}
then `WEB_TAG=1.1` in `.env`, commit, push. The jobs reach staging from the runner's address
({runner}): the journal of `staging` shows `Accepted publickey for deploy from {runner}`.
""").format(workflow=_code(STAGING_WORKFLOW, "yaml"), runner=d.ip("runner"))),
        )
        tag = _env_value(repo.files.get(".env", ""), "WEB_TAG")
        image = f"{REGISTRY}/{ORG}/web:{tag}"
        text = repo.workflow_text()
        green = repo.head_green("push")
        # a request of /health in a step of a green run (part 5 proves that a smoke test fails its run)
        smoke = bool(re.search(r"\b(curl|wget)\b[^\n]*/health", text))
        self._element(part, "ci_logged_in", 3, bool(staging.logins_from(d.ip("runner"))),
                      tr("the pipeline logs in to staging as deploy with a key"))
        self._element(part, "staging_runs_head", 4, tag == WEB_TAGS[1] and staging.runs_image(image),
                      tr("staging runs the version of main (web 1.1)"))
        self._element(part, "staging_answers", 2,
                      staging.app.get("version") == WEB_TAGS[1] and staging.health == 200,
                      tr("the application of staging answers"))
        self._element(part, "deploy_pipeline_green", 3, green and smoke,
                      tr("the deployment run green, with a smoke test"))
        self._element(part, "key_not_in_repository", 2,
                      green and bool(repo.secrets) and repo.history.get("private_key", 1) == 0,
                      tr("the deploy key in a secret, never in the repository"))
        self._element(part, "host_key_checked", 2,
                      green and not re.search(r"StrictHostKeyChecking\s*[= ]\s*no", text, re.I),
                      tr("the host key of staging checked"))

    # -- part 5 --------------------------------------------------------------------------------

    def _part5(self, repo, prod):
        part = self.add_grade_part(no_tr("part5"), tr("Part 5 — Releases, approval and rollback"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Production on protected tags, and a rollback"),
            hash="6d439ee23816bd9a",
            description=tr("""
Repository `acme/shop` (section @@ref:releases@@). Production runs the image
`git:3000/acme/shop:<tag>`; the secrets `PROD_SSH_KEY` and `PROD_KNOWN_HOSTS` are given.

1. Protect the tags `v*` so that only `bob`, the release manager, can create them.
2. Write a workflow that deploys to `prod` (as `deploy`, in `~deploy/shop/`, with
   `SHOP_VERSION=<tag> docker compose up -d --wait`) when a tag `v*` is pushed, and when it is
   started by hand with an input `version`; it ends with a smoke test of
   `http://prod:{port}/health`.
3. As `bob`, create the tag `v1.0.0` on `main`, then the tag `v1.1.0`: this version is broken, its
   smoke test must fail the run.
4. Roll back: start the workflow by hand with the version `v1.0.0`. Production must answer again.
""").format(port=APP_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:releases@@ has the protection of tags, the two triggers of the workflow
with the input `version`, and the ways to start it by hand. The steps of the job are those of section
@@ref:deploy@@, with the two secrets given; the `README.md` of the repository says what to run on
`prod`.
"""))
            + hint(tr("""
**Hint 2.**

- Push the workflow to `main` **before** the first tag: a tag set on an older commit starts nothing, and
  pushing it again neither (`Everything up-to-date`). Remove it from the forge
  (`git push origin :v1.0.0`), move it (`git tag -f v1.0.0`), then push it as bob.
- What counts is the account that pushes the tag, not the author of the commit: with alice's,
  `Tag v1.0.0 is protected`.
- Each trigger leaves one of the two values unusable: a run started by hand has `github.ref_name` =
  `main` (`git:3000/acme/shop:main: not found`); a pushed tag gives no `inputs.version`, and without a
  value `compose.yaml` deploys its default version, whatever the tag.
- For `v1.1.0`, `docker compose up -d --wait` succeeds (`Healthy`): only the smoke test sees the fault
  (`The requested URL returned error: 500`), and only with the option `-f` of `curl`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`, the protection of the tags:

```
git clone http://git:3000/acme/shop.git && cd shop
mkdir -p .forgejo/workflows
curl -u alice:{alice} --json '{{"name_pattern": "v*", "whitelist_usernames": ["bob"]}}' \\
     http://git:3000/api/v1/repos/acme/shop/tag_protections
```

In `.forgejo/workflows/production.yml`:
{workflow}
then the first version, pushed with bob's account and password:

```
git add .forgejo && git commit -m 'Deploy the tags to production' && git push origin main
git tag v1.0.0 && git push http://bob@git:3000/acme/shop.git v1.0.0
```

Once its run is green, the second one:

```
git tag v1.1.0 && git push http://bob@git:3000/acme/shop.git v1.1.0
```

Once its run is red, the rollback (or *Actions → production.yml → Run workflow*, version `v1.0.0`):

```
curl -u alice:{alice} --json '{{"ref": "main", "inputs": {{"version": "v1.0.0"}}}}' \\
     http://git:3000/api/v1/repos/acme/shop/actions/workflows/production.yml/dispatches
```
""").format(alice=self.get_data().alice_password, workflow=_code(SHOP_WORKFLOW, 'yaml')), level=3)
            + instructor(tr("""
**Solution.** *Settings → Tags → Add rule*: pattern `v*`, allowed: `bob` (API:
`POST /repos/acme/shop/tag_protections` with `{{"name_pattern": "v*", "whitelist_usernames": ["bob"]}}`).
`.forgejo/workflows/production.yml`:
{workflow}
As bob: `git tag v1.0.0 && git push http://bob@git:3000/acme/shop.git v1.0.0` (or *Releases → New
release*), then the same for `v1.1.0`: `/health` answers 500, `curl -f` fails the run. The rollback:
*Actions → production.yml → Run workflow*, version `v1.0.0` (or `POST
/repos/acme/shop/actions/workflows/production.yml/dispatches` with
`{{"ref": "main", "inputs": {{"version": "v1.0.0"}}}}`). A push of the tag by alice is refused
(`Tag v1.0.0 is protected`).
""").format(workflow=_code(SHOP_WORKFLOW, "yaml"))),
        )
        rule = repo.tag_rule(SHOP_TAGS[0])
        protected = (rule is not None and list(rule.get("users") or []) == ["bob"] and not rule.get("teams"))
        good = [r for r in repo.runs_of(ref=f"refs/tags/{SHOP_TAGS[0]}", event="push") if r.user == "bob"]
        bad = [r for r in repo.runs_of(ref=f"refs/tags/{SHOP_TAGS[1]}", event="push") if r.user == "bob"]
        failed_bad = [r for r in bad if r.status == FAILURE]
        first_bad = min((r.created for r in failed_bad), default=None)
        rollbacks = [r for r in repo.runs_of(event="workflow_dispatch")
                     if r.status == SUCCESS and SHOP_TAGS[0] in [str(v) for v in r.inputs.values()]
                     and first_bad is not None and r.created >= first_bad]
        self._element(part, "tags_protected", 3, protected, tr("the tags v* protected, bob only"))
        self._element(part, "release_100_green", 3, any(r.status == SUCCESS for r in good),
                      tr("v1.0.0 created by bob and deployed"))
        self._element(part, "release_110_failed", 3, bool(failed_bad),
                      tr("v1.1.0 created by bob, its run failed"))
        self._element(part, "rollback_run", 4, bool(rollbacks), tr("a manual run deploying v1.0.0 after v1.1.0"))
        self._element(part, "prod_runs_100", 3,
                      prod.runs_image(f"{REGISTRY}/{ORG}/shop:{SHOP_TAGS[0]}") and prod.health == 200,
                      tr("production runs v1.0.0 and answers"))

    # -- part 6 --------------------------------------------------------------------------------

    def _part6(self, snap, repo):
        part = self.add_grade_part(no_tr("part6"), tr("Part 6 — A leaked secret"))
        answers = {"leak_file": LEAK_FILE, "leak_author": LEAK_AUTHOR}
        q = self.question_form(
            section=self.section(0),
            title=tr("A token in the history"),
            hash="27301cde6e878652",
            description=tr("""
Repository `acme/notify`: `notify.py` posts a commit status `notify` as the account `ci-bot`. A
former colleague once committed the token of ci-bot, then removed the file in the next commit
(section @@ref:secrets@@).

1. Find the token in the history.
2. Revoke it (it must no longer work), then give ci-bot a new token with the scope
   `write:repository`, stored as the secret `BOT_TOKEN` of the repository.
3. Rewrite the history of the repository so that the old token is in no commit, and force-push it.
4. Write a workflow that runs `python3 notify.py` on every push to `main`, with the token in the
   environment variable `BOT_TOKEN`: the head of `main` must carry the status `notify` of ci-bot.

**Questions.**
""")
            + hint(tr("""
**Hint 1.** Section @@ref:secrets@@ has the commands that search a history and the three repairs, in
their order. The `README.md` of the repository says how the pipeline runs `notify.py`.
"""))
            + hint(tr("""
**Hint 2.**

- `git log --all -p -S 'token = '` keeps the two commits that matter: the one that added the line and
  the one that removed it.
- Try the old token itself:
  `curl -i -H 'Authorization: token <the old one>' http://git:3000/api/v1/repos/acme/notify` answers 200
  as long as it works, 401 once it is revoked.
- `git filter-repo` wants a fresh clone (`this does not look like a fresh clone`) and removes its remote
  `origin`: `git push` then needs the address of the repository. Go on from a **new** clone: the ones of
  before still hold the old history.
- `notify: BOT_TOKEN and GITHUB_SHA are needed`: the step receives no token (no `env:`, or no secret of
  this name). `HTTP Error 401`: the secret still holds the old token; `403`: a scope that only reads. A
  status signed `alice`: the token must be created in the session of `ci-bot`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`, read the history first (`git log -p` in a clone), for the questions below.
Then the old token is deleted, and the new one stored:

```
t=http://git:3000/api/v1/users/ci-bot/tokens
curl -u ci-bot:{bot} -X DELETE $t/notifier
curl -s -u ci-bot:{bot} --json '{{"name": "notify-ci", "scopes": ["write:repository"]}}' $t | jq '{{data: .sha1}}' |
  curl -u alice:{alice} -X PUT --json @- http://git:3000/api/v1/repos/acme/notify/actions/secrets/BOT_TOKEN
```

The history, where `$file` is the only file that a commit deletes:

```
git clone --mirror http://git:3000/acme/notify.git && cd notify.git
file=$(git log --all --diff-filter=D --name-only --format=)
git filter-repo --invert-paths --path "$file"
git push --force http://git:3000/acme/notify.git 'refs/heads/*:refs/heads/*'
cd .. && git clone http://git:3000/acme/notify.git notify-new && cd notify-new
mkdir -p .forgejo/workflows
```

In `.forgejo/workflows/notify.yml` of this new clone:
{workflow}
then:

```
git add .forgejo && git commit -m 'Notify from the pipeline' && git push origin main
```
""").format(alice=self.get_data().alice_password, bot=self.get_data().bot_password,
                  workflow=_code(NOTIFY_WORKFLOW, 'yaml')), level=3)
            + instructor(tr("""
**Solution.** On `dev`: `git log -p` (or `git log --all -S 'token = '`) shows the commit *Configure the
notifier* of {author} adding `{file}` with the token. As ci-bot (private window): *Settings →
Applications → notifier → Delete*, then *Generate token* `notify-ci`, scope *repository: Read and
write*; the secret `BOT_TOKEN` of `acme/notify` (as alice). The history:

```
git clone --mirror http://git:3000/acme/notify.git && cd notify.git
git filter-repo --invert-paths --path {file}
git push --force http://git:3000/acme/notify.git 'refs/heads/*:refs/heads/*'
```

Then, in a new clone, `.forgejo/workflows/notify.yml`:
{workflow}
""").format(author=DAVE, file=LEAK_FILE, workflow=_code(NOTIFY_WORKFLOW, "yaml")))
            + tr("""
- the file that held the token: @@{leak_file:.+}@@
- the e-mail address of the author of the commit that added it: @@{leak_author:.+}@@
""")
            + hint(tr("""
**Hint 1.** Both are in the output of `git log --stat`, in a clone made **before** the history was
rewritten (afterwards the commit is gone): the file is the one that a commit adds and the next one
deletes; the address is on the `Author:` line of the commit that **adds** it, between `<` and `>`.
""")),
            cheat_answers={"final": answers, "solve_part6": answers},
        )
        text = repo.workflow_text()
        head_statuses = repo.statuses_of(repo.head) if repo.head else []
        bot_status = any(s.get("creator") == "ci-bot" and s.get("state") == SUCCESS for s in head_statuses)
        self._element(part, "old_token_revoked", 3, snap.old_tokens.get("leaked") == 401,
                      tr("the leaked token revoked"))
        self._element(part, "bot_status", 3, bot_status and repo.head_green("push"),
                      tr("the pipeline posts the status of ci-bot"))
        self._element(part, "bot_token_secret", 2,
                      "BOT_TOKEN" in repo.secrets and "secrets.BOT_TOKEN" in text and not TOKEN_RE.search(text),
                      tr("the new token in the secret BOT_TOKEN"))
        self._element(part, "history_clean", 2, repo.exists and bool(repo.head)
                      and repo.history.get("leaked_token", 1) == 0, tr("the token in no commit"))
        self._element(part, "answer_leak_file", 1, _norm(q.get("leak_file")).strip("./") == LEAK_FILE,
                      tr("the file of the leak"))
        self._element(part, "answer_leak_author", 1, LEAK_AUTHOR in _norm(q.get("leak_author")),
                      tr("the author of the leak"))

    # -- part 7 --------------------------------------------------------------------------------

    def _part7(self, repo):
        part = self.add_grade_part(no_tr("part7"), tr("Part 7 — A red pipeline"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Repair the pipeline of inventory"),
            hash="aa722b67941fe47a",
            description=tr("""
Repository `acme/inventory`: its pipeline (`.forgejo/workflows/ci.yml`) has never worked (section
@@ref:debug@@). Make it green on `main`: the job `lint` runs `flake8`, the job `test` runs the tests
after it. Read the runs in the *Actions* tab; repair the causes, one after the other. The tests
(`tests/`) are right: do not change them.
""")
            + hint(tr("""
**Hint 1.** The frequent causes are in section @@ref:debug@@, in the order in which they show; what
`runs-on` and `needs` name is in sections @@ref:runners@@ and @@ref:actions@@. `README.md` gives the two
commands that must succeed, typed at the root of the repository.
"""))
            + hint(tr("""
**Hint 2.** Each cause hides the next one: correct, push, read the new run. What the page of the run
shows tells them apart:

- red at once, with no log: the workflow is refused, and the message names the job and the key at fault
  (`references unknown jobs in needs`);
- not red but waiting (`Waiting for a runner with the following label`), the other job `Blocked`: no
  runner has this label;
- a red `lint`, the other job `Skipped`: the line just above `exitcode '1'` gives the file, the line and
  the column;
- a red `test`, without any test run (`ModuleNotFoundError`): compare the line `rootdir:` of pytest with
  the directory from which `README.md` runs it.
"""), level=2)
            + hint(tr("""
**Hint 3.** Three lines of the workflow and one of the code are at fault. On `dev`:

```
git clone http://git:3000/acme/inventory.git && cd inventory
sed -i 's/needs: linter/needs: lint/; s/runs-on: ubuntu-latest/runs-on: docker/' .forgejo/workflows/ci.yml
sed -i '/working-directory: tests/d' .forgejo/workflows/ci.yml
sed -i '/^import os$/d' inventory/core.py
git diff
git commit -am 'Repair the pipeline' && git push origin main
```

then wait until the two jobs are green.
"""), level=3)
            + instructor(tr("""
**Solution.** Four causes, found in this order: `needs: linter` names no job (the run fails at once:
`needs: lint`); `runs-on: ubuntu-latest` waits forever (no runner has that label: `runs-on: docker`);
flake8 finds `inventory/core.py:3:1: F401 'os' imported but unused` (remove the import); the tests run
in `tests/`, where `import inventory` fails (`ModuleNotFoundError`: remove `working-directory`, pytest
then runs from the root of the repository). The workflow:
{workflow}
""").format(workflow=_code(INVENTORY_CI_FIXED, "yaml"))),
        )
        lint_names = {job.get("name") or jid for _, jid, job in repo.jobs_running(r"\bflake8\b")}
        test_names = {job.get("name") or jid for _, jid, job in repo.jobs_running(r"\bpytest\b")}
        jobs = repo.head_jobs("push")
        green = repo.head_green("push")
        lint_ok = any(j.name in lint_names and j.status == SUCCESS for j in jobs)
        test_jobs = [j for j in jobs if j.name in test_names and j.status == SUCCESS]
        ran = any(int(m.group(1)) >= INVENTORY_TESTS for j in test_jobs for m in j.log_match(r"\b(\d+) passed\b"))
        unchanged = repo.tree.get("tests/test_core.py") == git_blob_sha(INVENTORY_TESTS_PY)
        self._element(part, "pipeline_green", 4, green, tr("the pipeline of main green"))
        self._element(part, "lint_and_test_jobs", 3, green and lint_ok and bool(test_jobs),
                      tr("flake8 and the tests run by the pipeline"))
        self._element(part, "tests_ran", 3, ran, tr("the four tests passed"))
        self._element(part, "tests_unchanged", 2, green and ran and unchanged, tr("the tests unchanged"))

    # -- bonus ---------------------------------------------------------------------------------

    def _bonus(self, repo):
        part = self.add_grade_part(no_tr("bonus"), tr("Bonus — A release made by the pipeline"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a release with its archive"),
            hash="dfa536851d9cfccb",
            description=tr("""
Repository `acme/toolkit` (section @@ref:releases@@). Write a workflow that, when a tag `v*` is
pushed, makes an archive of the sources (`git archive`) and creates the release of the tag on the
forge with the archive attached, with the automatic token of the run. Push the tag `{tag}`.
""").format(tag=TOOLKIT_TAG)
            + hint(tr("""
**Hint 1.** The end of section @@ref:releases@@ has the call that creates a release and the
automatic token; the names of the tag, of the repository and of the API are expressions of section
@@ref:actions@@. The options of the archive are in `man git-archive`, the call that attaches a file at
`http://git:3000/api/swagger`.
"""))
            + hint(tr("""
**Hint 2.**

- Two calls are needed: the first creates the release and answers its `id`, the second sends the file to
  the `assets` of this `id`. With `curl -f`, a refused call fails the step.
- Push the workflow to `main`, then set the tag on this commit: the run uses the files of the tagged
  commit.
- `Failed to open/read local data`: the name after `attachment=@` is not the one given to
  `git archive -o`.
- Second try, error `409`: the release of the first run is still there, even when the tag was deleted.
  Delete the release (*Releases* tab) and the tag (`git push origin :<tag>`), then push the tag again.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
git clone http://git:3000/acme/toolkit.git && cd toolkit
mkdir -p .forgejo/workflows
```

In `.forgejo/workflows/release.yml`:
{workflow}
then:

```
git add .forgejo && git commit -m 'Release the tags' && git push origin main
git tag {tag} && git push origin {tag}
```
""").format(workflow=_code(TOOLKIT_WORKFLOW, 'yaml'), tag=TOOLKIT_TAG), level=3)
            + instructor(tr("""
**Solution.** `.forgejo/workflows/release.yml`:
{workflow}
then `git tag {tag} && git push origin {tag}`.
""").format(workflow=_code(TOOLKIT_WORKFLOW, "yaml"), tag=TOOLKIT_TAG)),
        )
        made = []
        for rel in repo.releases:
            tag = rel.get("tag", "")
            runs = repo.runs_of(ref=f"refs/tags/{tag}", event="push")
            if tag.startswith("v") and any(r.status == SUCCESS for r in runs):
                made.append(rel)
        assets = [a for rel in made for a in rel.get("assets") or []]
        content = any(any(m.endswith("toolkit/__init__.py") for m in a.get("members") or []) for a in assets)
        self._element(part, "release_created", 2, bool(made), tr("a release of a tag, by a green run"), bonus=True)
        self._element(part, "release_asset", 2, bool(assets), tr("an archive attached"), bonus=True)
        self._element(part, "asset_content", 2, content, tr("the archive holds the sources"), bonus=True)


# Every tr() literal of the file, keyed by its exact English text (the import-time ones too).
_TRANSLATIONS = {'fr': {
    "CI/CD: continuous integration and deployment with Forgejo Actions":
        "CI/CD : intégration et déploiement continus avec Forgejo Actions",
    """**Contents**
""":
        """**Sommaire**
""",
    "Continuous integration, delivery and deployment":
        "Intégration, livraison et déploiement continus",
    """
**Continuous integration** (CI): every change pushed to the shared repository is built and tested
automatically, within minutes, so that a mistake is found while its author still remembers the change.
Developers integrate small changes often, on a main branch that always builds.

**Continuous delivery**: every change that passes the pipeline produces an artifact (a package, an
image) ready to be deployed; putting it in production is a decision, one click away. **Continuous
deployment** goes one step further: every change that passes is deployed, with no human step.

A **pipeline** is the chain of these automatic steps: checkout, lint, tests, build, publication of
the artifact, deployment to a test environment, checks, deployment to production. It is written in
the repository itself (*pipeline as code*), reviewed and versioned like the code. Its rules:

- **fail fast**: the cheap checks first (style, unit tests), the slow ones later;
- **build once**: the artifact tested is the artifact deployed, never rebuilt for production;
- every artifact names its source (the commit it was built from);
- what can be checked by a machine is not left to a human (but a human still decides what goes to
  production when the stakes are high).
""":
        """
**Intégration continue** (CI) : chaque modification poussée dans le dépôt commun est construite et
testée automatiquement, en quelques minutes, pour qu'une erreur soit trouvée pendant que son auteur se
souvient encore de la modification. Les développeurs intègrent souvent de petites modifications, sur
une branche principale qui se construit toujours.

**Livraison continue** : chaque modification qui passe le pipeline produit un artefact (un paquet, une
image) prêt à être déployé ; le mettre en production est une décision, à un clic. Le **déploiement
continu** va un pas plus loin : chaque modification qui passe est déployée, sans étape humaine.

Un **pipeline** est l'enchaînement de ces étapes automatiques : récupération du code, analyse
statique (*lint*), tests, construction, publication de l'artefact, déploiement dans un environnement
de test, vérifications, déploiement en production. Il est écrit dans le dépôt lui-même (*pipeline as
code*), relu et versionné comme le code. Ses règles :

- **échouer vite** : d'abord les vérifications peu coûteuses (style, tests unitaires), les lentes
  ensuite ;
- **construire une seule fois** : l'artefact testé est l'artefact déployé, jamais reconstruit pour la
  production ;
- chaque artefact nomme sa source (le commit à partir duquel il a été construit) ;
- ce qu'une machine peut vérifier n'est pas laissé à un humain (mais un humain décide encore de ce qui
  part en production quand l'enjeu est important).
""",
    "The forge: branches, pull requests, reviews":
        "La forge : branches, pull requests, revues",
    """
A **forge** (Forgejo, Gitea, GitLab, GitHub) hosts the Git repositories and what surrounds them:
accounts, organisations and teams, pull requests, reviews, issues, CI, packages, releases. Forgejo
is a single Go program with an SQLite database; its web interface, its Git over HTTP and its API
share one port (`http://git:3000/` here). The API (`/api/v1/...`, documented at `/api/swagger`)
does everything the interface does, with a **token** or a password:

```
curl -u alice http://git:3000/api/v1/repos/acme/handbook
```

**Branching.** Work is done on a short-lived branch (`feature/...`, `fix/...`) created from `main`;
it comes back to `main` through a **pull request** (PR, *merge request* on GitLab): the diff, a
discussion, the results of the pipeline on the branch, the **reviews** (approve, request changes,
comment). Merging a PR adds its commits to `main` (merge commit, squash or rebase, as the repository
allows). Forgejo also takes a PR with no branch on the server, from the command line (*AGit flow*):

```
git push origin HEAD:refs/for/main -o topic=my-change -o title="My change"
```

**Protected branches** (*Settings → Branches*, or `POST /repos/<owner>/<repo>/branch_protections`)
enforce the rules on the server, for every account; an administrator of the repository may still merge a PR
that lacks an approval or a check, unless the rule forbids it (*Enforce this rule for repository admins*):

- *disable push*: no direct push to the branch, changes come through PRs (`git push` is refused
  with `Not allowed to push to protected branch main`);
- *required approvals*: a PR needs N approving reviews from accounts with write access (the author
  cannot approve their own PR) before it can be merged;
- *required status checks*: a PR can be merged only when the named checks of its last commit
  succeeded (@@ref:checks@@);
- also: dismiss approvals when new commits are pushed, block on rejected reviews, protected files.
""":
        """
Une **forge** (Forgejo, Gitea, GitLab, GitHub) héberge les dépôts Git et ce qui les entoure : comptes,
organisations et équipes, pull requests, revues, tickets, CI, paquets, versions publiées (*releases*).
Forgejo est un seul programme Go avec une base SQLite ; son interface web, son Git sur HTTP et son API
partagent un port (ici `http://git:3000/`). L'API (`/api/v1/...`, documentée à `/api/swagger`) fait
tout ce que fait l'interface, avec un **jeton** (*token*) ou un mot de passe :

```
curl -u alice http://git:3000/api/v1/repos/acme/handbook
```

**Les branches.** Le travail se fait sur une branche de courte durée (`feature/...`, `fix/...`) créée à
partir de `main` ; il revient dans `main` par une **pull request** (PR, *demande de fusion* ; *merge
request* sous GitLab) : le diff, une discussion, les résultats du pipeline sur la branche, les
**revues** (approuver, demander des changements, commenter). Fusionner une PR ajoute ses commits à
`main` (commit de fusion, *squash* ou *rebase*, selon ce que le dépôt autorise). Forgejo accepte aussi
une PR sans branche sur le serveur, depuis la ligne de commande (*AGit flow*) :

```
git push origin HEAD:refs/for/main -o topic=my-change -o title="My change"
```

Les **branches protégées** (*Settings → Branches*, ou `POST /repos/<propriétaire>/<dépôt>/branch_protections`)
imposent les règles sur le serveur, à tous les comptes ; un administrateur du dépôt peut encore fusionner
une PR à laquelle il manque une approbation ou une vérification, sauf si la règle l'interdit (*Enforce this
rule for repository admins*) :

- *disable push* : aucun push direct sur la branche, les modifications arrivent par des PR (`git push`
  est refusé avec `Not allowed to push to protected branch main`) ;
- *required approvals* : une PR doit recevoir N revues favorables de comptes ayant le droit d'écriture
  (l'auteur ne peut pas approuver sa propre PR) avant de pouvoir être fusionnée ;
- *required status checks* : une PR ne peut être fusionnée que si les vérifications nommées de son
  dernier commit ont réussi (@@ref:checks@@) ;
- et aussi : annuler les approbations quand de nouveaux commits arrivent, bloquer sur une revue
  défavorable, fichiers protégés.
""",
    "Forgejo Actions: workflows":
        "Forgejo Actions : les workflows",
    """
Forgejo Actions runs the **workflow** files of a repository, YAML files under `.forgejo/workflows/`
(`.github/workflows/` is read too when the first directory does not exist). The syntax is GitHub
Actions':

```yaml
name: ci                       # the name of the workflow (in the statuses)
on:                            # the events that start it
  push:
    branches: [main]           # a filter: only pushes to main
  pull_request:                # a PR opened or updated
jobs:
  lint:                        # a job: its id
    runs-on: docker            # the label of the runners that may run it
    steps:
      - uses: actions/checkout@v4      # an action: clones the commit of the event
      - name: flake8
        run: flake8 .                  # a shell command (bash -e: the first error fails the step)
  test:
    runs-on: docker
    needs: lint                # after lint, and only if lint succeeded
    steps:
      - uses: actions/checkout@v4
      - run: python3 -m pytest -v
        working-directory: .   # the directory of the command
        env:
          TZ: UTC              # environment variables of the step (also at job or workflow level)
```

- **Events**: `push` (filters `branches`, `tags`, `paths`), `pull_request`, `workflow_dispatch`
  (started by hand from the interface or the API, with `inputs`), `schedule` (cron), `release`.
- **Jobs** run in parallel, each in a new container, unless `needs` orders them; a job whose `needs`
  failed is skipped. A job is a sequence of **steps**: an action (`uses`) or a command (`run`); the
  first failing step (exit status other than 0) fails the job, and the job fails the run.
- **Expressions** `${{ ... }}` are replaced before the step runs: `github.sha` (the commit),
  `github.ref` (`refs/heads/main`, `refs/tags/v1.2.0`), `github.ref_name` (`main`, `v1.2.0`),
  `github.event_name`, `github.repository` (`acme/calc`), `github.server_url`, `github.api_url`,
  `github.actor`, `inputs.<name>`, `secrets.<NAME>`, `env.<NAME>`; operators `==`, `&&`, `||`,
  `!`; a step or a job can have a condition `if: github.ref == 'refs/heads/main'`. The same values
  are in the environment of the commands: `GITHUB_SHA`, `GITHUB_REF_NAME`, `GITHUB_REPOSITORY`...
- **YAML traps**: indentation with spaces only; `on:` is a key like the others in the workflow, but a
  bare `on` may be read as *true* by some YAML tools; quote what YAML could misread (`'v*'`, `"8080:8080"`).
- **Actions** (`uses: owner/repo@ref`) are fetched from a Git repository: by default from
  `data.forgejo.org`; here the forge itself (`DEFAULT_ACTIONS_URL = self`) holds `actions/checkout`,
  so `uses: actions/checkout@v4` works without the Internet. An action written in JavaScript needs
  `node` in the job container.

Every run, its jobs, their steps and logs are in the **Actions** tab of the repository; a run can be
re-run, a running one cancelled. A workflow file with an error (unknown job in `needs`, bad YAML)
gives a failed run with the message of the error, at once.
""":
        """
Forgejo Actions exécute les fichiers de **workflow** d'un dépôt, des fichiers YAML placés dans
`.forgejo/workflows/` (`.github/workflows/` est lu aussi quand le premier répertoire n'existe pas). La
syntaxe est celle de GitHub Actions :

```yaml
name: ci                       # the name of the workflow (in the statuses)
on:                            # the events that start it
  push:
    branches: [main]           # a filter: only pushes to main
  pull_request:                # a PR opened or updated
jobs:
  lint:                        # a job: its id
    runs-on: docker            # the label of the runners that may run it
    steps:
      - uses: actions/checkout@v4      # an action: clones the commit of the event
      - name: flake8
        run: flake8 .                  # a shell command (bash -e: the first error fails the step)
  test:
    runs-on: docker
    needs: lint                # after lint, and only if lint succeeded
    steps:
      - uses: actions/checkout@v4
      - run: python3 -m pytest -v
        working-directory: .   # the directory of the command
        env:
          TZ: UTC              # environment variables of the step (also at job or workflow level)
```

- **Événements** : `push` (filtres `branches`, `tags`, `paths`), `pull_request`, `workflow_dispatch`
  (lancé à la main depuis l'interface ou l'API, avec des `inputs`), `schedule` (cron), `release`.
- Les **jobs** s'exécutent en parallèle, chacun dans un nouveau conteneur, sauf si `needs` les
  ordonne ; un job dont un `needs` a échoué est sauté. Un job est une suite d'**étapes** (*steps*) : une
  action (`uses`) ou une commande (`run`) ; la première étape qui échoue (code de sortie différent de
  0) fait échouer le job, et le job fait échouer l'exécution (*run*).
- Les **expressions** `${{ ... }}` sont remplacées avant l'exécution de l'étape : `github.sha` (le
  commit), `github.ref` (`refs/heads/main`, `refs/tags/v1.2.0`), `github.ref_name` (`main`, `v1.2.0`),
  `github.event_name`, `github.repository` (`acme/calc`), `github.server_url`, `github.api_url`,
  `github.actor`, `inputs.<nom>`, `secrets.<NOM>`, `env.<NOM>` ; opérateurs `==`, `&&`, `||`,
  `!` ; une étape ou un job peut avoir une condition `if: github.ref == 'refs/heads/main'`. Les mêmes
  valeurs sont dans l'environnement des commandes : `GITHUB_SHA`, `GITHUB_REF_NAME`,
  `GITHUB_REPOSITORY`...
- **Pièges de YAML** : l'indentation se fait avec des espaces uniquement ; `on:` est une clé comme les
  autres dans le workflow, mais certains outils YAML lisent un `on` nu comme *true* ; mettez entre
  guillemets ce que YAML pourrait mal lire (`'v*'`, `"8080:8080"`).
- Les **actions** (`uses: owner/repo@ref`) sont récupérées dans un dépôt Git : par défaut sur
  `data.forgejo.org` ; ici la forge elle-même (`DEFAULT_ACTIONS_URL = self`) contient
  `actions/checkout`, si bien que `uses: actions/checkout@v4` fonctionne sans Internet. Une action
  écrite en JavaScript a besoin de `node` dans le conteneur du job.

Chaque exécution, ses jobs, leurs étapes et leurs journaux sont dans l'onglet **Actions** du dépôt ; une
exécution peut être relancée, une exécution en cours annulée. Un fichier de workflow erroné (job inconnu
dans `needs`, YAML invalide) donne aussitôt une exécution en échec, avec le message de l'erreur.
""",
    "Runners":
        "Les runners",
    """
The forge does not run the jobs: a **runner** (`forgejo-runner`), on another machine, asks the forge
for jobs, runs them and sends back the logs and the result. A runner is **registered** once (a token
or a shared secret: `forgejo-runner register` / `create-runner-file`), and declares **labels**; a
job runs on a runner that has the label of its `runs-on`. A label also says *how* to run the job:

```yaml
runner:
  capacity: 2                                  # jobs at the same time
  labels: ["docker:docker://sre/ci-job:13"]    # runs-on: docker → a container of this image
container:
  docker_host: automount                       # the Docker socket given to the jobs
```

With the `docker://` executor each job runs in a fresh container of the image, on the runner's
Docker daemon: nothing is left from one job to the next (a job starts from a clean state), and what
a job needs must be in the image or installed by the job. A `host` label runs the commands on the
runner itself (simpler, but jobs see each other's files). **A job whose label no runner has waits
forever** (*Waiting*): the Actions tab shows it, nothing fails.

Giving the Docker socket to the jobs lets them build and push images (`docker build`), but a job
can then do anything with the runner's daemon (start a privileged container, read the other jobs'
containers): only trusted repositories may use such a runner. The alternatives build without a
daemon (buildah, kaniko) or in a Docker daemon of the job (*Docker in Docker*).
""":
        """
La forge n'exécute pas les jobs : un **runner** (`forgejo-runner`), sur une autre machine, demande des
jobs à la forge, les exécute et renvoie les journaux et le résultat. Un runner est **enregistré** une
fois (un jeton ou un secret partagé : `forgejo-runner register` / `create-runner-file`), et déclare des
**étiquettes** (*labels*) ; un job s'exécute sur un runner qui a l'étiquette de son `runs-on`. Une
étiquette dit aussi *comment* exécuter le job :

```yaml
runner:
  capacity: 2                                  # jobs at the same time
  labels: ["docker:docker://sre/ci-job:13"]    # runs-on: docker → a container of this image
container:
  docker_host: automount                       # the Docker socket given to the jobs
```

Avec l'exécuteur `docker://`, chaque job s'exécute dans un conteneur neuf de l'image, sur le démon
Docker du runner : rien ne reste d'un job au suivant (un job part d'un état propre), et ce dont un job a
besoin doit être dans l'image ou installé par le job. Une étiquette `host` exécute les commandes sur le
runner lui-même (plus simple, mais les jobs voient les fichiers les uns des autres). **Un job dont aucun
runner n'a l'étiquette attend indéfiniment** (*Waiting*) : l'onglet Actions le montre, rien n'échoue.

Donner la socket Docker aux jobs leur permet de construire et de pousser des images (`docker build`),
mais un job peut alors tout faire avec le démon du runner (lancer un conteneur privilégié, lire les
conteneurs des autres jobs) : seuls des dépôts de confiance peuvent utiliser un tel runner. Les
alternatives construisent sans démon (buildah, kaniko) ou dans un démon Docker propre au job (*Docker in
Docker*).
""",
    "Statuses and required checks":
        "Statuts et vérifications obligatoires",
    """
Each job of a run puts a **commit status** on its commit: a **context** (its name), a state
(*pending*, *success*, *failure*, *error*) and a link to its log. Forgejo names the context of a job
`<workflow name> / <job name> (<event>)`: `ci / test (push)`, `ci / test (pull_request)`. External
tools post statuses with the API, with their own context:

```
curl -X POST -H "Authorization: token <token>" -H 'Content-Type: application/json' \\
     -d '{"state": "success", "context": "notify"}' \\
     http://git:3000/api/v1/repos/acme/notify/statuses/<sha>
```

A **required status check** of a protected branch names contexts (globs allowed:
`ci / * (pull_request)`): a PR can be merged only when every named check of its last commit
succeeded. A check named with a typo never arrives, and nothing can be merged any more.

For a `pull_request` event, Forgejo reads the workflow files **of the PR's head commit**: a branch
created before the workflow existed runs nothing. Bring the base into the branch (*Update branch*
on the PR page, or `git merge main` and push): the PR is then tested with the workflow.
""":
        """
Chaque job d'une exécution pose un **statut de commit** sur son commit : un **contexte** (son nom), un
état (*pending*, *success*, *failure*, *error*) et un lien vers son journal. Forgejo nomme le contexte
d'un job `<nom du workflow> / <nom du job> (<événement>)` : `ci / test (push)`, `ci / test (pull_request)`. Des
outils externes posent des statuts avec l'API, avec leur propre contexte :

```
curl -X POST -H "Authorization: token <token>" -H 'Content-Type: application/json' \\
     -d '{"state": "success", "context": "notify"}' \\
     http://git:3000/api/v1/repos/acme/notify/statuses/<sha>
```

Une **vérification de statut obligatoire** (*required status check*) d'une branche protégée nomme des
contextes (motifs autorisés : `ci / * (pull_request)`) : une PR ne peut être fusionnée que si chaque
vérification nommée de son dernier commit a réussi. Une vérification nommée avec une faute de frappe
n'arrive jamais, et plus rien ne peut être fusionné.

Pour un événement `pull_request`, Forgejo lit les fichiers de workflow **du commit de tête de la PR** :
une branche créée avant que le workflow n'existe n'exécute rien. Ramenez la base dans la branche
(*Update branch* sur la page de la PR, ou `git merge main` puis push) : la PR est alors testée avec le
workflow.
""",
    "Images, tags and registries":
        "Images, tags et registres",
    """
The artifact of a containerised application is its **image**, built once by the pipeline and pushed
to a **registry**. Forgejo has one per owner: the image `acme/api` lives at `git:3000/acme/api`
(*Packages* tab of the organisation; the package can be linked to its repository).

**Tags**: an image is named `<registry>/<owner>/<name>:<tag>`. A tag is a mutable pointer to a
digest (`sha256:...`, immutable). Conventions:

- the **commit**: `api:3f1c9e0...` (`github.sha`): every image says where it comes from, and a
  deployment names an exact build;
- the **version** of a release: `shop:v1.2.0` (`github.ref_name` on a tag);
- `latest` or `main`: moves with the last build, convenient, never what production names.

**Labels** describe the image (`docker build --label k=v`, or `LABEL` in the Dockerfile); the OCI
names: `org.opencontainers.image.revision` (the commit), `.source` (the repository), `.version`,
`.created`. `docker inspect -f '{{json .Config.Labels}}' <image>` shows them.

**Authentication**: pushing needs an account; a pipeline uses a **token** with the scope
`write:package` (*Settings → Applications*, or `POST /api/v1/users/<user>/tokens`), given to the job
as a secret and to `docker login` on its standard input, never on the command line:

```
echo "$TOKEN" | docker login git:3000 -u alice --password-stdin
docker push git:3000/acme/api:$GITHUB_SHA
```

The packages of a public organisation are pulled without authentication. The registry here speaks
plain HTTP: the Docker daemons that use it list it in `insecure-registries` (`/etc/docker/daemon.json`).
""":
        """
L'artefact d'une application conteneurisée est son **image**, construite une fois par le pipeline et
poussée dans un **registre**. Forgejo en a un par propriétaire : l'image `acme/api` se trouve à
`git:3000/acme/api` (onglet *Packages* de l'organisation ; le paquet peut être lié à son dépôt).

**Tags** : une image se nomme `<registre>/<propriétaire>/<nom>:<tag>`. Un tag est un pointeur modifiable
vers un condensé (`sha256:...`, immuable). Conventions :

- le **commit** : `api:3f1c9e0...` (`github.sha`) : chaque image dit d'où elle vient, et un
  déploiement nomme une construction précise ;
- la **version** d'une release : `shop:v1.2.0` (`github.ref_name` sur un tag) ;
- `latest` ou `main` : suit la dernière construction, pratique, jamais ce que nomme la production.

Les **étiquettes** (*labels*) décrivent l'image (`docker build --label k=v`, ou `LABEL` dans le
Dockerfile) ; les noms OCI : `org.opencontainers.image.revision` (le commit), `.source` (le dépôt),
`.version`, `.created`. `docker inspect -f '{{json .Config.Labels}}' <image>` les montre.

**Authentification** : pousser demande un compte ; un pipeline utilise un **jeton** de portée
`write:package` (*Settings → Applications*, ou `POST /api/v1/users/<utilisateur>/tokens`), donné au job comme
secret et à `docker login` sur son entrée standard, jamais sur la ligne de commande :

```
echo "$TOKEN" | docker login git:3000 -u alice --password-stdin
docker push git:3000/acme/api:$GITHUB_SHA
```

Les paquets d'une organisation publique se récupèrent sans authentification. Le registre parle ici
HTTP en clair : les démons Docker qui l'utilisent le déclarent dans `insecure-registries`
(`/etc/docker/daemon.json`).
""",
    "Deploying over SSH":
        "Déployer par SSH",
    """
**Environments**: the same artifact goes first to **staging** (a copy of production, for tests and
demonstrations), then to **production**. The pipeline deploys; nobody copies files by hand.

Two ways: the pipeline **pushes** the new version to the hosts (SSH, an API), or an agent on the
hosts **pulls** what the repository describes (*GitOps*: Argo CD, Flux). A push over SSH:

- a **deploy key**: a key pair made for this use only (`ssh-keygen -t ed25519 -N '' -f deploy`),
  the public key in `~deploy/.ssh/authorized_keys` of the host, for an account that can do the
  deployment and nothing more (here `deploy`, in the group `docker`); options in front of the key
  restrict it further (`from="192.0.2.20"`, `restrict`, `command="..."`);
- the private key is a **secret** of the repository, written to a file by the job (mode 600);
- the **host key** of the target is pinned: `ssh-keyscan staging` once, by someone who can check
  it, stored as a secret and written to `~/.ssh/known_hosts` by the job. `StrictHostKeyChecking=no`
  would send the key to whoever answers at that address;
- the job then copies the description of the service and starts it:

```
scp compose.yaml .env deploy@staging:app/
ssh deploy@staging 'cd app && docker compose pull --quiet && docker compose up -d --wait'
```

A deployment is **idempotent** (run twice, same result) and ends with a **smoke test**: a quick check
that the service answers as expected, which fails the pipeline otherwise:

```
curl -fsS --retry 5 --retry-connrefused --retry-delay 2 http://staging:8080/health
```

`curl -f` exits with a non-zero status on an HTTP error (4xx, 5xx), `--retry` absorbs the seconds
the service needs to start.
""":
        """
**Environnements** : le même artefact va d'abord en **préproduction** (*staging* : une copie de la
production, pour les tests et les démonstrations), puis en **production**. Le pipeline déploie ;
personne ne copie de fichiers à la main.

Deux façons : le pipeline **pousse** la nouvelle version vers les hôtes (SSH, une API), ou un agent sur
les hôtes **tire** ce que décrit le dépôt (*GitOps* : Argo CD, Flux). Une poussée par SSH :

- une **clé de déploiement** : une paire de clés faite pour cet usage seulement
  (`ssh-keygen -t ed25519 -N '' -f deploy`), la clé publique dans `~deploy/.ssh/authorized_keys` de
  l'hôte, pour un compte qui peut faire le déploiement et rien de plus (ici `deploy`, du groupe
  `docker`) ; des options devant la clé la restreignent davantage (`from="192.0.2.20"`, `restrict`,
  `command="..."`) ;
- la clé privée est un **secret** du dépôt, écrit dans un fichier par le job (mode 600) ;
- la **clé d'hôte** de la cible est épinglée : `ssh-keyscan staging` une fois, par quelqu'un qui peut
  la vérifier, enregistrée comme secret et écrite dans `~/.ssh/known_hosts` par le job.
  `StrictHostKeyChecking=no` enverrait la clé à quiconque répond à cette adresse ;
- le job copie ensuite la description du service et le démarre :

```
scp compose.yaml .env deploy@staging:app/
ssh deploy@staging 'cd app && docker compose pull --quiet && docker compose up -d --wait'
```

Un déploiement est **idempotent** (lancé deux fois, même résultat) et se termine par un **test de
fumée** (*smoke test*) : une vérification rapide que le service répond comme prévu, qui fait échouer le
pipeline sinon :

```
curl -fsS --retry 5 --retry-connrefused --retry-delay 2 http://staging:8080/health
```

`curl -f` sort avec un code non nul sur une erreur HTTP (4xx, 5xx), `--retry` absorbe les secondes
dont le service a besoin pour démarrer.
""",
    "Releases, approvals and rollback":
        "Releases, approbation et retour arrière",
    """
A **release** is a version number on a commit: a tag `vMAJOR.MINOR.PATCH` (*semantic versioning*:
MAJOR for incompatible changes, MINOR for new features, PATCH for fixes). Production is deployed
from tags only (`on: push: tags: ['v*']`), so what runs in production is always a named, reviewed
version.

**Approval**: deploying to production is a decision. A forge enforces it with its permissions:
**protected tags** (*Settings → Tags*: the pattern `v*` and the accounts or teams allowed) let only
the release manager create a version, so a developer's push never reaches production by itself
(separation of duties; GitHub and GitLab also offer *environments* that wait for a reviewer's
approval). Forgejo refuses the tag to the others: `Tag v1.2.0 is protected`.

**Rollback**: when a release fails its smoke test, production goes back to the previous version:
**the previous artifact is deployed again**, not rebuilt. A workflow with `workflow_dispatch` and
an input lets someone start that deployment by hand (interface: *Actions → the workflow → Run
workflow*; API: `POST /repos/<owner>/<repo>/actions/workflows/<file>/dispatches` with
`{"ref": "main", "inputs": {"version": "v1.1.0"}}`):

```yaml
on:
  push:
    tags: ['v*']
  workflow_dispatch:
    inputs:
      version:
        required: true
jobs:
  deploy:
    runs-on: docker
    env:
      VERSION: ${{ inputs.version || github.ref_name }}   # the input, else the tag
```

Then the fix comes as a new version (*roll forward*). A **release** of the forge (*Releases* tab, API
`POST /repos/<owner>/<repo>/releases`) adds notes and files (*assets*) to a tag; a pipeline creates it
with the automatic token of the run, `secrets.GITHUB_TOKEN`, valid for the repository during the run
only.
""":
        """
Une **release** est un numéro de version posé sur un commit : un tag `vMAJOR.MINOR.PATCH` (*versionnage
sémantique* : MAJOR pour les changements incompatibles, MINOR pour les nouvelles fonctionnalités, PATCH
pour les corrections). La production se déploie à partir des tags seulement
(`on: push: tags: ['v*']`), si bien que ce qui tourne en production est toujours une version nommée et
relue.

**Approbation** : déployer en production est une décision. Une forge l'impose par ses permissions : les
**tags protégés** (*Settings → Tags* : le motif `v*` et les comptes ou équipes autorisés) ne laissent
que le responsable des versions (*release manager*) créer une version, si bien que le push d'un
développeur n'atteint jamais la production à lui seul (séparation des tâches ; GitHub et GitLab
proposent aussi des *environments* qui attendent l'approbation d'un relecteur). Forgejo refuse le tag
aux autres : `Tag v1.2.0 is protected`.

**Retour arrière** (*rollback*) : quand une release échoue à son test de fumée, la production revient
à la version précédente : **l'artefact précédent est déployé à nouveau**, pas reconstruit. Un workflow
avec `workflow_dispatch` et une entrée permet de lancer ce déploiement à la main (interface : *Actions →
le workflow → Run workflow* ; API : `POST /repos/<propriétaire>/<dépôt>/actions/workflows/<fichier>/dispatches`
avec `{"ref": "main", "inputs": {"version": "v1.1.0"}}`) :

```yaml
on:
  push:
    tags: ['v*']
  workflow_dispatch:
    inputs:
      version:
        required: true
jobs:
  deploy:
    runs-on: docker
    env:
      VERSION: ${{ inputs.version || github.ref_name }}   # the input, else the tag
```

La correction arrive ensuite dans une nouvelle version (*roll forward*). Une **release** de la forge
(onglet *Releases*, API `POST /repos/<propriétaire>/<dépôt>/releases`) ajoute des notes et des fichiers
(*assets*) à un tag ; un pipeline la crée avec le jeton automatique de l'exécution,
`secrets.GITHUB_TOKEN`, valable pour le dépôt pendant l'exécution seulement.
""",
    "Secrets":
        "Les secrets",
    """
A pipeline needs credentials: registry tokens, deploy keys, API tokens. They never go in the
repository: every clone, every fork, every backup would hold them forever. They are **secrets** of
the repository or of the organisation (*Settings → Actions → Secrets*, or
`PUT /repos/<owner>/<repo>/actions/secrets/<NAME>`): stored encrypted, write-only (nobody reads them
back), given to the jobs as `${{ secrets.NAME }}`, and replaced by `***` in the logs. Pass them to a
command through an environment variable (`env: TOKEN: ${{ secrets.TOKEN }}`) or its standard input,
not its arguments (`ps` shows them).

A token has **scopes** (`write:repository`, `write:package`, `read:user`...): give a pipeline the
least it needs, and a **machine account** of its own (here `ci-bot`) rather than a person's.

**A secret committed by mistake** stays in the history even when a later commit removes the file:
`git log -p`, `git log --all -S <text>` or `git grep <text> $(git rev-list --all)` find it. Then, in
this order:

1. **revoke or rotate it at once** (*Settings → Applications → Delete* for a token): it must be
   considered known, by anyone who cloned the repository;
2. create a new one and store it as a secret;
3. rewrite the history to remove it (`git filter-repo --invert-paths --path notify.ini`, or
   `--replace-text`), then force-push every branch (`git push --force --all`) and ask everyone to
   clone again. The rewrite changes the ids of the rewritten commits and the ones after them.

Rewriting alone is not enough: the old clones and the caches still have the secret. Revoking alone
leaves a dead credential in the history, which tools will keep reporting.
""":
        """
Un pipeline a besoin d'identifiants : jetons de registre, clés de déploiement, jetons d'API. Ils ne vont
jamais dans le dépôt : chaque clone, chaque fork, chaque sauvegarde les garderait pour toujours. Ce sont
des **secrets** du dépôt ou de l'organisation (*Settings → Actions → Secrets*, ou
`PUT /repos/<propriétaire>/<dépôt>/actions/secrets/<NOM>`) : stockés chiffrés, en écriture seule (personne ne
les relit), donnés aux jobs sous la forme `${{ secrets.NAME }}`, et remplacés par `***` dans les
journaux. Passez-les à une commande par une variable d'environnement (`env: TOKEN: ${{ secrets.TOKEN }}`)
ou par son entrée standard, pas par ses arguments (`ps` les montre).

Un jeton a des **portées** (*scopes* : `write:repository`, `write:package`, `read:user`...) : donnez à un
pipeline le minimum dont il a besoin, et un **compte machine** qui lui est propre (ici `ci-bot`) plutôt
que celui d'une personne.

**Un secret commité par erreur** reste dans l'historique même quand un commit suivant supprime le
fichier : `git log -p`, `git log --all -S <texte>` ou `git grep <texte> $(git rev-list --all)` le
retrouvent. Alors, dans cet ordre :

1. **le révoquer ou le changer tout de suite** (*Settings → Applications → Delete* pour un jeton) : il
   doit être considéré comme connu, de quiconque a cloné le dépôt ;
2. en créer un nouveau et l'enregistrer comme secret ;
3. réécrire l'historique pour l'en retirer (`git filter-repo --invert-paths --path notify.ini`, ou
   `--replace-text`), puis pousser de force chaque branche (`git push --force --all`) et demander à
   chacun de cloner à nouveau. La réécriture change les identifiants des commits réécrits et de ceux qui
   les suivent.

Réécrire ne suffit pas : les anciens clones et les caches ont toujours le secret. Révoquer seulement
laisse un identifiant mort dans l'historique, que les outils continueront à signaler.
""",
    "Repairing a red pipeline":
        "Réparer un pipeline rouge",
    """
A red pipeline is read from the top: the run, the failed job, the failed step, its log, the first
error message (the next ones often follow from it). Frequent causes:

- the workflow is invalid (YAML, an unknown job in `needs`): the run fails at once, with the error;
- the job waits forever: no runner has its `runs-on` label (`ubuntu-latest` has no meaning here);
- the command runs elsewhere than on the developer's machine: another directory
  (`working-directory`), environment variables, a tool or a version missing from the job image,
  no network;
- the code is wrong: a test or the linter found something, which is what the pipeline is for.

Reproduce the failing command in a clean clone, on a machine that has the tools of the job; here only the
job image has `flake8` and `pytest` (`dev` has neither): push the correction, and the next run tells. Repair
the cause, never the symptom: a failing test is not deleted, a linter is not switched off to make the
pipeline green.
""":
        """
Un pipeline rouge se lit depuis le haut : l'exécution, le job en échec, l'étape en échec, son journal,
le premier message d'erreur (les suivants en découlent souvent). Causes fréquentes :

- le workflow est invalide (YAML, un job inconnu dans `needs`) : l'exécution échoue aussitôt, avec
  l'erreur ;
- le job attend indéfiniment : aucun runner n'a son étiquette `runs-on` (`ubuntu-latest` n'a pas de
  sens ici) ;
- la commande s'exécute ailleurs que sur la machine du développeur : un autre répertoire
  (`working-directory`), des variables d'environnement, un outil ou une version absents de l'image des
  jobs, pas de réseau ;
- le code est faux : un test ou l'analyseur a trouvé quelque chose, ce qui est la raison d'être du
  pipeline.

Reproduisez la commande en échec dans un clone propre, sur une machine qui a les outils du job ; ici seule
l'image des jobs a `flake8` et `pytest` (`dev` n'a ni l'un ni l'autre) : poussez la correction, et
l'exécution suivante répond. Réparez la cause, jamais le symptôme : on ne supprime pas un test qui échoue,
on ne désactive pas un analyseur pour rendre le pipeline vert.
""",
    "Part 1: solution (main protected, a reviewed pull request merged)":
        "Partie 1 : solution (main protégée, une pull request relue fusionnée)",
    "Part 2: solution (the workflow, the required check, the red pull request)":
        "Partie 2 : solution (le workflow, la vérification obligatoire, la pull request rouge)",
    "Part 3: solution (the image built and pushed by the pipeline)":
        "Partie 3 : solution (l'image construite et poussée par le pipeline)",
    "Part 4: solution (deploy key, secrets, deployment to staging)":
        "Partie 4 : solution (clé de déploiement, secrets, déploiement en préproduction)",
    "Part 5: solution (protected tags, two releases, the rollback)":
        "Partie 5 : solution (tags protégés, deux releases, le retour arrière)",
    "Part 6: solution (token revoked and replaced, history rewritten, the form)":
        "Partie 6 : solution (jeton révoqué et remplacé, historique réécrit, le formulaire)",
    "Part 7: solution (the pipeline repaired)":
        "Partie 7 : solution (le pipeline réparé)",
    "Bonus: solution (a release with its archive made by the pipeline)":
        "Bonus : solution (une release et son archive faites par le pipeline)",
    "Reference solution: every part and the bonus, the form filled.":
        "Solution de référence : toutes les parties et le bonus, formulaire rempli.",
    "How the lab works":
        "Organisation du TP",
    """
Read the **Informations** tab first. You are Alice, a developer of Acme. The machines of your
instance, on one network:

| machine | address | role |
|---------|---------|------|
| `git` | {git} | Forgejo: web interface, Git over HTTP, API and container registry, at `http://git:3000/` |
| `runner` | {runner} | the runner `runner` (label `docker`) and its Docker daemon |
| `staging` | {staging} | the Docker host of the staging environment, account `deploy` |
| `prod` | {prod} | the Docker host of production, account `deploy` |
| `dev` | {dev} | your workstation: `git`, `ssh`, `curl`, `firefox http://git:3000/ &` |

The accounts of the forge (`git` is the only machine that knows them):

| account | password | role |
|---------|----------|------|
| `alice` | `{alice}` | you: owner of the organisation `acme` |
| `bob` | `{bob}` | a colleague (team `developers`, write access): reviewer and release manager |
| `ci-bot` | `{bot}` | the machine account of the notifier (part 6) |

To act as bob, open a private window of Firefox (`firefox --private-window http://git:3000/ &`) or
use his password with `curl -u bob`. Clone with `git clone http://git:3000/acme/<repository>.git`
(user `alice` and her password; `git config --global credential.helper store` keeps them).

Each part has its own repository of `acme`, so the parts can be done in any order:

| part | repository |
|------|------------|
| 1 | `handbook` |
| 2 | `calc` |
| 3 | `api` |
| 4 | `deploy-staging` |
| 5 | `shop` |
| 6 | `notify` |
| 7 | `inventory` |
| bonus | `toolkit` |

Given: the runner is registered with the label `docker` (its jobs run in the image `sre/ci-job:13`:
git, node, python3, pytest, flake8, the Docker client, curl, ssh, jq; they get the Docker socket of
the runner and the names `git`, `staging`, `prod`); the action `actions/checkout@v4` is on the forge;
the registry holds the images `git:3000/acme/web` (tags `1.0`, `1.1`) and `git:3000/acme/shop`
(tags `v1.0.0`, `v1.1.0`); the repository `shop` has the secrets `PROD_SSH_KEY` and
`PROD_KNOWN_HOSTS` (a key that `deploy@prod` accepts, and the host key of `prod`). The lab has no
Internet access: a job cannot install anything.
""":
        """
Lisez d'abord l'onglet **Informations**. Vous êtes Alice, développeuse chez Acme. Les machines de votre
instance, sur un seul réseau :

| machine | adresse | rôle |
|---------|---------|------|
| `git` | {git} | Forgejo : interface web, Git sur HTTP, API et registre de conteneurs, à `http://git:3000/` |
| `runner` | {runner} | le runner `runner` (étiquette `docker`) et son démon Docker |
| `staging` | {staging} | l'hôte Docker de la préproduction, compte `deploy` |
| `prod` | {prod} | l'hôte Docker de la production, compte `deploy` |
| `dev` | {dev} | votre poste de travail : `git`, `ssh`, `curl`, `firefox http://git:3000/ &` |

Les comptes de la forge (`git` est la seule machine qui les connaît) :

| compte | mot de passe | rôle |
|--------|--------------|------|
| `alice` | `{alice}` | vous : propriétaire de l'organisation `acme` |
| `bob` | `{bob}` | un collègue (équipe `developers`, droit d'écriture) : relecteur et responsable des versions |
| `ci-bot` | `{bot}` | le compte machine du notificateur (partie 6) |

Pour agir en tant que bob, ouvrez une fenêtre privée de Firefox
(`firefox --private-window http://git:3000/ &`) ou utilisez son mot de passe avec `curl -u bob`.
Clonez avec `git clone http://git:3000/acme/<dépôt>.git` (utilisateur `alice` et son mot de passe ;
`git config --global credential.helper store` les garde).

Chaque partie a son propre dépôt de `acme`, si bien que les parties se font dans n'importe quel ordre :

| partie | dépôt |
|--------|-------|
| 1 | `handbook` |
| 2 | `calc` |
| 3 | `api` |
| 4 | `deploy-staging` |
| 5 | `shop` |
| 6 | `notify` |
| 7 | `inventory` |
| bonus | `toolkit` |

Fourni : le runner est enregistré avec l'étiquette `docker` (ses jobs s'exécutent dans l'image
`sre/ci-job:13` : git, node, python3, pytest, flake8, le client Docker, curl, ssh, jq ; ils reçoivent
la socket Docker du runner et les noms `git`, `staging`, `prod`) ; l'action `actions/checkout@v4` est
sur la forge ; le registre contient les images `git:3000/acme/web` (tags `1.0`, `1.1`) et
`git:3000/acme/shop` (tags `v1.0.0`, `v1.1.0`) ; le dépôt `shop` a les secrets `PROD_SSH_KEY` et
`PROD_KNOWN_HOSTS` (une clé que `deploy@prod` accepte, et la clé d'hôte de `prod`). Le TP n'a pas
d'accès à Internet : un job ne peut rien installer.
""",
    """
**For the instructor.** `initial` writes the forge (`lib/forgejo_tool.py init` and `setup` on `git`:
accounts, organisation, the eight repositories with a history of fixed dates, the token `notifier` of
ci-bot written in an old commit of `notify`, the secrets of `shop`, the mirror of `actions/checkout`,
the runner's registration), starts the runner and pushes the four images. Each `solve_*` state writes
its actions to the forge and waits for the runs (a minute or two; `final` does them all). The
evaluation reads one snapshot of the forge (refs, files, workflows, protections, pull requests and
reviews, commit statuses with their author, secrets, runs and jobs with a few lines of their logs,
packages, image labels, releases, tokens) and probes `staging` and `prod` (containers, the
application, the SSH logins of `deploy` coming from the runner's address). The administrator of the
forge is `sre-admin`, password `{admin}`.
""":
        """
**Pour l'enseignant.** `initial` écrit la forge (`lib/forgejo_tool.py init` et `setup` sur `git` :
comptes, organisation, les huit dépôts avec un historique aux dates fixes, le jeton `notifier` de ci-bot
écrit dans un ancien commit de `notify`, les secrets de `shop`, le miroir de `actions/checkout`,
l'enregistrement du runner), démarre le runner et pousse les quatre images. Chaque état `solve_*` écrit
ses actions sur la forge et attend les exécutions (une minute ou deux ; `final` les fait toutes).
L'évaluation lit un instantané de la forge (références, fichiers, workflows, protections, pull requests
et revues, statuts de commit avec leur auteur, secrets, exécutions et jobs avec quelques lignes de leurs
journaux, paquets, étiquettes des images, releases, jetons) et sonde `staging` et `prod` (conteneurs,
l'application, les connexions SSH de `deploy` venant de l'adresse du runner). L'administrateur de la
forge est `sre-admin`, mot de passe `{admin}`.
""",
    "Part 1 — The Git workflow on a forge":
        "Partie 1 — Le flux de travail Git sur une forge",
    "A protected branch and a reviewed pull request":
        "Une branche protégée et une pull request relue",
    """
Repository `acme/handbook`. The team wants every change to `main` reviewed by someone else
(section @@ref:forge@@).

1. Protect the branch `main` (*Settings → Branches → Add new rule*, or the API): direct pushes
   disabled, one approving review required. Check that a `git push` of a commit to `main` is now
   refused.
2. On a new branch, add the file `CONTRIBUTING.md` holding the line
   `{line}`
3. Open a pull request of this branch into `main` (web interface, or
   `git push origin HEAD:refs/for/main -o topic=contributing` without any branch on the server).
4. As `bob`, approve the pull request; then, as `alice`, merge it.
""":
        """
Dépôt `acme/handbook`. L'équipe veut que chaque modification de `main` soit relue par quelqu'un d'autre
(section @@ref:forge@@).

1. Protégez la branche `main` (*Settings → Branches → Add new rule*, ou l'API) : push direct désactivé,
   une revue favorable obligatoire. Vérifiez qu'un `git push` d'un commit sur `main` est maintenant
   refusé.
2. Sur une nouvelle branche, ajoutez le fichier `CONTRIBUTING.md` contenant la ligne
   `{line}`
3. Ouvrez une pull request de cette branche vers `main` (interface web, ou
   `git push origin HEAD:refs/for/main -o topic=contributing` sans aucune branche sur le serveur).
4. En tant que `bob`, approuvez la pull request ; puis, en tant qu'`alice`, fusionnez-la.
""",
    """
**Hint 1.** What a protected branch refuses, what a required approval is and the `git push` that
opens a pull request are in section @@ref:forge@@. The calls of the API are listed at
`http://git:3000/api/swagger`.
""": """
**Indice 1.** Ce que refuse une branche protégée, ce qu'est une approbation obligatoire et le
`git push` qui ouvre une pull request sont dans la section @@ref:forge@@. Les appels de l'API sont
listés à `http://git:3000/api/swagger`.
""",
    """
**Hint 2.**

- The refusal only shows with a commit to push: without one, `git push origin main` answers
  `Everything up-to-date`, protected or not. The refused commit stays in your clone, and
  `git switch -c <branch>` takes it along: it can be the one of step 2.
- `Does not have enough approvals`: the approval must come from bob's session. Alice cannot approve her
  own pull request, and a review of bob sent as *Comment* does not count: he must choose *Approve*.
- The forge offers alice, who owns `acme`, to merge without waiting
  (`As an administrator, you may still merge this pull request`): do not take this way out, the merged
  pull request must hold bob's approval.
""": """
**Indice 2.**

- Le refus ne se voit qu'avec un commit à pousser : sans lui, `git push origin main` répond
  `Everything up-to-date`, branche protégée ou non. Le commit refusé reste dans votre clone, et
  `git switch -c <branche>` l'emporte : il peut être celui de l'étape 2.
- `Does not have enough approvals` : l'approbation doit venir de la session de bob. Alice ne peut pas
  approuver sa propre pull request, et une revue de bob envoyée comme *Comment* ne compte pas : il doit
  choisir *Approve*.
- La forge propose à alice, propriétaire de `acme`, de fusionner sans attendre
  (`As an administrator, you may still merge this pull request`) : ne le faites pas, la pull request
  fusionnée doit porter l'approbation de bob.
""",
    """
**Hint 3.** On `dev`, the rule, the file and the pull request:

```
git clone http://git:3000/acme/handbook.git && cd handbook
curl -u alice:{alice} --json '{{"rule_name": "main", "enable_push": false, "required_approvals": 1}}' \\
     http://git:3000/api/v1/repos/acme/handbook/branch_protections
git switch -c docs/contributing
printf '# Contributing\\n\\n{line}\\n' > CONTRIBUTING.md
git add CONTRIBUTING.md && git commit -m 'Add the contribution rules'
git push origin HEAD:refs/for/main -o topic=contributing
```

The last command prints the address of the pull request, which ends with its number. Bob approves it in
his private window (*Files changed → Finish review → Approve*), then alice merges it
(*Create merge commit*); or, with the number in place of `1`:

```
pr=http://git:3000/api/v1/repos/acme/handbook/pulls/1
curl -u bob:{bob} --json '{{"event": "APPROVED"}}' $pr/reviews
curl -u alice:{alice} --json '{{"Do": "merge"}}' $pr/merge
```
""": """
**Indice 3.** Sur `dev`, la règle, le fichier et la pull request :

```
git clone http://git:3000/acme/handbook.git && cd handbook
curl -u alice:{alice} --json '{{"rule_name": "main", "enable_push": false, "required_approvals": 1}}' \\
     http://git:3000/api/v1/repos/acme/handbook/branch_protections
git switch -c docs/contributing
printf '# Contributing\\n\\n{line}\\n' > CONTRIBUTING.md
git add CONTRIBUTING.md && git commit -m 'Add the contribution rules'
git push origin HEAD:refs/for/main -o topic=contributing
```

La dernière commande affiche l'adresse de la pull request, qui se termine par son numéro. Bob l'approuve
dans sa fenêtre privée (*Files changed → Finish review → Approve*), puis alice la fusionne
(*Create merge commit*) ; ou, avec le numéro à la place de `1` :

```
pr=http://git:3000/api/v1/repos/acme/handbook/pulls/1
curl -u bob:{bob} --json '{{"event": "APPROVED"}}' $pr/reviews
curl -u alice:{alice} --json '{{"Do": "merge"}}' $pr/merge
```
""",
    """
**Solution.** On `dev`:

```
git clone http://git:3000/acme/handbook.git && cd handbook
curl -u alice -X POST -H 'Content-Type: application/json' \\
     -d '{{"rule_name": "main", "enable_push": false, "required_approvals": 1}}' \\
     http://git:3000/api/v1/repos/acme/handbook/branch_protections
git switch -c docs/contributing
printf '# Contributing\\n\\n{line}\\n' > CONTRIBUTING.md
git add CONTRIBUTING.md && git commit -m 'Add the contribution rules'
git push -u origin docs/contributing
```

Then *New pull request* (`docs/contributing` → `main`) in the interface; bob (private window):
*Files changed → Finish review → Approve*; alice: *Create merge commit*. A direct `git push origin main` is
refused with `Not allowed to push to protected branch main`; the merge before bob's approval is
refused (`Does not have enough approvals`; the page still offers it to alice, an administrator of `acme`:
it must not be used), and alice cannot approve her own pull request.
""":
        """
**Solution.** Sur `dev` :

```
git clone http://git:3000/acme/handbook.git && cd handbook
curl -u alice -X POST -H 'Content-Type: application/json' \\
     -d '{{"rule_name": "main", "enable_push": false, "required_approvals": 1}}' \\
     http://git:3000/api/v1/repos/acme/handbook/branch_protections
git switch -c docs/contributing
printf '# Contributing\\n\\n{line}\\n' > CONTRIBUTING.md
git add CONTRIBUTING.md && git commit -m 'Add the contribution rules'
git push -u origin docs/contributing
```

Puis *New pull request* (`docs/contributing` → `main`) dans l'interface ; bob (fenêtre privée) :
*Files changed → Finish review → Approve* ; alice : *Create merge commit*. Un `git push origin main` direct est
refusé avec `Not allowed to push to protected branch main` ; la fusion avant l'approbation de bob est
refusée (`Does not have enough approvals` ; la page la propose encore à alice, administratrice de `acme` :
il ne faut pas s'en servir), et alice ne peut pas approuver sa propre pull request.
""",
    "main: direct pushes disabled":
        "main : push direct désactivé",
    "main: one approval required":
        "main : une approbation obligatoire",
    "a pull request merged into main":
        "une pull request fusionnée dans main",
    "the merged pull request approved by bob":
        "la pull request fusionnée approuvée par bob",
    "CONTRIBUTING.md on main":
        "CONTRIBUTING.md sur main",
    "Part 2 — A first workflow":
        "Partie 2 — Un premier workflow",
    "Lint and tests on every push and pull request":
        "Analyse et tests à chaque push et chaque pull request",
    """
Repository `acme/calc`: `calc.py`, its tests in `tests/`, `setup.cfg` (sections @@ref:actions@@ and
@@ref:checks@@).

1. Write a workflow `.forgejo/workflows/ci.yml`, started by every `push` and every `pull_request`,
   with two jobs on the runners of label `docker`: `lint` runs `flake8` and `test` runs the tests
   (`python3 -m pytest`). Push it to `main`: its run must be green.
2. Make the job of the tests a **required status check** of `main` (protection of `main`, *Enable
   status check*, the context of the job for pull requests).
3. The branch `feature/rounding` of a colleague changes `round_price()`. Open its pull request into
   `main`, bring the workflow into the branch (*Update branch*), and check that the pull request is
   red and cannot be merged. Do not merge it.
""":
        """
Dépôt `acme/calc` : `calc.py`, ses tests dans `tests/`, `setup.cfg` (sections @@ref:actions@@ et
@@ref:checks@@).

1. Écrivez un workflow `.forgejo/workflows/ci.yml`, lancé à chaque `push` et à chaque `pull_request`,
   avec deux jobs sur les runners d'étiquette `docker` : `lint` lance `flake8` et `test` lance les tests
   (`python3 -m pytest`). Poussez-le sur `main` : son exécution doit être verte.
2. Faites du job des tests une **vérification de statut obligatoire** de `main` (protection de `main`,
   *Enable status check*, le contexte du job pour les pull requests).
3. La branche `feature/rounding` d'un collègue modifie `round_price()`. Ouvrez sa pull request vers
   `main`, ramenez le workflow dans la branche (*Update branch*), et vérifiez que la pull request est
   rouge et ne peut pas être fusionnée. Ne la fusionnez pas.
""",
    """
**Hint 1.** The workflow of section @@ref:actions@@ has almost the same two jobs. The way the forge
names the context of a job, and what to do with a branch created before the workflow, are in section
@@ref:checks@@. `setup.cfg` already tells `flake8` and pytest what to read.
""": """
**Indice 1.** Le workflow de la section @@ref:actions@@ a presque les deux mêmes jobs. La façon dont
la forge nomme le contexte d'un job, et ce qu'il faut faire d'une branche créée avant le workflow, sont
dans la section @@ref:checks@@. `setup.cfg` dit déjà à `flake8` et à pytest ce qu'ils doivent lire.
""",
    """
**Hint 2.**

- A run that fails at once, with no log: the file itself is refused. The page of the run says why
  (`found character that cannot start any token`: a tab in the YAML).
- Each job needs its own `actions/checkout`: without it the directory is empty, `flake8` succeeds
  because it has nothing to read, and pytest fails with `collected 0 items`.
- Write the name of the check as the list *Status checks found in the last week* of the protection shows
  it. On the page of the pull request, `Some required checks are missing` means that no check has this
  name yet: a typing error, or a branch that does not have the workflow. The state to reach is
  `Some required checks were not successful`.
- The page still lets alice merge as an administrator: leave the pull request open.
""": """
**Indice 2.**

- Une exécution qui échoue aussitôt, sans journal : c'est le fichier lui-même qui est refusé. La page de
  l'exécution dit pourquoi (`found character that cannot start any token` : une tabulation dans le
  YAML).
- Chaque job a besoin de son propre `actions/checkout` : sans lui le répertoire est vide, `flake8`
  réussit parce qu'il n'a rien à lire, et pytest échoue avec `collected 0 items`.
- Écrivez le nom de la vérification tel que le montre la liste *Status checks found in the last week* de
  la protection. Sur la page de la pull request, `Some required checks are missing` veut dire qu'aucune
  vérification ne porte encore ce nom : une faute de frappe, ou une branche qui n'a pas le workflow.
  L'état à atteindre est `Some required checks were not successful`.
- La page laisse quand même alice fusionner comme administratrice : laissez la pull request ouverte.
""",
    """
**Hint 3.** On `dev`:

```
git clone http://git:3000/acme/calc.git && cd calc
mkdir -p .forgejo/workflows
```

then, in `.forgejo/workflows/ci.yml`:
{workflow}
Push it, wait until its run is green, then make the check required, open the pull request and bring
`main` into the branch (`1`: the number of the pull request; the same in the interface:
*Settings → Branches*, *New pull request*, *Update branch by merge*):

```
git add .forgejo && git commit -m 'Lint and test' && git push origin main
r=http://git:3000/api/v1/repos/acme/calc
curl -u alice:{alice} --json '{{"rule_name": "main", "enable_push": true, "enable_status_check": true,
     "status_check_contexts": ["{context}"]}}' $r/branch_protections
curl -u alice:{alice} --json '{{"head": "feature/rounding", "base": "main", "title": "Rounding"}}' $r/pulls
curl -u alice:{alice} -X POST "$r/pulls/1/update?style=merge"
```
""": """
**Indice 3.** Sur `dev` :

```
git clone http://git:3000/acme/calc.git && cd calc
mkdir -p .forgejo/workflows
```

puis, dans `.forgejo/workflows/ci.yml` :
{workflow}
Poussez-le, attendez que son exécution soit verte, puis rendez la vérification obligatoire, ouvrez la
pull request et ramenez `main` dans la branche (`1` : le numéro de la pull request ; la même chose dans
l'interface : *Settings → Branches*, *New pull request*, *Update branch by merge*) :

```
git add .forgejo && git commit -m 'Lint and test' && git push origin main
r=http://git:3000/api/v1/repos/acme/calc
curl -u alice:{alice} --json '{{"rule_name": "main", "enable_push": true, "enable_status_check": true,
     "status_check_contexts": ["{context}"]}}' $r/branch_protections
curl -u alice:{alice} --json '{{"head": "feature/rounding", "base": "main", "title": "Rounding"}}' $r/pulls
curl -u alice:{alice} -X POST "$r/pulls/1/update?style=merge"
```
""",
    """
**Solution.** `.forgejo/workflows/ci.yml` (pushed to `main` from `dev`):
{workflow}
The contexts of its jobs are `ci / lint (push)`, `ci / test (push)`, `ci / lint (pull_request)`,
`ci / test (pull_request)`. Protection of `main`: *Enable status check*, pattern `{context}` (or the
API: `{{"rule_name": "main", "enable_status_check": true, "status_check_contexts": ["{context}"]}}`).
Then *New pull request* `feature/rounding` → `main`, *Update branch by merge* (the branch was created
before the workflow: without it the pull request runs nothing): `test_round_price` fails
(`round(0.125, 2)` gives 0.12, Python rounds halves to even), and bob cannot merge
(`Not all required status checks successful`). The page still offers the merge to alice, an administrator of
`acme`: it must not be used.
""":
        """
**Solution.** `.forgejo/workflows/ci.yml` (poussé sur `main` depuis `dev`) :
{workflow}
Les contextes de ses jobs sont `ci / lint (push)`, `ci / test (push)`, `ci / lint (pull_request)`,
`ci / test (pull_request)`. Protection de `main` : *Enable status check*, motif `{context}` (ou l'API :
`{{"rule_name": "main", "enable_status_check": true, "status_check_contexts": ["{context}"]}}`).
Puis *New pull request* `feature/rounding` → `main`, *Update branch by merge* (la branche a été créée
avant le workflow : sans cela la pull request n'exécute rien) : `test_round_price` échoue
(`round(0.125, 2)` donne 0.12, Python arrondit les moitiés au pair), et bob ne peut pas fusionner
(`Not all required status checks successful`). La page propose encore la fusion à alice, administratrice
de `acme` : il ne faut pas s'en servir.
""",
    "a workflow on push and pull_request":
        "un workflow sur push et pull_request",
    "a job running flake8, green on main":
        "un job lançant flake8, vert sur main",
    "a job running the tests, green on main":
        "un job lançant les tests, vert sur main",
    "the tests a required check of main":
        "les tests, vérification obligatoire de main",
    "the pull request of feature/rounding red and not merged":
        "la pull request de feature/rounding rouge et non fusionnée",
    "Part 3 — An image built by the pipeline":
        "Partie 3 — Une image construite par le pipeline",
    "Build the image, tag it with the commit, push it":
        "Construire l'image, l'étiqueter avec le commit, la pousser",
    """
Repository `acme/api`: an application and its `Dockerfile` (section @@ref:images@@).

1. Create a token of alice with the scope `write:package` and store it as a secret of the
   repository (*Settings → Actions → Secrets*).
2. Write a workflow that, on every push to `main`, builds the image with the label
   `org.opencontainers.image.revision` set to the commit, and pushes it to the registry of the
   forge as `git:3000/acme/api:<the full id of the commit>` and `git:3000/acme/api:latest`.
3. Check the package `api` in the *Packages* tab of `acme`, and its labels
   (`docker pull` then `docker inspect` on `runner`, for example).
""":
        """
Dépôt `acme/api` : une application et son `Dockerfile` (section @@ref:images@@).

1. Créez un jeton d'alice de portée `write:package` et enregistrez-le comme secret du dépôt
   (*Settings → Actions → Secrets*).
2. Écrivez un workflow qui, à chaque push sur `main`, construit l'image avec l'étiquette
   `org.opencontainers.image.revision` valant le commit, et la pousse dans le registre de la forge sous
   les noms `git:3000/acme/api:<identifiant complet du commit>` et `git:3000/acme/api:latest`.
3. Vérifiez le paquet `api` dans l'onglet *Packages* de `acme`, et ses étiquettes (`docker pull` puis
   `docker inspect` sur `runner`, par exemple).
""",
    """
**Hint 1.** Section @@ref:images@@ has the option of `docker build` for a label, the login of a
pipeline to the registry and the `docker push`. The commit of the event is an expression of section
@@ref:actions@@; how a job reads a secret is in section @@ref:secrets@@.
""": """
**Indice 1.** La section @@ref:images@@ donne l'option de `docker build` pour une étiquette, la
connexion d'un pipeline au registre et le `docker push`. Le commit de l'événement est une expression de
la section @@ref:actions@@ ; la façon dont un job lit un secret est dans la section @@ref:secrets@@.
""",
    """
**Hint 2.**

- The forge shows the value of a token once, when it is created: copy it at once into the secret.
- Two errors look alike: `no basic auth credentials`, there was no `docker login` in **this** job;
  `Cannot perform an interactive login from a non TTY device`, the login received an empty token: the
  name of the secret in the workflow is not the one of the settings, and nothing else says so.
- `Login Succeeded`, then a push that ends with `401 Unauthorized`: the token may read the packages, not
  write them.
- `docker push git:3000/acme/api` alone only pushes the tag `latest`: push each tag. Give both tags to
  the same `docker build`, with the label, so that they name one image.
""": """
**Indice 2.**

- La forge ne montre la valeur d'un jeton qu'une fois, à sa création : copiez-la aussitôt dans le
  secret.
- Deux erreurs se ressemblent : `no basic auth credentials`, il n'y a pas eu de `docker login` dans
  **ce** job ; `Cannot perform an interactive login from a non TTY device`, la connexion a reçu un jeton
  vide : le nom du secret dans le workflow n'est pas celui des réglages, et rien d'autre ne le dit.
- `Login Succeeded`, puis un push qui se termine par `401 Unauthorized` : le jeton peut lire les
  paquets, pas les écrire.
- `docker push git:3000/acme/api` seul ne pousse que le tag `latest` : poussez chaque tag. Donnez les
  deux tags au même `docker build`, avec l'étiquette, pour qu'ils nomment une seule image.
""",
    """
**Hint 3.** On `dev`, the token goes straight from its creation to the secret `REGISTRY_TOKEN`:

```
git clone http://git:3000/acme/api.git && cd api
mkdir -p .forgejo/workflows
curl -s -u alice:{alice} --json '{{"name": "ci-registry", "scopes": ["write:package"]}}' \\
     http://git:3000/api/v1/users/alice/tokens | jq '{{data: .sha1}}' |
  curl -u alice:{alice} -X PUT --json @- http://git:3000/api/v1/repos/acme/api/actions/secrets/REGISTRY_TOKEN
```

In `.forgejo/workflows/image.yml`:
{workflow}
then:

```
git add .forgejo && git commit -m 'Build and push the image' && git push origin main
```
""": """
**Indice 3.** Sur `dev`, le jeton passe directement de sa création au secret `REGISTRY_TOKEN` :

```
git clone http://git:3000/acme/api.git && cd api
mkdir -p .forgejo/workflows
curl -s -u alice:{alice} --json '{{"name": "ci-registry", "scopes": ["write:package"]}}' \\
     http://git:3000/api/v1/users/alice/tokens | jq '{{data: .sha1}}' |
  curl -u alice:{alice} -X PUT --json @- http://git:3000/api/v1/repos/acme/api/actions/secrets/REGISTRY_TOKEN
```

Dans `.forgejo/workflows/image.yml` :
{workflow}
puis :

```
git add .forgejo && git commit -m 'Build and push the image' && git push origin main
```
""",
    """
**Solution.** The token: alice → *Settings → Applications → Generate token*, scope *package: Read
and write*; the secret `REGISTRY_TOKEN` of `acme/api`. Then `.forgejo/workflows/image.yml`:
{workflow}
The token goes to `docker login` on its standard input; the job uses the Docker daemon of the runner
(its socket), so the image is built there and pushed from there.
""":
        """
**Solution.** Le jeton : alice → *Settings → Applications → Generate token*, portée *package: Read
and write* ; le secret `REGISTRY_TOKEN` de `acme/api`. Puis `.forgejo/workflows/image.yml` :
{workflow}
Le jeton arrive à `docker login` sur son entrée standard ; le job utilise le démon Docker du runner (sa
socket), si bien que l'image est construite là et poussée de là.
""",
    "the registry token is a secret":
        "le jeton du registre est un secret",
    "the run of the head of main green":
        "l'exécution de la tête de main verte",
    "the image tagged with the commit of the head of main":
        "l'image étiquetée avec le commit de la tête de main",
    "latest is the same image":
        "latest est la même image",
    "the label org.opencontainers.image.revision":
        "l'étiquette org.opencontainers.image.revision",
    "Part 4 — Deploying to staging":
        "Partie 4 — Déployer en préproduction",
    "A deployment over SSH with a deploy key":
        "Un déploiement par SSH avec une clé de déploiement",
    """
Repository `acme/deploy-staging`: `compose.yaml` runs the image `git:3000/acme/web` on port
{port}; `.env` sets `WEB_TAG`, its tag (section @@ref:deploy@@).

1. Make a deploy key (a key pair of its own, without passphrase). Its public half goes to
   `~deploy/.ssh/authorized_keys` on `staging`; its private half to a secret of the repository.
   Store the host key of `staging` in a secret too (`ssh-keyscan staging`).
2. Write a workflow that, on every push to `main`, copies `compose.yaml` and `.env` to
   `deploy@staging:app/`, starts them there with `docker compose`, then checks the deployment with
   a smoke test on `http://staging:{port}/health` that fails the run when the service does not answer.
3. Deploy the version `1.1`: change `.env` and push. `curl http://staging:{port}/` from `dev` must
   answer `"version": "1.1"`.

No private key in the repository, no `StrictHostKeyChecking=no`.
""":
        """
Dépôt `acme/deploy-staging` : `compose.yaml` lance l'image `git:3000/acme/web` sur le port {port} ;
`.env` fixe `WEB_TAG`, son tag (section @@ref:deploy@@).

1. Créez une clé de déploiement (une paire de clés dédiée, sans phrase de passe). Sa moitié publique va
   dans `~deploy/.ssh/authorized_keys` sur `staging` ; sa moitié privée dans un secret du dépôt.
   Enregistrez aussi la clé d'hôte de `staging` dans un secret (`ssh-keyscan staging`).
2. Écrivez un workflow qui, à chaque push sur `main`, copie `compose.yaml` et `.env` dans
   `deploy@staging:app/`, les y démarre avec `docker compose`, puis vérifie le déploiement par un test
   de fumée sur `http://staging:{port}/health` qui fait échouer l'exécution quand le service ne répond
   pas.
3. Déployez la version `1.1` : modifiez `.env` et poussez. `curl http://staging:{port}/` depuis `dev`
   doit répondre `"version": "1.1"`.

Pas de clé privée dans le dépôt, pas de `StrictHostKeyChecking=no`.
""",
    """
**Hint 1.** Section @@ref:deploy@@ has, in this order, the key pair, what the job does with the two
secrets, the copy and the smoke test. The `README.md` of the repository says where the files go on
`staging`.
""": """
**Indice 1.** La section @@ref:deploy@@ donne, dans cet ordre, la paire de clés, ce que le job fait
des deux secrets, la copie et le test de fumée. Le `README.md` du dépôt dit où vont les fichiers sur
`staging`.
""",
    """
**Hint 2.**

- Try the key by hand before writing the workflow: `ssh -i deploy_key deploy@staging docker ps` from
  `dev` must ask for no password.
- In the log of the job, the message names the half that is wrong. `Host key verification failed`: no
  host key in `~/.ssh/known_hosts`. `Load key ... error in libcrypto`: the secret does not hold the
  whole file, `BEGIN` and `END` lines included. `UNPROTECTED PRIVATE KEY FILE`: the `chmod 600` is
  missing. `Permission denied (publickey,password)` alone: the public half is not in `authorized_keys`.
- `scp *` leaves out `.env`, whose name starts with a dot. On `staging`, Compose then prints
  `The "WEB_TAG" variable is not set`.
- `Could not connect to server` in the smoke test: nothing answers on the port yet.
  `--retry-connrefused` gives the application the time to start; if the error lasts, look at
  `docker compose ps` in `/home/deploy/app` on `staging`.
""": """
**Indice 2.**

- Essayez la clé à la main avant d'écrire le workflow : `ssh -i deploy_key deploy@staging docker ps`
  depuis `dev` ne doit demander aucun mot de passe.
- Dans le journal du job, le message désigne la moitié en faute. `Host key verification failed` : pas de
  clé d'hôte dans `~/.ssh/known_hosts`. `Load key ... error in libcrypto` : le secret ne contient pas
  tout le fichier, lignes `BEGIN` et `END` comprises. `UNPROTECTED PRIVATE KEY FILE` : il manque le
  `chmod 600`. `Permission denied (publickey,password)` seul : la moitié publique n'est pas dans
  `authorized_keys`.
- `scp *` oublie `.env`, dont le nom commence par un point. Sur `staging`, Compose affiche alors
  `The "WEB_TAG" variable is not set`.
- `Could not connect to server` dans le test de fumée : rien ne répond encore sur le port.
  `--retry-connrefused` laisse à l'application le temps de démarrer ; si l'erreur dure, regardez
  `docker compose ps` dans `/home/deploy/app` sur `staging`.
""",
    """
**Hint 3.** On `dev`, the key pair (outside the clone, so that it is never committed) and the two
secrets:

```
ssh-keygen -t ed25519 -N '' -C ci-deploy -f deploy_key
s=http://git:3000/api/v1/repos/acme/deploy-staging/actions/secrets
jq -Rs '{{data: .}}' deploy_key | curl -u alice:{alice} -X PUT --json @- $s/STAGING_SSH_KEY
ssh-keyscan staging | jq -Rs '{{data: .}}' | curl -u alice:{alice} -X PUT --json @- $s/STAGING_KNOWN_HOSTS
cat deploy_key.pub
```

On `staging`, add the line that `cat` printed at the end of `/home/deploy/.ssh/authorized_keys`. Back on
`dev`:

```
git clone http://git:3000/acme/deploy-staging.git && cd deploy-staging
mkdir -p .forgejo/workflows
echo 'WEB_TAG=1.1' > .env
```

In `.forgejo/workflows/deploy.yml`:
{workflow}
then:

```
git add .env .forgejo && git commit -m 'Deploy to staging, web 1.1' && git push origin main
```
""": """
**Indice 3.** Sur `dev`, la paire de clés (hors du clone, pour qu'elle ne soit jamais dans un commit)
et les deux secrets :

```
ssh-keygen -t ed25519 -N '' -C ci-deploy -f deploy_key
s=http://git:3000/api/v1/repos/acme/deploy-staging/actions/secrets
jq -Rs '{{data: .}}' deploy_key | curl -u alice:{alice} -X PUT --json @- $s/STAGING_SSH_KEY
ssh-keyscan staging | jq -Rs '{{data: .}}' | curl -u alice:{alice} -X PUT --json @- $s/STAGING_KNOWN_HOSTS
cat deploy_key.pub
```

Sur `staging`, ajoutez la ligne affichée par `cat` à la fin de `/home/deploy/.ssh/authorized_keys`. De
retour sur `dev` :

```
git clone http://git:3000/acme/deploy-staging.git && cd deploy-staging
mkdir -p .forgejo/workflows
echo 'WEB_TAG=1.1' > .env
```

Dans `.forgejo/workflows/deploy.yml` :
{workflow}
puis :

```
git add .env .forgejo && git commit -m 'Deploy to staging, web 1.1' && git push origin main
```
""",
    """
**Solution.** On `dev`: `ssh-keygen -t ed25519 -N '' -C ci-deploy -f deploy_key`; on `staging` (as
root): append `deploy_key.pub` to `/home/deploy/.ssh/authorized_keys`; secrets of
`acme/deploy-staging`: `STAGING_SSH_KEY` = the content of `deploy_key`, `STAGING_KNOWN_HOSTS` = the
output of `ssh-keyscan staging`. `.forgejo/workflows/deploy.yml`:
{workflow}
then `WEB_TAG=1.1` in `.env`, commit, push. The jobs reach staging from the runner's address
({runner}): the journal of `staging` shows `Accepted publickey for deploy from {runner}`.
""":
        """
**Solution.** Sur `dev` : `ssh-keygen -t ed25519 -N '' -C ci-deploy -f deploy_key` ; sur `staging`
(en root) : ajoutez `deploy_key.pub` à `/home/deploy/.ssh/authorized_keys` ; secrets de
`acme/deploy-staging` : `STAGING_SSH_KEY` = le contenu de `deploy_key`, `STAGING_KNOWN_HOSTS` = la
sortie de `ssh-keyscan staging`. `.forgejo/workflows/deploy.yml` :
{workflow}
puis `WEB_TAG=1.1` dans `.env`, commit, push. Les jobs arrivent sur staging depuis l'adresse du runner
({runner}) : le journal de `staging` montre `Accepted publickey for deploy from {runner}`.
""",
    "the pipeline logs in to staging as deploy with a key":
        "le pipeline se connecte à staging comme deploy avec une clé",
    "staging runs the version of main (web 1.1)":
        "staging exécute la version de main (web 1.1)",
    "the application of staging answers":
        "l'application de staging répond",
    "the deployment run green, with a smoke test":
        "l'exécution du déploiement verte, avec un test de fumée",
    "the deploy key in a secret, never in the repository":
        "la clé de déploiement dans un secret, jamais dans le dépôt",
    "the host key of staging checked":
        "la clé d'hôte de staging vérifiée",
    "Part 5 — Releases, approval and rollback":
        "Partie 5 — Releases, approbation et retour arrière",
    "Production on protected tags, and a rollback":
        "La production sur des tags protégés, et un retour arrière",
    """
Repository `acme/shop` (section @@ref:releases@@). Production runs the image
`git:3000/acme/shop:<tag>`; the secrets `PROD_SSH_KEY` and `PROD_KNOWN_HOSTS` are given.

1. Protect the tags `v*` so that only `bob`, the release manager, can create them.
2. Write a workflow that deploys to `prod` (as `deploy`, in `~deploy/shop/`, with
   `SHOP_VERSION=<tag> docker compose up -d --wait`) when a tag `v*` is pushed, and when it is
   started by hand with an input `version`; it ends with a smoke test of
   `http://prod:{port}/health`.
3. As `bob`, create the tag `v1.0.0` on `main`, then the tag `v1.1.0`: this version is broken, its
   smoke test must fail the run.
4. Roll back: start the workflow by hand with the version `v1.0.0`. Production must answer again.
""":
        """
Dépôt `acme/shop` (section @@ref:releases@@). La production exécute l'image
`git:3000/acme/shop:<tag>` ; les secrets `PROD_SSH_KEY` et `PROD_KNOWN_HOSTS` sont fournis.

1. Protégez les tags `v*` pour que seul `bob`, le responsable des versions, puisse les créer.
2. Écrivez un workflow qui déploie sur `prod` (en tant que `deploy`, dans `~deploy/shop/`, avec
   `SHOP_VERSION=<tag> docker compose up -d --wait`) quand un tag `v*` est poussé, et quand il est
   lancé à la main avec une entrée `version` ; il se termine par un test de fumée de
   `http://prod:{port}/health`.
3. En tant que `bob`, créez le tag `v1.0.0` sur `main`, puis le tag `v1.1.0` : cette version est
   cassée, son test de fumée doit faire échouer l'exécution.
4. Revenez en arrière : lancez le workflow à la main avec la version `v1.0.0`. La production doit
   répondre à nouveau.
""",
    """
**Hint 1.** Section @@ref:releases@@ has the protection of tags, the two triggers of the workflow
with the input `version`, and the ways to start it by hand. The steps of the job are those of section
@@ref:deploy@@, with the two secrets given; the `README.md` of the repository says what to run on
`prod`.
""": """
**Indice 1.** La section @@ref:releases@@ donne la protection des tags, les deux déclencheurs du
workflow avec l'entrée `version`, et les façons de le lancer à la main. Les étapes du job sont celles de
la section @@ref:deploy@@, avec les deux secrets fournis ; le `README.md` du dépôt dit ce qu'il faut
lancer sur `prod`.
""",
    """
**Hint 2.**

- Push the workflow to `main` **before** the first tag: a tag set on an older commit starts nothing, and
  pushing it again neither (`Everything up-to-date`). Remove it from the forge
  (`git push origin :v1.0.0`), move it (`git tag -f v1.0.0`), then push it as bob.
- What counts is the account that pushes the tag, not the author of the commit: with alice's,
  `Tag v1.0.0 is protected`.
- Each trigger leaves one of the two values unusable: a run started by hand has `github.ref_name` =
  `main` (`git:3000/acme/shop:main: not found`); a pushed tag gives no `inputs.version`, and without a
  value `compose.yaml` deploys its default version, whatever the tag.
- For `v1.1.0`, `docker compose up -d --wait` succeeds (`Healthy`): only the smoke test sees the fault
  (`The requested URL returned error: 500`), and only with the option `-f` of `curl`.
""": """
**Indice 2.**

- Poussez le workflow sur `main` **avant** le premier tag : un tag posé sur un commit plus ancien ne
  lance rien, et le pousser de nouveau non plus (`Everything up-to-date`). Retirez-le de la forge
  (`git push origin :v1.0.0`), déplacez-le (`git tag -f v1.0.0`), puis poussez-le en tant que bob.
- Seul importe le compte qui pousse le tag, pas l'auteur du commit : avec celui d'alice,
  `Tag v1.0.0 is protected`.
- Chaque déclencheur rend inutilisable l'une des deux valeurs : une exécution lancée à la main a
  `github.ref_name` = `main` (`git:3000/acme/shop:main: not found`) ; un tag poussé ne donne pas
  d'`inputs.version`, et sans valeur `compose.yaml` déploie sa version par défaut, quel que soit le tag.
- Pour `v1.1.0`, `docker compose up -d --wait` réussit (`Healthy`) : seul le test de fumée voit la panne
  (`The requested URL returned error: 500`), et seulement avec l'option `-f` de `curl`.
""",
    """
**Hint 3.** On `dev`, the protection of the tags:

```
git clone http://git:3000/acme/shop.git && cd shop
mkdir -p .forgejo/workflows
curl -u alice:{alice} --json '{{"name_pattern": "v*", "whitelist_usernames": ["bob"]}}' \\
     http://git:3000/api/v1/repos/acme/shop/tag_protections
```

In `.forgejo/workflows/production.yml`:
{workflow}
then the first version, pushed with bob's account and password:

```
git add .forgejo && git commit -m 'Deploy the tags to production' && git push origin main
git tag v1.0.0 && git push http://bob@git:3000/acme/shop.git v1.0.0
```

Once its run is green, the second one:

```
git tag v1.1.0 && git push http://bob@git:3000/acme/shop.git v1.1.0
```

Once its run is red, the rollback (or *Actions → production.yml → Run workflow*, version `v1.0.0`):

```
curl -u alice:{alice} --json '{{"ref": "main", "inputs": {{"version": "v1.0.0"}}}}' \\
     http://git:3000/api/v1/repos/acme/shop/actions/workflows/production.yml/dispatches
```
""": """
**Indice 3.** Sur `dev`, la protection des tags :

```
git clone http://git:3000/acme/shop.git && cd shop
mkdir -p .forgejo/workflows
curl -u alice:{alice} --json '{{"name_pattern": "v*", "whitelist_usernames": ["bob"]}}' \\
     http://git:3000/api/v1/repos/acme/shop/tag_protections
```

Dans `.forgejo/workflows/production.yml` :
{workflow}
puis la première version, poussée avec le compte et le mot de passe de bob :

```
git add .forgejo && git commit -m 'Deploy the tags to production' && git push origin main
git tag v1.0.0 && git push http://bob@git:3000/acme/shop.git v1.0.0
```

Une fois son exécution verte, la deuxième :

```
git tag v1.1.0 && git push http://bob@git:3000/acme/shop.git v1.1.0
```

Une fois son exécution rouge, le retour arrière (ou *Actions → production.yml → Run workflow*, version
`v1.0.0`) :

```
curl -u alice:{alice} --json '{{"ref": "main", "inputs": {{"version": "v1.0.0"}}}}' \\
     http://git:3000/api/v1/repos/acme/shop/actions/workflows/production.yml/dispatches
```
""",
    """
**Solution.** *Settings → Tags → Add rule*: pattern `v*`, allowed: `bob` (API:
`POST /repos/acme/shop/tag_protections` with `{{"name_pattern": "v*", "whitelist_usernames": ["bob"]}}`).
`.forgejo/workflows/production.yml`:
{workflow}
As bob: `git tag v1.0.0 && git push http://bob@git:3000/acme/shop.git v1.0.0` (or *Releases → New
release*), then the same for `v1.1.0`: `/health` answers 500, `curl -f` fails the run. The rollback:
*Actions → production.yml → Run workflow*, version `v1.0.0` (or `POST
/repos/acme/shop/actions/workflows/production.yml/dispatches` with
`{{"ref": "main", "inputs": {{"version": "v1.0.0"}}}}`). A push of the tag by alice is refused
(`Tag v1.0.0 is protected`).
""":
        """
**Solution.** *Settings → Tags → Add rule* : motif `v*`, autorisé : `bob` (API :
`POST /repos/acme/shop/tag_protections` avec `{{"name_pattern": "v*", "whitelist_usernames": ["bob"]}}`).
`.forgejo/workflows/production.yml` :
{workflow}
En tant que bob : `git tag v1.0.0 && git push http://bob@git:3000/acme/shop.git v1.0.0` (ou *Releases →
New release*), puis de même pour `v1.1.0` : `/health` répond 500, `curl -f` fait échouer l'exécution.
Le retour arrière : *Actions → production.yml → Run workflow*, version `v1.0.0` (ou `POST
/repos/acme/shop/actions/workflows/production.yml/dispatches` avec
`{{"ref": "main", "inputs": {{"version": "v1.0.0"}}}}`). Un push du tag par alice est refusé
(`Tag v1.0.0 is protected`).
""",
    "the tags v* protected, bob only":
        "les tags v* protégés, bob seulement",
    "v1.0.0 created by bob and deployed":
        "v1.0.0 créé par bob et déployé",
    "v1.1.0 created by bob, its run failed":
        "v1.1.0 créé par bob, son exécution en échec",
    "a manual run deploying v1.0.0 after v1.1.0":
        "une exécution manuelle déployant v1.0.0 après v1.1.0",
    "production runs v1.0.0 and answers":
        "la production exécute v1.0.0 et répond",
    "Part 6 — A leaked secret":
        "Partie 6 — Un secret divulgué",
    "A token in the history":
        "Un jeton dans l'historique",
    """
Repository `acme/notify`: `notify.py` posts a commit status `notify` as the account `ci-bot`. A
former colleague once committed the token of ci-bot, then removed the file in the next commit
(section @@ref:secrets@@).

1. Find the token in the history.
2. Revoke it (it must no longer work), then give ci-bot a new token with the scope
   `write:repository`, stored as the secret `BOT_TOKEN` of the repository.
3. Rewrite the history of the repository so that the old token is in no commit, and force-push it.
4. Write a workflow that runs `python3 notify.py` on every push to `main`, with the token in the
   environment variable `BOT_TOKEN`: the head of `main` must carry the status `notify` of ci-bot.

**Questions.**
""":
        """
Dépôt `acme/notify` : `notify.py` pose un statut de commit `notify` sous le compte `ci-bot`. Un ancien
collègue a un jour commité le jeton de ci-bot, puis a supprimé le fichier dans le commit suivant
(section @@ref:secrets@@).

1. Trouvez le jeton dans l'historique.
2. Révoquez-le (il ne doit plus fonctionner), puis donnez à ci-bot un nouveau jeton de portée
   `write:repository`, enregistré comme secret `BOT_TOKEN` du dépôt.
3. Réécrivez l'historique du dépôt pour que l'ancien jeton ne soit dans aucun commit, et poussez-le de
   force.
4. Écrivez un workflow qui lance `python3 notify.py` à chaque push sur `main`, avec le jeton dans la
   variable d'environnement `BOT_TOKEN` : la tête de `main` doit porter le statut `notify` de ci-bot.

**Questions.**
""",
    """
**Hint 1.** Section @@ref:secrets@@ has the commands that search a history and the three repairs, in
their order. The `README.md` of the repository says how the pipeline runs `notify.py`.
""": """
**Indice 1.** La section @@ref:secrets@@ donne les commandes qui cherchent dans un historique et les
trois réparations, dans leur ordre. Le `README.md` du dépôt dit comment le pipeline lance `notify.py`.
""",
    """
**Hint 2.**

- `git log --all -p -S 'token = '` keeps the two commits that matter: the one that added the line and
  the one that removed it.
- Try the old token itself:
  `curl -i -H 'Authorization: token <the old one>' http://git:3000/api/v1/repos/acme/notify` answers 200
  as long as it works, 401 once it is revoked.
- `git filter-repo` wants a fresh clone (`this does not look like a fresh clone`) and removes its remote
  `origin`: `git push` then needs the address of the repository. Go on from a **new** clone: the ones of
  before still hold the old history.
- `notify: BOT_TOKEN and GITHUB_SHA are needed`: the step receives no token (no `env:`, or no secret of
  this name). `HTTP Error 401`: the secret still holds the old token; `403`: a scope that only reads. A
  status signed `alice`: the token must be created in the session of `ci-bot`.
""": """
**Indice 2.**

- `git log --all -p -S 'token = '` garde les deux commits qui comptent : celui qui a ajouté la ligne et
  celui qui l'a retirée.
- Essayez l'ancien jeton lui-même :
  `curl -i -H 'Authorization: token <l'ancien>' http://git:3000/api/v1/repos/acme/notify` répond 200
  tant qu'il fonctionne, 401 une fois révoqué.
- `git filter-repo` veut un clone neuf (`this does not look like a fresh clone`) et supprime son dépôt
  distant `origin` : `git push` a alors besoin de l'adresse du dépôt. Continuez depuis un **nouveau**
  clone : ceux d'avant contiennent toujours l'ancien historique.
- `notify: BOT_TOKEN and GITHUB_SHA are needed` : l'étape ne reçoit aucun jeton (pas de `env:`, ou pas
  de secret de ce nom). `HTTP Error 401` : le secret contient encore l'ancien jeton ; `403` : une portée
  qui ne fait que lire. Un statut signé `alice` : le jeton doit être créé dans la session de `ci-bot`.
""",
    """
**Hint 3.** On `dev`, read the history first (`git log -p` in a clone), for the questions below.
Then the old token is deleted, and the new one stored:

```
t=http://git:3000/api/v1/users/ci-bot/tokens
curl -u ci-bot:{bot} -X DELETE $t/notifier
curl -s -u ci-bot:{bot} --json '{{"name": "notify-ci", "scopes": ["write:repository"]}}' $t | jq '{{data: .sha1}}' |
  curl -u alice:{alice} -X PUT --json @- http://git:3000/api/v1/repos/acme/notify/actions/secrets/BOT_TOKEN
```

The history, where `$file` is the only file that a commit deletes:

```
git clone --mirror http://git:3000/acme/notify.git && cd notify.git
file=$(git log --all --diff-filter=D --name-only --format=)
git filter-repo --invert-paths --path "$file"
git push --force http://git:3000/acme/notify.git 'refs/heads/*:refs/heads/*'
cd .. && git clone http://git:3000/acme/notify.git notify-new && cd notify-new
mkdir -p .forgejo/workflows
```

In `.forgejo/workflows/notify.yml` of this new clone:
{workflow}
then:

```
git add .forgejo && git commit -m 'Notify from the pipeline' && git push origin main
```
""": """
**Indice 3.** Sur `dev`, lisez d'abord l'historique (`git log -p` dans un clone), pour les questions
ci-dessous. Puis l'ancien jeton est supprimé, et le nouveau enregistré :

```
t=http://git:3000/api/v1/users/ci-bot/tokens
curl -u ci-bot:{bot} -X DELETE $t/notifier
curl -s -u ci-bot:{bot} --json '{{"name": "notify-ci", "scopes": ["write:repository"]}}' $t | jq '{{data: .sha1}}' |
  curl -u alice:{alice} -X PUT --json @- http://git:3000/api/v1/repos/acme/notify/actions/secrets/BOT_TOKEN
```

L'historique, où `$file` est le seul fichier qu'un commit supprime :

```
git clone --mirror http://git:3000/acme/notify.git && cd notify.git
file=$(git log --all --diff-filter=D --name-only --format=)
git filter-repo --invert-paths --path "$file"
git push --force http://git:3000/acme/notify.git 'refs/heads/*:refs/heads/*'
cd .. && git clone http://git:3000/acme/notify.git notify-new && cd notify-new
mkdir -p .forgejo/workflows
```

Dans `.forgejo/workflows/notify.yml` de ce nouveau clone :
{workflow}
puis :

```
git add .forgejo && git commit -m 'Notify from the pipeline' && git push origin main
```
""",
    """
**Solution.** On `dev`: `git log -p` (or `git log --all -S 'token = '`) shows the commit *Configure the
notifier* of {author} adding `{file}` with the token. As ci-bot (private window): *Settings →
Applications → notifier → Delete*, then *Generate token* `notify-ci`, scope *repository: Read and
write*; the secret `BOT_TOKEN` of `acme/notify` (as alice). The history:

```
git clone --mirror http://git:3000/acme/notify.git && cd notify.git
git filter-repo --invert-paths --path {file}
git push --force http://git:3000/acme/notify.git 'refs/heads/*:refs/heads/*'
```

Then, in a new clone, `.forgejo/workflows/notify.yml`:
{workflow}
""":
        """
**Solution.** Sur `dev` : `git log -p` (ou `git log --all -S 'token = '`) montre le commit *Configure the
notifier* de {author} ajoutant `{file}` avec le jeton. En tant que ci-bot (fenêtre privée) :
*Settings → Applications → notifier → Delete*, puis *Generate token* `notify-ci`, portée *repository:
Read and write* ; le secret `BOT_TOKEN` de `acme/notify` (en tant qu'alice). L'historique :

```
git clone --mirror http://git:3000/acme/notify.git && cd notify.git
git filter-repo --invert-paths --path {file}
git push --force http://git:3000/acme/notify.git 'refs/heads/*:refs/heads/*'
```

Puis, dans un nouveau clone, `.forgejo/workflows/notify.yml` :
{workflow}
""",
    """
- the file that held the token: @@{leak_file:.+}@@
- the e-mail address of the author of the commit that added it: @@{leak_author:.+}@@
""":
        """
- le fichier qui contenait le jeton : @@{leak_file:.+}@@
- l'adresse électronique de l'auteur du commit qui l'a ajouté : @@{leak_author:.+}@@
""",
    """
**Hint 1.** Both are in the output of `git log --stat`, in a clone made **before** the history was
rewritten (afterwards the commit is gone): the file is the one that a commit adds and the next one
deletes; the address is on the `Author:` line of the commit that **adds** it, between `<` and `>`.
""": """
**Indice 1.** Les deux sont dans la sortie de `git log --stat`, dans un clone fait **avant** la
réécriture de l'historique (ensuite le commit n'y est plus) : le fichier est celui qu'un commit ajoute
et que le suivant supprime ; l'adresse est sur la ligne `Author:` du commit qui l'**ajoute**, entre `<`
et `>`.
""",
    "the leaked token revoked":
        "le jeton divulgué révoqué",
    "the pipeline posts the status of ci-bot":
        "le pipeline pose le statut de ci-bot",
    "the new token in the secret BOT_TOKEN":
        "le nouveau jeton dans le secret BOT_TOKEN",
    "the token in no commit":
        "le jeton dans aucun commit",
    "the file of the leak":
        "le fichier de la fuite",
    "the author of the leak":
        "l'auteur de la fuite",
    "Part 7 — A red pipeline":
        "Partie 7 — Un pipeline rouge",
    "Repair the pipeline of inventory":
        "Réparer le pipeline d'inventory",
    """
Repository `acme/inventory`: its pipeline (`.forgejo/workflows/ci.yml`) has never worked (section
@@ref:debug@@). Make it green on `main`: the job `lint` runs `flake8`, the job `test` runs the tests
after it. Read the runs in the *Actions* tab; repair the causes, one after the other. The tests
(`tests/`) are right: do not change them.
""":
        """
Dépôt `acme/inventory` : son pipeline (`.forgejo/workflows/ci.yml`) n'a jamais fonctionné (section
@@ref:debug@@). Rendez-le vert sur `main` : le job `lint` lance `flake8`, le job `test` lance les tests
après lui. Lisez les exécutions dans l'onglet *Actions* ; réparez les causes, l'une après l'autre. Les
tests (`tests/`) sont justes : ne les modifiez pas.
""",
    """
**Hint 1.** The frequent causes are in section @@ref:debug@@, in the order in which they show; what
`runs-on` and `needs` name is in sections @@ref:runners@@ and @@ref:actions@@. `README.md` gives the two
commands that must succeed, typed at the root of the repository.
""": """
**Indice 1.** Les causes fréquentes sont dans la section @@ref:debug@@, dans l'ordre où elles
apparaissent ; ce que nomment `runs-on` et `needs` est dans les sections @@ref:runners@@ et
@@ref:actions@@. `README.md` donne les deux commandes qui doivent réussir, tapées à la racine du dépôt.
""",
    """
**Hint 2.** Each cause hides the next one: correct, push, read the new run. What the page of the run
shows tells them apart:

- red at once, with no log: the workflow is refused, and the message names the job and the key at fault
  (`references unknown jobs in needs`);
- not red but waiting (`Waiting for a runner with the following label`), the other job `Blocked`: no
  runner has this label;
- a red `lint`, the other job `Skipped`: the line just above `exitcode '1'` gives the file, the line and
  the column;
- a red `test`, without any test run (`ModuleNotFoundError`): compare the line `rootdir:` of pytest with
  the directory from which `README.md` runs it.
""": """
**Indice 2.** Chaque cause cache la suivante : corrigez, poussez, lisez la nouvelle exécution. Ce que
montre la page de l'exécution les distingue :

- rouge aussitôt, sans journal : le workflow est refusé, et le message nomme le job et la clé en faute
  (`references unknown jobs in needs`) ;
- pas rouge mais en attente (`Waiting for a runner with the following label`), l'autre job `Blocked` :
  aucun runner n'a cette étiquette ;
- `lint` rouge, l'autre job `Skipped` : la ligne juste au-dessus d'`exitcode '1'` donne le fichier, la
  ligne et la colonne ;
- `test` rouge, sans qu'aucun test ait tourné (`ModuleNotFoundError`) : comparez la ligne `rootdir:` de
  pytest au répertoire depuis lequel `README.md` le lance.
""",
    """
**Hint 3.** Three lines of the workflow and one of the code are at fault. On `dev`:

```
git clone http://git:3000/acme/inventory.git && cd inventory
sed -i 's/needs: linter/needs: lint/; s/runs-on: ubuntu-latest/runs-on: docker/' .forgejo/workflows/ci.yml
sed -i '/working-directory: tests/d' .forgejo/workflows/ci.yml
sed -i '/^import os$/d' inventory/core.py
git diff
git commit -am 'Repair the pipeline' && git push origin main
```

then wait until the two jobs are green.
""": """
**Indice 3.** Trois lignes du workflow et une du code sont en faute. Sur `dev` :

```
git clone http://git:3000/acme/inventory.git && cd inventory
sed -i 's/needs: linter/needs: lint/; s/runs-on: ubuntu-latest/runs-on: docker/' .forgejo/workflows/ci.yml
sed -i '/working-directory: tests/d' .forgejo/workflows/ci.yml
sed -i '/^import os$/d' inventory/core.py
git diff
git commit -am 'Repair the pipeline' && git push origin main
```

puis attendez que les deux jobs soient verts.
""",
    """
**Solution.** Four causes, found in this order: `needs: linter` names no job (the run fails at once:
`needs: lint`); `runs-on: ubuntu-latest` waits forever (no runner has that label: `runs-on: docker`);
flake8 finds `inventory/core.py:3:1: F401 'os' imported but unused` (remove the import); the tests run
in `tests/`, where `import inventory` fails (`ModuleNotFoundError`: remove `working-directory`, pytest
then runs from the root of the repository). The workflow:
{workflow}
""":
        """
**Solution.** Quatre causes, trouvées dans cet ordre : `needs: linter` ne nomme aucun job (l'exécution
échoue aussitôt : `needs: lint`) ; `runs-on: ubuntu-latest` attend indéfiniment (aucun runner n'a cette
étiquette : `runs-on: docker`) ; flake8 trouve `inventory/core.py:3:1: F401 'os' imported but unused`
(supprimez l'import) ; les tests s'exécutent dans `tests/`, où `import inventory` échoue
(`ModuleNotFoundError` : supprimez `working-directory`, pytest s'exécute alors depuis la racine du
dépôt). Le workflow :
{workflow}
""",
    "the pipeline of main green":
        "le pipeline de main vert",
    "flake8 and the tests run by the pipeline":
        "flake8 et les tests lancés par le pipeline",
    "the four tests passed":
        "les quatre tests réussis",
    "the tests unchanged":
        "les tests inchangés",
    "Bonus — A release made by the pipeline":
        "Bonus — Une release faite par le pipeline",
    "Bonus: a release with its archive":
        "Bonus : une release et son archive",
    """
Repository `acme/toolkit` (section @@ref:releases@@). Write a workflow that, when a tag `v*` is
pushed, makes an archive of the sources (`git archive`) and creates the release of the tag on the
forge with the archive attached, with the automatic token of the run. Push the tag `{tag}`.
""":
        """
Dépôt `acme/toolkit` (section @@ref:releases@@). Écrivez un workflow qui, quand un tag `v*` est poussé,
fait une archive des sources (`git archive`) et crée la release du tag sur la forge avec l'archive
attachée, avec le jeton automatique de l'exécution. Poussez le tag `{tag}`.
""",
    """
**Hint 1.** The end of section @@ref:releases@@ has the call that creates a release and the
automatic token; the names of the tag, of the repository and of the API are expressions of section
@@ref:actions@@. The options of the archive are in `man git-archive`, the call that attaches a file at
`http://git:3000/api/swagger`.
""": """
**Indice 1.** La fin de la section @@ref:releases@@ donne l'appel qui crée une release et le jeton
automatique ; les noms du tag, du dépôt et de l'API sont des expressions de la section @@ref:actions@@.
Les options de l'archive sont dans `man git-archive`, l'appel qui joint un fichier à
`http://git:3000/api/swagger`.
""",
    """
**Hint 2.**

- Two calls are needed: the first creates the release and answers its `id`, the second sends the file to
  the `assets` of this `id`. With `curl -f`, a refused call fails the step.
- Push the workflow to `main`, then set the tag on this commit: the run uses the files of the tagged
  commit.
- `Failed to open/read local data`: the name after `attachment=@` is not the one given to
  `git archive -o`.
- Second try, error `409`: the release of the first run is still there, even when the tag was deleted.
  Delete the release (*Releases* tab) and the tag (`git push origin :<tag>`), then push the tag again.
""": """
**Indice 2.**

- Il faut deux appels : le premier crée la release et répond son `id`, le second envoie le fichier aux
  `assets` de cet `id`. Avec `curl -f`, un appel refusé fait échouer l'étape.
- Poussez le workflow sur `main`, puis posez le tag sur ce commit : l'exécution utilise les fichiers du
  commit étiqueté.
- `Failed to open/read local data` : le nom après `attachment=@` n'est pas celui donné à
  `git archive -o`.
- Deuxième essai, erreur `409` : la release de la première exécution est toujours là, même quand le tag
  a été supprimé. Supprimez la release (onglet *Releases*) et le tag (`git push origin :<tag>`), puis
  poussez de nouveau le tag.
""",
    """
**Hint 3.** On `dev`:

```
git clone http://git:3000/acme/toolkit.git && cd toolkit
mkdir -p .forgejo/workflows
```

In `.forgejo/workflows/release.yml`:
{workflow}
then:

```
git add .forgejo && git commit -m 'Release the tags' && git push origin main
git tag {tag} && git push origin {tag}
```
""": """
**Indice 3.** Sur `dev` :

```
git clone http://git:3000/acme/toolkit.git && cd toolkit
mkdir -p .forgejo/workflows
```

Dans `.forgejo/workflows/release.yml` :
{workflow}
puis :

```
git add .forgejo && git commit -m 'Release the tags' && git push origin main
git tag {tag} && git push origin {tag}
```
""",
    """
**Solution.** `.forgejo/workflows/release.yml`:
{workflow}
then `git tag {tag} && git push origin {tag}`.
""":
        """
**Solution.** `.forgejo/workflows/release.yml` :
{workflow}
puis `git tag {tag} && git push origin {tag}`.
""",
    "a release of a tag, by a green run":
        "une release d'un tag, par une exécution verte",
    "an archive attached":
        "une archive attachée",
    "the archive holds the sources":
        "l'archive contient les sources",
}}
