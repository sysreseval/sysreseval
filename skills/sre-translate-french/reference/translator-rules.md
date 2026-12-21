# French translation of an English-first sre lab: rules for the translator

The lab's texts are `tr("…")` literals in **English** (`default_language = "en"`). You write only their French, in
plain-text files; `de_tool.py --lang fr` builds `_TRANSLATIONS['fr']`, copies every key exactly and checks the markup
of every entry. English stays the source: never change it.

## Files

- `<work>/<stem>.src.txt`: every entry, numbered. The **first** block of an entry, `⟦i en⟧`, is the English source;
  `⟦i fr⟧` after it is the current French when you revise one (`⟦i de⟧`, the German of a lab that has one: ignore it).
- You write `<work>/<stem>.fr.01.txt`, `<stem>.fr.02.txt`, … (chunks of 20–30 KB). Each entry is a header line `⟦i⟧`
  alone on its line, then the French text **verbatim**: no escaping of backslashes, quotes or braces. Every index
  0…N-1 exactly once across the chunks.
- Leading and trailing blank lines do not matter (the whitespace of the source text is restored). Everything inside
  matters: line breaks, indentation of list items, of code and of form lines, blank lines.

Commands, from the repository root (`<G>` = the scripts directory of `sre-translate-german`):

```
venv/bin/python <G>/de_tool.py check <lab.py> <work> --lang fr   # run it as often as you like
venv/bin/python <G>/de_tool.py merge <lab.py> <work> --lang fr   # writes _TRANSLATIONS['fr'] (replaces it)
```

`--lang fr` every time: the scripts' default is German.

## What must stay identical (checked for every entry)

- `{placeholders}` of `.format()` (`{solution}`, `{site}`): the same names; doubled braces `{{ }}`: the same count.
- Course markers `@@sec:tag@@`, `@@sec@@`, `@@tag:x@@`, `@@toc@@`, `@@ref:x@@` and anchors `<a id="…"></a>`.
- Code fences ```` ``` ````: the same count. **Inside a fence or an inline code span nothing changes**: commands,
  configurations, SQL, outputs, error messages, machine names, file names. Two exceptions, those the French-first
  labs make: the comments of a configuration or a script shown as an example (`# only the LAN` → `# le LAN
  seulement`), and the placeholder words of a syntax (`ip route add PREFIX via ADDRESS` → `ip route add PRÉFIXE via
  ADRESSE`, `NAME` → `NOM`, `FILE` → `FICHIER`, `<user>` → `<utilisateur>`). A command, an option, a keyword never.
- **Form fields `@@{name:…}@@`**: name, kind, regex, number of lines, width unchanged. Dropdown `@@{name:>a|b}@@`:
  the stored values must not change (answers, cheat answers and grading read them). Each option is `label>>>value`
  or just `value`:
  - with `>>>value`: translate the label, keep `>>>value`;
  - without `>>>` (the English text is the value): write `libellé français>>>English option` (`link down` →
    `lien coupé>>>link down`);
  - machine names, numbers, commands as options stay as they are;
  - a submit field `@@{name::Label}@@`: translate the label only.
- Markdown structure: headings, lists, tables (same columns), bold / italic, links.
- `instructor(…)` fragments are part of the text: translate them. `**Solution.**` stays `**Solution.**`;
  `**For the instructor.**` → `**Pour l'enseignant.**`; `**Answers.**` → `**Réponses.**`; `**Answer.**` →
  `**Réponse.**`.
- `hint(…)` texts (the hints a student takes one level at a time) too, like the solutions: their label
  `**Hint N.**` → `**Indice N.**`. The level (`level=2`) is code: nothing to translate.
- What the machines hold stays English: file contents written on machines, served pages, logs, cheat answers,
  values the grader compares, the text a student must type. A form answer the grader compares with an English
  value: keep the English word in the question and say so in your report.
- **A French entry is never equal to its English** (the shared test rejects one of two words or more): a solution
  made of a code block alone gets a French lead-in (`**Solution.** Sur `web` :` then the block); a text that is a
  name alone (`nginx`, `HTTP/2`) may stay as it is.

## Style

- The student is addressed with **vous**, the instructions in the imperative (« Configurez … », « Vérifiez … »), as
  the French-first labs do. The lab is a **TP**, the teacher **l'enseignant**.
- Typography of the labs: a **plain space** (no non-breaking space: no lab has one) before `:` `;` `?` `!` and
  inside « … »; English quotes "…" in prose become « … » (never inside code). Decimal comma in prose (`0,5 point`,
  `1,5 s`), never in code nor in a value a machine reads; thousands with a space in prose (`10 000`); a space
  between a number and its unit (`5 s`, `100 Mbit/s`); `1er`, `2e`; `—` kept where the English has it. `check`
  warns on a `:` `;` `?` `!` without its space.
- Headings and titles: a capital on the first word only (« Hôtes virtuels par nom », not Title Case). An English
  heading in -ing becomes an infinitive or a noun (« Running PHP » → « Exécuter du PHP », « Finding files » →
  « Trouver des fichiers »).
- French word order and idiom, no calque (« This is … » is not « Ceci est … »); never summarise, shorten or add.
- Keep the English terms French administrators use, as the existing French does: shell, script, commit, pull
  request, workflow, runner, release, timer, drop-in, cookie, thread, pipeline (CI). `check` warns on English
  words left outside code: a UI label or a machine message kept on purpose is fine, a sentence left is not.
- The names of the GUI are those of its French catalogue (`translations/sysreseval_fr.ts`): the tabs
  *Informations*, *Questions*, *Évaluation*, *Schéma*, *Terminaux*, *Journal*, *Réseaux* (« l'onglet
  *Informations* »), the buttons *Appliquer une configuration* (Apply Configuration), *Valider* (Submit),
  *Connecter* (Connect); a grade is a *note*.
- Translate from the English; when it is wrong or unclear, translate what it means and say so in your report (never
  change the English).

## Glossary (shared by every lab translated: use it, and report any term you had to choose)

| English | French |
|---|---|
| Part N — … / Part N: … | Partie N — … / Partie N : … |
| Bonus / (bonus) | Bonus / (bonus) |
| solution | solution |
| Evaluation: / Marking: | Évaluation : |
| Evaluation (bonus): | Évaluation (bonus) : |
| for the instructor only | pour l'enseignant seulement |
| **Hint N.** (a `hint()`) | **Indice N.** |
| (1 point each) | (1 point chacun) |
| marking scheme | barème |
| Contents | Sommaire |
| Quick reference | Aide-mémoire |
| Organisation of the lab / Plan of the lab | Organisation du TP / Plan du TP |
| Instructions | Consignes |
| How to work. / What the evaluation does. | Comment travailler. / Ce que fait l'évaluation. |
| Observations on … | Observations sur … |
| Troubleshooting (a section) / troubleshooting | Diagnostic / dépannage |
| fault (planted in the lab) / failure, outage | panne / panne, coupure |
| question / answer / form / dropdown | question / réponse / formulaire / liste déroulante |
| state (sre state) | état |
| lab / project | TP / projet |
| machine / host | machine / hôte |
| instructor / students | enseignant / étudiants |
| site (group of machines of a part) | site |
| schema / diagram | schéma |
| tab | onglet |
| addressing plan | plan d'adressage |
| router / routing table / default route | routeur / table de routage / route par défaut |
| gateway / next hop | passerelle / saut suivant |
| neighbour / adjacency | voisin / adjacence |
| link / network / interface | lien / réseau / interface |
| prefix / mask / loopback address | préfixe / masque / adresse de bouclage |
| load balancing / primary / backup (a route) | répartition de charge / principal / secours |
| black hole | trou noir |
| capture | capture |
| command / check (v.) | commande / vérifier |
| daemon / service / unit (systemd) | démon / service / unité |
| vendor unit | unité de l'éditeur |
| timer / drop-in | timer / drop-in |
| scheduled job / job (cron, at) / job (CI) | tâche planifiée / tâche / job |
| log / logs | journal / journaux |
| process / signal / thread | processus / signal / thread |
| pipe, pipeline (shell) / pipeline (CI) | tube / pipeline |
| directory / file system / mount | répertoire / système de fichiers / monter |
| hard link / symbolic link | lien physique / lien symbolique |
| account / group / owner / permission | compte / groupe / propriétaire / permission (droit) |
| password / key / token | mot de passe / clé / jeton |
| certificate / certification authority | certificat / autorité de certification (CA) |
| hash (of a file) | empreinte |
| backup / restore / archive / snapshot | sauvegarde / restaurer / archive / instantané |
| vault | coffre |
| hold (a package) | gel / geler |
| package / repository (Debian) | paquet / dépôt |
| repository (git) / branch / merge / review | dépôt / branche / fusion, fusionner / revue |
| required status check | vérification de statut obligatoire |
| deploy / release / rollback | déployer / release (version) / retour arrière |
| container / image / registry | conteneur / image / registre |
| firewall | pare-feu |
| request / response / header | requête / réponse / en-tête |
| virtual host / reverse proxy | hôte virtuel / proxy inverse |
| database / table / query / prepared statement | base de données / table / requête / requête préparée |
| replica / primary (database) | réplica / primaire |
| attack / vulnerability / brute force | attaque / vulnérabilité / force brute |
| rate limit | limitation de débit |
| narrow exclusion | exclusion ciblée |
| denial of service | déni de service |
| throughput / bandwidth / latency / loss | débit / bande passante / latence / perte |
| buffer / queue / window | tampon / file d'attente / fenêtre |
| dashboard / metric / alert | tableau de bord / métrique / alerte |

When a term is missing here, look at how the existing French says it (`<G>/terms.py <labs> --lang fr --context
REGEX`): the French-first labs of `lab/sre` (rip, ospf, bgp, dhcp, ssh, …: their French is their source) and the
English-first labs of `lab/sre/_DRAFT_misc` already in French (linux-shell, linux-users, linux-processes,
linux-scheduling, linux-packages, linux-backup, web-hosting, mariadb, cicd, web-attacks).
