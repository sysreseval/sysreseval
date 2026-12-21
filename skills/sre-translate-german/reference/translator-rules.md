# German translation of an sre lab: rules for the translator

The lab's texts are `tr("…")` literals in its **source language** (`default_language`: `fr` for most labs, `en`
for the English-first ones), with their translations in `_TRANSLATIONS['<lang>']` at the end of the file. You write
only German, in plain-text files; `de_tool.py` builds the Python dict, copies every key exactly and checks the
markup of every entry.

## Files

- `<work>/<stem>.src.txt`: every entry, numbered. The **first** block of an entry (`⟦i fr⟧` or `⟦i en⟧`) is the
  source text; the following blocks are the existing translations (`⟦i en⟧`, `⟦i fr⟧`; `⟦i de⟧` is the current
  German when you revise one).
- You write `<work>/<stem>.de.01.txt`, `<stem>.de.02.txt`, … (chunks of 20–30 KB). Each entry is a header line `⟦i⟧`
  alone on its line, then the German text **verbatim**: no escaping of backslashes, quotes or braces. Every index
  0…N-1 exactly once across the chunks.
- Leading and trailing blank lines do not matter (the whitespace of the source text is restored). Everything inside
  matters: line breaks, indentation of list items, of code and of form lines, blank lines.

Commands, from the repository root:

```
venv/bin/python <skill>/scripts/de_tool.py check <lab.py> <work>   # run it as often as you like
venv/bin/python <skill>/scripts/de_tool.py merge <lab.py> <work>   # writes _TRANSLATIONS['de'] (replaces it)
```

## What must stay identical (checked for every entry)

- `{placeholders}` of `.format()` (`{solution}`, `{s1}`): the same names; doubled braces `{{ }}`: the same count.
- Course markers `@@sec:tag@@`, `@@sec@@`, `@@tag:x@@`, `@@toc@@`, `@@ref:x@@` and anchors `<a id="…"></a>`.
- Code fences ```` ``` ````: the same count. **Inside a fence or an inline code span nothing changes**: commands,
  configurations, outputs, machine names, file names. Two exceptions, **only where the existing translation (the
  English of a French-first lab) already did it**: the comments of a configuration or a script shown to the reader,
  and the placeholder words of a syntax (`show ip bgp PRÉFIXE` → `show ip bgp PRÄFIX`, `NOM` → `NAME`,
  `AS:valeur` → `AS:Wert`, `<adresse>` → `<Adresse>`).
- **Form fields `@@{name:…}@@`**: name, kind, regex, number of lines, width unchanged. Dropdown `@@{name:>a|b}@@`:
  the stored values must not change (answers, cheat answers and grading read them). Each option is `label>>>value`
  or just `value`:
  - with `>>>value`: translate the label, keep `>>>value`;
  - without `>>>` (the source text is the value): write `German label>>>source option`, as the existing translation
    did (`English label>>>option française` → `Deutsches Label>>>option française`);
  - machine names, numbers, commands as options stay as they are;
  - a submit field `@@{name::Label}@@`: translate the label only.
- Markdown structure: headings, lists, tables (same columns), bold / italic, links.
- `instructor(…)` fragments are part of the text: translate them. `**Solution.**` → `**Lösung.**`,
  `**Pour l'enseignant.**` / `**For the instructor.**` → `**Für die Lehrkraft.**`.
- `hint(…)` texts (the hints a student takes one level at a time) too, like the solutions: their label
  `**Indice N.**` / `**Hint N.**` → `**Hinweis N.**` (the word of the button, *Hinweis 1 von 3 anzeigen*). The
  level (`level=2`) is code: nothing to translate.
- What the machines hold stays in the source language: file contents written on machines, served pages, logs, cheat
  answers, values the grader compares, the text a student must type. When the existing translation kept such a
  string in the source language, keep it too.

## Style

- Formal **Sie** ("Konfigurieren Sie …", "Prüfen Sie …"), for students of networking and system administration.
- Standard German terminology of the field; keep the English terms German engineers use (Router, Interface, Link,
  Peer, Area, Backbone, Route-Map, Next Hop, ECMP, LSA, Community, Policy, Health Check, Flow, Hash).
- Typography: no space before `:` `;` `?` `!`; French quotes « » → „…“; decimal comma; `—` kept where the source has
  it; a capital letter after a colon when a full sentence follows; thousands with a dot in prose only (100.000),
  never inside code.
- Translate from the **source**; use the existing translations to resolve doubts. When they disagree, follow the
  source and say so in your report (never change the source or the other translations).
- The German must not be a copy of another language: `check` flags an entry equal to the source or to a translation.
- The names of the GUI are those of its German catalogue (`translations/sysreseval_de.ts`): tab *Informationen*
  (Informations), *Fragen*, *Bewertung*, *Schema*, *Konfiguration anwenden* (Apply configuration), *Terminals*,
  *Protokoll* (Log); "tab" = **Reiter**.

## Glossary (shared by every lab translated: use it, and report any term you had to choose)

| French | English | German |
|---|---|---|
| Partie N — … | Part N — … | Teil N — … |
| Bonus / (bonus) | Bonus / (bonus) | Bonus / (Bonus) |
| solution | solution | Lösung |
| Évaluation : | Evaluation: / Marking: | Bewertung: |
| Évaluation (bonus) : | Evaluation (bonus): | Bewertung (Bonus): |
| pour l'enseignant seulement | for the instructor only | nur für die Lehrkraft |
| **Indice N.** (a `hint()`) | **Hint N.** | **Hinweis N.** |
| (1 point chacun) | (1 point each) | (je 1 Punkt) |
| barème | marking scheme | Bewertungsschema |
| Observations sur … | Observations on … | Beobachtungen zu … |
| Organisation du TP | Organisation of the lab | Aufbau des Labors |
| Plan du TP | Plan of the lab | Ablauf des Labors |
| Consignes | Instructions | **Hinweise** |
| Sommaire | Contents | Inhalt |
| Diagnostic | Troubleshooting (section) | Diagnose |
| dépannage | troubleshooting | Fehlersuche |
| panne (planted in the lab) | fault | Fehler |
| panne / coupure (a link or server failing) | failure / outage | Ausfall (harte Unterbrechung / stiller Ausfall) |
| cause | cause | Ursache |
| question / réponse / formulaire | question / answer / form | Frage / Antwort / Formular |
| état (sre state) | state | Zustand |
| projet / labo / TP | project / lab | Projekt / Labor |
| machine | machine | Maschine |
| hôte | host | Host |
| enseignant | instructor | Lehrkraft |
| étudiant(e)s | students | Studierende |
| (sans terminal) | (no terminal) | (ohne Terminal) |
| plan d'adressage | addressing plan | Adressplan |
| site (group of machines of a part) | site | Standort |
| schéma | schema / diagram | Schema |
| onglet | tab | Reiter |
| routeur / table de routage | router / routing table | Router / Routingtabelle |
| route par défaut | default route | Default-Route |
| passerelle | gateway | Gateway |
| saut suivant | next hop | Next Hop |
| voisin / adjacence | neighbour / adjacency | Nachbar / Nachbarschaft |
| aire (OSPF), zone (IS-IS) | area | Area |
| coût / métrique | cost / metric | Kosten / Metrik |
| annoncer / annonce | announce / announcement | ankündigen / Ankündigung |
| retirer une route | withdraw a route | eine Route zurückziehen |
| préfixe / masque | prefix / mask | Präfix / Maske |
| agrégation / résumé | aggregation / summary | Aggregation / Zusammenfassung |
| redistribution | redistribution | Redistribution |
| adresse de bouclage | loopback address | Loopback-Adresse |
| session BGP / pair | BGP session / peer | BGP-Sitzung / Peer |
| chemin d'AS | AS path | AS-Pfad |
| communauté | community | Community |
| opérateur / fournisseur d'accès | operator / ISP | Provider / Internetanbieter (ISP); **Betreiber** where both words meet in one sentence |
| client (BGP relationship) | customer | Kunde |
| lien / réseau / interface | link / network / interface | Link / Netz / Interface (das Interface) |
| répartition de charge | load balancing | Lastverteilung |
| principal / secours | primary / backup | primär / Backup |
| trou noir | black hole | Blackhole |
| groupe / source / récepteur | group / source / receiver | Gruppe / Quelle / Empfänger |
| routage par politique | policy routing | Policy Routing |
| marque (fwmark) | mark | Markierung |
| temporisateur | timer | Timer |
| noyau | kernel | Kernel |
| capture | capture | Mitschnitt |
| commande | command | Befehl |
| vérifier | check | prüfen |
| démon | daemon | Daemon |
| pare-feu | firewall | Firewall |
| sauvegarde / archive | backup / archive | Sicherung / Archiv |
| compte / groupe (Unix) | account / group | Konto / Gruppe |
| paquet (Debian) | package | Paket |
| tâche planifiée | scheduled job | geplante Aufgabe (cron-Job) |
| certificat / autorité de certification | certificate / certification authority | Zertifikat / Zertifizierungsstelle (CA) |
| conteneur | container | Container |

The 12 Routing labs (rip, ospf, isis, bgp, policy-routing in `lab/sre`; isis-ipv6-sr-bfd, ospfv3-bgp-ipv6,
bgp-security, bgp-scaling, redistribution, anycast, multicast in `lab/sre/_DRAFT_misc`) have a reviewed German: when a term is missing here,
look at how they say it (`scripts/terms.py … --context REGEX`).
