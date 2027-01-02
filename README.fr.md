<p align="right">
  <a href="README.md">English</a> · <strong>Français</strong> · <a href="README.de.md">Deutsch</a>
</p>

<p align="center">
  <img src="graphics/sysreseval.svg" alt="Logo SysResEval" width="140">
</p>

<h1 align="center">SysResEval (SRE)</h1>

<p align="center">
  <a href="https://sysreseval.github.io">Page d'accueil</a> ·
  <a href="https://sysreseval.github.io/sysreseval/html/main/index.html">Documentation principale (HTML)</a> ·
  <a href="https://sysreseval.github.io/sysreseval/html/api/index.html">Référence de l'API</a> ·
  <a href="docs/documentation.pdf">Manuel PDF</a>
</p>

---

**SysResEval** (*Système Réseaux Évaluation* ou **SRE**) est une suite logicielle open-source pour gérer les séances de TPs et les évaluations 
dans les [cours d'administration réseaux et systèmes](https://sysreseval.github.io/sysreseval/html/main/labs.html).
Chaque « lab » ou projet est un petit réseau virtuel de machines Linux : des conteneurs reliés par des réseaux VDE. Trois **moteurs de conteneurs** les font tourner, et un hôte en utilise un ou plusieurs :

- **Podman** — des conteneurs [Podman](https://podman.io) *rootless* d'un compte sans privilège : pas de Docker sur l'hôte, le root d'une machine y est un utilisateur ordinaire, et le code d'un TP ne tourne jamais en root ;
- **Kathara** — des conteneurs Docker sur l'hôte, démarrés via le [framework Kathara](https://github.com/KatharaFramework/Kathara) ;
- **kathara-kvm** — Kathara et Docker dans une machine virtuelle KVM, sur un hôte sans Docker.

Le projet a commencé avec Docker, via Kathara, puis a été porté sur Podman *rootless*. Quelques TP ont besoin de leur propre noyau (NFS, PPP…) et ne pouvaient pas y tourner : kathara-kvm a été ajouté pour eux. Ces TP démarrent maintenant ce noyau dans leurs machines, avec User Mode Linux, un processus ordinaire qui fonctionne de la même façon avec chaque moteur. Tous les TP tournent donc sur Podman, et kathara-kvm n'est plus nécessaire ; il reste une option pour les TP propres à un site qui ont besoin du root d'un noyau. Voir le [guide d'installation](docs/sphinx/installation.md).

Les étudiants travaillent sur les TP **dans un navigateur, via le portail web**, et **dans l'interface graphique d'un poste de travail** : deux interfaces sur les mêmes TP, avec les mêmes onglets et la même notation. Un site met en place l'une des deux, ou les deux.
Les enseignants supervisent les séances et organisent des examens à durée limitée avec une notation automatique et reproductible, depuis les pages du portail ou en ligne de commande.

Il a été développé à l'**IUT d'Orsay, Université Paris-Saclay**. 

## Fonctionnalités

- **Ce que montre un projet.** Dans le navigateur comme dans l'interface graphique, un projet présente les mêmes onglets :
  - **Schéma** — le schéma du réseau (certaines machines peuvent interdire la connexion — affichées généralement en rouge — ou être cachées) ;
  - **Informations** — le contexte général et les consignes, rédigés en Markdown ;
  - **Questions** — Une liste d'items que l'étudiant doit traiter. Chaque question est :
    - soit un texte Markdown décrivant une tâche à effectuer sur les machines (par ex. *configurer le réseau sur m1*),
    - soit un formulaire dont les champs capturent des faits précis (par ex. *quel est le MTU de `eth0` sur m1 ?*) ; les champs peuvent être du texte libre validé par une regex (par ex. une adresse IPv4), une liste déroulante ou une case à cocher,
    - soit une réponse libre multi-lignes.
    - Chacune peut être accompagnée d'**indices**, que l'étudiant prend un par un lorsqu'il est bloqué. Ils sont gratuits ou coûtent une partie des points de la question, selon ce que prévoit le projet (voir [Indices et pénalités](https://sysreseval.github.io/sysreseval/html/main/features.html#hints-and-penalty-hints)).
  - **Terminaux** — un terminal pour chaque machine à laquelle l'étudiant a le droit de se connecter. Ce peut être de simples shells root ou
par exemple une invite `login` qui restreint l'étudiant à un compte utilisateur particulier.
  - **Machines** — un tableau d'état pour chaque machine : état, réseau NAT, ports exposés. Les étudiants peuvent l'utiliser
pour ouvrir des terminaux supplémentaires vers une machine (utile lorsque plusieurs sessions sont nécessaires sur une même machine).
  - **Réseaux** — les réseaux du projet avec leur type : hub, switch, switch administrable (avec des VLAN et une console que les étudiants peuvent ouvrir si le projet l'autorise) ou câble (un câble entre deux machines, dessiné sur le schéma comme un trait portant son nom en son milieu).
  - **Évaluations** — permet à l'étudiant de déclencher une évaluation automatique de son travail et de visualiser le tableau des notes obtenues.
  - **Appliquer une configuration** — permet à l'étudiant de placer le projet dans un état prédéfini, par exemple une correction partielle.
- **Machines.** Les machines d'un TP sont des conteneurs, et toute image Docker ou Podman qui contient Python 3 peut être utilisée. SysResEval fournit plusieurs images basées sur Debian 13, avec des logiciels différents selon le thème : routage, serveurs web, bases de données, supervision, DevOps, sécurité… Un nouveau TP peut utiliser une autre image. Certaines machines sont visibles, mais les étudiants ne peuvent pas s'y connecter. D'autres sont cachées, par exemple une sonde qui écoute un réseau. Un TP peut même cacher des réseaux entiers : dans les TP nftables, les règles de pare-feu de l'étudiant sont copiées sur un miroir caché du réseau, où elles sont testées avec du vrai trafic.
- **Hubs, switchs, VLAN et câbles.** Chaque réseau d'un projet est un hub, un switch, un switch administrable avec des VLAN (ports d'accès et ports *trunk*) et une console d'administration, ou un câble entre deux machines : un trait sur le schéma, avec son nom, et chaque machine voit tomber l'autre bout. Un hub peut aussi être dessiné comme un câble, pour que les machines cachées de l'évaluation puissent y être branchées. Les états et l'évaluation peuvent piloter et lire les switchs.
- **Plusieurs projets ouverts simultanément.** Le contenu d'un cours peut être organisé par thème plutôt que par séance — les étudiants peuvent garder plusieurs projets ouverts et basculer entre eux.
- **Supervision en direct.** Les enseignants suivent toute la classe en temps réel, sur la page Suivi du portail ou avec `sre watch` dans un terminal : la dernière évaluation de chaque étudiant et ses erreurs d'évaluation, et les min/max/moyennes par item pour la classe.
- **Aider et montrer, sur le portail.** Un enseignant ouvre le projet d'un étudiant pour l'aider — tous deux voient et tapent dans les mêmes terminaux — et présente un projet, le sien ou celui d'un étudiant, sur les navigateurs de toute la classe ou d'étudiants choisis, qui suivent ce que fait l'enseignant sur sa propre page (onglets, terminaux, questions). Une visioconférence BigBlueButton peut se tenir dans une fenêtre au-dessus des pages du site.
- **Examens à durée limitée.** Un examen se programme sur la page Examens du portail — pour des étudiants et des groupes choisis, où que tournent leurs projets, et pour des postes choisis — ou avec `sre set-exam` sur les postes. Dans les deux interfaces le projet de chaque étudiant est démarré (immédiatement ou à une heure programmée), un compte à rebours est affiché, des évaluations périodiques sont lancées et une bannière de fin d'examen s'affiche. La durée peut être ajustée à la volée, étudiant par étudiant — utile pour les étudiants disposant d'un aménagement.
- **Notation reproductible et traitement post-examen.** Chaque évaluation est archivée sous forme de fichier `msgpack` compressé contenant les données du projet, les sorties des commandes envoyées sur les machines, les réponses de l'étudiant et les notes par item, consultables avec `sre cat` ; la page Archives du portail liste les évaluations de tous les hôtes du parc avec leur détail.
Si un bug de notation apparaît après coup, `sre re-eval` permet de re-corriger avec un script mis à jour. Les rapports PDF par étudiant et le tableur ODS récapitulatif sont produits par `sre outline` ou depuis la page Archives, qui peut aussi envoyer les rapports et les notes vers Moodle. Pendant les examens, chaque session de terminal est aussi enregistrée (format `asciinema`).
- **Internationalisation.** L'interface (interface graphique, CLI, site web) est livrée en anglais, en français et en allemand, les TPs proposés en français et en anglais ; 
les outils fournis (`prepare-sre-translations`, `add-sre-translations`) permettent de traduire facilement un projet dans une autre langue.

## Le portail web et l'interface graphique

SRE a deux interfaces. Aucune ne remplace l'autre : un site met en place le portail web, l'interface graphique, ou les deux, et là où les deux sont en place elles partagent les hôtes, les projets et les outils des enseignants.

| | Portail web (`sre-web`) | Interface graphique (`sysreseval`) |
|---|---|---|
| **L'étudiant utilise** | un navigateur, depuis n'importe où | l'application, dans une session sur un poste de travail Linux |
| **Les TP tournent** | sur un parc d'hôtes : serveurs, machines virtuelles, postes des salles de TP | sur ce poste |
| **Authentification** | un annuaire LDAP, ou un accès anonyme | le compte de la session |

Les outils de l'enseignant ne dépendent pas de l'interface qu'utilisent les étudiants : les pages du portail et l'outil en ligne de commande `sre` servent l'un comme l'autre un enseignant dont les étudiants travaillent dans un navigateur, dans l'interface graphique, ou dans les deux.

Les deux interfaces pilotent le même outil en ligne de commande, `sre` : les TP, les projets et la notation sont les mêmes.

```
navigateur ──HTTPS──► sre-web (le portail) ──► sre-agent (un par hôte du parc) ──┐
                                                                                 ├──► sre ──► les machines du projet
sysreseval (l'interface graphique) ──► sre-wrapper + sudo ───────────────────────┘
```

Trois déploiements possibles :

- **Le portail seul.** Un serveur suffit : la machine du portail peut être son propre hôte du parc. D'autres hôtes rejoignent le parc quand les effectifs augmentent, un nouveau projet va sur le moins chargé, et les hôtes endormis sont réveillés quand le parc se remplit.
- **L'interface graphique seule.** Une salle de postes de travail Linux, sans aucun site web.
- **Les deux ensemble.** Les postes des salles de TP sont le parc du portail.
  - **Les étudiants** ouvrent un TP dans l'interface graphique de leur poste ou dans un navigateur, en salle ou chez eux. Un projet ouvert dans le navigateur par un étudiant assis à un poste tourne sur ce poste, où il peut être ouvert dans l'interface graphique et dans le navigateur en même temps : les réponses saisies dans l'une apparaissent dans l'autre. Avec les projets enregistrés du site, un projet enregistré dans une interface se restaure dans l'autre.
  - **Les enseignants** suivent les deux au même endroit : la page Suivi liste tous les projets en cours du parc, quelle que soit l'interface qui les a démarrés, et qui est connecté (les navigateurs, et les utilisateurs assis devant l'interface graphique), et la page Archives contient les évaluations des deux. Un même examen se passe dans le navigateur pour certains étudiants et dans l'interface graphique, au clavier de postes choisis, pour d'autres.
  - **Les postes** sont allumés et éteints par le portail au gré des projets. Il réveille un poste endormi quand il en faut un pour démarrer un projet. Il ne place aucun projet web d'un autre utilisateur sur un poste devant lequel quelqu'un est assis. Il peut *vider* un poste — plus aucun nouveau projet n'y va — et l'éteint une fois qu'il n'y reste ni projet ni utilisateur.


## Exemple

<p align="center">
  <img src="docs/demo1.gif" alt="Démo SysResEval" width="800">
</p>
<p align="center">
  Un projet dans l'interface graphique ; les pages du portail web présentent les mêmes onglets.<br>
  <a href="https://github.com/sysreseval/sysreseval/raw/main/docs/demo1.mp4">Télécharger la vidéo en pleine qualité (MP4)</a>
</p>


## Installation

SRE est disponible sous Linux (Debian/Ubuntu, toute autre distribution avec une installation manuelle des dépendances).
La première étape est la même pour les trois déploiements ; le portail web vient s'y ajouter, tout de suite ou plus tard.

```bash
git clone https://github.com/sysreseval/sysreseval /opt/sre
cd /opt/sre
sudo ./scripts/install.sh        # un hôte qui fait tourner des TP : interactif — ~10 questions
sudo ./scripts/install-web.sh    # le portail web : guidé, proposé par install.sh à la fin
```

### Les hôtes qui font tourner les TP

Un poste de travail où s'assoient des étudiants, un hôte du parc du portail, ou une machine qui est les deux.
`scripts/install.sh` apporte le moteur de conteneurs, la CLI `sre` et l'interface graphique : il crée l'utilisateur système `sre`, dépose une règle sudoers, compile le wrapper C, crée l'environnement `venv` Python, relève les limites inotify du noyau, 
et installe (en option) une entrée `.desktop`, la complétion bash, ainsi qu'une unité systemd `sre-preload-images.service`.
Les déploiements en production se trouvent sous `/opt/sre` et sont typiquement partagés à toute une salle de classe via NFS.
Sous Debian 13 et 14, les paquets `sysreseval` (Docker via Kathara) ou `sysreseval-podman` (sans Docker) installent la même chose depuis le dépôt apt du projet.

### Le portail web

`scripts/install-web.sh` met en place tout un site à partir de quelques questions : le portail, un reverse proxy (nginx ou Apache) avec son certificat et, selon vos réponses, l'authentification par un annuaire LDAP, une base de données MariaDB et les hôtes du parc — sur la machine elle-même ou sous forme de pile Docker Compose.
La machine du portail peut ne servir que le site : elle n'a alors besoin ni d'un moteur de conteneurs ni des TP, et `scripts/install.sh` n'y est pas lancé.
Chaque autre hôte du parc reçoit un agent : `install-web.sh add-host` sur le portail, puis `install-web.sh agent --bundle` sur l'hôte (`scripts/make-web-hosts.sh` écrit en une fois la configuration des hôtes de tout un site).
Un site qui utilise déjà l'interface graphique ajoute le portail de cette façon : ses postes deviennent le parc et gardent leur interface graphique.
Les paquets Debian sont `sysreseval-web` (le portail) et `sysreseval-agent` (un hôte du parc).

Voir **[Le portail web](https://sysreseval.github.io/sysreseval/html/main/installation.html#the-web-portal)** dans le guide d'installation pour la mise en place, et **[Portail web](https://sysreseval.github.io/sysreseval/html/main/web-configuration.html)** pour la configuration.

### Configuration post-installation

Sur les postes où s'assoient des étudiants, voir **[docs/sphinx/installation.md](docs/sphinx/installation.md)** pour :
- configurer le serveur X pour écouter le port TCP 6000,
- restreindre l'accès des étudiants à Docker pendant les examens,
- partager les répertoires d'archives pour la supervision en direct,
- pré-télécharger les images Docker pour éviter une saturation réseau au démarrage d'un examen.

L'installation pas à pas, l'installation manuelle, les étapes post-installation et le choix des moteurs de conteneurs (Podman, Kathara, kathara-kvm : l'installateur demande lesquels, et le paquet Debian `sysreseval-podman` installe SRE sans Docker) sont documentés dans **[docs/sphinx/installation.md](docs/sphinx/installation.md)**.


## Documentation

- **TP actuels :** [les 125 TPs actuels par thème](https://sysreseval.github.io/sysreseval/html/main/labs.html) : **20 TPs publiés** et **105 en cours**
- **Utilisation :** [Aperçu](https://sysreseval.github.io/sysreseval/html/main/overview.html) · [Portail web](https://sysreseval.github.io/sysreseval/html/main/web.html) · [Interface graphique](https://sysreseval.github.io/sysreseval/html/main/gui.html)
- **Examens :** [sur le portail](https://sysreseval.github.io/sysreseval/html/main/web-configuration.html#exams) · [sur les postes](https://sysreseval.github.io/sysreseval/html/main/exam.html) · [référence examen](https://sysreseval.github.io/sysreseval/html/main/exam-reference.html)
- **Écrire des TP :** [Écrire des TP](https://sysreseval.github.io/sysreseval/html/main/lab-authoring.html) · [hubs, switchs et VLAN](https://sysreseval.github.io/sysreseval/html/main/switches.html) · [traductions](https://sysreseval.github.io/sysreseval/html/main/translations.html)
- **Installation et référence :** [Installation & déploiement](https://sysreseval.github.io/sysreseval/html/main/installation.html) · [Référence CLI](https://sysreseval.github.io/sysreseval/html/main/cli.html) · [Runtime & internes](https://sysreseval.github.io/sysreseval/html/main/internals.html)
