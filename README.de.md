<p align="right">
  <a href="README.md">English</a> · <a href="README.fr.md">Français</a> · <strong>Deutsch</strong>
</p>

<p align="center">
  <img src="graphics/sysreseval.svg" alt="SysResEval-Logo" width="140">
</p>

<h1 align="center">SysResEval (SRE)</h1>

<p align="center">
  <a href="https://sysreseval.github.io">Startseite</a> ·
  <a href="https://sysreseval.github.io/sysreseval/html/main/index.html">Hauptdokumentation (HTML)</a> ·
  <a href="https://sysreseval.github.io/sysreseval/html/api/index.html">API-Referenz</a> ·
  <a href="docs/documentation.pdf">PDF-Handbuch</a>
</p>

---

**SysResEval** (*Système Réseaux Évaluation*, kurz **SRE**) ist eine Open-Source-Softwaresuite für den Unterricht und die Verwaltung von Übungen und Prüfungen in [Lehrveranstaltungen zur Netzwerk- und Systemadministration](https://sysreseval.github.io/sysreseval/html/main/labs.html).
Jedes „Labor“ oder Projekt ist ein kleines virtuelles Netzwerk aus Linux-Maschinen: Container, die durch VDE-Netzwerke verbunden sind. Drei **Container-Engines** betreiben sie, und ein Rechner verwendet eine davon oder mehrere:

- **Podman** — Rootless-Container von [Podman](https://podman.io) unter einem unprivilegierten Konto: kein Docker auf dem Rechner, der Root einer Maschine ist dort ein gewöhnlicher Benutzer, und der Code eines Labors läuft nie als Root;
- **Kathara** — Docker-Container auf dem Rechner, gestartet über das [Kathara-Framework](https://github.com/KatharaFramework/Kathara);
- **kathara-kvm** — Kathara und Docker in einer virtuellen KVM-Maschine, auf einem Rechner ohne Docker.

Das Projekt begann mit Docker, über Kathara, und wurde dann auf Podman (rootless) portiert. Einige wenige Labore benötigen einen eigenen Kernel (NFS, PPP…) und konnten dort nicht laufen: Für sie kam kathara-kvm hinzu. Diese Labore starten den Kernel nun in ihren Maschinen, mit User Mode Linux, einem gewöhnlichen Prozess, der mit jeder Engine gleich funktioniert. Alle Labore laufen daher mit Podman, und kathara-kvm wird nicht mehr benötigt; es bleibt eine Option für eigene Labore eines Standorts, die das root eines Kernels benötigen. Siehe die [Installationsanleitung](docs/sphinx/installation.md).

Die Studierenden bearbeiten die Labore **in einem Browser, über das Webportal**, und **in der Desktop-GUI eines Arbeitsplatzes**: zwei Oberflächen für dieselben Labore, mit denselben Reitern und derselben Bewertung. Ein Standort richtet eine davon ein oder beide.
Die Lehrkräfte verfolgen die Sitzungen und führen zeitlich begrenzte Prüfungen mit automatischer, reproduzierbarer Bewertung durch, über die Seiten des Portals oder von der Kommandozeile aus.

Es wird am **IUT d'Orsay, Université Paris-Saclay** entwickelt.

## Höhepunkte

- **Was ein Labor zeigt.** Im Browser wie in der GUI hat ein Projekt dieselben Reiter:
  - **Schema** — die Netzwerktopologie (manche Maschinen können die Verbindung verweigern (in Rot) oder versteckt sein)
  - **Informationen** — allgemeiner Hintergrund und Anweisungen, in Markdown geschrieben.
  - **Fragen** — eine Liste von Aufgaben, die die Studierenden erledigen müssen. Jede Frage ist eines der folgenden:
    - ein Markdown-Text, der eine auf den Maschinen auszuführende Aufgabe beschreibt (z. B. *das Netzwerk auf m1 konfigurieren*),
    - ein Formular, dessen Felder bestimmte Fakten erfassen (z. B. *wie groß ist die MTU von `eth0` auf m1?*); Felder können freier Text sein, der durch einen regulären Ausdruck geprüft wird (z. B. eine IPv4-Adresse), eine Auswahlliste oder ein Kontrollkästchen,
    - eine freie mehrzeilige Textantwort.
    - Zu jeder Frage kann es **Hinweise** geben, die die Studierenden einzeln nacheinander abrufen, wenn sie nicht weiterkommen. Sie sind kostenlos oder kosten einen Teil der Punkte der Frage, je nachdem, was das Labor festlegt (siehe [Hinweise und Abzüge](https://sysreseval.github.io/sysreseval/html/main/features.html#hints-and-penalty-hints)).
  - **Terminals** — eine eingebettete Shell für jede Maschine, mit der sich die Studierenden verbinden dürfen. Ein Labor kann sie als einfache Root-Shells anbieten oder zum Beispiel als `login`-Eingabeaufforderung, die die Studierenden auf ein bestimmtes Benutzerkonto beschränkt.
  - **Maschinen** — eine Statustabelle für jede Maschine: Zustand, NAT-Netzwerk, freigegebene Ports. Die Studierenden können damit separate Terminalsitzungen zu
  einer Maschine öffnen (nützlich, wenn mehrere Terminalsitzungen auf einer Maschine nötig sind)
  - **Netzwerke** — die Netzwerke des Labors mit ihrem Typ: Hub, Switch, verwaltbarer Switch (mit VLANs und einer Konsole, die die Studierenden öffnen dürfen, wenn das Labor es erlaubt) oder Kabel (ein Kabel zwischen zwei Maschinen, im Schema als Linie mit seinem Namen in der Mitte gezeichnet).
  - **Bewertung** — lässt die Studierenden eine automatische Bewertung ihrer Arbeit auslösen und die resultierende Notentabelle ansehen.
  - **Konfiguration anwenden** — lässt die Studierenden das Projekt in einen vordefinierten Zustand versetzen, zum Beispiel eine Teillösung.
- **Maschinen.** Die Maschinen eines Labors sind Container, und jedes Docker- oder Podman-Image, das Python 3 enthält, kann verwendet werden. SysResEval stellt mehrere Images auf Basis von Debian 13 bereit, mit unterschiedlicher Software je nach Thema: Routing, Webserver, Datenbanken, Überwachung, DevOps, Sicherheit… Ein neues Labor kann ein anderes Image verwenden. Manche Maschinen sind sichtbar, aber die Studierenden können sich nicht mit ihnen verbinden. Andere sind versteckt, zum Beispiel eine Sonde, die ein Netzwerk abhört. Ein Labor kann sogar ganze Netzwerke verstecken: In den nftables-Laboren werden die Firewall-Regeln der Studierenden in eine versteckte Kopie des Netzwerks übertragen und dort mit echtem Datenverkehr geprüft.
- **Hubs, Switches, VLANs und Kabel.** Jedes Netzwerk eines Labors ist ein Hub, ein Switch, ein verwaltbarer Switch mit VLANs (Access- und Trunk-Ports) und einer Verwaltungskonsole oder ein Kabel zwischen zwei Maschinen: eine Linie im Schema mit seinem Namen, und jede Maschine sieht, wenn das andere Ende ausfällt. Ein Hub kann auch als Kabel gezeichnet werden, damit die versteckten Maschinen der Bewertung daran angeschlossen werden können. Zustände und Bewertung können die Switches steuern und auslesen.
- **Mehrere Labore gleichzeitig geöffnet.** Lehrinhalte können nach Themen statt nach Sitzungen organisiert werden — die Studierenden können mehrere Projekte laufen lassen und zwischen ihnen wechseln.
- **Live-Überblick über den Kurs.** Lehrkräfte verfolgen den ganzen Kurs in Echtzeit, auf der Seite Überblick des Portals oder mit `sre watch` in einem Terminal: die letzte Bewertung und die Bewertungsfehler jeder und jedes Studierenden sowie Min-/Max-/Durchschnittsstatistiken pro Element über den Kurs hinweg.
- **Helfen und Vorführen, im Portal.** Eine Lehrkraft öffnet das Projekt einer oder eines Studierenden, um zu helfen — beide sehen dieselben Terminals und tippen darin —, und präsentiert ein Projekt, ihr eigenes oder das einer oder eines Studierenden, in den Browsern des ganzen Kurses oder ausgewählter Studierender, die auf ihrer eigenen Seite verfolgen, was die Lehrkraft tut (Reiter, Terminals, Fragen). Eine BigBlueButton-Konferenz kann in einem Fenster über den Seiten der Website laufen.
- **Zeitlich begrenzte Prüfungen.** Eine Prüfung wird auf der Seite Prüfungen des Portals geplant — für ausgewählte Studierende und Gruppen, wo auch immer ihre Projekte laufen, und für ausgewählte Arbeitsplätze — oder mit `sre set-exam` auf den Arbeitsplätzen. In beiden Oberflächen wird das Projekt jeder und jedes Studierenden gestartet (sofort oder zu einem geplanten Zeitpunkt), ein Countdown wird angezeigt, regelmäßige Bewertungen laufen, und zum Prüfungsende erscheint ein Banner. Die Dauer kann jederzeit angepasst werden, für jede und jeden Studierenden einzeln — nützlich für Nachteilsausgleiche.
- **Reproduzierbare Bewertung und Werkzeuge für die Zeit nach der Prüfung.** Jede Bewertung wird als komprimierte msgpack-Datei archiviert, die die Projektdaten, die rohen Befehlsausgaben, die Antworten der Studierenden und die Punkte pro Element enthält — jedes Archiv lässt sich mit `sre cat` untersuchen; die Seite Archive des Portals listet die Bewertungen aller Rechner des Pools mit ihren Einzelheiten auf.
Taucht nachträglich ein Bewertungsfehler auf, bewertet `sre re-eval` erneut mit einem aktualisierten Skript. Die PDF-Berichte pro Studierendem und die zusammenfassende ODS-Tabelle kommen von `sre outline` oder von der Seite Archive, die die Berichte und die Noten auch an Moodle senden kann. Während der Prüfungen wird außerdem jede Terminalsitzung als asciinema-Aufzeichnung für eine spätere Durchsicht gespeichert.
- **Internationalisierbar.** Die Oberfläche (GUI, Kommandozeile, Website) gibt es auf Englisch, Französisch und Deutsch, die Labore auf Französisch und Englisch; Werkzeuge (`prepare-sre-translations`, `add-sre-translations`) machen das mehrsprachige Verfassen einfach.

## Das Webportal und die Desktop-GUI

SRE hat zwei Oberflächen. Keine ersetzt die andere: Ein Standort richtet das Webportal ein, die Desktop-GUI oder beide, und wo beide eingerichtet sind, teilen sie sich die Rechner, die Projekte und die Werkzeuge der Lehrkräfte.

| | Webportal (`sre-web`) | Desktop-GUI (`sysreseval`) |
|---|---|---|
| **Die Studierenden verwenden** | einen Browser, von überall | die Anwendung, in einer Sitzung an einem Linux-Arbeitsplatz |
| **Die Labore laufen** | auf einem Pool von Rechnern: Server, virtuelle Maschinen, die Arbeitsplätze der Unterrichtsräume | auf diesem Arbeitsplatz |
| **Anmeldung** | ein LDAP-Verzeichnis oder anonymer Zugang | das Konto der Sitzung |

Die Werkzeuge der Lehrkraft hängen nicht von der Oberfläche ab, die die Studierenden verwenden: Die Seiten des Portals und das Kommandozeilenwerkzeug `sre` dienen beide einer Lehrkraft, deren Studierende in einem Browser, in der GUI oder in beiden arbeiten.

Beide Oberflächen steuern dasselbe Kommandozeilenwerkzeug, `sre`: Die Labore, die Projekte und die Bewertung sind dieselben.

```
Browser ──HTTPS──► sre-web (das Portal) ──► sre-agent (einer pro Pool-Rechner) ──┐
                                                                                 ├──► sre ──► die Maschinen des Labors
sysreseval (die Desktop-GUI) ──► sre-wrapper + sudo ─────────────────────────────┘
```

Drei Konstellationen:

- **Das Portal allein.** Ein Server genügt: Der Rechner des Portals kann sein eigener Pool-Rechner sein. Weitere Rechner kommen zum Pool hinzu, wenn die Kurse wachsen, ein neues Projekt geht an den am wenigsten ausgelasteten, und schlafende Rechner werden geweckt, wenn der Pool sich füllt.
- **Die GUI allein.** Ein Unterrichtsraum mit Linux-Arbeitsplätzen, ohne jede Website.
- **Beide zusammen.** Die Arbeitsplätze der Unterrichtsräume sind der Pool des Portals.
  - **Die Studierenden** öffnen ein Labor in der GUI ihres Arbeitsplatzes oder in einem Browser, im Unterricht oder zu Hause. Ein Projekt, das eine Studierende oder ein Studierender an einem Arbeitsplatz sitzend im Browser öffnet, läuft auf diesem Arbeitsplatz, wo es gleichzeitig in der GUI und im Browser geöffnet sein kann: Was in der einen Oberfläche eingegeben wird, erscheint in der anderen. Mit den gesicherten Projekten der Website wird ein in der einen Oberfläche gesichertes Projekt in der anderen wiederhergestellt.
  - **Die Lehrkräfte** verfolgen beides an einem Ort: Die Seite Überblick listet jedes laufende Projekt des Pools auf, gleich welche Oberfläche es gestartet hat, und wer verbunden ist (die Browser und die Benutzer, die an der GUI sitzen), und die Seite Archive enthält die Bewertungen beider. Eine Prüfung wird von manchen Studierenden im Browser abgelegt und von anderen in der GUI, an der Tastatur ausgewählter Arbeitsplätze.
  - **Die Arbeitsplätze** werden vom Portal ein- und ausgeschaltet, je nachdem, wie die Projekte kommen und gehen. Das Portal weckt einen schlafenden Arbeitsplatz, wenn einer gebraucht wird, um ein Projekt zu starten. Es legt kein Webprojekt eines anderen Benutzers auf einen Arbeitsplatz, an dem jemand sitzt. Es kann einen Arbeitsplatz *auslaufen lassen* — kein neues Projekt geht mehr dorthin — und fährt ihn herunter, sobald dort weder ein Projekt noch ein Benutzer übrig ist.


## Beispiel

<p align="center">
  <img src="docs/demo1.gif" alt="SysResEval-Demo" width="800">
</p>
<p align="center">
  Ein Labor in der Desktop-GUI; die Seiten des Webportals zeigen dieselben Reiter.<br>
  <a href="https://github.com/sysreseval/sysreseval/raw/main/docs/demo1.mp4">Das Video in voller Qualität herunterladen (MP4)</a>
</p>


## Installation

SRE läuft unter Linux (Debian/Ubuntu, andere Distributionen mit manueller Installation der Abhängigkeiten).
Der erste Schritt ist für jede Konstellation derselbe; das Webportal kommt hinzu, sofort oder später.

```bash
git clone https://github.com/sysreseval/sysreseval /opt/sre
cd /opt/sre
sudo ./scripts/install.sh        # ein Rechner, der Labore betreibt: interaktiv — etwa 10 Fragen
sudo ./scripts/install-web.sh    # das Webportal: geführt, von install.sh am Ende angeboten
```

### Die Rechner, die die Labore betreiben

Ein Arbeitsplatz, an dem Studierende sitzen, ein Pool-Rechner des Portals oder eine Maschine, die beides ist.
`scripts/install.sh` bringt die Container-Engine, die Kommandozeile `sre` und die Desktop-GUI mit: Es legt den Systembenutzer `sre` an, richtet eine sudoers-Regel ein, baut den C-Wrapper und die Python-venv, erhöht die inotify-Grenzen des Kernels und installiert (optional) einen `.desktop`-Eintrag, die Bash-Vervollständigung und eine systemd-Unit `sre-preload-images.service`.
Produktivinstallationen liegen unter `/opt/sre` und werden typischerweise per NFS im ganzen Unterrichtsraum geteilt.
Unter Debian 13 und 14 installieren die Pakete `sysreseval` (Docker über Kathara) oder `sysreseval-podman` (ohne Docker) dasselbe aus dem apt-Repository des Projekts.

### Das Webportal

`scripts/install-web.sh` richtet anhand weniger Fragen eine ganze Website ein: das Portal, einen Reverse-Proxy (nginx oder Apache) mit seinem Zertifikat und, je nach Ihren Antworten, die Anmeldung über ein LDAP-Verzeichnis, eine MariaDB-Datenbank und die Pool-Rechner — auf der Maschine selbst oder als Docker-Compose-Stack.
Der Rechner des Portals kann einer sein, der nur die Website ausliefert: Er braucht dann weder eine Container-Engine noch die Labore, und `scripts/install.sh` wird dort nicht ausgeführt.
Jeder andere Pool-Rechner erhält einen Agenten: `install-web.sh add-host` auf dem Portal, dann `install-web.sh agent --bundle` auf dem Rechner (`scripts/make-web-hosts.sh` schreibt die Konfiguration der Rechner eines ganzen Standorts auf einmal).
Ein Standort, der die Desktop-GUI bereits nutzt, fügt das Portal auf diese Weise hinzu: Seine Arbeitsplätze werden zum Pool und behalten ihre GUI.
Die Debian-Pakete sind `sysreseval-web` (das Portal) und `sysreseval-agent` (ein Pool-Rechner).

Siehe **[Das Webportal](https://sysreseval.github.io/sysreseval/html/main/installation.html#the-web-portal)** in der Installationsanleitung für die Einrichtung und **[Webportal](https://sysreseval.github.io/sysreseval/html/main/web-configuration.html)** für die Konfiguration.

### Einrichtung nach der Installation

Auf den Arbeitsplätzen, an denen Studierende sitzen, siehe **[docs/sphinx/installation.md](docs/sphinx/installation.md)** für:
- X so konfigurieren, dass es auf TCP-Port 6000 lauscht,
- den Docker-Zugriff der Studierenden während der Prüfungen einschränken,
- Archivverzeichnisse für die Live-Überwachung teilen,
- Docker-Images vorab laden, um einen Netzwerkzusammenbruch beim Start einer Prüfung zu vermeiden.

Die vollständige Schritt-für-Schritt-Einrichtung, die manuelle Installation, die Schritte nach der Installation und die Wahl der Container-Engines (Podman, Kathara, kathara-kvm: Das Installationsprogramm fragt, welche, und das Debian-Paket `sysreseval-podman` installiert SRE ohne Docker) sind in **[docs/sphinx/installation.md](docs/sphinx/installation.md)** dokumentiert.


## Dokumentation

Die Dokumentation ist auf Englisch:

- **Aktuelle Labore:** [die 125 Labore, nach Themen](https://sysreseval.github.io/sysreseval/html/main/labs.html): **20 veröffentlichte Labore** und **105 Entwürfe**
- **Benutzung:** [Überblick](https://sysreseval.github.io/sysreseval/html/main/overview.html) · [Webportal](https://sysreseval.github.io/sysreseval/html/main/web.html) · [Desktop-GUI](https://sysreseval.github.io/sysreseval/html/main/gui.html)
- **Prüfungen:** [im Portal](https://sysreseval.github.io/sysreseval/html/main/web-configuration.html#exams) · [auf den Arbeitsplätzen](https://sysreseval.github.io/sysreseval/html/main/exam.html) · [Prüfungsreferenz](https://sysreseval.github.io/sysreseval/html/main/exam-reference.html)
- **Labore verfassen:** [Labore verfassen](https://sysreseval.github.io/sysreseval/html/main/lab-authoring.html) · [Hubs, Switches und VLANs](https://sysreseval.github.io/sysreseval/html/main/switches.html) · [Übersetzungen](https://sysreseval.github.io/sysreseval/html/main/translations.html)
- **Installation und Referenz:** [Installation und Bereitstellung](https://sysreseval.github.io/sysreseval/html/main/installation.html) · [Kommandozeilenreferenz](https://sysreseval.github.io/sysreseval/html/main/cli.html) · [Laufzeit und Interna](https://sysreseval.github.io/sysreseval/html/main/internals.html)
