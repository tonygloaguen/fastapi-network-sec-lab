# network-sec-lab

Outil Python defensif pour automatiser un audit reseau autorise avec Nmap, parser les resultats XML et produire un rapport Markdown exploitable en entretien professionnel.

Ce projet complete `tp-devsecops-pipeline` avec un angle plus oriente securite reseau, hygiene d'exposition, parsing robuste et restitution claire.

## Apercu rapide

Le flux principal est volontairement simple:

1. l'utilisateur saisit une cible autorisee;
2. l'application valide la cible;
3. Nmap est lance via un wrapper Python, sans `shell=True`;
4. le XML est parse localement avec `defusedxml`;
5. les ports ouverts sont classes par criticite;
6. les rapports sont ecrits dans `reports/`;
7. l'interface web affiche les logs controles et les rapports.

## Objectifs

- Lancer un scan Nmap controle sur une cible explicitement autorisee.
- Generer un XML Nmap puis le transformer en structure Python testable.
- Identifier des findings simples a expliquer: services en clair, ports sensibles, sorties NSE de type vulnerabilite.
- Produire des rapports XML, JSON et Markdown lisibles.
- Montrer une demarche DevSecOps: tests, lint, analyse statique et CI.

## Cadre d'utilisation

Usage defensif uniquement. L'outil doit etre utilise sur un reseau personnel, une VM de laboratoire, un environnement de formation ou un perimetre pour lequel une autorisation explicite existe.

Le profil par defaut est `safe`. Aucun scan agressif n'est active par defaut et aucun identifiant n'est stocke dans le depot.

## Architecture

```text
Navigateur
  -> FastAPI Web UI
  -> Audit Service
  -> Validation cible
  -> Nmap Wrapper
  -> Parser XML securise
  -> Classification criticite
  -> Generateur Markdown
  -> Rapports XML / JSON / Markdown
```

Le schema Mermaid est disponible dans `diagrams/architecture.mmd`.

Le terminal integre du GUI n'est pas un shell. Il affiche uniquement les logs produits par la routine controlee. L'utilisateur ne peut pas saisir de commande libre.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
```

Nmap doit etre installe localement pour lancer un scan reel:

```bash
nmap --version
```

## Usage CLI

Generer un rapport depuis un scan autorise:

```bash
.venv/bin/python -m scanner.audit \
  --target 192.168.1.10 \
  --profile safe \
  --xml-output reports/audit.xml \
  --md-output reports/audit.md
```

Profils disponibles:

| Profil | Objectif | Options Nmap |
| --- | --- | --- |
| `safe` | Inventaire prudent par defaut | `-sV --version-light -T2` |
| `default` | Inventaire service/version standard | `-sV -sC -T3` |
| `vuln` | Verification defensive par scripts NSE `vuln` | `-sV --script vuln -T2` |

La CI ne lance pas Nmap. Elle teste le parser et le generateur Markdown avec `reports/sample.xml`.

## Exemple sans scan reel

```bash
make PYTHON=.venv/bin/python sample-report
```

Le rapport d'exemple est disponible dans `reports/sample.md`.

## Usage GUI

L'interface web locale ajoute un dashboard, un formulaire de scan controle, un suivi asynchrone par `scan_id`, un terminal controle et une consultation des rapports Markdown. Elle ne fournit pas de shell: le bloc terminal affiche uniquement les etapes internes de la routine autorisee.

```bash
make PYTHON=.venv/bin/python run
```

En developpement:

```bash
make PYTHON=.venv/bin/python dev
```

Ouvrir ensuite `http://127.0.0.1:8000`. Le healthcheck est disponible sur `http://127.0.0.1:8000/health`.

Les scans doivent rester limites aux cibles possedees ou explicitement autorisees. Le formulaire accepte notamment `127.0.0.1`, `localhost`, les IPv4 privees et les hostnames simples. Le profil `safe` est selectionne par defaut.

Depuis `/scans/new`, le bouton de lancement cree immediatement un job et redirige vers `/scans/{scan_id}`. Cette page lit `reports/scan_YYYYMMDD_HHMMSS.json`, affiche une barre de progression, met a jour le terminal par polling JavaScript et conserve les logs si l'utilisateur change de page puis revient. Le dashboard `/` liste les scans recents avec leur cible, profil, statut et progression.

## Tests sur 127.0.0.1 et machine distante autorisee

Test local recommande:

```bash
make PYTHON=.venv/bin/python scan-local
```

Cette commande lance un scan `safe` de `127.0.0.1` et genere:

- `reports/local.xml`;
- `reports/local.md`.

Depuis le GUI, saisir `127.0.0.1`, garder le profil `safe`, puis lancer la routine. La redirection vers `/scans/{scan_id}` est immediate, puis les etapes de validation, Nmap, parsing XML, classification et generation du rapport apparaissent dans le terminal controle. Les rapports generes suivent le format:

- `reports/scan_YYYYMMDD_HHMMSS.xml`;
- `reports/scan_YYYYMMDD_HHMMSS.json`;
- `reports/scan_YYYYMMDD_HHMMSS.md`.

Pour une machine distante autorisee, utiliser une IPv4 privee ou un hostname simple appartenant au perimetre valide, par exemple:

```bash
.venv/bin/python -m scanner.audit \
  --target 192.168.1.10 \
  --profile safe \
  --xml-output reports/audit.xml \
  --md-output reports/audit.md
```

Ne lancez pas de scan sur une IPv4 publique ou sur un systeme tiers sans autorisation. L'interface web refuse les IPv4 publiques dans cette version.

## Rapports generes

Le dossier `reports/` contient:

- les rapports XML produits par Nmap;
- les rapports Markdown lisibles;
- les metadonnees JSON utilisees par le GUI;
- `sample.xml` et `sample.md` pour les tests et la demonstration sans scan reel.

`reports/sample.md` reste volontairement court. Il permet de montrer le format du rapport sans lancer Nmap.

## Pipeline DevSecOps

La pipeline DevSecOps verifie le projet sans lancer de scan reseau dans GitHub Actions. Elle ne depend pas de Nmap: les tests utilisent `reports/sample.xml` et des mocks pour les appels applicatifs.

- Ruff controle la qualite et le style du code Python.
- Pytest execute les tests unitaires et FastAPI.
- Bandit realise une analyse statique de securite sur `app` et `scanner`.
- Gitleaks recherche les secrets dans le depot et bloque la pipeline si un secret est detecte.
- Trivy effectue un scan filesystem du depot, sans cible reseau.
- Trivy bloque la pipeline sur les vulnerabilites `CRITICAL` ou `HIGH`.
- Syft genere un SBOM au format SPDX JSON.
- Le SBOM est publie comme artifact GitHub Actions.

Les workflows sont separes:

| Workflow | Role |
| --- | --- |
| `.github/workflows/ci.yml` | Ruff, Bandit et Pytest avec Python 3.12 sur `ubuntu-24.04`. |
| `.github/workflows/security.yml` | Gitleaks, Trivy filesystem scan et generation du SBOM Syft. |

## Commandes Makefile

Le projet fournit des commandes Makefile pour automatiser l'installation, les controles de qualite, l'analyse statique, les tests et les controles DevSecOps locaux.

```bash
make install
make lint
make security
make test
make ci
make run
make dev
make scan-local
make gitleaks
make trivy
make sbom
make devsecops
make sample-report
```

| Commande | Rôle |
| --- | --- |
| `make install` | Installe les dépendances Python du projet. |
| `make lint` | Vérifie la qualité du code avec Ruff. |
| `make security` | Analyse statiquement le code Python avec Bandit. |
| `make test` | Lance les tests unitaires avec Pytest. |
| `make ci` | Exécute `lint`, `security` et `test`. |
| `make gitleaks` | Recherche les secrets avec Gitleaks et echoue si l'outil manque ou si un secret est detecte. |
| `make trivy` | Lance un scan filesystem Trivy et echoue sur vulnerabilites `CRITICAL` ou `HIGH`. |
| `make sbom` | Genere `sbom.spdx.json` avec Syft et echoue si Syft manque. |
| `make devsecops` | Execute `ci`, `gitleaks`, `trivy` et `sbom`. |
| `make run` | Lance l'interface FastAPI sur `127.0.0.1:8000`. |
| `make dev` | Lance l'interface FastAPI avec rechargement automatique. |
| `make scan-local` | Lance un scan prudent de `127.0.0.1` et génère `reports/local.xml` puis `reports/local.md`. |
| `make sample-report` | Regenere `reports/sample.md` depuis `reports/sample.xml` sans lancer Nmap. |

`make scan-local` necessite Nmap installe localement. Les commandes de CI et les workflows GitHub Actions ne lancent pas de scan reseau.

Pour utiliser explicitement le venv:

```bash
make PYTHON=.venv/bin/python ci
make PYTHON=.venv/bin/python devsecops
```

Si `gitleaks`, `trivy` ou `syft` ne sont pas installes, les cibles correspondantes echouent avec un message explicite. C'est attendu en local.

## Securite

- Usage defensif uniquement.
- Cible autorisee uniquement.
- Aucun shell expose dans le GUI.
- Aucune commande libre depuis l'interface web.
- Pas de scan Internet non autorise.
- Pas d'exploitation, pas de contournement, pas de collecte d'identifiants.

Les recommandations sont inspirees de bonnes pratiques ANSSI/CIS, sans pretendre a une conformite complete.

## Limites connues

- Scoring volontairement simple.
- Resultats a valider humainement.
- Faux positifs et faux negatifs possibles.
- Interface prevue pour un usage local ou lab.
- Pas d'authentification dans cette version.
- Les jobs asynchrones sont executes dans le processus FastAPI local; un redemarrage pendant un scan peut interrompre le worker, mais le dernier statut JSON reste lisible.
- L'interface web refuse les IPv4 publiques.
- L'outil ne remplace pas un audit complet.

## Structure

```text
scanner/
  audit.py      CLI et execution controlee de Nmap
  parser.py     Parsing XML securise avec defusedxml
  report.py     Generation Markdown
  recommendations.py
  severity.py   Regles de classification explicables
app/
  main.py       Application FastAPI
  routes/       Routes dashboard, scans et rapports
  services/     Validation cible, audit controle et rapports
  templates/    Pages Jinja2 simples
  static/       CSS sobre
reports/
  sample.xml    Exemple anonymise utilisant les adresses RFC 5737
  sample.md     Rapport genere a partir du sample
docs/
  architecture.md
  execution.md
  hardening.md
  limits-and-precautions.md
  methodology.md
  scope-and-ethics.md
  retours-experience.md
diagrams/
  architecture.mmd
tests/
  test_parser.py
  test_report.py
  test_severity.py
  test_validation.py
  test_audit_service.py
  test_fastapi_app.py
.github/workflows/
  ci.yml
  security.yml
```

## Competences demontrees

- Python CLI structure.
- Integration controlee de Nmap.
- Parsing XML securise avec `defusedxml`.
- Classification de risques explicable.
- Generation de rapports Markdown.
- FastAPI, Jinja2 et routes web simples.
- Validation d'entrees utilisateur.
- Tests unitaires et tests FastAPI.
- CI GitHub Actions.
- Ruff, Bandit, Pytest, Gitleaks, Trivy et Syft.
- Documentation technique et posture ethique.

## Comment presenter ce projet en entretien

Presenter le projet comme un outil de laboratoire defensif. Le message principal est la maitrise d'une chaine complete: collecte autorisee, parsing robuste, analyse simple, restitution claire et controles DevSecOps.

Deroule court:

1. expliquer le cadre ethique et le perimetre autorise;
2. montrer le scan local `127.0.0.1` ou une machine de lab autorisee;
3. ouvrir le terminal controle dans le GUI;
4. montrer le rapport Markdown genere;
5. expliquer que le terminal n'est pas un shell;
6. expliquer que la CI ne lance aucun scan reseau;
7. terminer par les limites connues et les evolutions possibles.

- Separation claire entre execution Nmap, parsing, classification et reporting.
- Parsing XML avec `defusedxml` pour eviter les risques classiques lies au XML non fiable.
- Profils Nmap conservateurs, avec `safe` par defaut.
- Regles de severite volontairement simples et auditables.
- Donnees d'exemple anonymisees avec le bloc documentaire `192.0.2.0/24`.
- Pipeline DevSecOps lisible: Ruff, Pytest, Bandit, Gitleaks, Trivy et Syft.
- CI qui valide la qualite et la securite sans scanner de cible externe.

## Evolutions possibles

Ces evolutions ne sont pas implementees dans cette phase:

- authentification locale pour l'interface web;
- historique enrichi des scans;
- meilleure prise en compte du contexte metier;
- export PDF;
- enrichissement des regles de criticite;
- comparaison de deux rapports;
- integration future d'un score CVSS ou d'une source d'inventaire.
