# network-sec-lab

Outil Python defensif pour automatiser un audit reseau autorise avec Nmap, parser les resultats XML et produire un rapport Markdown exploitable en entretien professionnel.

Ce projet complete `tp-devsecops-pipeline` avec un angle plus oriente securite reseau, hygiene d'exposition, parsing robuste et restitution claire.

## Objectifs

- Lancer un scan Nmap controle sur une cible explicitement autorisee.
- Generer un XML Nmap puis le transformer en structure Python testable.
- Identifier des findings simples a expliquer: services en clair, ports sensibles, sorties NSE de type vulnerabilite.
- Produire un rapport Markdown lisible par un public technique ou non technique.
- Montrer une demarche DevSecOps: tests, lint, analyse statique et CI.

## Cadre d'utilisation

Usage defensif uniquement. L'outil doit etre utilise sur un reseau personnel, une VM de laboratoire, un environnement de formation ou un perimetre pour lequel une autorisation explicite existe.

Le profil par defaut est `safe`. Aucun scan agressif n'est active par defaut et aucun identifiant n'est stocke dans le depot.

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

## Utilisation

Generer un rapport depuis un scan autorise:

```bash
python3 -m scanner.audit \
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
make sample-report
```

Le rapport d'exemple est disponible dans `reports/sample.md`.

## Interface web FastAPI

L'interface web locale ajoute un dashboard, un formulaire de scan controle et une consultation des rapports Markdown. Elle ne fournit pas de shell: le bloc terminal affiche uniquement les etapes internes de la routine autorisee.

```bash
make run
```

En developpement:

```bash
make dev
```

Ouvrir ensuite `http://127.0.0.1:8000`. Le healthcheck est disponible sur `http://127.0.0.1:8000/health`.

Les scans doivent rester limites aux cibles possedees ou explicitement autorisees. Le formulaire accepte notamment `127.0.0.1`, `localhost`, les IPv4 privees et les hostnames simples. Le profil `safe` est selectionne par defaut.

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

## Commandes qualité et sécurité

Le projet fournit des commandes Makefile pour automatiser l'installation, les controles de qualite, l'analyse statique, les tests et les controles DevSecOps locaux.

```bash
make lint
make security
make test
make ci
make gitleaks
make trivy
make sbom
make devsecops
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

`make scan-local` necessite Nmap installe localement. Les commandes de CI et les workflows GitHub Actions ne lancent pas de scan reseau.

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
  methodology.md
  scope-and-ethics.md
  retours-experience.md
tests/
  test_parser.py
  test_report.py
  test_severity.py
.github/workflows/
  ci.yml
  security.yml
```

## Points a presenter en entretien

- Separation claire entre execution Nmap, parsing, classification et reporting.
- Parsing XML avec `defusedxml` pour eviter les risques classiques lies au XML non fiable.
- Profils Nmap conservateurs, avec `safe` par defaut.
- Regles de severite volontairement simples et auditables.
- Donnees d'exemple anonymisees avec le bloc documentaire `192.0.2.0/24`.
- Pipeline DevSecOps lisible: Ruff, Pytest, Bandit, Gitleaks, Trivy et Syft.
- CI qui valide la qualite et la securite sans scanner de cible externe.
