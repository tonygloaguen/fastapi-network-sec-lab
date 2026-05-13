# Architecture

## Objectif

L'architecture vise une chaine defensive simple et demonstrable:

- valider une cible autorisee;
- executer Nmap de maniere controlee;
- parser le XML sans parser XML dangereux;
- classer les services ouverts;
- produire des rapports exploitables;
- verifier le projet avec une pipeline DevSecOps.

Le projet reste volontairement synchrone et lisible. Il ne contient pas de file de jobs, SSE, WebSocket ou orchestration complexe.

## FastAPI

FastAPI fournit l'interface web locale.

Son role:

- afficher le dashboard;
- afficher le formulaire de scan;
- declencher la routine controlee via `POST /scans`;
- afficher le resultat d'un scan;
- lister et rendre les rapports Markdown.

L'interface est prevue pour un usage local ou lab.

## Terminal controle

Le terminal affiche des logs produits par l'application:

- validation de la cible;
- profil selectionne;
- lancement Nmap;
- parsing XML;
- classification;
- generation du rapport.

Il ne s'agit pas d'un shell. Aucun shell n'est expose dans le GUI. L'utilisateur ne peut pas saisir de commande libre.

## Wrapper Nmap

`scanner/audit.py` construit une liste d'arguments Nmap a partir de profils fixes.

Points importants:

- pas de `shell=True`;
- separateur `--` avant la cible;
- profils limites et lisibles;
- timeout d'execution;
- generation XML dans `reports/`.

## Parser XML

`scanner/parser.py` lit le XML Nmap avec `defusedxml.ElementTree`.

Il extrait uniquement les informations utiles:

- hosts actifs;
- ports ouverts;
- services;
- versions;
- sorties de scripts NSE.

## Classification

`scanner/severity.py` classe chaque port ouvert.

Les regles sont simples et auditables. Elles priorisent les services en clair, les ports sensibles et les sorties NSE orientees vulnerabilite.

## Generateur Markdown

`scanner/report.py` transforme les donnees parsees en rapport Markdown.

Le rapport contient un resume, une table de criticite, les findings et des recommandations.

## Rapports XML, JSON et Markdown

Les rapports sont ecrits dans `reports/`:

- XML: sortie brute Nmap;
- Markdown: rapport lisible;
- JSON: metadonnees du scan pour le GUI.

Les fichiers `sample.xml` et `sample.md` servent a tester et presenter le projet sans scan reel.

## Pipeline DevSecOps

GitHub Actions verifie le depot:

- Ruff;
- Bandit;
- Pytest;
- Gitleaks;
- Trivy filesystem scan;
- Syft SBOM.

La CI ne lance aucun scan reseau. Les workflows ne lancent pas Nmap.

## Schema

Voir `diagrams/architecture.mmd`.
