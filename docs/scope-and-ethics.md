# Scope and Ethics

## Usage defensif uniquement

`network-sec-lab` est un projet de formation et de laboratoire defensif.

Il sert a:

- inventorier des services ouverts;
- produire un rapport de durcissement;
- expliquer une demarche DevSecOps;
- preparer une demonstration technique.

## Cibles autorisees uniquement

Les scans doivent viser uniquement:

- `127.0.0.1`;
- une machine du reseau local personnel;
- une VM de lab;
- un environnement de formation;
- une machine distante explicitement autorisee.

L'autorisation doit etre claire avant le scan.

## Reseau local et lab personnel

Le cas d'usage principal est le reseau local ou le lab personnel.

Exemples:

- poste local;
- VM Linux;
- serveur de test;
- machine vulnerable de formation;
- machine interne autorisee.

## Interdictions

Ne pas utiliser ce projet pour:

- scanner Internet sans autorisation;
- scanner un tiers;
- exploiter une vulnerabilite;
- contourner un controle;
- collecter des identifiants;
- faire du bruteforce;
- dissimuler une activite;
- maintenir un acces.

## Interface web

L'interface web ne fournit pas de shell.

Le terminal integre affiche uniquement des logs controles. Il n'accepte aucune commande libre.

## Responsabilite operateur

L'operateur doit conserver:

- la cible;
- la date du scan;
- le profil utilise;
- la preuve d'autorisation;
- les destinataires du rapport.

Le rapport aide a prioriser le durcissement. Il ne prouve pas une compromission.
