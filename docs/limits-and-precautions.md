# Limits and Precautions

## Scoring simple

La classification est volontairement simple.

Elle facilite l'explication en formation et en entretien, mais ne remplace pas:

- un score CVSS;
- une analyse de risque complete;
- la criticite metier de l'actif;
- une validation humaine.

## Dependance a Nmap

Les resultats dependent de Nmap:

- version installee;
- options du profil;
- droits locaux;
- filtrage reseau;
- pare-feu de la cible;
- disponibilite du service au moment du scan.

## Validation humaine necessaire

Un port ouvert n'est pas toujours une faille.

Chaque finding doit etre confirme avec:

- le contexte de la machine;
- le besoin metier;
- les controles existants;
- la configuration reelle du service.

## Faux positifs et faux negatifs

Des faux positifs sont possibles:

- service detecte mais correctement protege;
- banniere ambigue;
- script NSE trop general.

Des faux negatifs sont possibles:

- service filtre;
- detection incomplete;
- version masquee;
- service temporairement indisponible.

## Interface locale

L'interface FastAPI est prevue pour un usage local ou lab.

Dans cette version:

- pas d'authentification;
- pas de gestion multi-utilisateur;
- pas de file de jobs;
- `POST /scans` est synchrone;
- pas de SSE;
- pas de WebSocket.

## Validation cible

Le GUI refuse les IPv4 publiques.

Il accepte:

- `localhost`;
- IPv4 loopback;
- IPv4 privees;
- hostnames simples.

Cette restriction reduit le risque d'erreur, mais ne remplace pas le controle du perimetre.

## Pas un audit complet

Le projet ne remplace pas:

- un audit d'intrusion;
- une revue de configuration exhaustive;
- une analyse Active Directory;
- un audit cloud;
- un audit applicatif;
- une demarche de conformite complete.

Il sert a demontrer une chaine defensive claire et a produire un premier niveau de recommandations.
