# Retours d'experience

## Ce que le projet demontre

Ce projet montre une demarche defensive complete: collecte controlee, parsing securise, transformation des donnees et restitution actionnable.

Il complete un projet DevSecOps applicatif en ajoutant une brique d'audit reseau. L'interet principal est la separation des responsabilites:

- `audit.py` orchestre Nmap;
- `parser.py` transforme le XML en donnees Python;
- `severity.py` porte les regles explicables;
- `report.py` produit un livrable lisible.

## Choix techniques

Le parsing XML utilise `defusedxml` afin d'eviter les risques lies au traitement XML non fiable. Les profils Nmap sont fixes pour limiter les usages dangereux et rendre les commandes reproductibles.

Les regles de severite restent simples. Ce choix facilite la discussion en entretien: il est possible d'expliquer pourquoi Telnet est classe plus haut que HTTP, et pourquoi une sortie NSE mentionnant une CVE doit etre validee rapidement.

## Limites assumees

- Le projet ne remplace pas un scanner de vulnerabilites complet.
- La severite ne tient pas encore compte de la criticite metier des actifs.
- Les recommandations sont generiques et doivent etre adaptees au contexte.
- Le profil `vuln` necessite une autorisation plus explicite que le profil `safe`.

## Evolutions possibles

- Ajouter un fichier de configuration de scope autorise.
- Enrichir l'export JSON avec un format detaille des findings.
- Ajouter une matrice de risques combinant exposition, service et criticite actif.
- Integrer une comparaison entre deux scans pour suivre la remediation.
- Publier les rapports en artefacts de CI sans lancer de scan en CI.
