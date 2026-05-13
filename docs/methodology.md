# Methodology

## 1. Confirmation du perimetre

Avant tout scan, l'operateur confirme que la cible appartient a un perimetre autorise:

- machine locale;
- VM de laboratoire;
- reseau personnel;
- environnement de formation;
- actif professionnel avec autorisation explicite.

Le projet ne fait pas de decouverte de cibles. La cible est fournie manuellement.

## 2. Collecte controlee

Le CLI lance Nmap avec des profils fixes:

| Profil | Objectif | Posture |
| --- | --- | --- |
| `safe` | Inventaire leger service/version | Defaut prudent |
| `default` | Inventaire standard avec scripts par defaut | Toujours non agressif |
| `vuln` | Verification defensive via scripts NSE `vuln` | Autorisation renforcee requise |

Le XML Nmap est la source de preuve. Il peut etre conserve et reparse sans relancer de scan.

## 3. Validation applicative

Dans le GUI, la cible est filtree avant execution:

- `localhost` accepte;
- IPv4 loopback acceptee;
- IPv4 privee acceptee;
- hostname simple accepte;
- IPv4 publique refusee;
- caracteres de shell refuses.

Cette validation reduit les erreurs d'usage. Elle ne remplace pas l'autorisation humaine.

## 4. Parsing securise

`scanner/parser.py` utilise `defusedxml.ElementTree`.

Le parser extrait:

- adresses et hostnames;
- ports ouverts uniquement;
- protocole, service, produit et version;
- sorties de scripts NSE.

Les ports fermes sont ignores pour garder un rapport lisible.

## 5. Classification

Le projet utilise des regles transparentes:

- `Critical`: sortie NSE contenant des indicateurs de vulnerabilite;
- `High`: administration distante ou service tres sensible expose;
- `Medium`: services a restreindre comme FTP ou SMB;
- `Low`: services en clair ou a revoir comme HTTP;
- `Info`: service ouvert sans regle plus forte.

Le scoring est volontairement simple. Il sert a expliquer une priorisation, pas a remplacer un CVSS contextualise.

## 6. Reporting

Le rapport Markdown contient:

- un resume executif;
- une vue par criticite;
- les findings detailles;
- des recommandations pratiques;
- un rappel de perimetre.

Les recommandations sont inspirees de bonnes pratiques ANSSI/CIS: moindre exposition, mises a jour, segmentation, administration securisee, journalisation et inventaire.

Le projet ne pretend pas etre conforme ANSSI ou CIS.

## 7. Verification DevSecOps

La chaine DevSecOps verifie le projet sans scanner de cible reseau:

- Ruff pour la qualite Python;
- Pytest pour les tests unitaires et FastAPI;
- Bandit pour l'analyse statique Python;
- Gitleaks pour la detection de secrets;
- Trivy pour le scan filesystem;
- Syft pour le SBOM.

Les workflows GitHub Actions ne lancent pas Nmap.

## 8. Demonstration

La demonstration recommandee commence par `127.0.0.1`.

Pour une machine distante, utiliser uniquement une cible documentee et autorisee. Garder le profil `safe` sauf autorisation explicite pour un profil plus fort.

Pendant la demonstration, expliquer que:

- le terminal integre du GUI n'est pas un shell;
- la CI ne lance pas Nmap;
- le scoring est volontairement simple;
- le rapport aide au durcissement et ne prouve pas une exploitation.
