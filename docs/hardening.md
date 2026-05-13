# Hardening

Ce document regroupe des recommandations simples inspirees de bonnes pratiques ANSSI/CIS. Il ne constitue pas une preuve de conformite.

## Controle des ports ouverts

Chaque port ouvert doit avoir:

- un besoin metier clair;
- un responsable identifie;
- une exposition limitee;
- une journalisation minimale;
- une politique de mise a jour.

Fermer les services inutiles reste la mesure la plus efficace.

## Services exposes

Un service expose doit etre documente et surveille.

Verifier:

- version logicielle;
- correctifs disponibles;
- source autorisee;
- chiffrement;
- authentification;
- logs.

## SSH

- Garder OpenSSH a jour.
- Desactiver l'authentification par mot de passe si possible.
- Utiliser des cles fortes.
- Restreindre les sources via firewall ou VPN.
- Desactiver l'acces direct `root`.

## HTTP / HTTPS

- Preferer HTTPS.
- Rediriger HTTP vers HTTPS quand le service est public.
- Desactiver TLS obsolete.
- Garder certificats et serveurs web a jour.
- Limiter les pages d'administration exposees.

## IPP / CUPS

- Eviter l'exposition non necessaire.
- Restreindre au reseau local d'administration.
- Desactiver les imprimantes ou partages inutiles.
- Surveiller les acces anormaux.

## SMB

- Restreindre SMB aux reseaux internes de confiance.
- Desactiver les versions legacy.
- Appliquer les correctifs Windows ou Samba.
- Surveiller les acces aux partages.
- Eviter toute exposition Internet.

## RDP

- Ne pas exposer RDP directement sur Internet.
- Passer par VPN ou bastion.
- Activer MFA quand disponible.
- Restreindre par adresse source.
- Surveiller les echecs d'authentification.

## FTP

- Remplacer FTP par SFTP ou FTPS.
- Eviter les identifiants en clair.
- Restreindre aux sources necessaires.
- Journaliser les transferts.

## Telnet

- Desactiver Telnet.
- Utiliser SSH.
- Traiter toute exposition Telnet comme prioritaire.

## Firewall

- Autoriser uniquement les flux necessaires.
- Refuser par defaut en entree.
- Documenter les exceptions.
- Revoir regulierement les regles.

## Segmentation

- Separer postes utilisateurs, serveurs et administration.
- Isoler les environnements de test.
- Limiter les mouvements lateraux.
- Utiliser des VLAN ou des groupes de securite quand c'est adapte.

## Journalisation

- Centraliser les logs importants.
- Conserver les traces d'administration.
- Surveiller les echecs repetes.
- Relier les alertes aux actifs critiques.

## Moindre privilege

- Donner le minimum de droits necessaires.
- Revoir les comptes inactifs.
- Limiter les comptes administrateurs.
- Preferer les comptes nominatifs.

## Priorisation

Prioriser:

1. services d'administration exposes;
2. services en clair;
3. services non necessaires;
4. versions obsoletes;
5. absence de journalisation.
