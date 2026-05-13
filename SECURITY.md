# Security Policy

## Objectif defensif

`network-sec-lab` est un projet de laboratoire destine a demontrer une demarche defensive: scan autorise, parsing XML securise, classification explicable, rapport Markdown et pipeline DevSecOps.

## Perimetre autorise

L'outil doit etre utilise uniquement sur:

- une machine locale;
- un reseau personnel;
- une VM de laboratoire;
- un environnement de formation;
- un actif professionnel avec autorisation explicite.

## Usage interdit

Ce projet ne doit pas etre utilise pour scanner des systemes tiers sans autorisation. Il ne fournit pas de shell distant, ne permet pas de commande libre depuis l'interface web et ne doit pas servir a une activite offensive.

## Signalement de vulnerabilite

Pour signaler une vulnerabilite dans le projet, ouvrir une issue ou contacter le mainteneur du depot avec:

- une description claire du probleme;
- les etapes de reproduction;
- l'impact attendu;
- la version ou le commit concerne.

Ne publiez pas de preuve de concept destructive et n'incluez pas de secret reel dans le signalement.

## Limites connues

- La validation des cibles est volontairement stricte cote interface web.
- Les IPv4 publiques sont refusees par l'interface locale.
- Les profils Nmap restent simples et ne remplacent pas un audit complet.
- Les severites sont explicables mais ne remplacent pas un score CVSS contextualise.
- Les GitHub Actions ne lancent aucun scan reseau et ne dependent pas de Nmap.

## Interface locale

L'interface FastAPI est prevue pour un usage local ou laboratoire uniquement. Le terminal integre affiche des logs controles produits par l'application; il n'expose aucun shell et n'accepte aucune commande libre.
