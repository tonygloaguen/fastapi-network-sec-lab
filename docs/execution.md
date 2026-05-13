# Execution

## Prerequis systeme

- Python 3.12;
- Nmap installe pour les scans reels;
- `make`;
- acces local au depot;
- optionnel: `gitleaks`, `trivy`, `syft`.

Verifier Python:

```bash
python3 --version
```

Verifier Nmap:

```bash
nmap --version
```

## Creation du venv

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
```

## Lancement CLI

Scan local autorise:

```bash
.venv/bin/python -m scanner.audit \
  --target 127.0.0.1 \
  --profile safe \
  --xml-output reports/local.xml \
  --md-output reports/local.md
```

Scan d'une machine distante autorisee:

```bash
.venv/bin/python -m scanner.audit \
  --target 192.168.1.10 \
  --profile safe \
  --xml-output reports/audit.xml \
  --md-output reports/audit.md
```

Remplacer `192.168.1.10` par une cible appartenant a votre perimetre autorise.

## Lancement GUI

```bash
make PYTHON=.venv/bin/python run
```

Puis ouvrir:

```text
http://127.0.0.1:8000
```

Mode developpement:

```bash
make PYTHON=.venv/bin/python dev
```

## Test 127.0.0.1

Commande Makefile:

```bash
make PYTHON=.venv/bin/python scan-local
```

Depuis le GUI:

1. ouvrir `/scans/new`;
2. saisir `127.0.0.1`;
3. garder le profil `safe`;
4. lancer la routine;
5. etre redirige vers `/scans/{scan_id}`;
6. suivre la barre de progression et le terminal controle;
7. ouvrir ou telecharger le rapport genere quand le statut est `completed`.

Le lancement est asynchrone: `POST /scans` cree d'abord `reports/scan_YYYYMMDD_HHMMSS.json`, puis le scan est execute en arriere-plan. La page de suivi interroge `/api/scans/{scan_id}/status` toutes les secondes. Si l'utilisateur change de page puis revient sur `/scans/{scan_id}`, l'etat, les logs, les findings et les liens de rapport sont repris depuis le fichier JSON.

## Test machine distante autorisee

Utiliser uniquement une cible documentee et approuvee:

- VM de lab;
- serveur interne autorise;
- machine de formation;
- hote du reseau personnel.

Depuis le GUI, les IPv4 privees et hostnames simples sont acceptes. Les IPv4 publiques sont refusees.

## Consultation des rapports

Les rapports sont dans `reports/`.

Depuis le GUI:

- ouvrir `/reports`;
- selectionner un rapport Markdown;
- utiliser le bouton de telechargement si besoin.

Fichiers typiques:

- `reports/scan_YYYYMMDD_HHMMSS.xml`;
- `reports/scan_YYYYMMDD_HHMMSS.json`;
- `reports/scan_YYYYMMDD_HHMMSS.md`;
- `reports/local.xml`;
- `reports/local.md`.

## Commandes qualite

```bash
make PYTHON=.venv/bin/python ci
```

Cette commande lance:

- Ruff;
- Bandit;
- Pytest.

Elle ne lance pas Nmap.

## Commande DevSecOps locale

```bash
make PYTHON=.venv/bin/python devsecops
```

Cette commande lance:

- `ci`;
- `gitleaks`;
- `trivy`;
- `sbom`.

Si `gitleaks`, `trivy` ou `syft` ne sont pas installes, la cible Makefile correspondante s'arrete avec un message explicite et un code d'erreur. C'est normal: ces outils sont des prerequis optionnels pour le controle DevSecOps local complet.

## Demonstration sans scan reel

```bash
make PYTHON=.venv/bin/python sample-report
```

Cette commande regenere `reports/sample.md` depuis `reports/sample.xml`. Elle ne lance pas Nmap.
