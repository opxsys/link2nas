# Préparation de la publication v3.7.0-beta.11

2026-12-27. Validation de la qualification 4.7 et de la refonte reçue. **Aucune fusion, aucun tag, aucune release,
aucune image et aucun déploiement sans votre autorisation explicite.**

## Vérification Git

**Erreur du premier push du 4.7.** Le push avait réussi (branche créée et suivie). C’est la commande de contrôle
qui le suivait, `git rev-parse --short HEAD origin/feat/ui-redesign`, qui a échoué avec
`fatal: Needed a single revision` (code 128) : `--short` n’accepte qu’une révision à la fois. Reproduit, puis
refait une révision après l’autre : les deux donnaient le même commit. Aucun effet sur le dépôt.

| Contrôle | Résultat |
|---|---|
| Remote | `origin` seul, en SSH vers `opxsys/link2nas` |
| Branche active et suivi | `feat/ui-redesign` suit `origin/feat/ui-redesign`, sans écart |
| `master` | identique à `origin/master` (`3669f8b`, beta.10) |
| `git fsck --full --strict` | aucune erreur |
| Historique `master..feat` | linéaire, sans commit de fusion, base = `master` : aucune fusion à résoudre |
| Secrets (gitleaks, tous les commits de la branche) | aucune fuite |
| Captures, archives, prototypes, bases, `.env` | aucun ajouté, à aucun commit |
| Binaires | les deux fichiers de la police Figtree (licence OFL jointe) |
| Backend, `requirements.txt`, Dockerfile, compose, dépendances npm | inchangés |
| Appels d’API de l’interface | les mêmes 133 qu’en beta.10 ; seul l’enregistrement d’un fournisseur envoie aussi le nom et l’expiration (correction du 4.5) |
| Lignes ajoutées | ni `console.`, `debugger`, `TODO`, test isolé ou ignoré, adresse privée, ni chemin personnel dans le code de l’application |
| Image publiée `beta.10` et `latest` | construites depuis `3669f8b` ; aucune image `beta.11` |

La relecture du diff a porté en entier sur les fichiers hors interface. Les quelque 260 fichiers de
`frontend-next/src` ont été contrôlés par recherches automatiques, tests et comparaison des appels, pas relus
ligne par ligne à cette étape.

Laissés tels quels, antérieurs au chantier : `.gitattributes` et `docs/opxcore-extraction-audit.md` (non suivis),
une remise (`git stash`) de juin et un second arbre de travail.

## Procédure de publication

Chaque étape attend la précédente. Les étapes 2 à 4 demandent votre autorisation.

1. **Pull request** `feat/ui-redesign` → `master`. Elle lance les 7 tâches de CI, sans rien publier.
2. **Fusion** dans `master`, avec un commit de fusion comme pour la beta.10 :
   ```bash
   git checkout master && git pull --ff-only
   git merge --no-ff feat/ui-redesign -m "Merge Link2NAS v3.7.0-beta.11"
   git push origin master
   ```
   Attendre la CI verte sur `master`.
3. **Tag** annoté sur ce commit. Le vérifier avant de pousser : une fois l’image publiée, une version ne peut plus
   désigner un autre commit.
   ```bash
   git tag -a v3.7.0-beta.11 -m "Link2NAS v3.7.0-beta.11"
   git push origin v3.7.0-beta.11
   ```
4. Le tag lance [la publication automatique](../../DOCKER.md#publishing-a-version-maintainers) : notes, tests,
   image candidate éprouvée sur SQLite et PostgreSQL, puis tags `v3.7.0-beta.11`, `sha-…` et `latest`, et
   **prépublication** GitHub.
5. **Vérifier** : les trois tags désignent le commit fusionné et la release porte la mention « Pre-release ».

Ne pas lancer `docker.yml` à la main : il pousse une image.

## Mise à jour de la production (séparée, sur votre décision)

- Sauvegarder la base et `V2_SECRET_ENCRYPTION_KEY`.
- `docker-compose.ghcr.yml` suit `latest` par défaut : après la publication, un `pull` prend la beta.11.
  Fixer `LINK2NAS_IMAGE=ghcr.io/opxsys/link2nas:v3.7.0-beta.11` (ou `beta.10` pour attendre ou revenir).
- `docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d`
- Vérifier ensuite les noms et dates d’expiration des fournisseurs (voir les notes de version).

## Rejeu de l’étape de publication sans rien envoyer

`scripts/tests/run_publish_test.sh v3.7.0-beta.11` : registre local jetable.
