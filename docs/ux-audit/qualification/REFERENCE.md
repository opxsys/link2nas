# Lot 4.0 — qualification de référence de la beta.10

Mesurée le 2026-12-24 sur un clone propre du commit `3669f8b` (`v3.7.0-beta.10`), sans `.env` ni fichiers de conception, avec des instances jetables. Aucune suite n'a visé l'instance de production.

Machine : 4 cœurs, 7 Go de mémoire, partagée avec la production. Les **temps** sont indicatifs ; les **poids** et les **nombres de requêtes** sont reproductibles.

## Suites

| Suite | Résultat |
|---|---|
| Vérification des types | OK |
| Tests unitaires frontend | 121/121 (14 fichiers) |
| Build | OK |
| `npm audit` (frontend, navigateur), niveau « high » et au-dessus | 0 vulnérabilité |
| Tests unitaires Python | 833/833 |
| Secrets (gitleaks, 629 commits) | aucune fuite |
| Suite isolée SQLite, puis PostgreSQL (39 scripts chacune) | OK |
| Scénarios navigateur (image Docker) | 15/15, 0 erreur JavaScript |
| Jobs et Tableau de bord, SQLite puis PostgreSQL (100, 1 000, 10 000 jobs) | 40/40 sur chaque base |
| Mise à niveau depuis la beta.9, SQLite puis PostgreSQL | OK |
| Mise à jour d'images sous un onglet ouvert, Nginx | OK |

Complément après le redémarrage de la VM (2026-12-24), sur le même clone : `actionlint` 1.7.12 et `docker compose config` (SQLite et PostgreSQL) sont OK.

Non lancés sur cette machine :

- les tests de démarrage Docker de la CI (`scripts/ci/test_docker_smoke_*.sh`) refusent une machine qui héberge des conteneurs `link2nas-*`. La publication (`docker.yml`) les exige ; leur résultat pour la beta.10 n'a pas été relu. En local, l'image Docker n'a été exercée qu'avec SQLite (scénarios navigateur, mise à jour d'images) : **l'image avec PostgreSQL reste à vérifier au lot 4.7** ;
- la répétition de publication, à faire au lot 4.7.

La VM est depuis passée de 7 à 24 Gio : les temps ci-dessous ne sont plus comparables directement. Au lot 4, mesurer la beta.10 et la version en cours à la suite, sur la même configuration.

Avertissements déjà présents dans la beta.10 : deux liens (connexion magique, vérification d'e-mail) absents d'une réponse, et un contrôle de table SQLite sauté sur PostgreSQL.

## Poids au premier chargement

| Fichier | Brut | gzip | Brotli |
|---|---|---|---|
| Entrée JavaScript | 334 366 o | **93 646 o** | 77 230 o |
| React | 184 073 o | 60 482 o | 53 092 o |
| CSS | 40 375 o | 7 637 o | 6 581 o |

Transfert mesuré dans le navigateur (hors API, cache vide) : **136 Ko** en 4 requêtes sur `/dashboard`, `/jobs` et `/login` ; 0 Ko avec le cache.

### Budgets retenus

| Budget | Référence | Plafond |
|---|---|---|
| Entrée JavaScript, fichier gzip | 93 646 o | **103 010 o** (+10 %) |
| Premier chargement total, mesure `loadmeasure` (Brotli, Kio) | 136 | **165**, Figtree comprise |

**Marge réelle faible.** Figtree (400 et 600) pèse 22 928 o, soit environ 22 Ko : il reste environ 6 Ko pour le CSS et la croissance de l'entrée. C'est ce total, plus que les +10 % de l'entrée, qui limitera l'intégration.

**Brotli ne vaut qu'en HTTPS ou sur `localhost`.** En HTTP simple sur une adresse du réseau, Chromium, Firefox et WebKit ne demandent que gzip (vérifié). La beta.10 transfère alors environ 160 Ko (calculé d'après les fichiers), et environ 182 Ko avec Figtree. Le plafond de 165 Ko se mesure comme la référence, en Brotli.

## Temps de chargement (SQLite, médiane de 5, en ms jusqu'à page utilisable)

| Page | Local, cache vide | Local, en cache | 100 ms de latence, cache vide | en cache |
|---|---|---|---|---|
| Tableau de bord | 168 | 100 | 805 | 560 |
| Jobs | 128 | 83 | 733 | 480 |
| Connexion | 64 | 38 | 470 | 225 |

## Page Jobs et Tableau de bord (ms)

| Base, jobs | Liste prête | Recherche | Sélection | Page suivante | Tableau de bord prêt |
|---|---|---|---|---|---|
| SQLite, 100 | 172 | 332 | 46 | 47 | 152 |
| SQLite, 1 000 | 159 | 347 | 44 | 46 | 163 |
| SQLite, 10 000 | 210 | 380 | 35 | 71 | 297 |
| PostgreSQL, 100 | 363 | 382 | 88 | 85 | 434 |
| PostgreSQL, 1 000 | 353 | 382 | 85 | 89 | 450 |
| PostgreSQL, 10 000 | 375 | 399 | 86 | 100 | 460 |

50 lignes affichées quelle que soit la taille, environ 850 nœuds. Le tableau de bord lit 12,7 Ko par actualisation.

## Requêtes par minute (identiques à 100, 1 000 et 10 000 jobs)

| Page | Un job avance | Au repos | Onglet masqué |
|---|---|---|---|
| Jobs | 12 | 2 | 0 |
| Tableau de bord | 36 | 6 | 0 |

## Règles de comparaison pour le Lot 4

- Poids et requêtes : aucun dépassement accepté.
- Temps : même machine, même script ; un écart de plus de 20 % est rejoué puis expliqué.
- Les scénarios navigateur visent le menu actuel (`aside a[href]`, `header button[aria-haspopup=menu]`) : leurs sélecteurs seront adaptés au sous-lot 4.2, sans retirer de vérification.

## Reproduire

    git clone . /var/tmp/ref && cd /var/tmp/ref && git checkout 3669f8b
    (cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
    scripts/quality/check_all.sh
    scripts/tests/run_isolated_suite.sh sqlite      # puis postgres
    scripts/tests/e2e/run.sh
    scripts/tests/run_jobs_ui_test.sh sqlite        # puis postgres ; UI_STEPS=loadmeasure|pollmeasure
    scripts/tests/run_upgrade_test.sh sqlite        # puis postgres
    scripts/tests/run_docker_update_test.sh

Mesures brutes : `mesures-beta10.jsonl`. Durées des suites : `suites-beta10.txt`. Captures de la beta.10 : `../captures/` (hors Git).
