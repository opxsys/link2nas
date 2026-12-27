# Lot 4.4 : accueil et création de job

Base : `c3a8d9b` (4.3). Backend, appels d’API, permissions, règles métier et dépendances inchangés.

## Ce qui change

- **Accueil** : colonne de 896 px au plus. Le champ de dépôt de liens est l’élément principal ; il dit où
  ira l’envoi (destination et fournisseur), permet de changer, et renvoie vers les fichiers `.torrent`.
  Suivent les quatre compteurs compacts et cliquables, les jobs récents écrits comme la liste des jobs,
  les réglages par défaut et le stockage.
- **Premier démarrage** : tant qu’aucun fournisseur n’est actif, les étapes restantes remplacent le champ.
  Les compteurs et les jobs restent si des jobs existent déjà.
- **Résultat d’envoi** (accueil et « Nouveau job ») : un état par lien ou fichier : créé, déjà existant,
  créé mais non démarré, envoi vers la destination non effectué, échoué, non créé, réponse inconnue ; la
  cause, l’action, le lien vers le job ou les réglages, le message brut replié.
- **Erreurs** : les messages connus du serveur sont traduits, ici, sur la page `/magnet` et dans le détail
  des jobs (`lib/jobErrors.ts`).
- **Stockage (F30)** : la barre montre l’espace utilisé ; « serveur Link2NAS », distinct des destinations.
- **Nouveau job** : sur téléphone, le bouton « Créer le job » reste en bas de l’écran.

## F31 : création et démarrage

Aucune modification du backend : la réponse donne déjà, pour chaque entrée, le job et l’erreur.
`started_at` distingue « non démarré » d’une étape ultérieure en échec. L’écran comptait seulement les
entrées sans erreur, d’où « 0 créé » pour des jobs existants.

## Différences avec la beta.10

- Jobs récents : la colonne **Fournisseur** est retirée, comme sur la page Jobs ; la taille n’y figure pas,
  la date de création est conservée.
- Les phrases de description sous les titres « Accueil » et « Nouveau job » sont retirées.
- Après un envoi, les liens et fichiers acceptés sont retirés du champ ; ce qui n’a pas été créé reste.
- Accueil, « Destination par défaut » : sans destination par défaut, « Liens uniquement » (c’est ce que fait
  l’envoi) au lieu du nom de la première destination.
- **Défaut de la beta.10 corrigé** : décocher « Liens uniquement » sans destination par défaut affichait la
  première destination mais envoyait le job sans destination.

## Contrôles

Sur un clone propre de la version commitée.

| Contrôle | Résultat |
|---|---|
| Types, tests frontend, build | OK, 256/256 (201 au 4.3) |
| Tests Python, recherche de secrets | 833/833, aucun secret |
| Scénarios navigateur | 15/15, 0 erreur JavaScript |
| Jobs et Accueil, SQLite et PostgreSQL | 40/40 sur chaque base |
| Mise à jour et sondage, SQLite et PostgreSQL | 22/22 sur chaque base |
| Mise à jour d’images Docker | 5/5 |

Sur des instances jetables :

| Contrôle | Résultat |
|---|---|
| `tools/home.mjs`, 11 tailles de 320×800 à 2560×1440 et 844×390, Chromium, Firefox, WebKit | OK |
| Premier démarrage sur installation neuve, 3 moteurs | OK |
| `tools/jobs.mjs`, 3 moteurs, nom très long en première ligne | OK |
| axe, 378 écrans | 0 violation, aucun défilement horizontal, 0 erreur de script |
| Fenêtres au clavier | 17/17 sur chacun des trois moteurs |
| Navigation, 3 moteurs ; chevauchements ; thèmes du serveur | OK ; 0 ; 5/5 |

Le nom d’environ 200 caractères est désormais le job le plus récent de la démonstration, donc la première
ligne partout. À 390×844, la page Jobs montre au moins 7 lignes entières avec lui, 8 sans lui.

## Performance

| Poids | beta.10 | 4.3 | 4.4 | Plafond |
|---|---|---|---|---|
| Premier chargement | 136 Ko | 148 Ko | **151 Ko** | 165 Ko |
| Entrée JavaScript (gzip) | 93 646 o | 80 168 o | **84 606 o** | 103 010 o |

Liste des jobs, médiane de huit passages par version (SQLite, même machine, ordre des versions alterné) :

| | beta.10 | 4.3 | 4.4 |
|---|---|---|---|
| Liste prête, 100 jobs | 134 ms | 139 ms | 130 ms |
| Liste prête, 1 000 jobs | 122 ms | 133 ms | 135 ms |
| Liste prête, 10 000 jobs | 140 ms | 149 ms | 152 ms |
| Recherche, 10 000 jobs | 365 ms | 364 ms | 364 ms |
| Sélection / page suivante, 10 000 jobs | 38 / 62 ms | 36 / 60 ms | 37 / 60 ms |

Accueil prêt, médiane de six passages :

| | beta.10 | 4.4 |
|---|---|---|
| 100 jobs | 132 ms | 150 ms (+13 %) |
| 1 000 jobs | 132 ms | 139 ms (+6 %) |
| 10 000 jobs | 156 ms | 162 ms (+4 %) |

- Tous les écarts restent sous le seuil de 20 %. Trois passages ne suffisaient pas : ils donnaient 169 ms
  pour la liste à 10 000 jobs (+23 %), et un seul passage donnait +27 % sur l’accueil à 100 jobs. Les valeurs
  isolées montent jusqu’à 191 ms (190 ms en beta.10 sur l’accueil) : la machine héberge aussi la production.
- PostgreSQL, un passage : liste à 360, 354 et 371 ms (+3 à +6 % sur la beta.10), accueil à 453, 443 et
  461 ms (-4 à +5 %).
- L’accueil passe de 313 à 353 éléments dans la page.
- Requêtes de sondage identiques à la beta.10 à 100, 1 000 et 10 000 jobs.

## Constats

F2, F3, F17, F18, F22, F30 et F31 vérifiés ; F4, F14, F16, F19 et F23 en cours ([matrice](../MATRICE.md)).

## Limites

- **Non vérifié** : appareils réels, lecteur d’écran, zoom à 200 %. L’apparence n’a été relue que sous
  Chromium. Aucun vrai fournisseur ni vraie destination : un envoi réussi n’est couvert que par les tests
  unitaires.
- **Options avancées** (priorité, dossier) : elles n’ont aucun effet, déjà en beta.10 ; conservées telles
  quelles, à décider.
- **Nom des fichiers `.torrent`** : un job créé depuis un fichier et non démarré apparaît sous son
  identifiant dans les listes (le serveur n’enregistre pas le nom du fichier) ; identique en beta.10.
- **Cibles tactiles (F14)** : sur téléphone, il en reste sous 44 px dans le contenu d’autres pages (551 sur
  l’ensemble des captures en thème clair, 557 au 4.3).
- **Compteurs** : l’API ne filtre ni par date ni sur plusieurs statuts. « Terminés » et « Échoués aujourd’hui »
  ouvrent la liste de leur statut, toutes dates confondues ; « Jobs actifs » et « En attente » ouvrent la liste
  complète quand ils regroupent plusieurs statuts.
- **Erreur à l’envoi vers la destination, juste après le démarrage** : le backend peut marquer le job
  « échoué » avec un message attribué au fournisseur ; constaté à la lecture du code, non modifié.

## Rejouer

```bash
(cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
scripts/quality/check_all.sh
scripts/tests/e2e/run.sh
scripts/tests/run_jobs_ui_test.sh sqlite      # puis postgres ; UI_STEPS="update polling" pour le reste
scripts/tests/run_docker_update_test.sh
# instance jetable, puis contrôles (CHROMIUM_PATH et AXE à renseigner)
docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n.env &
node docs/ux-audit/tools/home.mjs /tmp/l2n.env <dossier> chromium   # puis firefox, webkit
# installation neuve
L2N_EMPTY=1 docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n-neuf.env &
node docs/ux-audit/tools/home.mjs /tmp/l2n-neuf.env <dossier> chromium --first-run
```
