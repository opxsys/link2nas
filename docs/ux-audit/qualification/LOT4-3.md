# Lot 4.3 : liste et détail des jobs

Base : `56dfed3` (4.2). Backend, appels d’API, permissions, règles métier et dépendances inchangés.

## Ce qui change

- **Détail toujours à l’écran** : si la zone de la page mesure au moins 890 px, il reste dans une colonne
  collée à côté de la liste (360 px, 400 px à partir de 1440, 460 px à partir de 1800) ; sinon il s’ouvre en
  fenêtre plein écran (`dialog` natif).
- **Liste** : nom élastique ; colonnes selon la place réelle (nom et statut toujours, taille dès 520 px,
  destination dès 760 px, date dès 960 px) ; en dessous de 520 px, deux niveaux par ligne et nom entier ;
  en-tête collant ; progression et envoi échoué signalés à côté du statut.
- **Filtres** : repliés derrière « Filtres (n) » sur téléphone. Un choix « Trier par » garde les tris par
  taille et par date quand ces colonnes sont masquées, et ajoute la date de mise à jour, que l’API
  acceptait déjà.
- **Détail** : nom entier, statut, itinéraire Source → Débrideur → Destination, problème expliqué avec le
  message brut replié, actions, onglets. La progression reste visible sur tous les onglets.
- **Bouton « Nouveau job »** dans l’en-tête de page ; la phrase de description est retirée.
- **Dates** au même format dans la liste et le détail (date et heure).

## Différences avec la beta.10

- La liste n’a plus les colonnes **Fournisseur** et **Fichiers** (ordre de priorité de `DESIGN.md`). Les deux
  restent dans le détail, et le filtre par fournisseur est conservé.
- La carte « Progression » en bas du détail est remplacée par la barre sous l’itinéraire.
- « Statut fournisseur » n’apparaît dans le résumé que s’il diffère du statut du job ; il reste dans
  l’onglet Technique.
- Les types de source et l’état de l’envoi sont traduits au lieu d’afficher les codes de l’API.

`DESIGN.md` est ajusté sur un point : sur téléphone, le nom est entier au lieu d’être limité à deux lignes
(critère de F6).

## Actions par statut

`jobActions.test.tsx` a été écrit et exécuté sur le panneau de la beta.10 avant sa réécriture (23/23) : boutons
offerts dans 11 situations, et ce que chacun envoie. Le nouvel inspecteur passe le même test sans
modification.

## Contrôles

Sur un clone propre. Une règle CSS a été retouchée ensuite (bordure doublée en haut de la liste sur
téléphone) ; les types, les tests, le build et `jobs.mjs` sur les trois moteurs ont été repassés dessus.

| Contrôle | Résultat |
|---|---|
| Types, tests frontend, build | OK, 201/201 (150 au 4.2) |
| Tests Python, recherche de secrets | 833/833, aucun secret |
| Scénarios navigateur | 15/15, 0 erreur JavaScript |
| Jobs et Accueil, SQLite et PostgreSQL | 40/40 sur chaque base |
| Mise à jour et sondage, SQLite et PostgreSQL | 22/22 sur chaque base |
| Mise à jour d’images Docker | 5/5 |

Sur une instance jetable (avant cette retouche) :

| Contrôle | Résultat |
|---|---|
| `tools/jobs.mjs`, 10 tailles de 320×844 à 2560×1440 et 844×390, Chromium, Firefox, WebKit | OK |
| axe, 378 écrans | 0 violation, aucun défilement horizontal, 0 erreur de script |
| Fenêtres au clavier | 17/17 sur chacun des trois moteurs |
| Navigation | OK sur les trois moteurs |
| Chevauchements | 0 |
| Thèmes enregistrés par le serveur | 5/5 |

Cibles de moins de 44 px sur téléphone, liste puis détail : 53 → 1 et 59 → 1 (le lien masqué « Aller au
contenu »). Sur les 54 écrans téléphone : 725 → 557.

## Performance

| Poids | beta.10 | 4.2 | 4.3 | Plafond |
|---|---|---|---|---|
| Premier chargement | 136 Ko | 145 Ko | **148 Ko** | 165 Ko |
| Entrée JavaScript (gzip) | 93 646 o | 77 731 o | **80 131 o** | 103 010 o |

Temps, médiane de trois passages alternés des trois versions (SQLite, même machine) :

| | beta.10 | 4.2 | 4.3 |
|---|---|---|---|
| Liste prête, 100 jobs | 125 ms | 124 ms | 134 ms |
| Liste prête, 1 000 jobs | 117 ms | 119 ms | 133 ms |
| Liste prête, 10 000 jobs | 132 ms | 136 ms | 146 ms |
| Recherche, 10 000 jobs | 365 ms | 365 ms | 364 ms |
| Sélection / page suivante, 10 000 jobs | 38 / 62 ms | 38 / 60 ms | 36 / 61 ms |
| Éléments dans la page | ~850 | ~875 | ~1 150 |

- La liste s’affiche 10 à 16 ms plus tard qu’en beta.10 (**+7 à +14 %**), sous le seuil de 20 % fixé à la
  référence. Une première mesure montrait un écart plus grand, dû à un formateur de date construit à chaque
  appel ; il est désormais partagé. Le reste vient surtout des points de coupure insérés dans les noms et de
  la nouvelle structure de ligne.
- PostgreSQL, un passage : 334 → 340, 344 → 355 et 348 → 405 ms (+16 % à 10 000 jobs).
- Requêtes de sondage identiques à la beta.10 à 100, 1 000 et 10 000 jobs : 12 par minute avec un job en
  cours, 2 au repos, 0 onglet masqué. Pagination serveur inchangée.

## Constats

F1, F6, F8 et F9 vérifiés ; F4, F14, F16, F19 et F23 en cours ([matrice](../MATRICE.md)).

## Limites

- **Non vérifié** : appareils réels, lecteur d’écran, zoom à 200 %. L’apparence n’a été relue que sous
  Chromium ; Firefox et WebKit n’ont que les contrôles automatiques.
- **Noms longs** : dans le tableau étroit (par exemple à 1024 px avec la colonne de détail), ils sont coupés
  après deux lignes ; le nom complet est au détail.
- **8 lignes à 390×844** : avec les données de démonstration ; 7 quand le nom d’environ 200 caractères est à
  l’écran. Ce nom a été déplacé plus bas dans la démonstration pour que la mesure porte sur des noms
  courants.
- **Navigateurs sans requêtes de conteneur** (Safari avant 16, Firefox avant 110) : la liste n’affiche que le
  nom et le statut.
- **Autres pages** : sur téléphone, l’espace sous le titre est réduit partout, pas seulement sur les Jobs.
- **Actions** : un job en cours de téléchargement vers sa destination peut proposer à la fois « Annuler » et
  « Arrêter le téléchargement ». Ce sont les mêmes règles qu’en beta.10, non modifiées.
- **Outils d’audit** : `overlap.mjs` ignore désormais la page masquée par une fenêtre et le texte replié, et
  compare les libellés dans une ligne de tableau ; aucun contrôle n’est retiré. `seed_demo.py` employait un
  type de source inexistant (`torrent` au lieu de `torrent_file`).

## Rejouer

```bash
(cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
scripts/quality/check_all.sh
scripts/tests/e2e/run.sh
scripts/tests/run_jobs_ui_test.sh sqlite      # puis postgres ; UI_STEPS="update polling" pour le reste
scripts/tests/run_docker_update_test.sh
# instance jetable, puis contrôles (CHROMIUM_PATH et AXE à renseigner)
docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n.env &
node docs/ux-audit/tools/jobs.mjs /tmp/l2n.env <dossier> chromium   # puis firefox, webkit
```
