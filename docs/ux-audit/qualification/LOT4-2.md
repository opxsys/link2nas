# Lot 4.2 : navigation

Base : `463c59e` (4.1). Backend, appels d’API, permissions, règles métier et dépendances inchangés.

## Ce qui change

- **Menu latéral** : Accueil, Jobs, Paramètres, puis « Menu » (Prowlarr, Annonces, Mes notifications,
  Administration, État du système, selon le compte et les intégrations). Déplié à 208 px à partir de
  1280 px, replié à 84 px de 768 à 1279 px, choix manuel mémorisé par tranche de largeur. Le repli
  enregistré par la beta.10 est repris.
- **Téléphone** : nom de l’application et compte en haut, barre en bas.
- **Compte** : une fenêtre (Mon compte, thème, langue, déconnexion), en bas du menu ou en haut sur
  téléphone.
- **Titres** : un seul titre visible par page (`h1`), titres de cartes en `h2`, titre d’onglet conservé.
- **Bandeau d’annonce** : une ligne, texte complet à la demande.
- **Page introuvable** pour toute adresse inconnue.
- **Contenu** : centré, 1360 px au plus, marge de 16 px ; lien « Aller au contenu » au clavier.
- **« Tableau de bord » devient « Accueil »** dans le menu et les libellés qui le nomment.
- Téléphone tenu à l’horizontale (moins de 400 px de haut) : toute la page défile.

Différence de comportement : toucher son nom ouvre la fenêtre du compte, au lieu d’aller directement
aux paramètres.

## Contrôles

| Contrôle | Résultat |
|---|---|
| Types et build | OK |
| Tests frontend | 150/150 (17 fichiers), dont 21 nouveaux sur la navigation |
| Scénarios navigateur | 15/15, 0 erreur JavaScript |
| Page Jobs et Accueil | 40/40 sur SQLite et PostgreSQL (un scénario visait l’ancien menu : adapté puis rejoué avec son groupe) |
| Mise à jour d’images Docker (onglet ouvert) | 5/5 |
| `check_all.sh` (dont tests Python) | OK, 833/833 tests Python, aucune fuite de secret |
| axe, 378 écrans, 5 thèmes | 0 violation |
| Débordement horizontal, erreurs de script | aucun |
| Fenêtres au clavier (Chromium, Firefox, WebKit) | 17/17 sur chacun |
| Navigation de 320 à 2560 px (`navigation.mjs`, 3 moteurs) | OK |
| Lignes superposées, thèmes gardés par le serveur, un seul bouton mandarine | OK |
| Cibles trop petites sur téléphone, 38 écrans communs | 534 (4.1) → 501 (beta.10 : 783) |

Les scénarios navigateur visent les nouveaux boutons ; aucune vérification n’a été retirée.

### Défauts trouvés et corrigés pendant la qualification

- La page entière défilait sous le contenu : des textes réservés aux lecteurs d’écran sortaient de la
  zone qui défile.
- « Paramètres » était tronqué dans le menu replié.
- Les titres de cartes sautaient un niveau après le passage du titre de page en `h1` (210 écrans).
- Le jeu de démonstration envoyait `show_banner` au lieu de `show_as_banner` : **le bandeau d’annonce
  n’apparaissait sur aucune capture, y compris celles du 4.1.** Il est maintenant exigé par le contrôle.

## Performance

beta.10 puis 4.2, à la suite, sur la VM à 24 Gio.

| Mesure | beta.10 | 4.1 | 4.2 | Plafond |
|---|---|---|---|---|
| Entrée JavaScript (gzip) | 93 646 o | 94 065 o | **77 731 o** | 103 010 o |
| Premier chargement | 136 Kio | 159 Kio | **145 Kio** | 165 Kio |
| Requêtes au premier chargement | 4 | 6 | 6 | |
| Feuille de style (gzip) | | 7 071 o | 7 246 o | |

La marge sous 165 Kio passe de 6 à **20 Kio**. L’entrée a maigri parce que l’info-bulle (et son
calcul de position) ne se charge plus qu’avec la page des utilisateurs : l’ancien menu l’embarquait
partout. La police n’a pas été touchée.

- **Sondage :** requêtes par minute identiques (Jobs 12 / 2 / 0, Accueil 36 / 6 / 0 : un job en cours,
  au repos, onglet masqué).
- **Chargement** (local et réseau simulé) : pas d’écart de temps au-delà de 20 %.
- **Listes de 100 à 10 000 jobs :** pas d’écart au-delà de 20 %, sauf une mesure de l’Accueil sur
  SQLite (118 → 158 ms). Rejouée trois fois en alternance, elle donne des médianes équivalentes :
  154 / 153 ms (100 jobs), 138 / 141 (1 000), 162 / 173 (10 000).

## Non vérifié

- Appareils réels, lecteur d’écran, zoom du navigateur.
- Rendu visuel relu sous Chromium seulement ; Firefox et WebKit sont contrôlés par mesures.
- Tests de démarrage Docker : reportés au 4.7, comme convenu.

## Captures (hors Git)

`docs/ux-audit/captures/lot4-2/` : écrans, navigation aux douze largeurs, et deux planches avant (4.1) /
après dans `comparaisons/`.

## Constats

F11, F15, F21 et F25 vérifiés ; F14 en cours ([matrice](../MATRICE.md)).

## Rejouer

```bash
(cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
scripts/tests/e2e/run.sh
# instance jetable, puis contrôles (CHROMIUM_PATH et AXE à renseigner)
docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n.env &
node docs/ux-audit/tools/capture.mjs /tmp/l2n.env <dossier>
node docs/ux-audit/tools/navigation.mjs /tmp/l2n.env <dossier> chromium
node docs/ux-audit/tools/keyboard.mjs /tmp/l2n.env chromium
```
