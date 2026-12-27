# Lot 4.1 — Fondations : bilan de qualification

Base : `6851184`. Mesuré le 2026-12-24 sur la VM à 24 Gio, sur des instances jetables aux données fictives.

## Ce qui change

- Couleurs « Encre et Mandarine » pour les cinq réglages de thème (`frontend-next/src/styles/tokens.css`).
- Figtree hébergée par l'application, graisses 400 et 600, licence OFL jointe. La graisse 500 utilise le fichier 600.
- Boutons, champs et badges de statut communs. Mandarine réservée à l'action principale ; sélections en bleu.
- Les 13 fenêtres et le menu mobile sont des fenêtres natives (`<dialog>`) : clavier géré (F5).
- Menu latéral et menu mobile en bleu nuit, structure inchangée.
- Menu latéral replié : défaut de la beta.10 corrigé (hors des 31 constats). Les liens perdaient leurs classes et mesuraient 43 × 18 px ; ils font 36 × 36 px (44 au tactile).
- « Mon compte » : l'enregistrement de la page d'accueil et le changement de mot de passe deviennent des boutons secondaires.
- Sur les lignes de fournisseurs, destinations, canaux et règles, les actions passent à la ligne quand la place manque.

**Inchangés :** mise en page, backend, appels d'API, permissions, dépendances.

## Tests

| Contrôle | Résultat |
|---|---|
| Types, build | OK |
| Tests unitaires frontend | 131/131 (17 fichiers ; 121 en beta.10) |
| Tests unitaires Python | 833/833 |
| Secrets (gitleaks) | aucune fuite |
| `npm audit`, niveau « high » et au-dessus | 0 vulnérabilité |
| Scénarios navigateur (image Docker, SQLite) | 15/15, 0 erreur JavaScript |
| Page Jobs et Tableau de bord, SQLite puis PostgreSQL | 40/40 sur chaque base |
| Mise à jour d'images sous un onglet ouvert | OK |
| Fenêtres au clavier (13 + menu mobile) | 14/14 sur Chromium, Firefox et WebKit (beta.10 : 0/14) |
| Thème choisi puis relu depuis le serveur | 5/5 |
| Chevauchements texte/commandes à 360, 390 et 820 px | 0 (beta.10 : 2) |
| Un seul élément mandarine par écran ou fenêtre | OK |

## Accessibilité

Cinq réglages de thème, ordinateur et téléphone : les mêmes 331 écrans des deux côtés, plus les 26 fenêtres ouvertes sur téléphone en 4.1.

| axe-core 4.14 | beta.10 | 4.1 |
|---|---|---|
| Écrans avec violation | 303 | **0** |
| Éléments en violation | 1 895 | **0** |
| Règles enfreintes | 12 | 0 |
| Cibles sous 44 px sur téléphone (thème clair, 38 écrans communs) | 783 | 534 |
| Débordement horizontal, erreurs de script | 0 | 0 |

Sur téléphone, les 13 fenêtres tiennent dans l’écran et les longues défilent.

Le menu replié est contrôlé à part : une remarque « region » d’axe subsiste quand son info-bulle est ouverte, comme en beta.10.

## Performance

beta.10 et 4.1 mesurées à la suite, mêmes scripts, même backend. Les poids beta.10 sont identiques à ceux du 4.0.

| Poids | beta.10 | 4.1 | Plafond |
|---|---|---|---|
| Entrée JavaScript, gzip | 93 646 o | 94 065 o (+0,4 %) | 103 010 o |
| CSS, gzip | 7 637 o | 7 071 o | — |
| Premier chargement (Brotli) | 136 Kio, 4 requêtes | **159 Kio**, 6 requêtes | 165 Kio |
| Rechargement, en cache | 0 Kio | 0 Kio | — |

Les deux requêtes et les 23 Kio en plus sont les deux fichiers Figtree. Il reste **6 Kio** pour les sous-lots 4.2 à 4.6. En HTTP simple (gzip, sans Brotli), le premier chargement passe d'environ 158 à 181 Kio.

| Temps (ms, beta.10 → 4.1) | SQLite | PostgreSQL |
|---|---|---|
| Liste des jobs prête, 100 | 137 → 139 | 345 → 361 |
| Liste des jobs prête, 1 000 | 128 → 113 | 351 → 353 |
| Liste des jobs prête, 10 000 | 145 → 167 (+15 %) | 349 → 359 |
| Recherche, 100 à 10 000 | 332–366 → 331–364 | 381–398 → 380–413 |
| Tableau de bord prêt | 123–157 → 108–160 | 428–445 → 420–429 |

| Premier chargement (ms) | Local, cache vide | Local, en cache | 100 ms de latence, cache vide |
|---|---|---|---|
| Tableau de bord | 123 → 141 (+15 %) | 84 → 98 (+17 %) | 803 → 817 |
| Jobs | 136 → 120 | 92 → 86 | 726 → 822 (+13 %) |
| Connexion | 63 → 64 | 35 → 34 | 466 → 471 |

Une seule passe : les temps sont indicatifs, la machine héberge aussi la production. Aucun écart ne dépasse le seuil de 20 %.

Requêtes par minute à 100, 1 000 et 10 000 jobs : **inchangées** (Jobs 12 / 2 / 0, Tableau de bord 36 / 6 / 0 : un job avance / au repos / onglet masqué). Octets par sondage et compteurs du tableau de bord identiques. La page Jobs a environ 50 éléments DOM de plus (un libellé « Statut » par ligne pour les lecteurs d'écran).

## Captures

Hors Git, dans `docs/ux-audit/captures/lot4-1/` : `avant/` (beta.10), `apres/` (4.1) et `comparaisons/`.

Le badge « Sending » (et « pending ») visible sur quelques jobs vient de statuts inventés par mes données de démonstration, identiques des deux côtés ; l’application ne les produit pas. Les données sont corrigées pour les prochains lots.

## Limites

- Les cibles tactiles restantes et la densité sur téléphone relèvent des sous-lots 4.2 à 4.6. La barre de filtres des Jobs est même un peu plus haute qu'en beta.10, à cause des champs à 44 px (F6, lot 4.3).
- Les fenêtres natives demandent Safari 15.4, Firefox 98 ou Chrome 37 au minimum.
- La jauge de stockage prend la couleur d’alerte foncée et paraît brune ; elle sera refaite avec F30 (lot 4.4).
- Non vérifié : appareils réels, lecteur d'écran, rendu visuel sous Firefox et WebKit (seul le clavier y est testé).
- Non rejoués, le backend étant inchangé : suites isolées et mises à niveau. Démarrage Docker reporté au 4.7.

## Reproduire

    (cd frontend-next && npm ci && npm test && npm run build)
    docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/demo.env   # reste au premier plan
    AXE=<chemin vers axe.min.js> node docs/ux-audit/tools/capture.mjs /tmp/demo.env /tmp/captures
    # Les captures et mesures ci-dessus ont été faites avant la correction du menu replié, absent de ces écrans.
    node docs/ux-audit/tools/keyboard.mjs /tmp/demo.env [chromium|firefox|webkit]
    node docs/ux-audit/tools/{overlap,theme-sync,mandarine}.mjs /tmp/demo.env
    scripts/tests/e2e/run.sh
    scripts/tests/run_jobs_ui_test.sh sqlite      # puis postgres
