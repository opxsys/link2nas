# Lot 4.5 : Paramètres et Prowlarr

Base : `fd15005` (4.4). Backend, contrats d’API, permissions, règles métier et dépendances inchangés.

## Ce qui change

- **Rubriques des Paramètres** (F10, F26) : une adresse par rubrique, conservée au rechargement et au
  retour. Liste à côté quand la place le permet (768 px et plus), sinon un sélecteur « Rubrique ».
  « Mon espace » ne s’affiche qu’avec la permission correspondante.
- **Actions des listes** : icône et mot (« Modifier », « Tester », « Supprimer »…). Les clés API passent
  d’un tableau à une liste lisible sur téléphone.
- **Tests de connexion** : la cause connue est traduite, le message du serveur est replié.
- **Aides ajoutées** : absence de fournisseur ou de destination par défaut, espace local non accordé.
- **Résultats Prowlarr** (F29) : un bloc par résultat quand la place manque, avec toutes les informations
  et le bouton d’ajout ; un tableau au-delà. Tri au clavier ou par sélecteur, filtres fermés par Échap,
  suppression d’une recherche enregistrée au toucher.
- **Ajout depuis Prowlarr** (F31) : créé, créé mais non démarré, refusé (nouvel essai possible), réponse
  inconnue (pas de second envoi), avec le lien vers le job.
- **Erreurs de recherche** : traduites, message du serveur replié ; ancienneté des résultats traduite.
- **En-têtes de cartes** (F28) : le bouton passe sous la description quand la place manque.

Demandes faites à la validation du 4.4 :

- **Options avancées** (priorité, dossier) : retirées, elles n’avaient aucun effet.
- **Compteurs de l’accueil** : chaque tuile dit quelle liste elle ouvre (« Liste : toutes dates »,
  « Liste : tous les jobs » ou le statut filtré).
- **Backlog** : noms illisibles des `.torrent` non démarrés, erreurs de destination attribuées au
  fournisseur.
- **Firefox** : exemption levée, voir plus bas.

## Défauts de la beta.10 corrigés

1. **Un fournisseur perdait son nom et sa date d’expiration.** « Activer », « Désactiver » et « Définir
   par défaut » n’envoyaient pas le nom : le profil prenait le libellé de son type (« Real-Debrid ») et la
   date d’expiration connue était effacée. Si un autre profil portait déjà ce libellé, l’action
   échouait. « Modifier » effaçait aussi la date. L’interface envoie désormais les deux ; la date n’est
   abandonnée que lorsqu’une nouvelle clé est saisie. Le serveur se comporte toujours ainsi pour les
   clients de l’API ([backlog](../../BACKLOG.md)). **La production en beta.10 est concernée.**
2. **Prowlarr configuré mais injoignable** s’affichait « non configuré ».

Ces deux défauts ne sont pas des constats de l’audit. Le premier a été trouvé en rejouant les actions
d’écriture (`tools/settings-actions.mjs`).

## Cibles tactiles sous Firefox

`navigation.mjs`, `jobs.mjs` et `home.mjs` sautaient le contrôle des 44 px sous Firefox. Cette exemption
**n’était pas justifiée** : c’était un défaut de l’outil. Firefox n’accepte pas l’option `isMobile`, et
`session.mjs` retirait avec elle `hasTouch` ; Firefox était donc mesuré avec une souris, sans que les
règles tactiles s’appliquent. `hasTouch` est maintenant donné aux trois moteurs, l’exemption est retirée
et les contrôles passent. Les bilans du 4.2 au 4.4 ne valaient, pour les 44 px, que sur Chromium et
WebKit.

## Différences avec la beta.10

- Priorité et dossier ne sont plus proposés à la création d’un job.
- Rubriques dans l’ordre du prototype D : « Fournisseurs » et « Destinations » d’abord. L’adresse sans
  rubrique ouvre toujours « Compte ».
- Clés API en liste au lieu d’un tableau.
- Prowlarr : la recherche n’est plus dans une carte intitulée, les résultats prennent toute la largeur.

## Contrôles

Sur un clone propre de la version commitée :

| Contrôle | Résultat |
|---|---|
| Types, tests frontend, build | OK, 271/271 (256 au 4.4) |
| Tests Python, recherche de secrets | 833/833, aucun secret |
| Scénarios navigateur | 15/15, 0 erreur JavaScript |
| Mise à jour d’images Docker | 5/5 |

La page Jobs sur SQLite et PostgreSQL (40/40 et 22/22 sur chaque base) et `tools/jobs.mjs` sur les trois
moteurs ont été passés sur le 4.5 **avant** les deux dernières corrections (nom du fournisseur, message
du test Prowlarr), qui ne touchent pas le code de cette page.

Sur des instances jetables, après ces corrections :

| Contrôle | Résultat |
|---|---|
| `tools/settings.mjs` : 9 rubriques et résultats Prowlarr, 11 tailles de 320×800 à 2560×1440 et 844×390, Chromium, Firefox, WebKit | OK |
| `tools/settings-actions.mjs` : chaque action d’écriture des Paramètres, effet relu par l’API | 44/44 sur Chromium et Firefox, 43/43 sur WebKit (pas de liens magnet) |
| Accueil et premier démarrage, 3 moteurs | OK |
| axe, 378 écrans | 0 violation, aucun défilement horizontal, 0 erreur de script |
| Fenêtres au clavier | 17/17 sur chacun des trois moteurs |
| Navigation, 3 moteurs ; chevauchements ; thèmes du serveur | OK ; 0 ; 5/5 |

## Performance

| Poids | beta.10 | 4.4 | 4.5 | Plafond |
|---|---|---|---|---|
| Premier chargement | 136 Ko | 151 Ko | **152 Ko** | 165 Ko |
| Entrée JavaScript (gzip) | 93 646 o | 84 606 o | **85 613 o** | 103 010 o |

Médianes de huit passages par version (SQLite, même machine, ordre des versions alterné) :

| | beta.10 | 4.5 |
|---|---|---|
| Liste prête, 100 / 1 000 / 10 000 jobs | 131 / 123 / 136 ms | 130 / 127 / 148 ms (-1, +3, +8 %) |
| Recherche, 10 000 jobs | 365 ms | 364 ms |
| Sélection / page suivante, 10 000 jobs | 38 / 62 ms | 37 / 60 ms |
| Accueil prêt, 100 / 1 000 / 10 000 jobs | 146 / 129 / 160 ms | 154 / 138 / 166 ms (+5, +7, +4 %) |

- PostgreSQL, un passage : liste à 361, 364 et 359 ms (+1 à +5 %), accueil à 457, 437 et 485 ms
  (-9 à +1 %).
- Requêtes de sondage identiques à la beta.10.
- Ces temps ont été mesurés avant les deux dernières corrections, qui ne touchent que les Paramètres ; les
  poids sont ceux de la version commitée.
- **LCP de la page Jobs, à froid** : plus tardif qu’en beta.10, et ce **depuis le 4.3**, ce que les bilans
  précédents ne signalaient pas (148 ms contre 92 en local, 740 contre 584 en liaison lente simulée ;
  identique au 4.4). L’élément mesuré a changé : une phrase fixe en beta.10, affichée avant les données ;
  désormais un nom de job long, écrit en entier, qui arrive avec elles (constaté sur les données de
  démonstration). La liste est prête à +10 % sur la même mesure. L’accueil a un LCP plus précoce.

## Constats

F10 et F29 vérifiés ; F4, F14, F16, F19, F23, F26 et F28 en cours ([matrice](../MATRICE.md)).

## Limites

- **Non vérifié** : appareils réels, lecteur d’écran, zoom à 200 %, vrai fournisseur, vraie destination,
  vrai Prowlarr (un faux indexeur est utilisé), envoi d’e-mails, canaux e-mail et webhook.
- **Messages en anglais** : les erreurs d’enregistrement et de chargement des Paramètres affichent encore
  le message du serveur (F4, 4.6) ; les codes d’événement des règles de notification ne sont pas traduits ;
  les tailles restent écrites en « GB ».
- **Résultats Prowlarr avec plusieurs processus web** : un ajout peut être refusé comme expiré. Sans effet
  avec la configuration par défaut (un processus), présent en beta.10 ([backlog](../../BACKLOG.md)).
- **Longueur** : `ProwlarrSettings.tsx` fait 282 lignes (310 auparavant), au-dessus des 250 visées.
- **Parité** : la section « Jobs » de l’inventaire n’a pas été cochée au 4.3 ; à faire avant le 4.7.

## Rejouer

```bash
(cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
scripts/quality/check_all.sh
scripts/tests/e2e/run.sh
scripts/tests/run_jobs_ui_test.sh sqlite      # puis postgres ; UI_STEPS="update polling" pour le reste
scripts/tests/run_docker_update_test.sh
# instance jetable, puis contrôles (CHROMIUM_PATH et AXE à renseigner)
docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n.env &
node docs/ux-audit/tools/settings.mjs /tmp/l2n.env <dossier> chromium          # puis firefox, webkit
node docs/ux-audit/tools/settings-actions.mjs /tmp/l2n.env <dossier> chromium  # modifie l’instance
```
