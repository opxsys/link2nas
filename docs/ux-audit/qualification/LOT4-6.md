# Lot 4.6 : administration, notifications, annonces, état du système, connexion

Base : `3c46b6f` (4.5). Backend, contrats d’API, permissions, règles métier et dépendances inchangés.

## Ce qui change

**Administration**

- Vue d’ensemble, puis quatre familles : Personnes, Accès, Services, Instance (F12). Une adresse par
  rubrique ; même navigation que les Paramètres, liste ou sélecteur selon la place (F26).
- Comptes : « Modifier » et « Actions ». La fenêtre écrit chaque action et dit pourquoi les envois
  d’e-mail sont grisés (F13). La liste se replie en blocs sur téléphone (F20).
- Sécurité en deux vues, « Jetons et mots de passe » et « Limites de débit » ; les limites sont en liste.
- Annonces, fournisseurs SSO, événements système, modèles d’e-mail : actions écrites, mise en page repliable.

**Pages utilisateur**

- Notifications : une invitation tant qu’aucun canal n’existe ; règles en liste ; événements et codes
  traduits ; le refus d’un test est expliqué.
- Annonces : texte entier, mention « Non lue », type nommé.
- État du système : l’état de chaque service sous son nom (F27), jauge de l’accueil (F30), répertoires en
  liste.

**Connexion**

- Erreur sous le champ concerné, réglages d’affichage accessibles au clavier et au toucher, accroche
  livrée traduite (F24), langue du document tenue à jour.

**Messages et formats**

- Les refus du serveur connus sont traduits dans les deux langues. Un message inconnu est annoncé par une
  phrase traduite, le texte du serveur replié sous « Détail technique ».
- Tailles en « o, Ko, Mo, Go » en français, avec la virgule ; une seule fonction de format des dates (F23).

## Défauts de la beta.10 corrigés

1. **Lien d’invitation ou de réinitialisation perdu en HTTP simple.** Sans presse-papiers (adresse
   `http://` du réseau), « Copier le lien » affichait « Cannot read properties of undefined (reading
   'writeText') » et le lien n’apparaissait jamais. Constaté sur une instance jetable de la beta.10.
   Le lien est maintenant affiché, à copier à la main si besoin. **La production en beta.10 est concernée
   si elle est ouverte en HTTP.**
2. **Annonce illisible au-delà de deux lignes**, sur la page Annonces comme dans le bandeau.

## Différences avec la beta.10

- Actions d’un compte réunies dans une fenêtre au lieu de sept icônes.
- « Maintenance » de l’administration s’appelle « Diagnostic » ; « Notifications », « Envoi des
  notifications » : les anciens noms doublaient ceux du menu.
- Sans canal, la page Notifications n’affiche ni compteurs ni cadres vides.
- La page Sécurité ne montre plus les limites de débit sous le formulaire : elles ont leur vue.

## Contrôles

Sur un clone propre de la version commitée :

| Contrôle | Résultat |
|---|---|
| Types, tests frontend, build | OK, 289/289 (271 au 4.5) |
| Tests Python, recherche de secrets | 833/833, aucun secret |
| Scénarios navigateur (24, dont 9 ajoutés) | 24/24, 0 erreur JavaScript |
| Page Jobs sur SQLite et PostgreSQL | 40/40 et 22/22 sur chaque base |
| Mise à jour d’images Docker | 5/5 |

La page Jobs sur les deux bases et la mise à jour Docker ont été passées **avant** les deux dernières
corrections (retour du focus sur « Actions », message d’un test de connexion), qui ne les touchent pas.

Sur des instances jetables :

| Contrôle | Résultat |
|---|---|
| `tools/admin.mjs` : administration, notifications, annonces, état du système, connexion ; 11 tailles de 320×800 à 2560×1440 et 844×390 ; 5 thèmes ; Chromium, Firefox, WebKit | OK |
| `tools/admin-actions.mjs` : écritures de l’administration, des annonces et des règles, effet relu par l’API | OK sur les trois moteurs |
| `tools/single-user.mjs` : mode mono-utilisateur | OK sur les trois moteurs |
| `tools/settings.mjs` : Paramètres et Prowlarr | OK sur les trois moteurs |
| `tools/settings-actions.mjs` : écritures des Paramètres | 44/44 sur Chromium et Firefox, 43/43 sur WebKit |
| Page Jobs, accueil, premier démarrage, navigation | OK sur les trois moteurs |
| Fenêtres au clavier | 18/18 sur chacun des trois moteurs |
| axe, 385 écrans | 0 violation, aucun défilement horizontal, 0 erreur de script |
| Chevauchements ; thèmes du serveur ; une seule action principale par écran | 0 ; 5/5 ; OK |

Les scénarios ajoutés : création du premier administrateur, connexion par proxy d’identité (trois cas,
réponses simulées), invitation, réinitialisation, mot de passe oublié, vérification d’e-mail, compte sans
administration.

## Performance

| Poids | beta.10 | 4.5 | 4.6 | Plafond |
|---|---|---|---|---|
| Premier chargement | 136 Ko | 152 Ko | **155 Ko** | 165 Ko |
| Entrée JavaScript (gzip) | 93 646 o | 85 613 o | **89 752 o** | 103 010 o |

Le premier chargement compte 6 fichiers comme au 4.5, contre 4 en beta.10 (les deux graisses de Figtree).

Médianes, même machine, ordre des versions alterné :

| SQLite, huit passages | beta.10 | 4.6 |
|---|---|---|
| Liste prête, 100 / 1 000 / 10 000 jobs | 133 / 124 / 142 ms | 141 / 134 / 148 ms (+6, +8, +4 %) |
| Recherche, 10 000 jobs | 365 ms | 364 ms |
| Sélection / page suivante, 10 000 jobs | 38 / 62 ms | 35 / 59 ms |
| Accueil prêt, 100 / 1 000 / 10 000 jobs | 138 / 130 / 162 ms | 154 / 141 / 173 ms (+12, +8, +6 %) |

| PostgreSQL, cinq passages | beta.10 | 4.6 |
|---|---|---|
| Liste prête, 100 / 1 000 / 10 000 jobs | 348 / 355 / 363 ms | 382 / 360 / 368 ms (+10, +1, +1 %) |
| Recherche, 100 / 1 000 / 10 000 jobs | 382 / 382 / 399 ms | 381 / 381 / 399 ms |
| Accueil prêt, 100 / 1 000 / 10 000 jobs | 439 / 449 / 456 ms | 523 / 472 / 463 ms (+19, +5, +2 %) |

- **Accueil sur PostgreSQL à 100 jobs : +19 %**, sous le seuil de 20 % mais de peu. La cause n’est pas
  établie ; sur SQLite, les temps de l’accueil sont proches de ceux mesurés au 4.5.
- Un premier passage unique sur PostgreSQL donnait +21 % sur la liste ; les cinq passages ci-dessus
  l’ont remplacé.
- Requêtes de sondage identiques à la beta.10.
- LCP de la page Jobs à froid : 148 ms contre 92 en local, 740 contre 588 en liaison lente simulée, comme
  au 4.5 (l’élément mesuré est désormais un nom de job, qui arrive avec les données).

## Constats

F4, F12, F13, F14, F16, F19, F20, F23, F24, F26, F27 et F28 vérifiés. Les 31 constats sont au statut
« vérifié » ([matrice](../MATRICE.md)) ; aucun n’est encore « validé » par vous.

F14 : sur téléphone, la mesure automatique compte encore 94 éléments sous 44 px. Ce sont des cases à cocher
mesurées sans leur libellé, des liens dans une phrase et « Aller au contenu », invisible sans le focus.

## Limites

- **Règles de mot de passe** : l’audit demandait de les dire avant la saisie. Aucune route publique ne les
  donne : elles n’apparaissent qu’au refus ([backlog](../../BACKLOG.md)).
- **Anglais restant** : les textes d’exception joints aux événements, les messages non répertoriés (repliés),
  et ce que le serveur envoie par e-mail, Gotify ou webhook ([backlog](../../BACKLOG.md)).
- **Non rejoué** : envoi d’e-mails depuis l’administration (test SMTP, invitation et réinitialisation
  par e-mail), vrai fournisseur OIDC, vrai Cloudflare Access, canaux e-mail et webhook.
- **Non vérifié** : appareils réels, lecteur d’écran, zoom à 200 %.
- **Longueur** : `ProwlarrSettings.tsx` reste au-dessus des 250 lignes visées.
- **Parité** : la section « Jobs » de l’inventaire reste à cocher au 4.7.

## Rejouer

```bash
(cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
scripts/quality/check_all.sh
scripts/tests/e2e/run.sh
# instance jetable, puis contrôles (CHROMIUM_PATH et AXE à renseigner)
docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n.env &
node docs/ux-audit/tools/admin.mjs /tmp/l2n.env <dossier> chromium          # puis firefox, webkit
node docs/ux-audit/tools/admin-actions.mjs /tmp/l2n.env <dossier> chromium  # modifie l’instance
# mode mono-utilisateur
L2N_SINGLE_USER=1 docs/ux-audit/tools/instance.sh worktree frontend-next/dist /tmp/l2n-seul.env &
node docs/ux-audit/tools/single-user.mjs /tmp/l2n-seul.env <dossier>
```
