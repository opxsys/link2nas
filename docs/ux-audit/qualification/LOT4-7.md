# Lot 4.7 : qualification globale de la beta.11

Branche `feat/ui-redesign`, commit de code `d3d66ba` (les suivants ne touchent que tests, outils et documents). Aucune fusion, aucun tag, aucune release, aucune
image publiée. Backend, contrats d’API, permissions, règles métier, migrations, Dockerfile et dépendances
Python sont identiques à la beta.10 (`git diff 3669f8b -- backend requirements.txt Dockerfile` est vide).

## Corrigé pendant la qualification

| Défaut | Présent en beta.10 | Correction |
|---|---|---|
| En `http://`, « Copier le lien » et « Copier tous les liens » d’un job ne faisaient rien | Oui (d’après le code) | Tous les boutons de copie passent par `lib/copyText.ts`, qui copie une sélection quand il n’y a pas de presse-papiers |
| Un refus d’action sur un job, ou d’un chargement de la liste, s’affichait seul en anglais | Oui | Une phrase dans la langue de l’utilisateur, puis le texte du serveur |
| États d’envoi vers une destination, diagnostic et disque en anglais ; quelques refus non traduits | Oui | `lib/serverMessages/states.ts` et règles ajoutées |
| L’image Docker embarquait les maquettes de `docs/ui-next/` (4,7 Mo sur 13) | Oui | Exclues, avec `DESIGN.md` ; `/app` passe de 13 à 7,7 Mo |

Le rapport 4.6 annonçait qu’un message inconnu était toujours précédé d’une phrase traduite : c’était faux
pour les actions sur les jobs jusqu’à cette correction.

La CI ne réagissant pas aux branches de fonctionnalité, `feat/ui-redesign` a été ajoutée aux déclencheurs
de `tests.yml`, qui ne publie rien. **À retirer avant la fusion.**

## CI GitHub

[Exécution sur `f29c9e0`](https://github.com/opxsys/link2nas/actions/runs/52146628206), dernier commit de
code et de tests : **les 7 tâches passent**.

- Contrôles de qualité ; frontend (types, tests, audit, build).
- Scénarios navigateur sur l’image Docker ; page Jobs et Accueil sur SQLite et PostgreSQL.
- Démarrage Docker sur SQLite et sur **PostgreSQL**. Ces deux tâches refusent ce poste, qui héberge la
  production : c’est la première fois qu’elles sont vues passer pour la beta.11.

`docker.yml`, qui publie les images, n’a pas été lancé : il pousse une image même déclenché à la main
depuis une branche.

## Rejeu complet en local

Sur un clone propre de `b1c747a`. Seuls des tests ont changé ensuite (mise à niveau, cinq onglets) : la mise à
niveau et les tests du frontend ont été rejoués, et la CI ci-dessus porte sur le dernier état.

| Suite | Résultat |
|---|---|
| Types, tests, build du frontend ; `npm audit` | OK, 296 tests, 0 vulnérabilité |
| Contrôles du projet (`check_all.sh`), dont tests Python et recherche de secrets | OK, 833 tests |
| Suites isolées SQLite et PostgreSQL | OK, 39 scripts chacune |
| Scénarios navigateur | 24/24 |
| Page Jobs et Accueil, SQLite puis PostgreSQL | 40/40 et 22/22 sur chaque base |
| Mise à niveau depuis la beta.10, puis retour et nouvelle montée | OK sur les deux bases : 11 100 jobs, réponses et tables identiques |
| Mise à niveau interrompue depuis la beta.9 | OK sur les deux bases |
| Mise à jour d’images Docker | 5/5 |
| Répétition de publication (registre local jetable) | OK, rien n’est publié à l’extérieur |
| Démarrage de l’image avec PostgreSQL | OK |
| `actionlint`, `docker compose config` | OK |

La mise à niveau depuis la beta.10 a d’abord échoué : le test voulait interrompre un remplissage de
colonnes que la beta.10 a déjà fait. Il reconnaît maintenant ce cas ; aucune donnée n’était en cause.

## Parité avec la beta.10

- **Actions sur les jobs** (`tools/parity-jobs.mjs`) : les mêmes 21 jobs fabriqués, dans des états variés,
  servis aux deux versions ; chaque bouton du détail et des onglets est cliqué. 21 sur 21 proposent les
  mêmes actions, et les 83 effets (requêtes, copies, liens) sont identiques.
- Recherche, filtres, tri, pagination, adresse, sélection, clavier et sondage : tests unitaires
  (`jobsPage.test.tsx`) et scénarios de la page Jobs.
- L’[inventaire de parité](../PARITE.md) est entièrement coché. Les réserves sont notées sur chaque ligne.

## Erreurs FR/EN, thèmes, connexion

Outils de `docs/ux-audit/tools/` sur la version finale, avec Chromium, Firefox et WebKit.

**Affichage et thèmes**
- axe : 0 violation sur 385 écrans, dans les 5 réglages de thème ; aucun défilement horizontal ; aucune
  erreur de script ; aucun chevauchement ; une seule action mandarine par écran au plus.
- Le thème choisi est conservé par le serveur : 5/5.
- Fenêtres au clavier : 18/18 sur les trois moteurs. Navigation, Accueil, Jobs, Paramètres, Prowlarr,
  Administration et premier démarrage : OK sur les trois.
- Cibles tactiles : 94 éléments sous 44 px sur téléphone, comme au 4.6 (voir sa note sur F14).

**Connexion**
- 24/24 scénarios : premier administrateur, connexion locale, lien magique à usage unique, retour OIDC et
  proxy d’identité (réponses du fournisseur et du proxy **simulées**), invitation, mot de passe oublié et
  réinitialisation, vérification d’e-mail, compte sans droit d’administration.
- Mode mono-utilisateur : OK sur les trois moteurs.
- Actions des Paramètres et de l’Administration rejouées dans le navigateur : toutes passent.

**Erreurs FR/EN**
- Un refus est annoncé par une phrase dans la langue de l’utilisateur ; s’il n’est pas reconnu, le texte
  du serveur suit ou reste replié.
- Restent tels que le serveur les écrit : un court état inconnu (destination, disque, diagnostic), les
  textes d’exception des événements, et ce qui part par e-mail, Gotify ou webhook.

## Contenu du dépôt et de l’image

- Dépôt : aucun prototype, capture, archive, base ni fichier `.env` suivi (seuls les modèles `.sample`) ;
  gitleaks sur les commits poussés : aucune fuite. Le dépôt est public : les commits ont été relus avant
  le premier push : leur contenu ne porte ni adresse e-mail, ni chemin personnel, ni mot de passe.
- Image construite depuis un clone propre : aucun prototype, capture, maquette, `.env`, `.git` ni archive.
  gitleaks y signale deux faux positifs antérieurs à la beta.11 (une référence à une variable dans
  `config.py`, un exemple factice dans `docs/API.md`).
- Une construction faite depuis un dossier de travail embarquerait ses fichiers non suivis non exclus.

## Performance

beta.10 et beta.11 mesurées en alternance sur la même machine, mêmes scripts et même backend.

| Budget | beta.10 | beta.11 | Plafond |
|---|---|---|---|
| Premier chargement (Brotli, Figtree comprise) | 136 Ko | **156 Ko** | 165 Ko |
| Entrée JavaScript (gzip) | 93 646 o | **90 788 o** | 103 010 o |

**PostgreSQL**, médiane de 9 passages par version (entre crochets, les extrêmes de la beta.11) :

| Temps jusqu’à l’affichage | beta.10 | beta.11 | Écart |
|---|---|---|---|
| Accueil, 100 jobs | 444 ms | 451 ms [441–524] | +2 % |
| Accueil, 1 000 jobs | 435 ms | 452 ms [431–545] | +4 % |
| Accueil, 10 000 jobs | 452 ms | 459 ms [448–510] | +2 % |
| Liste, 100 / 1 000 / 10 000 jobs | 339 / 339 / 353 ms | 358 / 355 / 363 ms | +3 à +6 % |

L’écart de +19 % relevé au 4.6 sur l’accueil ne se reproduit pas. Il portait sur 5 passages, pour une mesure
qui s’étale sur une centaine de millisecondes : je l’attribue à cette dispersion.

**SQLite**, médiane de 8 passages :

| Temps jusqu’à l’affichage | beta.10 | beta.11 | Écart |
|---|---|---|---|
| Accueil, 100 / 1 000 / 10 000 jobs | 150 / 146 / 167 ms | 169 / 151 / 195 ms | +12 / +4 / +17 % |
| Liste, 100 / 1 000 / 10 000 jobs | 133 / 124 / 142 ms | 138 / 134 / 147 ms | +3 / +8 / +4 % |

L’accueil avec 10 000 jobs est le plus proche du seuil de 20 % (environ 30 ms de plus), et les passages des
deux versions se recouvrent. Recherche, sélection et changement de page : au plus +2 %.

**Sondage** : mêmes nombres de requêtes sur les 18 mesures.

**Ce qui est moins bon qu’en beta.10**
- Plus grand élément affiché (LCP) de la page Jobs : 144 ms contre 92 à froid en local, 744 contre 588 sur
  réseau lent. La page est prête aussi vite (124 ms contre 130). Connu depuis le 4.3 ; observé au 4.5, cet
  élément est un nom de job long, qui arrive avec les données, au lieu d’une phrase fixe. À l’inverse,
  l’Accueil passe de 152 à 100 ms.
- 6 fichiers statiques au lieu de 4 (les deux graisses de Figtree).
- La liste contient environ 35 % d’éléments de page en plus (1 150 contre 850).
- En HTTP simple, les navigateurs ne demandent que gzip : le premier chargement fait alors environ 178 Ko
  (environ 160 en beta.10), au-dessus de 165, comme annoncé à la référence : le plafond se mesure en Brotli.

## Constats

Les 31 constats sont au statut « vérifié » ([matrice](../MATRICE.md)). Aucun n’est « validé » : c’est
l’objet de votre validation manuelle.

## Ce qui reste avant la publication

1. Votre validation manuelle.
2. Retirer le déclencheur `feat/ui-redesign` de `tests.yml`.
3. Rédiger les notes de version `v3.7.0-beta.11` dans `docs/RELEASE_NOTES.md` (la publication les exige).
4. Fusion, tag et publication, sur votre décision.

Non vérifié : appareils réels, lecteur d’écran, vrais fournisseurs, destinations, OIDC et Cloudflare
Access, envoi d’e-mails depuis l’administration, canaux e-mail et webhook.

## Rejouer

```bash
(cd frontend-next && npm ci && npx tsc --noEmit && npm test && npm run build)
scripts/quality/check_all.sh
scripts/tests/run_isolated_suite.sh sqlite            # puis postgres
scripts/tests/run_upgrade_test.sh sqlite v3.7.0-beta.10   # puis postgres
scripts/tests/e2e/run.sh
scripts/tests/run_jobs_ui_test.sh sqlite              # puis postgres ; UI_STEPS=scenarios|update polling
scripts/tests/run_docker_update_test.sh
scripts/tests/run_publish_test.sh v3.7.0-beta.11      # registre local, rien n'est publié
node docs/ux-audit/tools/parity-jobs.mjs <env 4.7> <env beta.10>
node docs/ux-audit/tools/clipboard.mjs <env> http://<adresse réseau>:<port>
```
