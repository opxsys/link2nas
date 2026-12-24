# Link2NAS v3.7.0-beta.11 — Lot 1 : audit UX et graphique

⚠️ Critique Impeccable en mode dégradé : contexte unique (pas de sous-agents), donc revue de design et mesures automatiques ne sont pas indépendantes.

Documents liés : [Problèmes et recommandations par page](PAGES.md) · [Parcours utilisateurs](PARCOURS.md) · [Directions artistiques et plan de prototypes](DIRECTIONS.md)

## Méthode

- Instance jetable (copie de l'arbre de travail sans `.env`, SQLite, ports aléatoires, trafic HTTP sortant bloqué), arrêtée et supprimée après l'audit.
- Données fictives : 65 jobs, 4 comptes, 2 fournisseurs, 2 destinations, 2 annonces, faux Prowlarr local.
- 215 captures : clair et sombre, 1440×900, 820×1180, 390×844 ; contraste élevé et daltonien sur la page Jobs. Fichiers `captures/<page>--<écran>-<thème>.jpg`, parcours en `captures/flow-*.png`.
- axe-core 4 (ordinateur clair et sombre, mobile clair), mesures de cibles et de débordements, détecteur Impeccable (0 signalement sur `frontend-next/src` ; il ne juge pas la mise en page), recommandations UI/UX Pro Max.

## Verdict

L'interface est propre, régulière et lisible, mais elle pourrait habiller n'importe quel back-office : cartes blanches, bleu par défaut, barre latérale, quatre compteurs. Rien ne montre le trajet qui fait le produit (lien → débrideur → NAS). Les vrais défauts sont ergonomiques : le détail d'un job s'ouvre hors écran, le premier démarrage n'est pas guidé et les échecs sont mal expliqués.

| # | Heuristique de Nielsen | Note /4 | Principal manque |
|---|---|---|---|
| 1 | Visibilité de l'état | 2 | Détail hors écran ; progression absente de la liste |
| 2 | Langage de l'utilisateur | 2 | Français et anglais mêlés, erreurs techniques |
| 3 | Contrôle et liberté | 3 | Annulation et confirmation présentes |
| 4 | Cohérence | 2 | Noms de fournisseurs, dates, modales |
| 5 | Prévention des erreurs | 2 | Fournisseur non « par défaut » par défaut |
| 6 | Reconnaître plutôt que se souvenir | 2 | 15 rubriques d'administration à plat, icônes seules |
| 7 | Efficacité | 2 | Ajout d'un lien à deux clics du tableau de bord au mieux |
| 8 | Sobriété | 3 | Titres répétés, bandeau envahissant |
| 9 | Récupération d'erreur | 1 | Cause absente au moment de l'échec |
| 10 | Aide | 1 | Aucune prise en main |
| | **Total** | **20/40** | « Acceptable » : améliorations importantes nécessaires |

Charge cognitive : 3 critères sur 8 en échec (choix limités, hiérarchie, divulgation progressive), soit modérée.

## Problèmes par sévérité

P0 bloquant en pratique · P1 majeur · P2 gênant avec contournement · P3 finition.

### P0

**F1 — Le détail d'un job s'ouvre hors de l'écran.** Sur mobile (390 px), toucher un job place le panneau à 3 161 px du haut, pour un écran de 844 px, sans défilement : rien ne semble se passer. Sur ordinateur, choisir la 36ᵉ ligne laisse le panneau environ 2 000 px au-dessus. Sous 1024 px il est empilé sous la liste ; au-dessus, il n'est pas collant. Contournement : défiler à l'aveugle.
Correction : panneau collant avec son propre défilement sur grand écran ; feuille ou vue plein écran avec retour sur petit écran.

| Mobile, après avoir touché un job | Ordinateur, après avoir choisi la ligne 36 |
|---|---|
| ![](captures/flow-19-mobile-after-tap.png) | ![](captures/flow-20-desktop-select-row36.png) |

### P1

**F2 — Premier démarrage sans guide.** Après la création du compte, le tableau de bord affiche quatre zéros et « Fournisseur : Non configuré » sans lien, et aucun bouton de création de job. Le lien utile n'apparaît que sur la page Jobs.
Correction : état de départ qui montre les étapes réellement manquantes, chacune cliquable.
![](captures/flow-03-first-landing.png)

**F3 — Un échec de soumission n'en donne pas la cause.** Le résultat affiche « Échoué » ; la colonne « Détails » montre un identifiant interne, coupé par le bord du panneau.
Correction : cause en clair, action (vérifier le fournisseur) et lien vers le job.
![](captures/flow-15-newjob-result.png)

**F4 — Messages d'erreur inexploitables.** La fiche du job dit en anglais « Provider error. Please retry… » ; les notifications affichent l'exception brute (`HTTPSConnectionPool(host='api.real-debrid.com'…`).
Correction : traduire côté interface à partir de ce que l'API renvoie déjà, détail technique replié. Distinguer davantage de causes demanderait un changement du backend, hors de ce lot.
![](captures/flow-17-job-details-failed.png)

**F5 — La fenêtre « Ajouter un fournisseur » ne gère pas le clavier.** Le focus reste derrière, Tab sort de la fenêtre, Échap ne la ferme pas. La confirmation de suppression ferme avec Échap mais ne prend pas le focus. Les autres fenêtres n'ont pas été testées.
Correction : un seul composant de dialogue (focus entrant, piégé, rendu ; Échap).

**F6 — Liste des jobs inutilisable d'un coup d'œil sur mobile.** Seuls le nom et un statut coupé sont visibles ; filtres empilés et bandeau repoussent la première ligne vers 540 px.
Correction : une ligne à deux étages (nom ; statut, progression, destination), filtres regroupés.
![](captures/flow-18-mobile-before-tap.png)

**F7 — Contraste insuffisant en thème clair.** axe signale du texte sous 4,5:1 sur 37 vues : entrée de navigation active (4,11:1), texte secondaire sur fond gris (4,38:1). En sombre, le bouton « Supprimer » est à 3,88:1.
Correction : ajuster les jetons `--primary` et `--muted-foreground`, vérifier chaque thème.

### P2

| ID | Constat | Correction |
|---|---|---|
| F8 | Noms de jobs coupés à 220 px même avec de la place (45 sur 50) : des versions proches sont indiscernables | Colonne Nom élastique |
| F9 | Panneau ouvert : Fichiers, Taille et Date disparaissent sous un défilement horizontal | Colonnes prioritaires, repli des autres |
| F10 | Section de Paramètres absente de l'URL : un rechargement revient sur Compte | Une adresse par section (et vérifier Administration) |
| F11 | Adresse inconnue : page vide | Page « introuvable » avec retour |
| F12 | Administration : 15 rubriques à plat, doublons de vocabulaire (Maintenance / État du système, deux « Notifications ») | Regrouper en 4 familles |
| F13 | Utilisateurs : 7 icônes d'action sans texte par ligne, sur deux rangs | Action principale et menu libellé |
| F14 | Cibles petites : sur mobile, les 67 contrôles de la page Jobs font moins de 44 px ; 53 moins de 24 px (surtout les noms) | 44 px au tactile |
| F15 | Bandeau d'annonce répété sur chaque page, environ 90 px sur mobile | Compact après la première vue |
| F16 | Textes anglais dans l'interface française : « Paste your API key », « One link per line », « e.g. … », « free », « available » | Compléter l'i18n |
| F17 | Tableau de bord : `alldebrid`, `local` au lieu des noms de profils | Mêmes libellés partout |
| F18 | Tablette : libellés des quatre compteurs rognés par les icônes | Grille à deux colonnes |
| F19 | Accessibilité de structure : listes déroulantes sans nom (Prowlarr, Événements), liste de définitions mal formée, onglets du détail mal déclarés, barre de stockage, menu du compte | Correctifs ARIA |
| F20 | Débordement horizontal sur mobile : Notifications (43 px), Utilisateurs (48 px) | Repli des rangées |

### P3

- F21 — Titre répété (en-tête et page) sur chaque écran.
- F22 — Compteurs du tableau de bord non cliquables vers la liste filtrée.
- F23 — Date avec heure sur le tableau de bord, sans heure dans Jobs.
- F24 — Accroche de connexion en anglais (« Job management + debrid provider », valeur par défaut modifiable).

## Compléments de la contre-expertise (F25 à F31)

Constats apportés par la relecture des captures, vérifiés ensuite dans les captures et le code.

| ID | Sév. | Constat vérifié | Lié à | Correction |
|---|---|---|---|---|
| F25 | P2 | Sur tablette (820 px), la barre latérale de 240 px prend 29 % de la largeur ; les compteurs et les cartes s'écrasent | F18 | Rail replié par défaut ; mise en page selon la largeur du composant |
| F26 | P1 | Paramètres et Administration : la liste des sections (9 et 15 entrées) occupe tout le premier écran sur mobile et tablette, le contenu choisi est dessous | F12 | Sélecteur compact quand la place manque, menu latéral sinon |
| F27 | P1 | État du système, tablette : libellés et statuts des trois cartes de santé se chevauchent et deviennent illisibles | F25 | Grille qui passe à une colonne selon sa propre largeur |
| F28 | P2 | En-têtes de cartes : la description est comprimée en colonne étroite à côté du bouton | F6 | Le bouton passe sous la description |
| F29 | P1 | Prowlarr mobile : seul le titre, parfois coupé, est visible ; taille, sources et « Ajouter » sont hors champ | F6 | Un bloc par résultat, informations et action visibles |
| F30 | P2 | Jauge de stockage : la barre se remplit selon la part **libre** (16 % rempli pour un disque occupé à 84 %). Rien ne dit qu'il s'agit du disque du serveur Link2NAS et non d'une destination distante | | Barre = espace utilisé ; « utilisé, libre, total » ; nommer le disque du serveur |
| F31 | P1 | Un job créé dont le démarrage échoue est annoncé « 0 créé, 1 échoué », sans lien « Voir le job », alors qu'il figure dans la liste. Prowlarr distingue déjà les deux (« Créé — démarrage échoué ») | F3 | « Créé, non démarré » avec lien ; réserver « échec de création » au cas sans job |

F31 : `jobs_support/create_routes.py` renvoie le job **et** une erreur quand le démarrage ou l'envoi échoue ; `useNewJobState.ts` compte toute entrée avec erreur comme non créée. La correction est côté interface, sans changer la réponse de l'API.

![](captures/maintenance--tablet-light.jpg)

## Refus d'une destination locale au premier administrateur

**Comportement attendu, pas une anomalie.** `setup.py` crée le super administrateur sans `can_use_local_space` (désactivé par défaut) et la règle vaut pour tous les rôles. Vérifié sur instance isolée : création refusée (403), puis l'administrateur s'accorde la permission dans Administration → Utilisateurs (200) et la création réussit (201). Le défaut est d'ergonomie : la fenêtre masque l'option « Local » sans l'expliquer. Les prototypes affichent la raison et le chemin.

## À conserver

- Statuts avec icône, libellé et couleur.
- Pagination, recherche et filtres côté serveur ; liste dense et rapide à balayer.
- Page Jobs sans fournisseur : message et bouton direct ; `/jobs/new` y redirige.
- Confirmation de suppression qui nomme l'élément et précise ce qui n'est pas touché.
- Prowlarr : résultat de l'ajout affiché sur la ligne, avec lien vers le téléchargement.
- Nom de job accessible au clavier ; le panneau prend alors le focus et se ferme avec Échap (lu dans `usePanelFocus`, non rejoué au navigateur).
- Cinq réglages de thème, menu de compte, avertissement clair sur l'association des liens magnet.
- Aucune erreur JavaScript pendant les captures ; pas de débordement de la page entière.

## Personas

- **Jordan (découvre l'outil)** : bloqué après l'installation (F2), ne comprend pas un échec (F3, F4).
- **Alex (usage intensif)** : perd le détail en descendant dans la liste (F1), noms coupés (F8), pas de section mémorisée (F10).
- **Sam (clavier, lecteur d'écran)** : modale sans focus (F5), contrastes (F7), contrôles sans nom (F19).
- **Casey (mobile)** : F1, F6, F14, F15.

## Prise en main d'un nouvel utilisateur

Faible. De l'installation au premier job soumis : environ huit actions, dont trois à deviner (aller dans Paramètres, choisir « Fournisseurs », revenir dans Jobs). « Débrideur », « fournisseur », « destination » et « liens uniquement » ne sont expliqués que par bribes.

## Non couvert

Téléchargement réussi chez un vrai fournisseur, sélection de fichiers, transfert et progression réels, Synology, envoi de torrent, création de canaux et règles de notification, enregistrement des réglages d'administration, OIDC, lien magique, invitation et vérification avec un jeton valide, lecteur d'écran, appareils réels, Firefox et Safari. Les statuts des données fictives ont été injectés en base.

## Décisions

Lot 1 validé (F1 à F7, puis F8 à F24). F1, F5 et F11 : principe validé, correction en production reportée après le choix de la direction.
