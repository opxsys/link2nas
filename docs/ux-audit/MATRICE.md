# Matrice de validation des 31 constats — Lot 4

Statuts : à faire → corrigé → vérifié (test) → validé (vous). Aucun constat n'est fermé sans test nommé ou contrôle manuel décrit.

| ID | Sév. | Constat | Sous-lot | Critère d'acceptation | Vérification | Statut |
|---|---|---|---|---|---|---|
| F1 | P0 | Détail ouvert hors écran | 4.3 | Détail visible sans défiler, à toute largeur, depuis la dernière ligne | navigateur, 8 largeurs | **vérifié (4.3)** : depuis la dernière ligne, détail à l’écran sans que la liste bouge, 9 largeurs, Chromium, Firefox et WebKit (`tools/jobs.mjs`) ; `jobsLayout.test.tsx` |
| F2 | P1 | Premier démarrage sans guide | 4.4 | Étapes restantes avec lien ; disparaissent une fois faites | navigateur, instance neuve | **vérifié (4.4)** : sur une installation neuve, les étapes restantes avec leur lien remplacent le champ et les compteurs ; l’étape fournisseur disparaît une fois faite (`tools/home.mjs --first-run`, 3 moteurs) ; `homePage.test.tsx` |
| F3 | P1 | Échec de soumission sans cause | 4.4 | Cause lisible et action proposée | unitaire + navigateur | **vérifié (4.4)** : chaque lien ou fichier reçoit un état, une cause et une action ; un refus ou une réponse perdue conserve la saisie (`submission.test.ts`, `home.mjs`) |
| F4 | P1 | Erreurs en anglais ou brutes | 4.4, 4.6 | Message traduit ; brut replié sous « Détail technique » | unitaire sur chaque message connu | en cours : détail des jobs (4.3), envoi et page `/magnet` (4.4) ; 28 messages du serveur traduits et testés un à un (`submission.test.ts`) ; autres pages en 4.6 |
| F5 | P1 | Fenêtres sans gestion du clavier | 4.1 | Focus entre, reste, revient ; Échap ferme, pour toutes les fenêtres | navigateur clavier | **vérifié (4.1)** : 14/14 fenêtres sur Chromium, Firefox et WebKit (`tools/keyboard.mjs`), 0/14 en beta.10 ; `modal.test.tsx` |
| F6 | P1 | Jobs illisibles sur mobile | 4.3 | Nom et statut entiers ; filtres repliés ; 8 lignes à 390×844 | navigateur | **vérifié (4.3)** : noms entiers sur téléphone, filtres repliés, 8 lignes entières à 390×844 avec les données de démonstration (7 quand un nom d’environ 200 caractères est à l’écran) ; `jobs.mjs` |
| F7 | P1 | Contraste insuffisant | 4.1 | Aucune violation axe sur 5 thèmes | axe | **vérifié (4.1)** : 0 violation axe, 5 thèmes ; `themeContrast.test.ts`. À rejouer à chaque sous-lot |
| F8 | P2 | Noms coupés à 220 px | 4.3 | Colonne élastique ; nom complet au détail | navigateur, noms longs | **vérifié (4.3)** : nom élastique, coupé après deux lignes dans le tableau seulement ; nom complet au détail (`jobs.mjs`) |
| F9 | P2 | Colonnes perdues panneau ouvert | 4.3 | Aucun défilement horizontal ; priorité respectée | navigateur | **vérifié (4.3)** : aucun défilement horizontal de 320 à 2560 px, colonnes selon la place réelle (`jobs.mjs`) |
| F10 | P2 | Section de Paramètres absente de l'adresse | 4.5 | Une adresse par section, conservée au rechargement ; anciennes adresses valides | unitaire de routage | à faire |
| F11 | P2 | Adresse inconnue : page vide | 4.2 | Page « introuvable » avec retour | `navigation.test.tsx` (page « introuvable » et retour) ; `navigation.mjs` | vérifié |
| F12 | P2 | Administration à plat | 4.6 | 4 familles, libellés sans doublon | navigateur | à faire |
| F13 | P2 | 7 icônes sans texte par utilisateur | 4.6 | Action principale et menu libellé ; aucune action perdue | unitaire + permissions | à faire |
| F14 | P2 | Cibles tactiles petites | 4.1 à 4.6 | 44 px jusqu'à 1024 px | mesure automatique | en cours : coquille (4.2), Jobs (4.3), accueil, nouveau job et `/magnet` (4.4) à 44 px jusqu’à 1024 px ; reste 4.5 et 4.6 |
| F15 | P2 | Bandeau d'annonce envahissant | 4.2 | Compact, texte complet à la demande, marquage lu inchangé | `navigation.test.tsx` (une ligne, texte à la demande, marquage lu et accusé) ; `navigation.mjs`, 3 moteurs | vérifié |
| F16 | P2 | Anglais dans l'interface française | 4.4 à 4.6 | Aucune chaîne en dur ; clés FR et EN identiques | test des clés + relecture | en cours : détail des jobs (4.3), accueil et création (4.4) sans chaîne en dur ; clés FR et EN identiques (`submission.test.ts`) ; reste 4.5 et 4.6 |
| F17 | P2 | Codes au lieu des noms de profils | 4.4 | Noms de profils partout | unitaire | **vérifié (4.4)** : l’accueil et la liste affichent les noms de profils (`home.mjs` : aucun code de fournisseur sur l’accueil) |
| F18 | P2 | Compteurs rognés sur tablette | 4.4 | Lisibles à 768 et 820 px | navigateur | **vérifié (4.4)** : quatre compteurs lisibles de 320 à 2560 px, dont 768 et 820 (`home.mjs`, 3 moteurs) |
| F19 | P2 | Accessibilité de structure | 4.3 à 4.6 | Aucune violation axe sur chaque page | axe | en cours : Jobs (4.3), accueil, résultat d’envoi, nouveau job et premier démarrage (4.4) sans violation axe ; reste 4.5 et 4.6 |
| F20 | P2 | Débordement Notifications et Utilisateurs | 4.6 | Aucun débordement dès 320 px | mesure automatique | à faire |
| F21 | P3 | Titre répété | 4.2 | Un seul titre visible, titre d'onglet conservé | `navigation.test.tsx` (titre d’onglet) ; `navigation.mjs` : un seul titre visible sur chaque page à 390 et 1440 px | vérifié |
| F22 | P3 | Compteurs non cliquables | 4.4 | Lien vers la liste filtrée par statut. Limite : l'API ne filtre pas « aujourd'hui » | navigateur | **vérifié (4.4)** : chaque compteur mène à la liste ; filtrée par statut quand un seul statut fait le compte, sinon triée par mise à jour. L’API ne filtre ni plusieurs statuts ni « aujourd’hui » (`homePage.test.tsx`, `home.mjs`) |
| F23 | P3 | Formats de date différents | 4.3, 4.4 | Une seule fonction de format | unitaire | en cours : accueil et jobs utilisent la même fonction, date et heure (4.3, 4.4) ; Paramètres, Administration, Notifications et Maintenance ont encore leur format (4.5, 4.6) |
| F24 | P3 | Accroche de connexion en anglais | 4.6 | Valeur par défaut traduite à l'affichage ; valeur personnalisée intacte | unitaire | à faire |
| F25 | P2 | Barre latérale large sur tablette | 4.2 | Repliée de 768 à 1279 px | `navigation.mjs` : replié à 84 px de 768 à 1279 px, 208 px au-delà ; `navigation.test.tsx` | vérifié |
| F26 | P1 | Listes de sections envahissantes | 4.5, 4.6 | Sélecteur compact quand la place manque | navigateur | à faire |
| F27 | P1 | État du système illisible sur tablette | 4.6 | Aucun chevauchement | navigateur | à faire |
| F28 | P2 | En-têtes de cartes comprimés | 4.5, 4.6 | Bouton sous la description quand la place manque | navigateur | à faire |
| F29 | P1 | Résultats Prowlarr hors écran | 4.5 | Informations et « Ajouter » visibles à 360 px | navigateur | à faire |
| F30 | P2 | Jauge de stockage ambiguë | 4.4 | Barre = espace utilisé ; « serveur Link2NAS » indiqué | unitaire | **vérifié (4.4)** : la barre montre l’espace utilisé ; « Stockage du serveur Link2NAS », distinct des destinations (`homePage.test.tsx`) |
| F31 | P1 | Job créé annoncé « 0 créé » | 4.4 | « Créé, mais non démarré » avec lien | unitaire + navigateur | **vérifié (4.4)** : « Créé, mais non démarré » avec lien vers le job ; correction dans le frontend seul (`submission.test.ts`, `home.mjs` avec un fournisseur injoignable) |
