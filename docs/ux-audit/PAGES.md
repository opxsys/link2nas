# Recommandations par page

Les identifiants F renvoient au [rapport](RAPPORT.md). Aucune recommandation n'ajoute de fonction métier.

## Coquille (navigation, en-tête, bandeau)

- Tablette : rail replié par défaut (F25) ; en-têtes de cartes qui passent à la ligne (F28).
- Conserver : barre latérale repliable, tiroir mobile.
- Séparer l'usage quotidien (Jobs, Recherche, Tableau de bord) du reste (réglages, administration).
- Rendre « Nouveau job » accessible depuis toute page (action existante, mieux placée).
- Un seul titre par page (F21) ; bandeau compact (F15).

![](captures/mobile-nav-or-account-menu--mobile-light.jpg)

## Connexion et premier compte

- Conserver : formulaire court, choix de la langue.
- Dire les règles du mot de passe avant la saisie ; erreur sous le champ concerné plutôt qu'au-dessus du bouton.
- Traduire ou adapter l'accroche (F24).

![](captures/flow-02-setup-errors.png)

## Tableau de bord

- Jauge : espace utilisé, libre et total, disque du serveur (F30).
- Commencer par ce qui demande une action (échecs, sélection de fichiers attendue), puis l'activité en cours.
- Compteurs cliquables (F22), libellés cohérents (F17, F23), pas de rognage (F18).
- État de départ guidé (F2). Le chemin complet du dossier de données occupe beaucoup de place pour peu d'utilité.

![](captures/dashboard--desktop-light.jpg)

## Jobs (liste et détail)

- Détail toujours visible (F1) ; nom élastique (F8) ; colonnes prioritaires (F9).
- Montrer la progression des téléchargements dans la liste si la réponse paginée la fournit déjà (à vérifier avant prototype).
- Mobile : lignes à deux étages (F6).
- Conserver : filtres, tri, pagination, atténuation différée pendant le rafraîchissement.

![](captures/jobs--desktop-light.jpg)

## Nouveau job

- Distinguer « non créé » et « créé, non démarré » (F31).
- Conserver : deux onglets, compteur de liens, explication « liens uniquement ».
- Résultat : cause et action (F3) ; placeholders traduits (F16).
- Placer le champ et le bouton dans le premier écran sur mobile.
- Quand aucune destination n'est active, dire où en créer une.

![](captures/flow-13-newjob.png)

## Lien magnet (`/magnet`)

- Conserver : écran minimal avec deux sorties. Le parcours complet est couvert par les scénarios e2e existants, pas rejoué ici.

## Prowlarr

- Mobile : bloc par résultat avec taille, sources et bouton visibles (F29).
- Conserver : bandeau d'état de la connexion, retour sur la ligne.
- Titres longs coupés sans infobulle visible ; sur mobile, présenter chaque résultat en bloc (titre, taille, sources, bouton).
- Nommer la liste déroulante sans étiquette (F19) ; traduire « 5d » en « 5 j ».

![](captures/prowlarr-results--desktop-light.jpg)

## Annonces

- Page claire. Marquer les non lues autrement que par le seul bouton « Marquer lu ».

## Mes notifications

- Quatre compteurs à zéro et trois cadres vides : n'afficher qu'une invitation à créer un canal tant qu'il n'y en a pas.
- Messages d'événement lisibles (F4) ; débordement mobile (F20).
- Le réglage est dans Paramètres et le suivi ici : relier les deux plus nettement ou les réunir.

![](captures/notifications--desktop-light.jpg)

## Paramètres

- Navigation secondaire compacte quand la place manque (F26).
- Une adresse par section (F10). Ordonner selon la mise en route : Fournisseurs, Destinations, puis le reste.
- Fenêtres accessibles (F5). À la création du premier profil, cocher « Par défaut » ne doit pas être oublié : le montrer clairement.
- Sur mobile, la liste des sections précède le contenu : la remplacer par un sélecteur compact.
- Actions de destination en icônes seules : libeller.
- Conserver : aperçu dans Accessibilité.

![](captures/settings-destinations--desktop-light.jpg)

## Administration

- Même règle pour les 15 rubriques (F26).
- Regrouper (F12) : **Personnes** (utilisateurs, annonces), **Accès** (sécurité, SSO, proxy, délais), **Services** (e-mail, notifications, Prowlarr, exécution), **Instance** (vue d'ensemble, général, nettoyage, événements, maintenance, état du système).
- Utilisateurs : F13 et F20. Sécurité : page très longue, séparer les limites de débit.
- « Non configuré » affiché en très grand sur la vue d'ensemble : traiter comme un état, pas comme un chiffre.

![](captures/admin-utilisateurs--desktop-light.jpg)

## État du système

- Cartes de santé sans chevauchement (F27) ; jauge clarifiée (F30).
- Titre différent du menu (« Statut système » / « État du système ») : harmoniser.
- Conserver : santé en tête, détails ensuite.

![](captures/maintenance--desktop-light.jpg)
