# Matrice de validation des 31 constats — Lot 4

Statuts : à faire → corrigé → vérifié (test) → validé (vous). Aucun constat n'est fermé sans test nommé ou contrôle manuel décrit.

| ID | Sév. | Constat | Sous-lot | Critère d'acceptation | Vérification | Statut |
|---|---|---|---|---|---|---|
| F1 | P0 | Détail ouvert hors écran | 4.3 | Détail visible sans défiler, à toute largeur, depuis la dernière ligne | navigateur, 8 largeurs | à faire |
| F2 | P1 | Premier démarrage sans guide | 4.4 | Étapes restantes avec lien ; disparaissent une fois faites | navigateur, instance neuve | à faire |
| F3 | P1 | Échec de soumission sans cause | 4.4 | Cause lisible et action proposée | unitaire + navigateur | à faire |
| F4 | P1 | Erreurs en anglais ou brutes | 4.4, 4.6 | Message traduit ; brut replié sous « Détail technique » | unitaire sur chaque message connu | à faire |
| F5 | P1 | Fenêtres sans gestion du clavier | 4.1 | Focus entre, reste, revient ; Échap ferme, pour toutes les fenêtres | navigateur clavier | **vérifié (4.1)** : 14/14 fenêtres sur Chromium, Firefox et WebKit (`tools/keyboard.mjs`), 0/14 en beta.10 ; `modal.test.tsx` |
| F6 | P1 | Jobs illisibles sur mobile | 4.3 | Nom et statut entiers ; filtres repliés ; 8 lignes à 390×844 | navigateur | à faire |
| F7 | P1 | Contraste insuffisant | 4.1 | Aucune violation axe sur 5 thèmes | axe | **vérifié (4.1)** : 0 violation axe, 5 thèmes ; `themeContrast.test.ts`. À rejouer à chaque sous-lot |
| F8 | P2 | Noms coupés à 220 px | 4.3 | Colonne élastique ; nom complet au détail | navigateur, noms longs | à faire |
| F9 | P2 | Colonnes perdues panneau ouvert | 4.3 | Aucun défilement horizontal ; priorité respectée | navigateur | à faire |
| F10 | P2 | Section de Paramètres absente de l'adresse | 4.5 | Une adresse par section, conservée au rechargement ; anciennes adresses valides | unitaire de routage | à faire |
| F11 | P2 | Adresse inconnue : page vide | 4.2 | Page « introuvable » avec retour | `navigation.test.tsx` (page « introuvable » et retour) ; `navigation.mjs` | vérifié |
| F12 | P2 | Administration à plat | 4.6 | 4 familles, libellés sans doublon | navigateur | à faire |
| F13 | P2 | 7 icônes sans texte par utilisateur | 4.6 | Action principale et menu libellé ; aucune action perdue | unitaire + permissions | à faire |
| F14 | P2 | Cibles tactiles petites | 4.1 à 4.6 | 44 px jusqu'à 1024 px | mesure automatique | en cours : coquille entièrement à 44 px jusqu’à 1024 px ; cibles trop petites sur téléphone 783 → 534 (4.1) → 501 (4.2) ; reste le contenu des pages (4.3 à 4.6) |
| F15 | P2 | Bandeau d'annonce envahissant | 4.2 | Compact, texte complet à la demande, marquage lu inchangé | `navigation.test.tsx` (une ligne, texte à la demande, marquage lu et accusé) ; `navigation.mjs`, 3 moteurs | vérifié |
| F16 | P2 | Anglais dans l'interface française | 4.4 à 4.6 | Aucune chaîne en dur ; clés FR et EN identiques | test des clés + relecture | à faire |
| F17 | P2 | Codes au lieu des noms de profils | 4.4 | Noms de profils partout | unitaire | à faire |
| F18 | P2 | Compteurs rognés sur tablette | 4.4 | Lisibles à 768 et 820 px | navigateur | à faire |
| F19 | P2 | Accessibilité de structure | 4.3 à 4.6 | Aucune violation axe sur chaque page | axe | en cours : plus de violation axe depuis 4.1 ; à revérifier sur chaque page refaite |
| F20 | P2 | Débordement Notifications et Utilisateurs | 4.6 | Aucun débordement dès 320 px | mesure automatique | à faire |
| F21 | P3 | Titre répété | 4.2 | Un seul titre visible, titre d'onglet conservé | `navigation.test.tsx` (titre d’onglet) ; `navigation.mjs` : un seul titre visible sur chaque page à 390 et 1440 px | vérifié |
| F22 | P3 | Compteurs non cliquables | 4.4 | Lien vers la liste filtrée par statut. Limite : l'API ne filtre pas « aujourd'hui » | navigateur | à faire |
| F23 | P3 | Formats de date différents | 4.3, 4.4 | Une seule fonction de format | unitaire | à faire |
| F24 | P3 | Accroche de connexion en anglais | 4.6 | Valeur par défaut traduite à l'affichage ; valeur personnalisée intacte | unitaire | à faire |
| F25 | P2 | Barre latérale large sur tablette | 4.2 | Repliée de 768 à 1279 px | `navigation.mjs` : replié à 84 px de 768 à 1279 px, 208 px au-delà ; `navigation.test.tsx` | vérifié |
| F26 | P1 | Listes de sections envahissantes | 4.5, 4.6 | Sélecteur compact quand la place manque | navigateur | à faire |
| F27 | P1 | État du système illisible sur tablette | 4.6 | Aucun chevauchement | navigateur | à faire |
| F28 | P2 | En-têtes de cartes comprimés | 4.5, 4.6 | Bouton sous la description quand la place manque | navigateur | à faire |
| F29 | P1 | Résultats Prowlarr hors écran | 4.5 | Informations et « Ajouter » visibles à 360 px | navigateur | à faire |
| F30 | P2 | Jauge de stockage ambiguë | 4.4 | Barre = espace utilisé ; « serveur Link2NAS » indiqué | unitaire | à faire |
| F31 | P1 | Job créé annoncé « 0 créé » | 4.4 | « Créé, mais non démarré » avec lien | unitaire + navigateur | à faire |
