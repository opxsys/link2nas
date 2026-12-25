---
name: Link2NAS
description: Déposer un lien, suivre son arrivée.
colors:
  encre: "#18233a"
  mandarine: "#ff8a3d"
  encre-sur-mandarine: "#2a1200"
  bleu-lien: "#1f4a86"
  bleu-lien-doux: "#e5edf8"
  fond: "#fbfbfc"
  surface: "#ffffff"
  retrait: "#eef0f5"
  texte-second: "#4a5468"
  filet: "#d6dae4"
  menu-actif: "#33415f"
  reussi: "#17603b"
  attention: "#7a4d00"
  erreur: "#a3211b"
  en-cours: "#563a94"
typography:
  headline:
    fontFamily: "Figtree, system-ui, sans-serif"
    fontSize: "1.25rem"
    fontWeight: 600
    lineHeight: 1.4
  title:
    fontFamily: "Figtree, system-ui, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 600
    lineHeight: 1.55
  body:
    fontFamily: "Figtree, system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.5
  data:
    fontFamily: "Figtree, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.43
    fontFeature: "tnum"
  label:
    fontFamily: "Figtree, system-ui, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 400
    lineHeight: 1.33
rounded:
  md: "8px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
components:
  button-primary:
    backgroundColor: "{colors.mandarine}"
    textColor: "{colors.encre-sur-mandarine}"
    rounded: "{rounded.md}"
    height: "44px"
    padding: "0 12px"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.encre}"
    rounded: "{rounded.md}"
    height: "44px"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.encre}"
    rounded: "{rounded.md}"
    height: "44px"
    padding: "0 12px"
  nav-rail:
    backgroundColor: "{colors.encre}"
    textColor: "{colors.surface}"
    width: "208px"
---

# Design System: Link2NAS

## Overview

**Creative North Star : « Le guichet de nuit »**

On dépose un lien, on voit où il va, on le suit jusqu'à son arrivée. Le menu bleu nuit tient lieu de repère fixe, la zone de travail reste claire et calme, et une seule couleur chaude désigne ce qu'il faut faire.

L'outil sert chez soi, sur un ordinateur ou depuis un téléphone. Il ne doit pas ressembler à une console d'administration : pas de cadres empilés, pas de compteurs en vitrine, pas de décor. La densité vient des listes, la simplicité de la navigation.

**Caractéristiques**

- Trois entrées visibles (Accueil, Jobs, Paramètres), le reste derrière « Menu ».
- Une action principale par écran, en mandarine.
- Liste dense, détail ancré à côté, itinéraire du job dans le détail seulement.
- Chaque statut est une icône, un mot et une couleur.

Référence visuelle : direction D, palette « Encre et mandarine », typographie Figtree (`prototypes/beta11`, lot 3).

## Colors

Un bleu d'encre pour la structure, une mandarine pour l'action, des neutres froids pour le reste.

### Primary
- **Encre** (`#18233a`) : menu, texte principal.
- **Mandarine** (`#ff8a3d`, texte `#2a1200`) : action principale uniquement.

### Secondary
- **Bleu lien** (`#1f4a86`, doux `#e5edf8`) : liens, focus, onglet actif, ligne sélectionnée.

### Neutral
- **Fond** `#fbfbfc`, **surface** `#ffffff`, **retrait** `#eef0f5`, **texte second** `#4a5468`, **filet** `#d6dae4`, **menu actif** `#33415f`.

### Statuts
- **Réussi** `#17603b` sur `#e0f1e8` ; **attention** `#7a4d00` sur `#fbefd3` ; **erreur** `#a3211b` sur `#fbe6e4` ; **en cours** `#563a94` sur `#ece7f8`.

### Les cinq réglages de thème

`auto` suit le système (clair ou sombre).

| Jeton | Clair | Sombre | Contraste élevé | Daltonien |
|---|---|---|---|---|
| fond | #fbfbfc | #11151f | #ffffff | #fbfbfc |
| surface | #ffffff | #191f2c | #ffffff | #ffffff |
| retrait | #eef0f5 | #222a3a | #f0f0f0 | #eef0f5 |
| texte | #18233a | #edf0f6 | #000000 | #18233a |
| texte second | #4a5468 | #adb6c8 | #1f1f1f | #4a5468 |
| filet | #d6dae4 | #353f55 | #000000 | #d6dae4 |
| menu / texte | #18233a / #ffffff | #080b12 / #ffffff | #000000 / #ffffff | #18233a / #ffffff |
| menu actif | #33415f | #2a3448 | #3a3a3a | #33415f |
| lien / texte dessus | #1f4a86 / #ffffff | #9ec3f5 / #0b1c33 | #00257a / #ffffff | #1f4e79 / #ffffff |
| lien doux | #e5edf8 | #223653 | #e3e9ff | #e0ecf7 |
| action / texte | #ff8a3d / #2a1200 | #ff9a57 / #2a1200 | #00257a / #ffffff | #1f4e79 / #ffffff |
| réussi | #17603b | #7fd3a4 | #0b4a26 | #0b5a8c |
| attention | #7a4d00 | #f0c26a | #5c3900 | #7a4d00 |
| erreur | #a3211b | #ff9d94 | #8a0000 | #8f4200 |
| en cours | #563a94 | #c3adf5 | #00307a | #4b3a8f |

En daltonien, la réussite passe au bleu et l'échec à l'orangé ; la mandarine disparaît pour ne pas se confondre avec l'erreur. Ce thème remplace l'ancien fond crème à accent orange.

### Named Rules
**La règle de la mandarine unique.** Un seul élément mandarine plein par écran ou par fenêtre.
**La règle du double signal.** Aucune information portée par la seule couleur.

## Typography

**Figtree** (400 et 600, hébergée par l'application, sous-ensemble latin, licence OFL), repli `system-ui, sans-serif`. Ronde et ouverte, elle reste lisible en tableau.

### Hierarchy
- **Headline** (600, 1.25rem) : titre de page, un seul par écran.
- **Title** (600, 1.125rem) : titre de section ou de fenêtre.
- **Body** (400, 1rem) : texte courant et champs sur écran tactile.
- **Data** (400, 0.875rem, chiffres tabulaires) : tableaux, détail, boutons.
- **Label** (400, 0.75rem) : libellés du menu replié et de l'itinéraire.

Pas de capitales d'étiquette ni d'interlettrage décoratif. Texte suivi limité à 75 caractères par ligne.

## Layout

- Contenu centré, 1360 px au plus, marge de 16 px.
- **Menu latéral** : déplié (208 px) à partir de 1280 px, replié (84 px, icône et libellé) de 768 à 1279 px, barre en bas sous 768 px avec l'en-tête en haut. Un choix manuel est mémorisé par tranche de largeur.
- Sur téléphone, seul le contenu défile. Sous 400 px de haut, toute la page défile.
- **Jobs** : tableau et inspecteur côte à côte quand la zone mesure au moins 890 px (inspecteur de 360 px, 400 px à partir de 1440, 460 px à partir de 1800) ; sinon feuille plein écran.
- Les colonnes dépendent de la place réelle du composant, pas de la fenêtre : nom et statut toujours, taille à partir de 520 px, destination à partir de 760 px, date à partir de 960 px.
- **Accueil** : colonne de 896 px au plus ; champ de dépôt, puis derniers jobs.
- Aucun défilement horizontal de 320 à 2560 px.

## Elevation & Depth

Plat. La profondeur vient des tons (fond, surface, retrait) et des filets. Aucune ombre, sauf les fenêtres modales, portées par leur voile à 50 %.

## Shapes

Rayon unique de 8 px pour les boutons, champs, panneaux et fenêtres ; 0 pour la feuille de détail et les lignes de tableau. Filets de 1 px.

## Components

### Buttons
Nets et sobres. Principal : mandarine pleine. Secondaire : surface et filet, retrait au survol. Destructif : texte et filet rouges, jamais plein par défaut. Hauteur 44 px au tactile, 32 à 36 px avec une souris. Désactivé : retrait et texte second. Focus : contour de 2 px, décalé de 2 px.

### Inputs / Fields
Surface, filet, 44 px. Libellé visible au-dessus. Erreur sous le champ concerné, avec la cause et l'action à faire.

### Navigation
Menu encre ; entrée active sur fond `menu actif` et en gras. « Menu » ouvre les autres rubriques selon le rôle, le mode mono-utilisateur et les intégrations, et s'affiche actif quand on s'y trouve. Le compteur d'annonces non lues reste visible sur « Menu ». Le nom de l'application vient de la configuration.

### Table des jobs
En-tête collant sur fond retrait, lignes séparées par un filet, ligne choisie en lien doux, nom entier sur téléphone (deux niveaux par ligne), deux lignes au plus dans un tableau étroit. Tri, filtres et page dans l'adresse.

### Inspecteur et itinéraire
Ordre fixe : nom, statut, itinéraire Source → Débrideur → Destination, erreur expliquée, actions, onglets. L'itinéraire n'apparaît jamais sur les lignes de la liste.

### Dialogs
Élément `dialog` natif : le focus entre, reste, revient à l'ouvreur ; Échap ferme.

### États vides et premier démarrage
Dire ce qui manque et proposer l'action. Au premier démarrage, seules les étapes réellement restantes.

## Do's and Don'ts

### Do:
- **Do** utiliser les jetons ; aucune couleur en dur dans un composant.
- **Do** écrire en français et en anglais, avec vouvoiement.
- **Do** nommer une action pareil du bouton au message de retour.
- **Do** distinguer « aucun job créé » de « créé, mais non démarré ».
- **Do** garder les pages secondaires chargées à la demande.

### Don't:
- **Don't** afficher une donnée que l'API ne fournit pas.
- **Don't** ajouter dégradés, ombres décoratives ou cartes identiques en grille.
- **Don't** mettre une seconde action mandarine sur le même écran.
- **Don't** montrer une exception brute hors d'un « détail technique » replié.
- **Don't** laisser un élément fixe masquer une cible ou le focus.
