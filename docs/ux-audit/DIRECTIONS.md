# Trois directions artistiques et plan de prototypes

Propositions à valider : rien n'est figé et aucun `DESIGN.md` n'est créé. Les couleurs sont des points de départ dont le contraste reste à mesurer. Les trois gardent le thème clair par défaut, sombre, contraste élevé, daltonien, les statuts icône + texte et une navigation repliable.

Elles s'écartent volontairement de la référence « Portainer / Proxmox / Grafana » du `CLAUDE.md`, au titre de votre demande de ne copier aucun logiciel existant.

## A — Bordereau

**Idée** : chaque job est un envoi avec un itinéraire. Signature : un trajet à trois étapes (source → débrideur → NAS) sur chaque ligne, qui montre où l'envoi se trouve ou s'est arrêté.

- Couleurs : papier froid `#F6F8F7`, encre `#16242B`, filet `#C9D3D1`, transit `#00706B`, attente `#8A5A00`, incident `#B3261E`.
- Typographie : IBM Plex Sans, chiffres tabulaires, variante condensée pour les en-têtes.
- Structure : jobs groupés par « à traiter », « en route », « arrivés » (dans la page courante, la pagination serveur restant inchangée) ; détail en volet collant.

```
[ Jobs ]                                   [+ Nouveau job]
À traiter
 ubuntu.iso      ●───●───✕   Débrideur : clé refusée   [Corriger]
En route
 sintel.mkv      ●───●───○   62 %
```

**Force** : explique le produit et localise les pannes. **Risque** : le groupement peut contredire le tri choisi ; l'itinéraire consomme de la largeur.

## B — Baie

**Idée** : un poste d'exploitation dense, comme la façade d'un NAS. Signature : une bande d'état permanente (débrideur, destination, disque) et un inspecteur toujours ancré.

- Couleurs : fond `#ECEEF1`, surface `#FFFFFF`, encre `#1B1E24`, indigo `#3D3A9E`, attente `#8F5300`, incident `#A8182B`.
- Typographie : Atkinson Hyperlegible Next, et sa version Mono pour tailles et débits.
- Structure : rail étroit, table à hauteur fixe qui défile seule, inspecteur à droite (feuille sur mobile).

```
▣│ Real-Debrid ✓   NAS du salon ✓   Disque 16 %
▤│ Nom                État     Taille │ Inspecteur
⚙│ sintel.mkv         ↓ 62 %   1,2 Go │ Résumé · Fichiers · Liens
```

**Force** : productivité, F1 réglé par construction, très lisible. **Risque** : intimidant pour un débutant ; proche des consoles d'exploitation si la bande d'état est banale.

## C — Guichet

**Idée** : on dépose, on est prévenu à l'arrivée. Signature : un grand champ de dépôt en tête de l'accueil, puis un journal des arrivées par jour. Le premier démarrage est le même écran, avec les étapes manquantes à la place du champ.

- Couleurs : blanc `#FFFFFF`, encre `#22162B`, prune `#5B2A6E`, lavande pâle `#F1ECF5`, réussite `#1E6B45`, incident `#A3261F`.
- Typographie : Public Sans seule, corps de 16 px, phrases complètes.
- Structure : navigation en haut réduite à trois entrées, réglages regroupés ; la table complète reste disponible dans « Tous les jobs ».

```
 Collez un lien ou déposez un .torrent            [Envoyer]
 Vers : NAS du salon, via Real-Debrid        Modifier
 Aujourd'hui
   ✓ debian.iso est arrivé sur le NAS
   ! sintel.mkv attend que vous choisissiez les fichiers
```

**Force** : prise en main immédiate, excellente sur mobile. **Risque** : moins dense ; dépôt depuis l'accueil et navigation haute sont les choix les plus éloignés de l'existant. Le champ réutilise la création de job actuelle, sans fonction nouvelle.

**Recommandation** : prototyper les trois ; à ce stade, je partirais de la structure de travail de B avec l'itinéraire de A. C apporte surtout le premier démarrage.

## Plan des prototypes React navigables

Après validation du rapport seulement.

1. **Cadrage** : votre choix, puis un court `PRODUCT.md` (publics, tâches, contraintes). Pas de `DESIGN.md`.
2. **Socle isolé** `prototypes/beta11/` : projet Vite séparé, mêmes bibliothèques (React, Router, Tailwind, shadcn, lucide), données fictives locales, aucun appel réseau. `frontend-next/`, backend et image Docker non touchés (à vérifier sur le `Dockerfile` et `.dockerignore`).
3. **Contrats fidèles** : données reprenant la forme des réponses actuelles de l'API, pour ne rien promettre qu'elle ne fournit pas.
4. **Écrans, par direction** : coquille, premier démarrage, liste et détail, nouveau job avec échec et succès, un réglage avec fenêtre, un écran d'administration.
5. **États** : vide, chargement, erreur, 1 000 jobs paginés, noms très longs, français et anglais.
6. **Vérification** : Playwright sur trois largeurs, clair et sombre, parcours au clavier, axe sans violation sérieuse, cibles de 44 px au tactile.
7. **Comparaison** : mêmes cinq tâches sur les trois, en comptant actions et erreurs ; vous choisissez, puis seulement `DESIGN.md`.

Fichiers prévus : `prototypes/beta11/{package.json,index.html,src/{shared,direction-a,direction-b,direction-c}}`, un composant par fichier, pages sous 250 lignes.

## Budget de performance (acquis beta.10)

Référence mesurée sur le build actuel, en gzip : entrée 94 Ko, React 60 Ko, CSS 8 Ko.

- Ne pas dépasser l'entrée de plus de 10 % ; pages toujours chargées à la demande.
- Polices auto-hébergées, sous-ensemble latin, deux graisses au plus au premier affichage, repli système.
- Garder pagination serveur, rafraîchissement adaptatif, mémoïsation du détail et cache des fichiers statiques.
- Aucune bibliothèque d'animation ni de composants lourds.
