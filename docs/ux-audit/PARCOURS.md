# Cartographie des parcours

⚠️ marque un point de friction. Les étapes après la soumission réussie n'ont pas été jouées (aucun fournisseur réel).

## 1. Mise en route

```mermaid
flowchart LR
  A[Premier compte] --> B[Tableau de bord vide ⚠️ F2]
  B -.devine.-> C[Paramètres : Compte ⚠️]
  B -.ou.-> J[Jobs : « Configurer les fournisseurs »]
  C --> D[Fournisseurs]
  J --> D
  D --> E[Fenêtre d'ajout ⚠️ F5]
  E --> F[Jobs : « Nouveau job »]
```

## 2. Ajouter un téléchargement

```mermaid
flowchart LR
  A[Nouveau job] --> S{Source}
  P[Prowlarr] --> R[Ajouter et démarrer]
  M[Clic sur un lien magnet] --> G[/magnet]
  S --> L[Liens ou URL]
  S --> T[Fichiers .torrent]
  L & T --> O[Fournisseur, destination]
  O --> X{Résultat}
  R --> X
  G --> X
  X -->|échec| K[Cause absente ⚠️ F3 F4]
  X -->|succès| Y[Job dans la liste]
```

## 3. Suivre et agir

```mermaid
flowchart LR
  A[Tableau de bord] --> B[Jobs]
  B --> C[Filtrer, chercher]
  C --> D[Choisir un job]
  D --> E[Détail hors écran ⚠️ F1]
  E --> F[Sélectionner les fichiers, redémarrer, cloner, supprimer]
  E --> G[Liens, fichiers, destination]
```

## 4. Être prévenu

```mermaid
flowchart LR
  A[Paramètres : Notifications] --> B[Canal] --> C[Règle] --> D[Mes notifications : test et événements ⚠️ F4]
```

## 5. Administrer

```mermaid
flowchart LR
  A[Administration ⚠️ F12] --> B[Utilisateurs ⚠️ F13]
  A --> C[Accès et sécurité]
  A --> D[Services]
  A --> E[État du système]
```
