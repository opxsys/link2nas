<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/07-tracking-jobs.md)

← Précédent : [6. Mode Liens uniquement](06-mode-liens-uniquement.md) · Suivant : [8. Recherche Prowlarr](08-recherche-prowlarr.md) →
<!-- nav:end -->

# 7. Suivre les jobs : statuts, erreurs et actions

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

La page **Jobs** réunit tous vos téléchargements. Elle se met à jour toute seule : toutes les 5 secondes tant qu'un job avance, toutes les 30 secondes sinon, et pas du tout quand l'onglet est masqué.

<img src="../images/fr/07-tracking-jobs/01-list.webp" alt="Page Jobs : recherche, filtres par statut, fournisseur et destination, liste des jobs avec statut, taille, destination et date, et détail du job choisi à droite" width="853">

## Trouver un job

- La recherche par nom, dans le champ en haut de la liste.
- **Filtres** par statut, fournisseur et destination, avec le nombre de jobs de chaque valeur.
- Le tri, par date de création ou de mise à jour, nom, taille ou statut.
- **Par page** : 25, 50, 100 ou 200 jobs. Votre choix est mémorisé dans ce navigateur.

Les filtres et la page sont inscrits dans l'adresse : vous pouvez la mettre en favori.

## Les statuts

| Statut | Signification |
|---|---|
| **Créé** | Le job existe mais n'a pas été démarré |
| **Téléchargement** | Le fournisseur télécharge ; le pourcentage est le sien |
| **Sélection des fichiers** | Le fournisseur attend le choix des fichiers ; Link2NAS les sélectionne en général tous de lui-même |
| **Téléchargé** | Le fournisseur a fini, les liens ne sont pas encore préparés ; cet état est normalement très bref |
| **Prêt** | Les liens de téléchargement sont disponibles |
| **Terminé** | Les fichiers ont été remis à la destination |
| **Échoué** | Le job s'est arrêté sur une erreur |
| **Annulé** | Vous avez annulé le job |

Pour un job avec destination, la liste ajoute l'état du transfert : **Envoi** et un pourcentage, ou **Envoi échoué**.

Avec un NAS Synology, **Terminé** signifie que les tâches ont été créées dans Download Station. Le NAS peut encore être en train de télécharger : suivez-le sur le NAS.

## Le détail d'un job

Cliquez sur un job. Sur un ordinateur, le détail s'affiche à droite ; sur un écran étroit, il recouvre la liste.

<img src="../images/fr/07-tracking-jobs/02-detail.webp" alt="Détail d'un job en téléchargement : nom, statut, cycle Source, Débrideur et Destination, progression, actions disponibles et onglets" width="400">

En haut, le cycle montre les étapes : la source, le débrideur (le fournisseur) et la destination, chacune faite, en cours, à venir, en échec ou annulée. Les onglets donnent :

| Onglet | Contenu |
|---|---|
| **Résumé** | L'essentiel : fournisseur, destination, dates, erreur éventuelle |
| **Destination** | L'état du transfert et son message |
| **Fichiers** | La liste des fichiers |
| **Liens** | Les liens de téléchargement |
| **Technique** | Identifiants et valeurs utiles pour un diagnostic |

## Les actions

Seules les actions possibles pour le job sont proposées.

| Action | Effet | Disponible quand le job est… |
|---|---|---|
| **Démarrer** | Le confie au fournisseur | créé |
| **Actualiser** | Demande l'état au fournisseur | en cours chez le fournisseur |
| **Sélectionner tous les fichiers** | Valide la sélection chez le fournisseur | en attente de sélection |
| **Générer le lien** | Prépare le lien de téléchargement | téléchargé |
| **Copier le lien** ou **Tout copier** | Copie les liens | prêt |
| **Régénérer** | Demande un nouveau lien | prêt ou terminé, avec un seul fichier (sinon, fichier par fichier dans **Liens**) |
| **Envoyer** | Transfère vers une destination | prêt, et pas encore envoyé |
| **Renvoyer** | Recommence le transfert | terminé |
| **Autre destination** | Transfère ailleurs | prêt ou terminé, avec une autre destination disponible |
| **Cloner** | Relance la même source chez un autre fournisseur | si vous avez un autre fournisseur actif |
| **Arrêter le téléchargement** | Interrompt le transfert vers le stockage du serveur | en cours de transfert |
| **Annuler** | Arrête le job chez le fournisseur | pas encore terminé |
| **Redémarrer** | Relance le job | échoué ou annulé |
| **Supprimer** | Retire le job | dans tous les cas |

### Annuler ou supprimer ?

- **Annuler** retire le job chez le fournisseur et le garde dans la liste avec le statut **Annulé**. Ses liens ne sont plus disponibles. Il peut être redémarré après un court délai fixé par l'administrateur.
- **Supprimer** retire le job de Link2NAS, après confirmation. La fenêtre le rappelle : « Cette action est irréversible. Les fichiers téléchargés ne sont pas affectés. »

## Comprendre une erreur

Un job **Échoué** affiche la cause dans son détail, avec la marche à suivre. **Détail technique** montre le message reçu.

<img src="../images/fr/07-tracking-jobs/03-error.webp" alt="Détail d'un job échoué : message d'erreur en français, détail technique et bouton Redémarrer" width="400">

Si c'est le transfert qui a échoué, le job reste **Prêt** : les liens sont utilisables. Testez la destination dans **Paramètres**, puis envoyez de nouveau le job.

<img src="../images/fr/07-tracking-jobs/04-send-failed.webp" alt="Onglet Destination d'un job prêt dont l'envoi a échoué : état de l'envoi et message expliquant la cause" width="400">

## Limites connues

- Juste après un envoi, le statut s'affiche « Started » pendant quelques secondes.
- L'onglet **Technique** montre certaines valeurs en anglais, par exemple `single` ou `downloaded`.
- L'onglet **Destination** affiche en anglais le message d'un envoi échoué. L'encadré d'erreur, au-dessus, est en français.
- Un torrent refusé par Real-Debrid peut rester en **Téléchargement** : supprimez-le.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/07-tracking-jobs.md)

← Précédent : [6. Mode Liens uniquement](06-mode-liens-uniquement.md) · Suivant : [8. Recherche Prowlarr](08-recherche-prowlarr.md) →
<!-- nav:end -->
