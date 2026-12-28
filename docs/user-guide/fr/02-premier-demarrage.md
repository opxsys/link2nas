<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/02-first-run.md)

← Précédent : [1. Présentation](01-presentation.md) · Suivant : [3. Interface, thèmes et accessibilité](03-interface-themes-accessibilite.md) →
<!-- nav:end -->

# 2. Premier démarrage

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Ce chapitre vous conduit d'une installation neuve à un premier lien prêt à télécharger. Vous allez créer le compte administrateur, déclarer un fournisseur et envoyer un lien. Vous pourrez ensuite, si vous le souhaitez, ajouter une destination.

## Avant de commencer

Il vous faut :

- une instance Link2NAS installée et démarrée : voyez les guides [d'installation](../../INSTALL.md) et [Docker](../../DOCKER.md), rédigés en anglais. Avec Docker Compose, tous les services démarrent ensemble, dont le planificateur (`scheduler`) qui suit l'avancement des jobs ;
- l'adresse de cette instance, par exemple `https://link2nas.example.test` ;
- un compte chez Real-Debrid ou AllDebrid, et sa clé API, disponible dans votre espace chez ce fournisseur ;
- facultatif : un NAS Synology, si vous voulez que les fichiers y soient envoyés.

> Attention : tant qu'aucun compte n'existe, la première personne qui ouvre la page peut créer le compte administrateur. Créez-le dès le premier démarrage, avant de rendre l'instance accessible depuis l'extérieur.

## Créer le compte administrateur

Ouvrez l'adresse de votre instance. Tant qu'aucun compte n'existe, la page **Installation initiale** s'affiche.

<img src="../images/fr/02-first-run/01-admin-account.webp" alt="Formulaire Installation initiale rempli : nom affiché, adresse e-mail, mot de passe saisi deux fois, langue Français et bouton Créer l'administrateur" width="408">

1. Renseignez **Nom affiché (optionnel)**, **Email** et **Mot de passe**, puis saisissez à nouveau le mot de passe dans **Confirmer le mot de passe**.
2. Choisissez la **Langue** de l'interface.
3. Cliquez sur **Créer l'administrateur**.

Le mot de passe doit compter au moins 10 caractères (réglage par défaut). Vous êtes aussitôt connecté et arrivez sur la page **Accueil**. Ce premier compte est celui du super administrateur : il a tous les droits sur l'instance.

## Ajouter un fournisseur

Le fournisseur est le service qui télécharge à votre place. Tant qu'aucun fournisseur n'est actif, l'accueil affiche les étapes restantes sous le titre **Avant votre premier job**.

<img src="../images/fr/02-first-run/02-before-first-job.webp" alt="Liste Avant votre premier job : compte créé, puis le fournisseur à ajouter et la destination facultative, chacun avec un bouton Configurer" width="760">

1. En face de **Ajoutez ou activez un fournisseur**, cliquez sur **Configurer**. La page **Paramètres** s'ouvre sur la rubrique **Fournisseurs**.
2. Cliquez sur **Ajouter un fournisseur**.
3. Remplissez la fenêtre :
   - **Nom** : un nom qui vous permet de le reconnaître, par exemple « Mon Real-Debrid » ;
   - **Type de fournisseur** : Real-Debrid ou AllDebrid ;
   - **Clé API** : la clé copiée depuis votre espace chez le fournisseur ;
   - laissez **Activé** coché et cochez **Par défaut**.
4. Cliquez sur **Ajouter un fournisseur**.

<img src="../images/fr/02-first-run/03-add-provider.webp" alt="Fenêtre Ajouter un fournisseur : nom Mon Real-Debrid, type Real-Debrid, clé API masquée, cases Activé et Par défaut cochées" width="448">

La clé est enregistrée chiffrée et n'est plus affichée ensuite.

> Remarque : la clé n'est pas vérifiée à l'enregistrement. Si elle est erronée, le premier job vous le signale (voir [En cas de problème](#en-cas-de-problème)).

## Envoyer votre premier lien

Revenez à la page **Accueil**. La zone **Collez un ou plusieurs liens magnet ou URL** est le point d'entrée de Link2NAS.

1. Collez un lien magnet ou une URL. Pour en envoyer plusieurs, mettez-en un par ligne.
2. Lisez la ligne placée sous la zone : elle indique ce que vous obtiendrez et par quel fournisseur. Sans destination, il s'agit de liens de téléchargement.
3. Cliquez sur **Envoyer**.

<img src="../images/fr/02-first-run/04-first-link.webp" alt="Zone de dépôt contenant un lien magnet, avec le bouton Envoyer et la mention Vers des liens de téléchargement via Mon Real-Debrid" width="760">

Link2NAS crée le job, le démarre et affiche le résultat de l'envoi.

<img src="../images/fr/02-first-run/05-submission-result.webp" alt="Résultat de l'envoi : un job créé et démarré, avec le lien Voir le job" width="760">

Cliquez sur **Voir le job**, ou ouvrez la page **Jobs** depuis le menu. Le statut évolue tout seul : il est inutile de recharger la page. La durée dépend du fournisseur et du fichier.

Quand le statut passe à **Prêt**, ouvrez l'onglet **Liens** : vos liens de téléchargement s'y trouvent.

<img src="../images/fr/02-first-run/06-job-links.webp" alt="Détail d'un job au statut Prêt : les étapes Source, Débrideur et Destination sont terminées, avec les boutons Copier le lien, Régénérer, Annuler et Supprimer, et l'onglet Liens ouvert" width="360">

- **Copier le lien** copie le lien de téléchargement.
- **Régénérer** demande un nouveau lien au fournisseur.

> Remarque : juste après l'envoi, le statut peut afficher « Started », en anglais, pendant quelques secondes.

## Ajouter une destination (facultatif)

Sans destination, Link2NAS vous remet des liens : c'est le mode **Liens uniquement**. Avec une destination, il y envoie les fichiers : soit sur un NAS Synology, soit dans le stockage local du serveur qui exécute Link2NAS.

### Autoriser le stockage local

Le stockage local demande l'autorisation **Espace local**, que le premier administrateur n'a pas d'office. Sans elle, seul le NAS Synology est proposé, avec ce message :

<img src="../images/fr/02-first-run/07-local-space-missing.webp" alt="Champ Type de destination limité à Synology NAS, suivi d'un message indiquant que l'espace local n'est pas accordé au compte" width="430">

Pour vous accorder cette autorisation :

1. Ouvrez la page **Administration**, puis la rubrique **Utilisateurs**.
2. En face de votre compte, cliquez sur **Modifier**.
3. Cochez **Espace local**, puis cliquez sur **Enregistrer les modifications**.

<img src="../images/fr/02-first-run/08-grant-local-space.webp" alt="Cases Super admin, Actif, E-mail vérifié et Espace local, cette dernière cochée, au-dessus du bouton Enregistrer les modifications" width="760">

### Créer la destination

1. Ouvrez la page **Paramètres**, rubrique **Destinations**, et cliquez sur **Ajouter une destination**.
2. Saisissez un **Nom**, choisissez « Local » dans **Type de destination**, puis indiquez un **Chemin de base (relatif)**, par exemple `telechargements`.
3. Cochez **Par défaut** pour que les nouveaux jobs y soient envoyés.
4. Cliquez sur **Ajouter une destination**.

<img src="../images/fr/02-first-run/09-local-destination.webp" alt="Fenêtre Ajouter une destination : nom Stockage du serveur, type Local, chemin de base telechargements, cases Activé et Par défaut cochées" width="448">

Pour un NAS Synology, choisissez ce type, puis renseignez **URL Synology**, **Nom d'utilisateur** et **Mot de passe**.

## En mode mono-utilisateur

Une instance peut être configurée pour une seule personne, avec la variable `LINK2NAS_SINGLE_USER_MODE=true` (voir le guide de [configuration](../../CONFIGURATION.md), en anglais). Le premier démarrage diffère alors sur trois points :

- il n'y a ni création de compte ni connexion : Link2NAS s'ouvre directement sur l'accueil, et vous commencez par ajouter un fournisseur ;
- toute personne qui atteint l'adresse a tous les droits : protégez l'accès, par exemple en le limitant à votre réseau local ou en plaçant l'instance derrière un proxy qui demande une authentification ;
- l'autorisation de stockage local ne peut pas être accordée, car la rubrique des utilisateurs n'existe pas dans ce mode. Seul le NAS Synology est alors proposé.

## En cas de problème

| Ce que vous constatez | Que faire |
|---|---|
| La page **Installation initiale** ne s'affiche pas | Un compte existe déjà : identifiez-vous avec **Se connecter**. |
| « Le mot de passe doit contenir au moins 10 caractères. » | Choisissez un mot de passe plus long. |
| Job **Échoué**, avec « Le fournisseur refuse la clé d’accès. » | Corrigez la clé dans **Paramètres**, rubrique **Fournisseurs**, puis cliquez sur **Redémarrer** dans le détail du job. |
| Le statut du job ne change jamais | Vérifiez que le service `scheduler` est démarré (`docker compose ps`). En attendant, le bouton **Actualiser** du job interroge le fournisseur. |

---

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/02-first-run.md)

← Précédent : [1. Présentation](01-presentation.md) · Suivant : [3. Interface, thèmes et accessibilité](03-interface-themes-accessibilite.md) →
<!-- nav:end -->
