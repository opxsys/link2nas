<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/04-providers-destinations.md)

← Précédent : [3. Interface, thèmes et accessibilité](03-interface-themes-accessibilite.md) · Suivant : [5. Accueil et création de jobs](05-creer-des-jobs.md) →
<!-- nav:end -->

# 4. Fournisseurs et destinations

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Le fournisseur télécharge à votre place. La destination reçoit les fichiers. Chaque utilisateur configure les siens dans **Paramètres** ; ils ne sont pas partagés avec les autres comptes.

## Les fournisseurs

Link2NAS prend en charge Real-Debrid et AllDebrid. Il vous faut un compte chez le service choisi et sa clé API.

<img src="../images/fr/04-providers-destinations/01-providers.webp" alt="Rubrique Fournisseurs : deux profils avec leurs badges Actif, Par défaut et Clé API définie, et les boutons Modifier, Tester, Désactiver et Supprimer" width="760">

### Ajouter ou modifier

L'ajout est décrit au [chapitre 2](02-premier-demarrage.md). Vous pouvez créer plusieurs profils, par exemple un par service.

Le bouton **Modifier** ouvre le profil. Le type ne peut plus être changé ; laissez le champ de la clé vide pour conserver la clé actuelle, puis cliquez sur **Enregistrer les modifications**.

<img src="../images/fr/04-providers-destinations/02-edit-provider.webp" alt="Fenêtre de modification d'un fournisseur : nom, type non modifiable, clé API à laisser vide pour la conserver, cases Activé et Par défaut" width="448">

La clé est enregistrée chiffrée. Elle n'est pas vérifiée à l'enregistrement : utilisez **Tester**.

### Tester

Le test interroge le fournisseur. Une réussite affiche **Connecté**, suivi du nom de votre compte. Lorsque le fournisseur communique la fin de votre abonnement, elle est ensuite affichée sur le profil :

| Affichage | Signification |
|---|---|
| **Expire** et une date | Fin de l'abonnement |
| **Expire bientôt** | Il reste 7 jours ou moins |
| **Expiré** | La date est dépassée |

### Par défaut, désactiver, supprimer

- Le fournisseur **Par défaut** est utilisé pour les nouveaux envois. **Définir par défaut** le remplace.
- **Désactiver** conserve le profil sans l'utiliser. Pour désactiver le fournisseur par défaut, désignez-en d'abord un autre, s'il en reste.
- **Supprimer** est définitif. Les jobs existants qui l'ont utilisé ne sont pas supprimés.

Sans fournisseur actif, aucun job ne peut être lancé.

## Les destinations

Une destination est facultative. Sans destination par défaut, les nouveaux jobs sont en « Liens uniquement » (voir le [chapitre 6](06-mode-liens-uniquement.md)).

<img src="../images/fr/04-providers-destinations/03-destinations.webp" alt="Rubrique Destinations : un NAS Synology et le stockage du serveur, avec leurs boutons Modifier, Tester et Supprimer" width="760">

### NAS Synology

Link2NAS confie les liens à Download Station, sur le NAS, qui télécharge lui-même les fichiers. Le compte indiqué doit avoir accès à Download Station et à File Station, et le NAS doit pouvoir joindre le fournisseur.

Cliquez sur **Ajouter une destination**, choisissez le type Synology, puis renseignez :

| Champ | Contenu |
|---|---|
| **Nom** | Le nom affiché dans Link2NAS |
| **URL Synology** | L'adresse de votre NAS, joignable depuis le serveur Link2NAS |
| **Nom d'utilisateur** et **Mot de passe** | Un compte du NAS |
| **Dossier de destination (optionnel)** | Le chemin où déposer les fichiers, par exemple `downloads` ou `video/films`. Il commence par un dossier partagé qui existe déjà ; les sous-dossiers des fichiers sont créés |
| **Vérifier le certificat SSL** | À laisser coché, sauf certificat autosigné que vous connaissez |
| **Activé** et **Par défaut** | Utiliser le profil ; y envoyer les nouveaux jobs |

<img src="../images/fr/04-providers-destinations/04-add-synology.webp" alt="Fenêtre Ajouter une destination de type Synology : nom, URL, nom d'utilisateur, mot de passe, dossier de destination et vérification du certificat SSL" width="448">

Utilisez de préférence un compte du NAS dédié à Link2NAS, limité au dossier de téléchargement.

### Stockage du serveur

La destination locale range les fichiers sur le serveur, dans votre espace personnel. Renseignez le champ **Chemin de base (relatif)**, par exemple `downloads`.

Ce type n'est proposé que si votre compte a le droit d'utiliser l'espace local. Un Super Admin l'accorde dans **Administration**, **Utilisateurs** ; le premier administrateur ne l'a pas non plus au départ (voir le [chapitre 2](02-premier-demarrage.md)).

### Tester, modifier, supprimer

- **Tester** vérifie l'accès. Pour le stockage du serveur, le test crée le dossier et y écrit un fichier provisoire.
- La destination par défaut reçoit les nouveaux envois ; vous pouvez en choisir une autre à chaque envoi.
- **Supprimer** retire le profil, pas les fichiers déjà transférés.

## En cas de problème

| Ce que vous voyez | Que faire |
|---|---|
| **Test échoué** sur un fournisseur | Vérifiez la clé API et l'abonnement. Ouvrez **Détail technique** pour la réponse reçue. |
| Test échoué sur un NAS | Vérifiez l'adresse, le compte, le certificat, et que le serveur Link2NAS atteint le NAS. |
| Le type local n'est pas proposé | Votre compte n'a pas le droit d'utiliser l'espace local. |

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/04-providers-destinations.md)

← Précédent : [3. Interface, thèmes et accessibilité](03-interface-themes-accessibilite.md) · Suivant : [5. Accueil et création de jobs](05-creer-des-jobs.md) →
<!-- nav:end -->
