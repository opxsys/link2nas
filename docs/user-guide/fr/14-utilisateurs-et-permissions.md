<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/14-users-and-permissions.md)

← Précédent : [13. Mon compte et mon espace](13-compte-et-espace.md) · Suivant : [15. Réglages de l'instance](15-reglages-instance.md) →
<!-- nav:end -->

# 14. Utilisateurs et permissions

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Cette partie est réservée au **Super admin**, dans **Administration**, rubrique **Utilisateurs**. Elle n'existe pas en mode mono-utilisateur.

## Les droits

| Droit | Effet |
|---|---|
| Utilisateur | Gère ses jobs, fournisseurs, destinations, notifications, clés et compte |
| **Super admin** | Tout, plus l'administration de l'instance et l'état du système |
| **Espace local** | Autorise la destination « stockage du serveur » et la page **Mon espace** |

L'espace local n'est accordé à personne par défaut, pas même au premier administrateur.

## La liste des comptes

Filtrez par état (**Actif**, **Désactivé**, **Super admin**, **Non vérifiés**, **Expiré**) ou cherchez par adresse ou par nom.

<img src="../images/fr/14-users-and-permissions/01-users.webp" alt="Liste des utilisateurs : filtres, recherche, comptes avec leur rôle, leur état et leurs boutons Modifier et Actions" width="853">

## Créer un compte

1. Cliquez sur **Créer un utilisateur**.
2. Choisissez comment le mot de passe sera fixé :
   - **Lien d'invitation** : la personne choisit elle-même son mot de passe ;
   - **Définir le mot de passe maintenant** : vous le fixez, avec la possibilité de **Forcer le changement de mot de passe à la prochaine connexion**.
3. Renseignez l'adresse (**Email**), le **Nom affiché** et la **Langue**.
4. Au besoin, limitez la période avec **Valide depuis** et **Expiration du compte**, et cochez **Super admin**, **Marquer l'e-mail comme vérifié** ou **Peut utiliser l'espace local**.
5. Validez.

<img src="../images/fr/14-users-and-permissions/02-create-user.webp" alt="Formulaire de création d'un utilisateur : choix entre lien d'invitation et mot de passe immédiat, adresse, nom, langue, dates de validité et droits" width="760">

Sans envoi d'e-mails configuré, le lien d'invitation s'affiche après la création : copiez-le et transmettez-le par un moyen sûr.

## Modifier un compte

**Modifier** permet de changer les droits, les dates et l'état **Actif**. **Réinitialiser le mot de passe** fixe un mot de passe temporaire, à changer à la connexion suivante.

Le menu **Actions** propose, selon le compte :

- **Désactiver le compte** ou **Activer le compte** ;
- **Marquer l'e-mail comme vérifié** ;
- **Copier le lien d'invitation** ou **Envoyer l'e-mail d'invitation** ;
- **Copier le lien de réinitialisation du mot de passe** ou **Envoyer l'e-mail de réinitialisation du mot de passe** ;
- **Supprimer l'utilisateur**.

<img src="../images/fr/14-users-and-permissions/03-actions.webp" alt="Menu Actions d'un compte : désactiver, copier ou envoyer les liens d'invitation et de réinitialisation, supprimer l'utilisateur" width="384">

## Désactiver ou supprimer ?

- **Désactiver** bloque la connexion et garde les données.
- **Supprimer** est définitif : le compte disparaît avec ses jobs et ses réglages. Les fichiers déjà transférés sur un NAS ou sur le serveur ne sont pas effacés.
- Le menu **Actions** refuse de désactiver ou de supprimer votre propre compte.

> ⚠️ Attention : la fenêtre **Modifier** ne vous protège pas. Sur votre propre compte, décocher **Super admin** vous retire l'administration, et décocher **Actif** vous ferme l'accès. S'il ne reste aucun autre super admin, personne ne peut le rétablir depuis l'interface. Gardez au moins deux comptes **Super admin**, ou ne modifiez pas ces deux cases sur le vôtre.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/14-users-and-permissions.md)

← Précédent : [13. Mon compte et mon espace](13-compte-et-espace.md) · Suivant : [15. Réglages de l'instance](15-reglages-instance.md) →
<!-- nav:end -->
