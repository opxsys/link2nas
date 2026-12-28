<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/10-api-keys.md)

← Précédent : [9. Notifications](09-notifications.md) · Suivant : [11. Intégration qBittorrent](11-integration-qbittorrent.md) →
<!-- nav:end -->

# 10. Clés API

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Une clé API permet à un autre logiciel d'agir en votre nom sans connaître votre mot de passe. Dans la beta.11, elle sert à un seul usage : « qBittorrent / Prowlarr », c'est-à-dire l'interface compatible décrite au [chapitre 11](11-integration-qbittorrent.md).

## Créer une clé

1. Ouvrez **Paramètres**, rubrique **Clés API**.
2. Cliquez sur **Créer une clé**.
3. Donnez un **Nom** qui dit où la clé sera utilisée, et cochez la portée.
4. Validez.

La clé complète s'affiche une seule fois. Copiez-la tout de suite dans le logiciel qui l'utilisera : après la fermeture de l'avis, elle ne sera plus affichée.

<img src="../images/fr/10-api-keys/02-new-key.webp" alt="Avis « Clé API créée — copiez-la maintenant » avec la clé complète, ici remplacée par un exemple, et le bouton Copier" width="760">

## Suivre et retirer les clés

La liste montre le début de chaque clé, sa portée, sa date de création et sa dernière utilisation.

<img src="../images/fr/10-api-keys/01-keys.webp" alt="Rubrique Clés API : deux clés avec leur début, leur portée, leurs dates et le bouton Révoquer" width="760">

- **Révoquer** désactive la clé immédiatement : le logiciel qui l'utilise est refusé.
- Une clé révoquée peut ensuite être supprimée définitivement.
- Une clé perdue ne peut pas être réaffichée : révoquez-la et créez-en une autre.

## Ce que ces clés ne font pas

Elles ne donnent pas accès à l'API principale de Link2NAS, qui demande une session de connexion (voir la [documentation de l'API](../../API.md), en anglais).

Traitez une clé comme un mot de passe : toute personne qui la détient peut lancer des téléchargements avec votre compte.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/10-api-keys.md)

← Précédent : [9. Notifications](09-notifications.md) · Suivant : [11. Intégration qBittorrent](11-integration-qbittorrent.md) →
<!-- nav:end -->
