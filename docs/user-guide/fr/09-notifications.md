<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/09-notifications.md)

← Précédent : [8. Recherche Prowlarr](08-recherche-prowlarr.md) · Suivant : [10. Clés API](10-cles-api.md) →
<!-- nav:end -->

# 9. Notifications

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Link2NAS peut vous prévenir par e-mail, avec Gotify ou par webhook. Il faut deux choses : un canal, qui dit par où envoyer, et une règle, qui dit quoi envoyer. Sans règle, rien n'est envoyé. Tout se règle dans **Paramètres**, rubrique **Notifications**.

<img src="../images/fr/09-notifications/01-settings.webp" alt="Rubrique Notifications : les canaux Gotify et webhook avec leurs boutons Modifier, Tester et Supprimer, puis les règles de notification" width="760">

## Créer un canal

Cliquez sur **Ajouter un canal**, donnez un **Nom** et choisissez le **Type de canal**.

| Type | À renseigner | Remarques |
|---|---|---|
| **Email** | Rien d'obligatoire ; **Destinataire personnalisé** au besoin | Sans destinataire, l'e-mail de votre compte. Demande que l'administrateur ait configuré l'envoi d'e-mails |
| Gotify | **URL du serveur** et **Jeton d'application** | La priorité suit la gravité de l'événement |
| Webhook | L'adresse à appeler, la **Méthode** (POST ou PUT) et, au besoin, des **En-têtes (JSON)** | Voir le format ci-dessous |

<img src="../images/fr/09-notifications/02-add-channel.webp" alt="Fenêtre Ajouter un canal de type Gotify : nom, type de canal, URL du serveur, jeton d'application et case Activé" width="448">

Enregistrez, puis cliquez sur **Tester** : un message d'essai part immédiatement.

Supprimer un canal supprime aussi les règles qui l'utilisent ; Link2NAS vous en avertit.

## Créer une règle

Cliquez sur **Ajouter une règle** et choisissez :

- le **Canal** ;
- la **Gravité minimale** : **Info**, **Avertissement**, **Erreur** ou **Critique** ;
- les **Types d'événements** ; aucun coché signifie tous ;
- la **Limite de fréquence par heure** ; 0 signifie sans limite.

Les types d'événements sont affichés sous leur nom technique :

| Type | Envoyé quand… |
|---|---|
| `job.created` | un job est créé |
| `job.started` | le fournisseur l'a pris en charge |
| `job.ready` | le fournisseur a fini |
| `job.links_ready` | les liens sont prêts |
| `job.completed` | les fichiers ont été remis à la destination |
| `job.cancelled` | le job est annulé |
| `provider.failed` | le fournisseur signale une erreur |
| `destination.failed` | le transfert échoue |

## Suivre les envois

La page **Mes notifications**, ouverte depuis le menu, résume vos règles, les événements du jour et les livraisons en échec ou en attente. Sous **Événements récents**, chaque envoi porte son état : **Envoyé**, **En attente**, **En cours de réessai**, **Échoué** ou **Expiré**. Un envoi qui échoue est retenté ; un événement trop ancien, selon le réglage de l'administrateur, n'est plus envoyé et passe à **Expiré**.

<img src="../images/fr/09-notifications/03-my-notifications.webp" alt="Page Mes notifications : compteurs, règles activées, événements récents avec leur état et envoi d'une notification de test" width="853">

## Format d'un webhook

Link2NAS envoie un objet JSON et attend une réponse `2xx` en moins de 8 secondes. Les champs principaux sont `app` (toujours `link2nas`), `type`, `severity`, `title`, `message`, `job_id`, `status`, `created_at` et `payload`, qui complète l'événement.

## Limites connues

- Les titres et les messages envoyés à vos canaux sont rédigés en anglais, quelle que soit votre langue. La page **Mes notifications**, elle, les affiche dans votre langue.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/09-notifications.md)

← Précédent : [8. Recherche Prowlarr](08-recherche-prowlarr.md) · Suivant : [10. Clés API](10-cles-api.md) →
<!-- nav:end -->
