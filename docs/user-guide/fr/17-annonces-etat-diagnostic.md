<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/17-announcements-status-diagnostics.md)

← Précédent : [16. SSO, proxy d'identité, e-mails et notifications](16-sso-email-notifications.md) · Suivant : [18. Modes mono-utilisateur et multi-utilisateur](18-mono-multi-utilisateur.md) →
<!-- nav:end -->

# 17. Annonces, état du système et diagnostic

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

## Les annonces vues par les utilisateurs

Les administrateurs peuvent diffuser des messages. Selon leurs réglages, une annonce apparaît :

- dans un bandeau en haut des pages, une à la fois, la plus grave d'abord ;
- sur la page **Annonces**, avec la mention **Non lue** tant qu'elle ne l'est pas.

Cliquez sur **Marquer lu**, ou sur **Accuser réception** quand un accusé vous est demandé. La croix du bandeau le masque seulement jusqu'au rechargement de la page.

<img src="../images/fr/17-announcements-status-diagnostics/01-banner.webp" alt="Page Annonces avec un bandeau en haut : messages des administrateurs, leur gravité, et les boutons pour les marquer lus ou accuser réception" width="853">

Il n'y a pas d'annonces en mode mono-utilisateur.

## Publier une annonce

Dans **Administration**, rubrique **Annonces**, vérifiez que le **Système d'annonces** est activé, puis cliquez sur **Nouvelle annonce**.

| Champ | Rôle |
|---|---|
| **Titre** et **Corps** | Le message |
| **Type** | **Actualité**, **Maintenance**, **Incident** ou **Sécurité** |
| **Gravité** | **Info**, **Avertissement** ou **Critique** |
| **Commence le** et **Se termine le** | Période d'affichage, facultative |
| **Actif (visible par les utilisateurs)** | Rend l'annonce visible ; coché à l'origine |
| **Afficher comme bandeau** | Affiche l'annonce en haut des pages |
| **Accusé de réception requis** | Demande une confirmation à chacun |
| **Suivre les ouvertures** | Enregistre qui a ouvert l'annonce |
| **Envoyer une notification par e-mail** | Ajoute un e-mail ; nécessite l'envoi d'e-mails |

<img src="../images/fr/17-announcements-status-diagnostics/02-new-announcement.webp" alt="Formulaire d'une nouvelle annonce : titre, corps, type, gravité, dates et options d'affichage, de suivi et d'e-mail" width="760">

Ensuite, **Modifier** la corrige, **Suivi** montre qui l'a ouverte, lue ou en a accusé réception, et **Supprimer** la retire.

## État du système

La page **État du système**, réservée au **Super admin**, donne l'état de santé en un coup d'œil : application, base de données, espace disque du serveur, informations sur l'instance et vérification des répertoires.

<img src="../images/fr/17-announcements-status-diagnostics/03-system-state.webp" alt="Page État du système : santé de l'application, de la base de données et du disque, informations sur l'instance et vérifications des répertoires" width="853">

Le disque indiqué est celui du serveur Link2NAS, pas celui de votre NAS.

Dans **Administration**, **Diagnostic** donne un résumé du même ordre, et **Événements** les alertes du système. Pour aller plus loin, consultez les journaux du serveur et le [chapitre 19](19-depannage-faq-limites.md).

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/17-announcements-status-diagnostics.md)

← Précédent : [16. SSO, proxy d'identité, e-mails et notifications](16-sso-email-notifications.md) · Suivant : [18. Modes mono-utilisateur et multi-utilisateur](18-mono-multi-utilisateur.md) →
<!-- nav:end -->
