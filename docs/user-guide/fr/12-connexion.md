<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/12-signing-in.md)

← Précédent : [11. Intégration qBittorrent](11-integration-qbittorrent.md) · Suivant : [13. Mon compte et mon espace](13-compte-et-espace.md) →
<!-- nav:end -->

# 12. Se connecter

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

La page de connexion ne montre que les méthodes activées sur votre instance. En mode mono-utilisateur, il n'y en a aucune : l'application s'ouvre directement (voir le [chapitre 18](18-mono-multi-utilisateur.md)).

<img src="../images/fr/12-signing-in/01-login.webp" alt="Page de connexion : adresse e-mail, mot de passe, Se connecter, mot de passe oublié, lien de connexion par e-mail et bouton de connexion OIDC" width="408">

## Avec votre mot de passe

Saisissez votre adresse dans **Email**, votre **Mot de passe**, puis cliquez sur **Se connecter**.

Par défaut, le mot de passe doit contenir au moins 10 caractères. L'administrateur peut exiger davantage ; les règles s'affichent lorsqu'un mot de passe est refusé.

## Mot de passe oublié

1. Cliquez sur **Mot de passe oublié ?**
2. Saisissez votre adresse et cliquez sur **Envoyer le lien de réinitialisation**.
3. Ouvrez le lien reçu et choisissez un nouveau mot de passe. Le lien est valable 2 heures par défaut, et une seule fois.

Ces deux liens par e-mail ne sont proposés que si l'envoi d'e-mails est configuré. La réponse est la même que l'adresse soit connue ou non.

## Lien de connexion par e-mail

**Recevoir un lien de connexion par email**, puis **Envoyer le lien de connexion** : le lien reçu vous connecte sans mot de passe. Il est valable 15 minutes par défaut.

Il n'est envoyé qu'à un compte actif, non expiré, dont l'adresse est vérifiée. Si rien n'arrive, vérifiez votre adresse depuis **Paramètres**, **Compte** (voir le [chapitre 13](13-compte-et-espace.md)) ou demandez à un administrateur.

## Invitation

Un nouveau compte reçoit en général un lien d'invitation. Ouvrez-le, choisissez votre mot de passe et cliquez sur **Activer le compte**. Le lien est valable 48 heures par défaut.

Si l'administrateur vous a donné un mot de passe temporaire, vous devez le changer à la connexion suivante.

## Connexion par un fournisseur d'identité (OIDC)

Si l'administrateur a configuré un service d'authentification unique, un bouton dédié apparaît. Votre compte est retrouvé par votre adresse e-mail, que ce service doit avoir vérifiée. Selon le réglage, un compte peut être créé à la première connexion.

## Cloudflare Access

Sur une instance placée derrière Cloudflare Access, vous pouvez être connecté avec l'identité déjà vérifiée par Cloudflare, par un bouton ou automatiquement. **Se connecter manuellement** permet alors d'utiliser une autre méthode.

## Durée de la session

Une session sans activité expire, après 30 minutes par défaut ; l'administrateur règle cette durée. Déconnectez-vous depuis la fenêtre de votre compte, en particulier sur un appareil partagé.

## En cas de problème

| Ce qui arrive | Cause probable |
|---|---|
| La connexion est refusée avec le bon mot de passe | Compte désactivé ou expiré |
| Les demandes sont refusées après plusieurs essais | La limite de tentatives est atteinte : patientez |
| Un lien est « invalide, expiré ou déjà utilisé » | Demandez-en un nouveau |

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/12-signing-in.md)

← Précédent : [11. Intégration qBittorrent](11-integration-qbittorrent.md) · Suivant : [13. Mon compte et mon espace](13-compte-et-espace.md) →
<!-- nav:end -->
