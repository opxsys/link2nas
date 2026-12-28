<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/16-sso-email-notifications.md)

← Précédent : [15. Réglages de l'instance](15-reglages-instance.md) · Suivant : [17. Annonces, état du système et diagnostic](17-annonces-etat-diagnostic.md) →
<!-- nav:end -->

# 16. SSO, proxy d'identité, e-mails et notifications

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Ces réglages sont réservés au **Super admin**, dans **Administration**. La connexion unique et le proxy d'identité n'existent pas en mode mono-utilisateur.

## SSO / OIDC

Vos utilisateurs se connectent avec un compte d'un service compatible OpenID Connect, par exemple Keycloak.

1. Dans **SSO / OIDC**, cliquez sur **Ajouter un fournisseur OIDC**.
2. Renseignez le **Nom**, le **Slug** (un identifiant court), l'**URL de l'émetteur**, le **Client ID** et le **Client secret** fournis par le service.
3. Déclarez chez ce service l'adresse de retour affichée sous **URI de redirection / Callback URL**.
4. Au besoin, réglez le **Libellé du bouton**, les domaines autorisés et la création automatique des comptes.
5. Laissez **Activé** coché, cliquez sur **Enregistrer le fournisseur**, puis sur **Tester la découverte**.

<img src="../images/fr/16-sso-email-notifications/01-oidc.webp" alt="Formulaire d'un fournisseur OIDC : nom, slug, URL de l'émetteur, identifiants du client, adresse de retour, libellé du bouton et domaines autorisés" width="536">

- L'adresse e-mail transmise doit être déclarée vérifiée par le service.
- Un compte existant est rattaché par cette adresse à la première connexion.
- **Créer automatiquement les utilisateurs à la première connexion** crée les comptes inconnus, avec le rôle Utilisateur. Les domaines autorisés limitent cette création.

## Proxy d'identité

Seul Cloudflare Access est pris en charge : Cloudflare protège l'application et transmet à Link2NAS une identité signée.

Renseignez le **Domaine d'équipe** et l'**Audience (AUD)** de votre application Cloudflare, cochez **Activé**, puis testez la connexion. La case « Connexion automatique » évite la page de connexion. Ici, les domaines autorisés limitent toutes les connexions.

Le proxy d'identité et un fournisseur OIDC ne peuvent pas être actifs en même temps.

## E-mails

L'onglet **SMTP** active l'envoi : **Hôte**, **Port**, identifiants, **E-mail expéditeur** et **Nom expéditeur**, avec **Utiliser STARTTLS** ou **Utiliser SSL/TLS**, jamais les deux. **Envoyer un e-mail de test** vérifie la configuration.

<img src="../images/fr/16-sso-email-notifications/02-smtp.webp" alt="Configuration SMTP : activation, hôte, port, identifiants, expéditeur, chiffrement, enregistrement et e-mail de test" width="760">

Tant que l'envoi n'est pas configuré, il n'y a ni mot de passe oublié, ni lien de connexion, ni notification par e-mail. Les liens d'invitation se copient à la main.

### Modèles d'e-mail

L'onglet **Modèles d'e-mail** permet de modifier chaque message, dans chaque langue : **Objet** et **Corps**, avec les variables proposées. **Aperçu** montre le résultat, **Rétablir par défaut** annule vos changements.

<img src="../images/fr/16-sso-email-notifications/03-template.webp" alt="Modèle d'e-mail d'invitation : choix du modèle et de la langue, variables disponibles, objet, corps et boutons d'aperçu et de rétablissement" width="760">

## Envoi des notifications

**Âge maximal d’un événement** (24 heures à l'origine) : au-delà, une notification en attente n'est plus envoyée. L'envoi lui-même est assuré par le **Dispatcher de notifications** (voir le [chapitre 15](15-reglages-instance.md)). Chaque utilisateur choisit ses canaux et ses règles ([chapitre 9](09-notifications.md)).

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/16-sso-email-notifications.md)

← Précédent : [15. Réglages de l'instance](15-reglages-instance.md) · Suivant : [17. Annonces, état du système et diagnostic](17-annonces-etat-diagnostic.md) →
<!-- nav:end -->
