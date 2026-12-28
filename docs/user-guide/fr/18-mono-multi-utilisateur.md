<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/18-single-multi-user.md)

← Précédent : [17. Annonces, état du système et diagnostic](17-annonces-etat-diagnostic.md) · Suivant : [19. Dépannage, FAQ et limites connues](19-depannage-faq-limites.md) →
<!-- nav:end -->

# 18. Modes mono-utilisateur et multi-utilisateur

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Le mode se choisit à l'installation, par la variable `LINK2NAS_SINGLE_USER_MODE` (voir la [documentation de configuration](../../CONFIGURATION.md#single-user-mode), en anglais). Par défaut, l'instance est multi-utilisateur.

> ⚠️ Attention : le mode mono-utilisateur ne demande aucune connexion. Toute personne qui peut ouvrir l'adresse de l'instance a tous les droits. Réservez-le à un réseau de confiance, ou placez devant Link2NAS une protection d'accès (VPN, proxy avec authentification).

## Ce qui change

| | Multi-utilisateur | Mono-utilisateur |
|---|---|---|
| Connexion | Obligatoire | Aucune |
| Premier démarrage | Création du compte administrateur | Compte créé automatiquement |
| Comptes et rôles | Autant que nécessaire | Un seul, **Super admin** |
| **Utilisateurs** et **Annonces** | Disponibles | Absents |
| **SSO / OIDC** et **Proxy d'identité** | Disponibles | Absents |
| Changement de mot de passe | Disponible | Désactivé |
| Stockage sur le serveur | Selon le droit de chaque compte | Ne peut pas être autorisé |

Les fournisseurs, les destinations, les jobs, Prowlarr, qBittorrent, les notifications et les clés API fonctionnent de la même façon.

<img src="../images/fr/18-single-multi-user/01-admin.webp" alt="Administration en mode mono-utilisateur : le menu ne contient ni Utilisateurs, ni Annonces, ni SSO, ni proxy d'identité" width="853">

## Lequel choisir ?

- Mono-utilisateur : vous êtes seul, sur un réseau que vous maîtrisez.
- Multi-utilisateur : plusieurs personnes, ou une instance accessible depuis l'extérieur.

## Changer de mode

Ne changez pas le mode d'une instance déjà utilisée : aucune migration n'est prévue. En revenant au multi-utilisateur, le compte créé automatiquement n'a pas de mot de passe et ne permet pas d'administrer l'instance. Pour changer proprement, repartez d'une base vide.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/18-single-multi-user.md)

← Précédent : [17. Annonces, état du système et diagnostic](17-annonces-etat-diagnostic.md) · Suivant : [19. Dépannage, FAQ et limites connues](19-depannage-faq-limites.md) →
<!-- nav:end -->
