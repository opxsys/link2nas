<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/15-instance-settings.md)

← Précédent : [14. Utilisateurs et permissions](14-utilisateurs-et-permissions.md) · Suivant : [16. SSO, proxy d'identité, e-mails et notifications](16-sso-email-notifications.md) →
<!-- nav:end -->

# 15. Réglages de l'instance

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

La page **Administration** est réservée au **Super admin**. Ses rubriques sont regroupées en quatre parties : personnes, accès, services et instance. La **Vue d'ensemble** résume l'état de l'instance et les comptes.

<img src="../images/fr/15-instance-settings/01-overview.webp" alt="Vue d'ensemble de l'administration : menu des rubriques à gauche, état des systèmes, nombre de comptes et configuration de l'instance" width="853">

Les utilisateurs sont décrits au [chapitre 14](14-utilisateurs-et-permissions.md), la connexion, les e-mails et l'envoi des notifications au [chapitre 16](16-sso-email-notifications.md), les annonces et le diagnostic au [chapitre 17](17-annonces-etat-diagnostic.md). Chaque formulaire a son bouton d'enregistrement.

## Général

**Nom de l'application** et **Accroche** personnalisent l'interface. **URL de base publique** sert aux liens d'invitation et aux e-mails : renseignez l'adresse que vos utilisateurs saisissent. Vide, l'adresse de la requête est utilisée.

## Sécurité

| Réglage | Valeur d'origine |
|---|---|
| **Jeton d'invitation** | 48 heures |
| **Jeton de réinitialisation du mot de passe** | 2 heures |
| **Jeton de connexion magique** | 15 minutes |
| **Jeton de vérification d'e-mail** | 24 heures |
| **Inactivité de session** | 30 minutes ; 0 la désactive |
| **Longueur minimale** du mot de passe | 10 caractères |

Vous pouvez aussi exiger une majuscule, une minuscule, un chiffre ou un caractère spécial. L'onglet **Limites de débit** montre les compteurs qui freinent les essais répétés ; les réinitialiser débloque une personne.

<img src="../images/fr/15-instance-settings/02-security.webp" alt="Rubrique Sécurité : durées des liens et des sessions, et politique de mot de passe" width="760">

## Délais

Les **Délais de redémarrage** fixent le temps à attendre avant de relancer un job annulé : 10 secondes par défaut, 60 pour Real-Debrid et 8 pour AllDebrid.

## Exécution

Trois tâches de fond font avancer l'instance. Elles sont toutes activées à l'origine.

| Tâche | Rôle |
|---|---|
| **Orchestrateur de jobs** | Actualise les jobs, prépare les liens et envoie vers la destination |
| **Worker de téléchargement local** | Télécharge vers le stockage du serveur |
| **Dispatcher de notifications** | Remet les notifications aux canaux |

<img src="../images/fr/15-instance-settings/03-runtime.webp" alt="Rubrique Exécution : les trois tâches de fond avec leur activation, leur intervalle, leur dernière exécution et les options de l'orchestrateur" width="760">

Désactiver l'orchestrateur ou **Actualisation auto des liens** fige les jobs : ils n'avancent plus seuls. Dans le doute, gardez les valeurs d'origine.

## Prowlarr API

Une configuration Prowlarr globale sert à tous les comptes qui n'ont pas la leur : activez-la, renseignez l'adresse et la clé, puis testez la connexion (voir le [chapitre 8](08-recherche-prowlarr.md)). Elle donne à tous ces comptes les indexeurs de ce Prowlarr.

## Nettoyage

Le nettoyage supprime de Link2NAS les anciens enregistrements. Il ne touche pas aux fichiers déjà transférés.

| Élément | Conservation d'origine |
|---|---|
| **Jobs terminés** et **Jobs échoués** | 30 jours |
| **Jobs annulés** | 15 jours |
| **Jetons expirés** et **Fichiers torrent temporaires** | 7 jours |

Il n'est pas automatique : cliquez sur **Lancer le nettoyage maintenant**. La variable `CLEANUP_ENABLED` permet de l'interdire.

<img src="../images/fr/15-instance-settings/04-cleanup.webp" alt="Rubrique Nettoyage : durées de conservation et bouton Lancer le nettoyage maintenant" width="760">

## Événements

**Événements système** liste les alertes émises par l'instance elle-même.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/15-instance-settings.md)

← Précédent : [14. Utilisateurs et permissions](14-utilisateurs-et-permissions.md) · Suivant : [16. SSO, proxy d'identité, e-mails et notifications](16-sso-email-notifications.md) →
<!-- nav:end -->
