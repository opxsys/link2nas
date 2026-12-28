<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/01-overview.md)

Suivant : [2. Premier démarrage](02-premier-demarrage.md) →
<!-- nav:end -->

# 1. Présentation

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Link2NAS est une application web que vous hébergez vous-même. Vous lui confiez un lien magnet, un fichier `.torrent` ou un lien direct ; elle demande à un service de débridage (Real-Debrid ou AllDebrid) de télécharger à votre place, puis vous donne des liens de téléchargement ou envoie les fichiers sur votre NAS ou sur le stockage du serveur.

<img src="../images/fr/01-overview/01-home.webp" alt="Page Accueil : bandeau d'annonce, champ pour coller des liens, quatre compteurs, liste des jobs récents et menu latéral avec Accueil, Jobs, Paramètres et Menu" width="820">

## Les mots à connaître

| Terme | Signification |
|---|---|
| Job | Une demande de téléchargement et son suivi, de l'envoi du lien au résultat |
| Fournisseur | Le service qui télécharge à votre place : Real-Debrid ou AllDebrid |
| Destination | L'endroit où Link2NAS dépose les fichiers : un NAS Synology ou le stockage du serveur |
| Liens uniquement | Aucune destination : vous obtenez des liens et téléchargez vous-même |
| Instance | Votre installation de Link2NAS |

## Ce que Link2NAS n'est pas

- Ce n'est pas un client BitTorrent : c'est le fournisseur qui télécharge les torrents.
- Ce n'est pas un remplaçant de qBittorrent : l'interface compatible sert seulement à recevoir des envois d'autres outils (voir le chapitre 11).

## Les rôles

- Le **Super Admin** a tous les droits. Lui seul voit les pages **Administration** et **État du système**.
- L'**Utilisateur** gère ses jobs, ses fournisseurs, ses destinations et son compte.

Une instance peut aussi être réglée pour une seule personne, sans connexion : c'est le mode mono-utilisateur (voir le chapitre 18).

## Les pages

| Page | À quoi elle sert | Chapitre |
|---|---|---|
| **Accueil** | Envoyer des liens, voir les compteurs et les derniers jobs | 5 |
| **Jobs** | Suivre les jobs et agir sur eux | 7 |
| **Paramètres** | Fournisseurs, destinations, compte, apparence, clés API, notifications, Prowlarr, liens magnet, espace personnel | 4, 9, 10, 13 |
| **Prowlarr** | Chercher dans vos indexeurs, si Prowlarr est configuré | 8 |
| **Annonces** | Lire les messages des administrateurs | 17 |
| **Mes notifications** | Voir vos règles et les notifications envoyées | 9 |
| **Administration** | Régler l'instance | 14 à 17 |
| **État du système** | Vérifier la santé de l'instance | 17 |

## Par où commencer

- Vous découvrez Link2NAS : chapitres 2, 5 et 7.
- Vous voulez automatiser : chapitres 8 à 11.
- Vous administrez l'instance : chapitres 14 à 18.
- Quelque chose ne fonctionne pas : chapitre 19.

## Documents techniques

L'installation et les variables d'environnement sont décrites, en anglais, dans les guides [d'installation](../../INSTALL.md), [Docker](../../DOCKER.md) et de [configuration](../../CONFIGURATION.md). Les changements de chaque version sont dans les [notes de version](../../RELEASE_NOTES.md), et les défauts connus dans la [liste des problèmes connus](../../KNOWN_ISSUES.md).

Link2NAS v3.7.0-beta.11 est une version bêta.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/01-overview.md)

Suivant : [2. Premier démarrage](02-premier-demarrage.md) →
<!-- nav:end -->
