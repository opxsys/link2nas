<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/11-qbittorrent-integration.md)

← Précédent : [10. Clés API](10-cles-api.md) · Suivant : [12. Connexion](12-connexion.md) →
<!-- nav:end -->

# 11. Intégration qBittorrent : envoyer depuis Prowlarr

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Link2NAS imite une partie de l'interface de qBittorrent. Prowlarr peut ainsi lui envoyer des téléchargements comme à un client torrent. C'est le fournisseur qui télécharge : Link2NAS n'est pas un client BitTorrent.

Prowlarr est l'outil essayé. Sonarr, Radarr et les autres peuvent fonctionner, sans garantie.

## Préparer

- Un fournisseur par défaut actif (voir le [chapitre 4](04-fournisseurs-destinations.md)).
- Une clé API avec la portée « qBittorrent / Prowlarr » (voir le [chapitre 10](10-cles-api.md)).

## Réglages dans Prowlarr

Dans Prowlarr, ouvrez « Settings », « Download Clients », ajoutez un client « qBittorrent » et renseignez :

| Champ de Prowlarr | Valeur |
|---|---|
| Name | `Link2NAS`, ou ce que vous voulez |
| Host | Le nom ou l'adresse de votre serveur Link2NAS |
| Port | Le port par lequel vous ouvrez Link2NAS |
| URL Base | `/qbittorrent` |
| Username | N'importe quelle valeur : elle n'est pas vérifiée |
| Password | Votre clé API |
| Category | Facultatif |
| Use SSL | Coché si Link2NAS est servi en HTTPS |

Si le champ « URL Base » n'apparaît pas, affichez les options avancées. Cliquez sur « Test », puis enregistrez.

Le guide affiché dans Link2NAS (**Paramètres**, **Prowlarr**, **Envoyer depuis Prowlarr**) indique `/api/qbt` pour ce champ. Cette valeur est erronée : utilisez `/qbittorrent`.

## Ce qui se passe à l'envoi

- Un job est créé avec votre fournisseur par défaut et votre destination par défaut, ou en liens uniquement si vous n'en avez pas.
- Il démarre tout de suite, même si Prowlarr demande une mise en pause.
- La catégorie est notée mais ne change rien.
- Link2NAS ne renvoie pas à Prowlarr la liste ni l'avancement des téléchargements : suivez-les dans **Jobs**.

Le détail de la compatibilité est décrit, en anglais, dans [qBittorrent compatibility](../../QBITTORRENT_COMPATIBILITY.md) et dans le [guide Prowlarr](../../PROWLARR.md).

## En cas de problème

| Ce que vous voyez dans Prowlarr | Que faire |
|---|---|
| Le test échoue à la connexion | Vérifiez l'hôte, le port et « URL Base » |
| Le test échoue sur l'authentification | La clé est erronée ou révoquée |
| L'envoi est refusé | Vérifiez qu'un fournisseur par défaut est actif |

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/11-qbittorrent-integration.md)

← Précédent : [10. Clés API](10-cles-api.md) · Suivant : [12. Connexion](12-connexion.md) →
<!-- nav:end -->
