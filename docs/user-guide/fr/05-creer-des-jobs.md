<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/05-creating-jobs.md)

← Précédent : [4. Fournisseurs et destinations](04-fournisseurs-destinations.md) · Suivant : [6. Mode Liens uniquement](06-mode-liens-uniquement.md) →
<!-- nav:end -->

# 5. Créer des jobs

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Un job est une demande de téléchargement. Ce chapitre montre les façons d'en créer. Il vous faut au moins un fournisseur actif (voir le [chapitre 4](04-fournisseurs-destinations.md)).

## Ce que vous pouvez envoyer

| Source | Forme |
|---|---|
| Lien magnet | Une adresse qui commence par `magnet:?` |
| Lien direct | Une adresse `http://` ou `https://` d'un fichier, chez un hébergeur pris en charge par votre fournisseur |
| Fichier torrent | Un fichier `.torrent` de votre appareil |

Une adresse web qui se termine par `.torrent` est traitée comme un lien direct : le fournisseur reçoit l'adresse, pas le contenu du torrent. Téléchargez plutôt le fichier sur votre appareil, puis envoyez-le.

## Depuis l'Accueil

1. Collez un ou plusieurs liens dans la zone, un par ligne. Les lignes identiques ne comptent qu'une fois.
2. Lisez la ligne sous la zone : **Vers** une destination, **via** un fournisseur.
3. Pour changer l'une ou l'autre pour cet envoi, cliquez sur **Modifier**.
4. Cliquez sur **Envoyer**.

<img src="../images/fr/05-creating-jobs/01-drop.webp" alt="Accueil : deux liens collés dans la zone, les listes Fournisseur et Destination ouvertes et le bouton Envoyer" width="760">

## Le résultat de l'envoi

Sous la zone, chaque ligne envoyée reçoit son résultat.

<img src="../images/fr/05-creating-jobs/02-outcome.webp" alt="Résultat d'un envoi : un lien créé et démarré, un autre déjà présent et non relancé" width="760">

| Résultat | Signification | Que faire |
|---|---|---|
| **Créé et démarré** | Le fournisseur travaille | Suivez le job |
| **Créé, mais non démarré** | Le job existe, le démarrage a échoué | Corrigez la cause affichée, puis démarrez le job depuis **Jobs** |
| **Créé, mais en échec** | Le fournisseur a refusé le contenu | Ouvrez le job pour lire l'erreur |
| **Déjà présent, non relancé** | La même source existe déjà chez ce fournisseur | Rien : aucun doublon n'est créé |
| **Déjà présent, en échec ou annulé : non relancé** | La même source existe, mais elle s'est arrêtée | Redémarrez ce job depuis **Jobs** |

Ne renvoyez pas un lien pour réessayer : agissez sur le job existant.

## Des fichiers .torrent

1. Sur l'Accueil, cliquez sur **Envoyer des fichiers .torrent**. La page **Nouveau job** s'ouvre sur l'onglet **Fichiers torrent**.
2. Cliquez dans la zone, ou faites-y glisser un ou plusieurs fichiers `.torrent`. Chaque fichier devient un job.
3. Vérifiez le fournisseur et la destination, puis cliquez sur **Créer le job**. Avec plusieurs fichiers, le bouton indique leur nombre.

<img src="../images/fr/05-creating-jobs/03-torrent.webp" alt="Onglet Fichiers torrent : la zone de dépôt, deux fichiers .torrent choisis et le bouton de création" width="760">

La page **Nouveau job** s'ouvre aussi depuis **Jobs**. Son onglet **Magnet / Liens** accepte les mêmes liens que l'Accueil.

## Ouvrir les liens magnet avec Link2NAS

Votre navigateur peut confier à Link2NAS les liens magnet sur lesquels vous cliquez. Dans **Paramètres**, rubrique **Liens Magnet**, cliquez sur **Associer les liens magnet**, puis acceptez la demande du navigateur.

<img src="../images/fr/05-creating-jobs/04-magnet-links.webp" alt="Rubrique Liens Magnet : bouton pour associer les liens magnet et choix de ce qui se passe après l'ajout d'un lien" width="760">

- Cela demande une adresse en HTTPS (ou `localhost`). Chrome, Edge et Firefox sur ordinateur le permettent ; Safari, iOS et la plupart des navigateurs mobiles, non.
- Un clic crée et démarre le job avec vos fournisseur et destination par défaut, sans confirmation. Tout site capable d'ouvrir un lien magnet peut donc lancer un téléchargement sans vous solliciter.
- Sous **Après l’ajout d’un lien**, choisissez de rester sur Link2NAS ou de revenir à la page précédente.
- **Dissocier** annule l'association.
- Si vous n'êtes plus connecté au moment du clic, le lien peut être perdu dans certains cas (connexion par lien magique, session Cloudflare Access expirée) : recommencez après vous être connecté.

## Autres façons

- Depuis la recherche Prowlarr : [chapitre 8](08-recherche-prowlarr.md).
- Depuis Prowlarr ou un autre outil, comme avec qBittorrent : [chapitre 11](11-integration-qbittorrent.md).

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/05-creating-jobs.md)

← Précédent : [4. Fournisseurs et destinations](04-fournisseurs-destinations.md) · Suivant : [6. Mode Liens uniquement](06-mode-liens-uniquement.md) →
<!-- nav:end -->
