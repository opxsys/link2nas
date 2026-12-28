<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/08-prowlarr-search.md)

← Précédent : [7. Suivi des jobs](07-suivre-les-jobs.md) · Suivant : [9. Notifications](09-notifications.md) →
<!-- nav:end -->

# 8. Recherche Prowlarr

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

[Prowlarr](https://prowlarr.com) est un logiciel distinct qui interroge vos indexeurs. Si vous en avez un, Link2NAS peut chercher avec lui et lancer un résultat en un clic. L'installation de Prowlarr et de ses indexeurs n'est pas couverte ici.

L'entrée **Prowlarr** apparaît dans le menu lorsqu'une configuration est disponible : la vôtre, ou celle fournie par l'administrateur.

## Configurer votre Prowlarr

1. Ouvrez **Paramètres**, rubrique **Prowlarr**, onglet **Recherche native**.
2. Cochez **Activer l'intégration Prowlarr personnelle**.
3. Renseignez **URL de base**, l'adresse de Prowlarr vue du serveur Link2NAS, et **Clé API**, à copier depuis les réglages de Prowlarr.
4. Cliquez sur **Enregistrer les modifications**, puis sur **Tester la connexion**.

<img src="../images/fr/08-prowlarr-search/01-settings.webp" alt="Réglages Prowlarr : case d'activation de l'intégration personnelle, URL de base, clé API masquée et boutons Enregistrer les modifications et Tester la connexion" width="760">

Votre configuration est prioritaire sur la configuration globale. Si l'administrateur en a fourni une, vous n'avez rien à faire.

## Chercher

1. Ouvrez la page **Prowlarr**.
2. Saisissez une recherche dans **Requête de recherche**, ou choisissez une période récente.
3. Au besoin, limitez la **Période**, les **Catégories** et les **Indexeurs**.
4. Cliquez sur **Rechercher**.

Sans terme, la recherche n'est possible que sur une période de 30 jours au maximum.

<img src="../images/fr/08-prowlarr-search/02-results.webp" alt="Page Prowlarr : formulaire de recherche et résultats avec titre, taille, sources, âge, indexeur et bouton Ajouter et démarrer" width="853">

## Lancer un résultat

**Ajouter et démarrer** crée un job avec votre fournisseur par défaut et votre destination par défaut, ou en liens uniquement si vous n'en avez pas. Le job apparaît ensuite dans **Jobs**.

## Les recherches sauvegardées

**Sauvegarder la recherche** garde le terme et les filtres sous le nom de votre choix, à retrouver sous **Recherches sauvegardées**. Elles sont conservées dans ce navigateur seulement : elles ne vous suivent pas sur un autre appareil et disparaissent si vous effacez les données du site.

## En cas de problème

| Message | Que faire |
|---|---|
| **Prowlarr ne répond pas.** | Vérifiez que Prowlarr est démarré, puis l'adresse et la clé dans les paramètres. |
| **Prowlarr refuse la clé API.** | Copiez de nouveau la clé depuis Prowlarr. |
| **Aucun résultat pour cette recherche.** | Élargissez la période ou les catégories. |

Sur une installation réglée avec `WEB_CONCURRENCY` supérieur à 1, l'ajout d'un résultat peut être refusé comme expiré : relancez la recherche, ou voyez avec l'administrateur.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/08-prowlarr-search.md)

← Précédent : [7. Suivi des jobs](07-suivre-les-jobs.md) · Suivant : [9. Notifications](09-notifications.md) →
<!-- nav:end -->
