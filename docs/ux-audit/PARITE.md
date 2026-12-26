# Inventaire de parité — beta.10 → beta.11

Relevé dans le code de `frontend-next/` au commit 3669f8b. Chaque ligne est à cocher avant la qualification finale (sous-lot 4.7). « P » : non couvert par les prototypes, donc à concevoir pendant l'intégration.

## Connexion et comptes (4.6)
- [ ] Connexion locale ; lien magique (demande, confirmation) P
- [ ] Connexion OIDC et retour ; connexion par proxy d'identité, automatique comprise P
- [ ] Création du premier administrateur P
- [ ] Mot de passe oublié, réinitialisation, invitation, vérification d'e-mail P
- [ ] Reprise d'un lien magnet après connexion P
- [ ] Déconnexion, expiration de session, rechargement si un autre compte se connecte P

## Navigation (4.2)
- [ ] Entrées selon le rôle, le mode mono-utilisateur, Prowlarr disponible, annonces activées
- [ ] Compteur d'annonces non lues P
- [ ] Page d'accueil préférée (tableau de bord, Jobs ou Prowlarr) P
- [ ] Nom d'application configuré P, version affichée P
- [ ] Menu du compte : thème, langue, déconnexion
- [ ] Repli du menu mémorisé
- [ ] Rechargement automatique quand une nouvelle version a remplacé les fichiers P

## Accueil (4.4)
- [x] Quatre compteurs, fournisseur et destination par défaut (4.4). La mention « état du système » était erronée : l’accueil beta.10 n’en affichait pas
- [x] Derniers jobs, stockage (4.4)

## Jobs (4.3)
- [ ] Recherche, filtres (statut, fournisseur, destination), tri, pagination (25 à 200, mémorisée par compte)
- [ ] Filtres et page dans l'adresse ; sélection conservée entre les pages ; détail au clavier
- [ ] Sondage : 5 s si un job avance, 30 s sinon, aucun onglet masqué
- [ ] Actions : démarrer, redémarrer, annuler, actualiser, choisir les fichiers (tous), débrider le job, débrider un fichier P
- [ ] Envoyer, choisir la destination, renvoyer, autre destination, annuler le transfert local
- [ ] Relancer avec un autre fournisseur P
- [ ] Copier un lien, copier tous les liens, supprimer avec confirmation
- [ ] Onglets : résumé, destination, fichiers, liens, technique

## Création (4.4)
- [x] Liens magnet et directs, un ou plusieurs (4.4)
- [x] Fichiers .torrent (4.4)
- [x] Choix du fournisseur et de la destination, liens uniquement (4.4)
- [x] Page `/magnet` (liens magnet du navigateur), envoi unique même depuis deux onglets : envoi inchangé (4.4)

## Prowlarr (4.5)
- [x] État, indexeurs, recherche avec ses filtres, résultats, « Ajouter » (démarrage et échec) (4.5)
- [x] Recherches enregistrées P (4.5)

## Paramètres (4.5)
- [x] Compte : profil, e-mail à vérifier, mot de passe, page d'accueil P (4.5) ; la vérification de l'e-mail demande un serveur d'envoi et n'a pas été rejouée
- [x] Accessibilité : cinq réglages de thème, langue, aperçu (4.5) ; la langue se règle dans « Compte » et dans le menu
- [x] Fournisseurs et destinations : ajouter, modifier, tester, activer, par défaut, supprimer (4.5)
- [x] Clés API : créer, afficher une seule fois, révoquer, supprimer P (4.5)
- [x] Notifications : canaux et règles (créer, modifier, tester, supprimer) P (4.5) ; rejoué avec un canal Gotify, pas avec e-mail ni webhook
- [x] Prowlarr personnel : enregistrer, tester P (4.5)
- [x] Liens magnet P (4.5)
- [x] Espace utilisateur : consultation et nettoyage P (4.5)

## Administration (4.6)
- [ ] Vue d'ensemble P
- [ ] Utilisateurs : créer, modifier, activer, désactiver, supprimer, vérifier l'e-mail, inviter, réinitialiser (lien et e-mail), permissions
- [ ] Général, exécution, délais P
- [ ] Sécurité et anti-abus, SSO, proxy d'identité P
- [ ] SMTP, modèles d'e-mails, notifications, événements système P
- [ ] Annonces : réglages, créer, modifier, supprimer, suivi P
- [ ] Nettoyage, maintenance, Prowlarr global P

## Pages utilisateur (4.6)
- [ ] Annonces : liste, lire, ouvrir, accuser réception ; bandeau P
- [ ] Notifications : canaux, règles, journal P
- [ ] État du système

## Ce que cet inventaire ajoute au plan
Les fonctions marquées « P » ne figurent pas dans les prototypes. Leur présentation suivra `DESIGN.md` et sera montrée à la fin du sous-lot concerné.
