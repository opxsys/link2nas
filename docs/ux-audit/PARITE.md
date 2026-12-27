# Inventaire de parité — beta.10 → beta.11

Relevé dans le code de `frontend-next/` au commit 3669f8b. Chaque ligne est à cocher avant la qualification finale (sous-lot 4.7). « P » : non couvert par les prototypes, donc à concevoir pendant l'intégration.

## Connexion et comptes (4.6)
- [x] Connexion locale ; lien magique (demande, confirmation) (scénarios navigateur)
- [x] Connexion OIDC et retour ; connexion par proxy d'identité, automatique comprise (4.6 ; réponses du fournisseur et du proxy simulées)
- [x] Création du premier administrateur (4.6, scénario navigateur ajouté)
- [x] Mot de passe oublié, réinitialisation, invitation, vérification d'e-mail (4.6, scénarios ajoutés, e-mails reçus par un puits SMTP)
- [x] Reprise d'un lien magnet après connexion (scénarios navigateur)
- [x] Déconnexion, expiration de session, rechargement si un autre compte se connecte (scénarios, `sessions.test.tsx`)

## Navigation (4.2)
- [x] Entrées selon le rôle, le mode mono-utilisateur, Prowlarr disponible, annonces activées (`navigation.test.tsx`, `tools/single-user.mjs`)
- [x] Compteur d'annonces non lues (`navigation.test.tsx`)
- [x] Page d'accueil préférée (tableau de bord, Jobs ou Prowlarr) (`navigation.test.tsx`)
- [x] Nom d'application configuré, version affichée (`navigation.test.tsx`, `appVersion.test.tsx`)
- [x] Menu du compte : thème, langue, déconnexion (`navigation.test.tsx`)
- [x] Repli du menu mémorisé (`navigation.test.tsx`)
- [x] Rechargement automatique quand une nouvelle version a remplacé les fichiers (`lazyPage.test.tsx`)

## Accueil (4.4)
- [x] Quatre compteurs, fournisseur et destination par défaut (4.4). La mention « état du système » était erronée : l’accueil beta.10 n’en affichait pas
- [x] Derniers jobs, stockage (4.4)

## Jobs (4.3)
- [x] Recherche, filtres (statut, fournisseur, destination), tri, pagination (25 à 200, mémorisée par compte) (4.7 : `jobsPage.test.tsx`, scénarios de la page Jobs sur SQLite et PostgreSQL)
- [x] Filtres et page dans l'adresse ; sélection conservée entre les pages ; détail au clavier (4.7 : `jobsPage.test.tsx`, scénarios de la page Jobs)
- [x] Sondage : 5 s si un job avance, 30 s sinon, aucun onglet masqué (4.7 : scénarios de sondage sur les deux bases)
- [x] Actions : démarrer, redémarrer, annuler, actualiser, choisir les fichiers (tous), débrider le job, débrider un fichier P (4.7 : mêmes requêtes qu’en beta.10, `tools/parity-jobs.mjs`)
- [x] Envoyer, choisir la destination, renvoyer, autre destination, annuler le transfert local (4.7 : mêmes requêtes qu’en beta.10, `tools/parity-jobs.mjs`)
- [x] Relancer avec un autre fournisseur P (4.7 : mêmes requêtes qu’en beta.10, `tools/parity-jobs.mjs`)
- [x] Copier un lien, copier tous les liens, supprimer avec confirmation (4.7 : mêmes copies qu’en beta.10 ; collage réel en `http://`, `tools/clipboard.mjs`)
- [x] Onglets : résumé, destination, fichiers, liens, technique (4.7 : cinq onglets, `jobsLayout.test.tsx` ; parcourus par `tools/parity-jobs.mjs`)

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
- [x] Vue d'ensemble (4.6)
- [x] Utilisateurs : créer, modifier, activer, désactiver, supprimer, vérifier l'e-mail, inviter, réinitialiser (lien et e-mail), permissions (4.6) ; les envois d'e-mail depuis l'administration n'ont pas été rejoués, faute de serveur d'envoi sur l'instance d'essai
- [x] Général, exécution, délais (4.6)
- [x] Sécurité et anti-abus, SSO, proxy d'identité (4.6)
- [x] SMTP, modèles d'e-mails, notifications, événements système (4.6) ; e-mail de test non rejoué
- [x] Annonces : réglages, créer, modifier, supprimer, suivi (4.6)
- [x] Nettoyage, maintenance, Prowlarr global (4.6)

## Pages utilisateur (4.6)
- [x] Annonces : liste, lire, ouvrir, accuser réception ; bandeau (4.6)
- [x] Notifications : canaux, règles, journal (4.6)
- [x] État du système (4.6)

## Ce que cet inventaire ajoute au plan
Les fonctions marquées « P » ne figurent pas dans les prototypes. Leur présentation suivra `DESIGN.md` et sera montrée à la fin du sous-lot concerné.
