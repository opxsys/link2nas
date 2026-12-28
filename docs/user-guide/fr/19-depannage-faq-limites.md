<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/19-troubleshooting-faq-limits.md)

← Précédent : [18. Modes mono-utilisateur et multi-utilisateur](18-mono-multi-utilisateur.md)
<!-- nav:end -->

# 19. Dépannage, FAQ et limites connues

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

## Où regarder en premier

1. Le job concerné : son détail affiche le message d'erreur, ses événements et l'onglet **Technique** ([chapitre 7](07-suivre-les-jobs.md)).
2. **Administration**, rubriques **Événements** et **Diagnostic**, et la page **État du système** ([chapitre 17](17-annonces-etat-diagnostic.md)) — réservées au **Super admin**.
3. Les journaux du serveur, par exemple `docker compose logs`, avec votre fichier Compose.

Les problèmes d'installation et de démarrage sont traités dans la [documentation de dépannage](../../TROUBLESHOOTING.md), en anglais.

## Questions fréquentes

### Mes jobs n'avancent plus, ou un transfert reste « En file d'attente »

Vérifiez que les services d'arrière-plan tournent (`scheduler`, `worker` et, pour le stockage du serveur, `local-download-worker`). Vérifiez aussi que l'orchestrateur est activé ([chapitre 15](15-reglages-instance.md#exécution)).

### Un job échoue dès sa création

Contrôlez le fournisseur : clé toujours valide, abonnement non expiré ([chapitre 4](04-fournisseurs-destinations.md)).

### L'envoi vers le NAS échoue

Testez la destination. Le dossier doit commencer par un dossier partagé qui existe déjà sur le NAS, et le compte doit avoir les droits ([chapitre 4](04-fournisseurs-destinations.md)).

### Le job est **Terminé** mais le fichier n'est pas encore sur le NAS

Avec Synology, « Terminé » signifie que les tâches sont créées dans Download Station, qui télécharge ensuite à son rythme.

### Un lien ne fonctionne plus

Les liens des fournisseurs expirent. Cliquez sur **Régénérer** ([chapitres 6](06-mode-liens-uniquement.md) et [7](07-suivre-les-jobs.md)).

### J'ai oublié mon mot de passe

Utilisez **Mot de passe oublié ?** sur la page de connexion, si l'envoi d'e-mails est configuré. Sinon, demandez à un administrateur un lien de réinitialisation ([chapitres 12](12-connexion.md) et [14](14-utilisateurs-et-permissions.md)).

### Je ne reçois pas les e-mails

Un administrateur doit vérifier la configuration SMTP avec l'e-mail de test ([chapitre 16](16-sso-email-notifications.md#e-mails)). Pensez au dossier des indésirables.

### Le stockage sur le serveur n'est pas proposé

Il faut le droit **Peut utiliser l'espace local** ([chapitre 14](14-utilisateurs-et-permissions.md)). En mode mono-utilisateur, il ne peut pas être accordé.

### Prowlarr ne parvient pas à joindre Link2NAS

L'URL Base à saisir dans Prowlarr est `/qbittorrent` ([chapitre 11](11-integration-qbittorrent.md)).

### La liste des jobs est pleine d'anciens éléments

Un administrateur peut lancer le nettoyage ([chapitre 15](15-reglages-instance.md#nettoyage)). Il n'est pas automatique.

## Après une mise à jour depuis la beta.10

Vérifiez les noms et les dates d'expiration de vos fournisseurs : la beta.10 pouvait les effacer.

## Limites connues de la beta.11

Link2NAS est ici en version bêta.

### Jobs

- Un job `.torrent` jamais démarré apparaît sous son identifiant.
- Juste après le démarrage, le statut peut s'afficher « Started », en anglais, quelques secondes.
- Un échec d'envoi vers une destination, juste après le démarrage, peut être attribué au fournisseur.
- Un torrent refusé par Real-Debrid peut rester « Téléchargement ».
- L'onglet **Technique** montre le mode de sortie et le statut du fournisseur sous leur code brut.
- L'onglet **Destination** affiche le message d'échec en anglais.

### Comptes et réglages

- Un super admin peut retirer ses propres droits, ou désactiver son compte, depuis la fenêtre **Modifier** : rien n'impose qu'il en reste un.
- En mode mono-utilisateur, seul le NAS Synology est disponible comme destination.
- Les règles de mot de passe n'apparaissent qu'au refus.
- Désactiver **Dérestriction auto des liens** n'empêche pas la préparation des liens quand un job est actualisé.
- La page publique d'un espace personnel est en français uniquement.
- Le guide Prowlarr des paramètres indique une URL Base erronée : utilisez `/qbittorrent`.

### Intégrations

- Les événements de notification sont écrits en anglais : Gotify, webhooks et e-mails d'événement les reçoivent ainsi.
- Avec `WEB_CONCURRENCY` supérieur à 1, l'ajout d'un résultat Prowlarr peut être refusé comme expiré.
- Un client de l'API qui enregistre un profil de fournisseur sans `name` ou `account_expires_at` les réinitialise.

### Navigateurs

- La mise en page complète demande Chrome ou Edge 105, Firefox 110 ou Safari 16. Sur des versions un peu plus anciennes, la liste des jobs n'affiche que le nom et le statut.
- L'interface n'a pas été essayée avec un lecteur d'écran.

La liste tenue à jour est dans les [problèmes connus](../../KNOWN_ISSUES.md) du projet.

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/19-troubleshooting-faq-limits.md)

← Précédent : [18. Modes mono-utilisateur et multi-utilisateur](18-mono-multi-utilisateur.md)
<!-- nav:end -->
