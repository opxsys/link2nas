<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/06-links-only-mode.md)

← Précédent : [5. Accueil et création de jobs](05-creer-des-jobs.md) · Suivant : [7. Suivi des jobs](07-suivre-les-jobs.md) →
<!-- nav:end -->

# 6. Mode « Liens uniquement »

*Manuel utilisateur de Link2NAS — version couverte : v3.7.0-beta.11*

Sans destination, Link2NAS ne transfère rien : il vous donne des liens de téléchargement, que vous utilisez avec votre navigateur ou votre outil habituel. Les fichiers ne passent pas par le stockage du serveur.

## Quand un job est-il en liens uniquement ?

- Votre compte n'a pas de destination par défaut.
- Vous avez coché **Liens uniquement — ne pas transférer vers une destination** pour cet envoi (voir le [chapitre 5](05-creer-des-jobs.md)).

La colonne **Destination** de la liste affiche alors **Liens uniquement**.

## Récupérer les liens

1. Attendez que le job soit au statut **Prêt**.
2. Ouvrez le job. Le résumé indique **Les liens de téléchargement sont disponibles.**
3. Cliquez sur **Voir les liens**, ou sur l'onglet **Liens**.

<img src="../images/fr/06-links-only-mode/01-ready-summary.webp" alt="Détail d'un job prêt en liens uniquement : cycle Source et Débrideur terminés, message indiquant que les liens sont disponibles et bouton Voir les liens" width="400">

4. Cliquez sur **Tout copier**, ou sur l'icône de copie d'un fichier, puis collez dans votre navigateur ou votre gestionnaire de téléchargement.

<img src="../images/fr/06-links-only-mode/02-links-tab.webp" alt="Onglet Liens d'un job : la liste des fichiers et de leurs liens, avec pour chacun une icône pour régénérer et une pour copier" width="400">

## Liens expirés ou absents

- L'icône en forme de cadenas, **Régénérer**, demande au fournisseur un nouveau lien pour un fichier.
- Les liens sont préparés automatiquement dès que le fournisseur a fini. Si une erreur passagère interrompt cette préparation, le job reste au statut **Téléchargé** et propose **Générer le lien**.

## Envoyer vers une destination après coup

Un job en liens uniquement peut encore être transféré : utilisez **Envoyer** et choisissez une destination (voir le [chapitre 7](07-suivre-les-jobs.md)).

<!-- nav:start -->
[Sommaire](README.md) · [English version](../en/06-links-only-mode.md)

← Précédent : [5. Accueil et création de jobs](05-creer-des-jobs.md) · Suivant : [7. Suivi des jobs](07-suivre-les-jobs.md) →
<!-- nav:end -->
