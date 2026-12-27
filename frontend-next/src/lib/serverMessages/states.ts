// Short states the server writes in English: sending to a destination, the
// diagnostics and the disk. What is not known is shown as written.
import { translate, type Rule } from './translate'

const state = (pattern: RegExp, en: string, fr: string): Rule => [pattern, { en, fr }, 'exact']

const STATE_RULES: Rule[] = [
  // Sending to a destination
  state(/^Sent to destination$/, 'Sent to the destination', 'Envoyé à la destination'),
  state(/^Sent to local destination$/, 'Saved to the local destination', 'Enregistré dans la destination locale'),
  state(/^Local download queued$/, 'Waiting for the local download', 'Téléchargement local en attente'),
  state(/^Downloading to local destination \((\d+)%\)$/, 'Downloading to the local destination ({1}%)', 'Téléchargement vers la destination locale ({1} %)'),
  state(/^Downloading to local destination$/, 'Downloading to the local destination', 'Téléchargement vers la destination locale'),
  state(/^Local download cancelled$/, 'Local download cancelled', 'Téléchargement local annulé'),
  state(/^Local space is not allowed for this account\.?$/, 'This account may not use local space.', 'Ce compte n’a pas droit à l’espace local.'),
  state(/^This account is disabled\.?$/, 'This account is disabled.', 'Ce compte est désactivé.'),
  state(/^This account has expired\.?$/, 'This account has expired.', 'Ce compte a expiré.'),
  state(/^Destination permissions could not be checked/, 'The permissions could not be checked. It will be tried again.', 'Les autorisations n’ont pas pu être vérifiées. Un nouvel essai aura lieu.'),
  state(/^Destination config is disabled$/, 'This destination is disabled.', 'Cette destination est désactivée.'),
  state(/^(No default )?destination config (not )?found$/i, 'This destination no longer exists.', 'Cette destination n’existe plus.'),

  // Diagnostics and disk
  state(/^Database accessible$/, 'Database reachable', 'Base de données accessible'),
  state(/^Database check failed: (.+)$/, 'The database check failed: {1}', 'Contrôle de la base impossible : {1}'),
  state(/^Disk space readable$/, 'Disk space read', 'Espace disque lu'),
  state(/^Disk check failed: (.+)$/, 'The disk check failed: {1}', 'Contrôle du disque impossible : {1}'),
  state(/^Path not configured$/, 'No path set', 'Chemin non configuré'),
  state(/^Optional path not configured$/, 'No path set (optional)', 'Chemin non configuré (facultatif)'),
  state(/^Path does not exist$/, 'This path does not exist', 'Ce chemin n’existe pas'),
  state(/^Path exists but is not a directory$/, 'This path is not a folder', 'Ce chemin n’est pas un dossier'),
  state(/^Write check failed: (.+)$/, 'Cannot write there: {1}', 'Écriture impossible : {1}'),
  state(/^Notification dispatcher active$/, 'Notifications are being sent', 'Envoi des notifications actif'),
]

export function stateWords(raw: string, lang: string): string {
  return translate(raw, lang, STATE_RULES, raw).text
}
