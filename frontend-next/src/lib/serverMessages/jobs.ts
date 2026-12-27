// What a job action or a job read can be refused with. Small: it is part of the first load.
import { AUTH_RULES } from './auth'
import { translate, type Rule } from './translate'

const exact = (en: RegExp, english: string, french: string): Rule => [en, { en: english, fr: french }, 'exact']

const JOB_RULES: Rule[] = [
  exact(/^job not found$|^not found$/i, 'This job no longer exists.', 'Ce job n’existe plus.'),
  exact(/job source(_type)? is not reusable/i, 'The source of this job cannot be used again.', 'La source de ce job ne peut pas être réutilisée.'),
  exact(/local download is not running or queued/i, 'This download is no longer running.', 'Ce téléchargement n’est plus en cours.'),
  exact(/only local destination downloads can be cancelled/i, 'Only a local download can be cancelled.', 'Seul un téléchargement local peut être annulé.'),
  exact(/no (output|provider) links available|provider returned no download url/i, 'No link is available for this job.', 'Aucun lien n’est disponible pour ce job.'),
  exact(/new provider profile must be different/i, 'Choose another provider profile than the current one.', 'Choisissez un autre profil fournisseur que l’actuel.'),
  exact(/torrent file content is no longer available/i, 'The .torrent file is no longer kept. Send it again.', 'Le fichier .torrent n’est plus conservé. Envoyez-le à nouveau.'),
  ...AUTH_RULES,
]

/**
 * A refusal as one sentence in the user's language. When that sentence does not
 * say it all (`fallback` for what is not known), the server's words follow it.
 */
export function jobWords(raw: string, lang: string, fallback: string): string {
  const { text, detail } = translate(raw, lang, JOB_RULES, fallback)
  return detail ? `${text} (${detail})` : text
}
