// The titles and sentences the server gives its notification events, and their codes.
import type { Rule } from './translate'
import type { TranslationKey } from '@/i18n'

const exact = (en: string, fr: string): Rule => [new RegExp(`^${en.replace(/\./g, '\\.')}$`), { en, fr }, 'exact']

export const EVENT_RULES: Rule[] = [
  exact('Job created', 'Job créé'),
  exact('Job started', 'Job démarré'),
  exact('Job ready', 'Job prêt'),
  exact('Links ready', 'Liens prêts'),
  exact('Job completed', 'Job terminé'),
  exact('Job cancelled', 'Job annulé'),
  exact('Provider failed', 'Échec du fournisseur'),
  exact('Destination sent', 'Envoyé à la destination'),
  exact('Destination failed', 'Échec de la destination'),
  exact('Destination cancelled', 'Envoi annulé'),
  exact('Scheduler failed', 'Échec du planificateur'),
  exact('Notification dispatcher failed', 'Échec de l’envoi des notifications'),
  exact('Notification dispatcher completed with errors', 'Envoi des notifications terminé avec des erreurs'),
  exact('Test notification event', 'Événement de test'),
  exact('Job has been created.', 'Le job a été créé.'),
  exact('Job has started.', 'Le job a démarré.'),
  exact('Job direct link is ready.', 'Le lien direct du job est prêt.'),
  exact('Job direct links are ready.', 'Les liens directs du job sont prêts.'),
  exact('Direct links are available for this job.', 'Les liens directs de ce job sont disponibles.'),
  exact('Job completed successfully.', 'Le job s’est terminé avec succès.'),
  exact('Job was cancelled.', 'Le job a été annulé.'),
  exact('Job was sent to destination.', 'Le job a été envoyé à la destination.'),
  exact('Local destination download cancellation requested.', 'Annulation du téléchargement local demandée.'),
  exact('Storage space low', 'Espace disque faible'),
  exact('Maintenance health check failed', 'Échec du contrôle de santé'),
  exact('SMTP test failed', 'Échec du test SMTP'),
  exact('Cleanup failed', 'Échec du nettoyage'),
  exact('Cleanup completed with errors', 'Nettoyage terminé avec des erreurs'),
  exact('Cleanup completed but some temporary files could not be deleted.', 'Nettoyage terminé, mais des fichiers temporaires n’ont pas pu être supprimés.'),
  [/^Storage space is low: ([\d.]+)% free$/, { en: 'Storage space is low: {1}% free', fr: 'Il reste {1} % d’espace libre.' }, 'exact'],
  [/^Notification dispatcher completed with (\d+) error\(s\)\.$/, { en: 'Notification dispatcher completed with {1} error(s).', fr: 'Envoi terminé avec {1} erreur(s).' }, 'exact'],
  [/^(?:Maintenance health check|SMTP test|Cleanup|Scheduler|Notification dispatcher) failed: ([\s\S]*)$/, { en: 'Details: {1}', fr: 'Détail : {1}' }, 'exact'],
]

export const EVENT_TYPES: Record<string, TranslationKey> = {
  'job.created': 'evTypeJobCreated',
  'job.started': 'evTypeJobStarted',
  'job.ready': 'evTypeJobReady',
  'job.links_ready': 'evTypeLinksReady',
  'job.completed': 'evTypeJobCompleted',
  'job.cancelled': 'evTypeJobCancelled',
  'provider.failed': 'evTypeProviderFailed',
  'destination.sent': 'evTypeDestinationSent',
  'destination.failed': 'evTypeDestinationFailed',
  'destination.cancelled': 'evTypeDestinationCancelled',
  'system.scheduler.failed': 'evTypeSchedulerFailed',
  'system.notification_dispatcher.failed': 'evTypeDispatcherFailed',
}

export const EVENT_STATUS: Record<string, TranslationKey> = {
  pending: 'adminEvPending',
  processing: 'adminEvProcessing',
  sent: 'adminEvSent',
  failed: 'adminEvFailed',
  retrying: 'adminEvRetrying',
  ignored: 'adminEvIgnored',
  expired: 'adminEvExpired',
}
