import { Bell, Mail, Webhook } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { TranslationKey } from '@/i18n'
import type { NotificationChannel, NotificationConfig } from './notifications.types'

export const CHANNELS: Record<NotificationChannel, { Icon: LucideIcon; descKey: TranslationKey; name: string }> = {
  email: { Icon: Mail, descKey: 'notifChannelEmailDesc', name: 'E-mail' },
  gotify: { Icon: Bell, descKey: 'notifChannelGotifyDesc', name: 'Gotify' },
  webhook: { Icon: Webhook, descKey: 'notifChannelWebhookDesc', name: 'Webhook' },
}

/** Where a channel delivers, if it has been told. */
export function channelTarget(config: NotificationConfig): string | null {
  const data = config.config
  if (config.channel === 'email') return data.to_email || null
  if (config.channel === 'gotify') return data.server_url || null
  return data.url || null
}
