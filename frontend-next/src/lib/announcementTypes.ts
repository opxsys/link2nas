import type { TranslationKey } from '@/i18n'

export const ANNOUNCEMENT_TYPES: Record<string, { labelKey: TranslationKey; cls: string }> = {
  news: { labelKey: 'adminAnnTypeNews', cls: 'border-border bg-muted text-muted-foreground' },
  maintenance: { labelKey: 'adminAnnTypeMaintenance', cls: 'border-warning/30 bg-warning-soft text-warning' },
  incident: { labelKey: 'adminAnnTypeIncident', cls: 'border-destructive/30 bg-destructive-soft text-destructive' },
  security: { labelKey: 'adminAnnTypeSecurity', cls: 'border-primary/30 bg-primary-soft text-primary' },
}
