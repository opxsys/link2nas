// The server answers in English: what it says is shown in the user's language,
// and what cannot be fully said keeps its own words.
import { describe, expect, it } from 'vitest'
import { APP_RULES } from '@/lib/serverMessages/app'
import { EVENT_RULES } from '@/lib/serverMessages/events'
import { jobWords } from '@/lib/serverMessages/jobs'
import { stateWords } from '@/lib/serverMessages/states'
import { translate } from '@/lib/serverMessages/translate'
import { writeBytes } from '@/lib/formatBytes'

const fr = (raw: string) => translate(raw, 'fr', APP_RULES, 'Échec.')

describe('server messages', () => {
  it('says a known refusal in either language, with no English left', () => {
    expect(fr('Invalid credentials')).toEqual({ text: 'Adresse e-mail ou mot de passe incorrect.' })
    expect(translate('Invalid credentials', 'en', APP_RULES, 'x').text).toBe('The e-mail address or the password is wrong.')
    expect(fr('Password must contain at least 12 characters').text).toBe('Le mot de passe doit contenir au moins 12 caractères.')
    // The rate limit answers with a code, not a sentence.
    expect(fr('too_many_requests').text).toMatch(/^Trop de tentatives/)
  })

  it('keeps the server’s words when the sentence does not say it all', () => {
    expect(fr('Email server is not reachable. Check the host.')).toEqual({
      text: 'Le serveur de messagerie est injoignable. Vérifiez son adresse et son port.',
      detail: 'Email server is not reachable. Check the host.',
    })
    expect(fr('Something new happened')).toEqual({ text: 'Échec.', detail: 'Something new happened' })
    expect(fr('')).toEqual({ text: 'Échec.' })
    expect(fr('Échec.')).toEqual({ text: 'Échec.' })
  })

  it('translates the titles of events and leaves unknown ones as written', () => {
    const words = (raw: string) => translate(raw, 'fr', EVENT_RULES, raw).text
    expect(words('Destination failed')).toBe('Échec de la destination')
    expect(words('Job has been created.')).toBe('Le job a été créé.')
    expect(words('Disk nearly full')).toBe('Disk nearly full')
  })

  it('translates job refusals without touching what it does not know', () => {
    expect(jobWords('Job not found', 'fr', 'Échec')).toBe('Ce job n’existe plus.')
    expect(jobWords('No output links available', 'en', 'Failed')).toBe('No link is available for this job.')
    // Not known: a sentence in the user's language first, never the server's words alone.
    expect(jobWords('Provider profile not found', 'fr', 'Échec de l’action')).toBe('Échec de l’action (Provider profile not found)')
  })
})

describe('sizes', () => {
  it('uses the units and the decimal mark of the language', () => {
    expect(writeBytes(0, 'fr')).toBe('0 o')
    expect(writeBytes(512, 'en')).toBe('512 B')
    expect(writeBytes(1536, 'fr')).toBe('1,5 Ko')
    expect(writeBytes(1536, 'en')).toBe('1.5 KB')
    expect(writeBytes(2 * 1024 ** 3, 'fr', { precise: true })).toBe('2,00 Go')
    expect(writeBytes(3 * 1024 ** 4, 'en')).toBe('3.0 TB')
  })
})

describe('short server states', () => {
  it('translates the destination and diagnostic sentences, and keeps the others', () => {
    expect(stateWords('Sent to destination', 'fr')).toBe('Envoyé à la destination')
    expect(stateWords('Downloading to local destination (30%)', 'fr')).toBe('Téléchargement vers la destination locale (30 %)')
    expect(stateWords('Write check failed: read-only', 'en')).toBe('Cannot write there: read-only')
    expect(stateWords('Something new', 'fr')).toBe('Something new')
  })
})
