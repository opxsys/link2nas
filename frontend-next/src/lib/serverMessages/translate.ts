// The server answers in English. What it says is turned into the user's language;
// its own words stay available, folded, when the sentence does not say it all.

export type Both = { en: string; fr: string }

/** A message to recognise, what to show for it, and whether that says it all.
 *  `{1}`, `{2}` take the parts the pattern captured. */
export type Rule = [RegExp, Both, 'exact'?]

export interface Said {
  text: string
  /** The server's own words, when they may add something. */
  detail?: string
}

export function translate(raw: string, lang: string, rules: Rule[], fallback: string): Said {
  const language = lang === 'fr' ? 'fr' : 'en'
  for (const [pattern, both, exact] of rules) {
    const found = pattern.exec(raw)
    if (!found) continue
    const text = both[language].replace(/\{(\d)\}/g, (_, i) => found[Number(i)] ?? '')
    return exact ? { text } : { text, detail: raw }
  }
  return raw && raw !== fallback ? { text: fallback, detail: raw } : { text: fallback }
}
