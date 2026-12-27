// Every text/surface pair of the five theme settings stays readable (WCAG AA).
/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest'
import css from '../styles/tokens.css?raw'

function block(selector: string): Record<string, number[]> {
  const body = css.match(new RegExp(`^  ${selector.replace('.', '\\.')} \\{([^}]*)\\}`, 'm'))?.[1]
  if (!body) throw new Error(`no block for ${selector}`)
  return Object.fromEntries([...body.matchAll(/--([a-z-]+): (\d+) (\d+) (\d+);/g)].map((m) => [m[1], m.slice(2, 5).map(Number)]))
}

const light = block(':root')
const THEMES = {
  light,
  dark: { ...light, ...block('.dark') },
  'high-contrast': { ...light, ...block('.high-contrast') },
  colorblind: { ...light, ...block('.colorblind') },
}

const PAIRS = [
  ...['background', 'card', 'muted'].flatMap((surface) =>
    ['foreground', 'muted-foreground', 'primary', 'success', 'warning', 'destructive', 'progress'].map((ink) => [ink, surface])),
  ['primary-foreground', 'primary'], ['action-foreground', 'action'], ['destructive-foreground', 'destructive'],
  ['primary', 'primary-soft'], ['success', 'success-soft'], ['warning', 'warning-soft'],
  ['destructive', 'destructive-soft'], ['progress', 'progress-soft'], ['foreground', 'primary-soft'],
  ['sidebar-foreground', 'sidebar'], ['sidebar-muted', 'sidebar'], ['sidebar-foreground', 'sidebar-active'],
]

function luminance([r, g, b]: number[]): number {
  const [x, y, z] = [r, g, b].map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4))
  return 0.2126 * x + 0.7152 * y + 0.0722 * z
}

function contrast(a: number[], b: number[]): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

describe.each(Object.entries(THEMES))('%s theme', (_name, tokens) => {
  it('keeps every text at 4.5:1 or more on its surface', () => {
    const weak = PAIRS.map(([ink, surface]) => ({ pair: `${ink} on ${surface}`, ratio: contrast(tokens[ink], tokens[surface]) }))
      .filter((p) => !(p.ratio >= 4.5))
      .map((p) => `${p.pair}: ${p.ratio.toFixed(2)}`)
    expect(weak).toEqual([])
  })
})
