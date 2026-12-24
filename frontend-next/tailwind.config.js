import defaultTheme from 'tailwindcss/defaultTheme'
import plugin from 'tailwindcss/plugin'

/** A token of src/styles/tokens.css, usable with an opacity modifier. */
const token = (name) => `rgb(var(--${name}) / <alpha-value>)`
const pair = (name) => ({ DEFAULT: token(name), foreground: token(`${name}-foreground`) })
const status = (name) => ({ DEFAULT: token(name), soft: token(`${name}-soft`) })

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Figtree', ...defaultTheme.fontFamily.sans],
      },
      colors: {
        border: token('border'),
        input: token('input'),
        ring: token('ring'),
        background: token('background'),
        foreground: token('foreground'),
        primary: { ...pair('primary'), soft: token('primary-soft') },
        action: pair('action'),
        secondary: pair('secondary'),
        muted: pair('muted'),
        accent: pair('accent'),
        card: pair('card'),
        popover: pair('popover'),
        destructive: { ...pair('destructive'), soft: token('destructive-soft') },
        success: status('success'),
        warning: status('warning'),
        progress: status('progress'),
        sidebar: {
          DEFAULT: token('sidebar'),
          foreground: token('sidebar-foreground'),
          muted: token('sidebar-muted'),
          active: token('sidebar-active'),
          border: token('sidebar-border'),
        },
      },
      borderRadius: {
        lg: 'var(--radius)',
        md: 'var(--radius)',
        sm: 'calc(var(--radius) - 4px)',
      },
    },
  },
  plugins: [
    // Touch screens get 44 px targets; a mouse keeps the compact sizes.
    plugin(({ addVariant }) => addVariant('pointer-coarse', '@media (pointer: coarse)')),
    // Phones held sideways: too short to keep the menu fixed around the content.
    plugin(({ addVariant }) => addVariant('short', '@media (max-height: 400px)')),
  ],
}
