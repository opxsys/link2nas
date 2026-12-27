import type { ReactNode } from 'react'
import Notice from './Notice'
import { useSay } from '@/lib/serverMessages/useSay'

interface Props {
  /** What the server answered, or nothing. */
  raw: string
  /** What did not work, in the user's language. */
  fallback: string
  onDismiss?: () => void
  /** Buttons under the sentence, such as retry. */
  children?: ReactNode
  className?: string
}

/** A server refusal in the user's language, its own words folded underneath. */
export default function ServerError({ raw, fallback, ...rest }: Props) {
  const say = useSay()
  return <Notice tone="error" {...say(raw, fallback)} {...rest} />
}
