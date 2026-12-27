import { Fragment } from 'react'

/** Release names have no spaces: lets them wrap after a dot or an underscore. */
export default function BreakableName({ name }: { name: string }) {
  return (
    <>
      {name.split(/([._]+)/).map((part, i) => (
        <Fragment key={i}>{part}{i % 2 === 1 && <wbr />}</Fragment>
      ))}
    </>
  )
}
