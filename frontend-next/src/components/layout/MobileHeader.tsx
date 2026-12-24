import AccountMenu from './AccountMenu'
import BrandLink from './BrandLink'

/** Phone top bar: application name and account. Navigation is at the bottom. */
export default function MobileHeader() {
  return (
    <header className="on-sidebar flex h-14 shrink-0 items-center justify-between gap-3 bg-sidebar px-2">
      <BrandLink />
      <AccountMenu variant="header" />
    </header>
  )
}
