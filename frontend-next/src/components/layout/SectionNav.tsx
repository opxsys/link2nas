import type { ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import { FIELD } from '@/components/ui/field'
import './section-nav.css'

export interface SectionLink {
  id: string
  label: string
  icon: LucideIcon
  to: string
}

export interface SectionGroup {
  /** A family name; the first entries may stand without one. */
  label?: string
  items: SectionLink[]
}

interface Props {
  groups: SectionGroup[]
  active: string
  /** Label of the selector. */
  selectLabel: string
  /** Name of the list, for assistive technology. */
  navLabel: string
  children: ReactNode
}

/** A page of sections: a list beside the content when there is room, a selector above it otherwise. */
export default function SectionNav({ groups, active, selectLabel, navLabel, children }: Props) {
  const navigate = useNavigate()
  const items = groups.flatMap((group) => group.items)
  const options = (list: SectionLink[]) => list.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)

  return (
    <div className="sections">
      <div className="sections-layout">
        <div className="sections-select">
          <label htmlFor="page-section" className="mb-1.5 block text-xs font-medium text-foreground">{selectLabel}</label>
          <select
            id="page-section"
            className={FIELD}
            value={active}
            onChange={(event) => navigate(items.find((item) => item.id === event.target.value)!.to)}
          >
            {groups.map((group) => group.label
              ? <optgroup key={group.label} label={group.label}>{options(group.items)}</optgroup>
              : options(group.items))}
          </select>
        </div>

        <nav aria-label={navLabel} className="sections-list rounded-lg border border-border bg-card py-1">
          {groups.map((group, index) => (
            <div key={group.label ?? index}>
              {group.label && (
                <h2 className="mt-2 border-t border-border px-4 pb-1 pt-3 text-xs font-semibold text-muted-foreground">
                  {group.label}
                </h2>
              )}
              <ul>
                {group.items.map(({ id, icon: Icon, label, to }) => (
                  <li key={id}>
                    <Link
                      to={to}
                      aria-current={active === id ? 'page' : undefined}
                      className={cn(
                        'flex w-full items-center gap-3 border-l-2 px-4 py-2 text-sm transition-colors pointer-coarse:min-h-11',
                        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring',
                        active === id
                          ? 'border-primary bg-primary-soft font-semibold text-primary'
                          : 'border-transparent text-muted-foreground hover:bg-accent hover:text-foreground',
                      )}
                    >
                      <Icon size={15} aria-hidden="true" className="shrink-0" />
                      {label}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        <div className="min-w-0 flex-1">{children}</div>
      </div>
    </div>
  )
}
