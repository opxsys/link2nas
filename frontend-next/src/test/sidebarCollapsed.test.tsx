// Collapsed menu entries keep their classes through the tooltip trigger.
import { cleanup, render, screen } from '@testing-library/react'
import { LayoutList } from 'lucide-react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it } from 'vitest'
import SidebarNavItem from '@/components/layout/SidebarNavItem'
import { TooltipProvider } from '@/components/ui/tooltip'

afterEach(cleanup)

function show(path: string, badge?: number) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <TooltipProvider>
        <SidebarNavItem item={{ to: '/jobs', i18nKey: 'navJobs', icon: LayoutList, end: false }} collapsed badge={badge} />
      </TooltipProvider>
    </MemoryRouter>,
  )
  return screen.getByRole('link')
}

describe('collapsed menu entry', () => {
  it('keeps its classes, and marks the current page', () => {
    const link = show('/jobs')
    expect(link.getAttribute('class')).not.toContain('function')
    expect(link.classList.contains('h-9')).toBe(true)
    expect(link.classList.contains('bg-sidebar-active')).toBe(true)
  })

  it('is not marked on another page, and says its count', () => {
    const link = show('/dashboard', 2)
    expect(link.classList.contains('bg-sidebar-active')).toBe(false)
    expect(link.textContent).toBe('Jobs2')
  })
})
