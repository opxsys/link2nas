import { type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useDocumentLang } from '@/lib/useDocumentLang'
import { useAuthI18n } from '@/i18n'
import AuthSettings from './AuthSettings'

interface AuthShellProps {
  appName: string
  children: ReactNode
}

export default function AuthShell({ appName, children }: AuthShellProps) {
  useDocumentLang(useAuthI18n().lang)
  return (
    <div className="flex min-h-screen flex-col bg-background">
      <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border bg-card px-4">
        <Link
          to="/login"
          className="inline-flex min-w-0 items-center text-sm font-semibold text-foreground hover:text-primary pointer-coarse:min-h-11"
        >
          <span className="truncate">{appName}</span>
        </Link>
        <AuthSettings />
      </header>

      <main className="flex flex-1 items-start justify-center px-4 py-12 sm:items-center">
        <div className="w-full max-w-sm">{children}</div>
      </main>
    </div>
  )
}
