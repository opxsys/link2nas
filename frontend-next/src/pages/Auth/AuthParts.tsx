import type { InputHTMLAttributes, ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { AlertCircle, ArrowLeft, CheckCircle2, Loader2, XCircle } from 'lucide-react'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'

/** A link or text button under a form, tall enough to be touched. */
export const AUTH_LINK =
  'inline-flex items-center gap-1.5 rounded text-sm text-muted-foreground underline-offset-4 hover:text-foreground hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:min-h-11'

interface FieldProps extends InputHTMLAttributes<HTMLInputElement> {
  id: string
  label: string
  error?: string
}

/** A field with what is wrong with it written underneath. */
export function AuthField({ id, label, error, className, ...input }: FieldProps) {
  return (
    <div className={cn('mb-4', className)}>
      <label htmlFor={id} className="mb-1.5 block text-xs font-medium text-foreground">{label}</label>
      <input
        id={id}
        className={cn(FIELD, error && 'border-destructive')}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        {...input}
      />
      {error && (
        <p id={`${id}-error`} role="alert" className="mt-1.5 flex items-start gap-1.5 text-sm text-destructive">
          <AlertCircle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          {error}
        </p>
      )}
    </div>
  )
}

const STATES = {
  busy: { Icon: Loader2, cls: 'animate-spin text-muted-foreground' },
  success: { Icon: CheckCircle2, cls: 'text-success' },
  error: { Icon: XCircle, cls: 'text-destructive' },
}

/** Where a link from an e-mail or a sign-in stands. */
export function AuthStatus({ tone, text, children }: { tone: keyof typeof STATES; text: string; children?: ReactNode }) {
  const { Icon, cls } = STATES[tone]
  return (
    <div className="flex flex-col items-center gap-4 py-6 text-center">
      <Icon size={24} className={cls} aria-hidden="true" />
      <p role={tone === 'error' ? 'alert' : 'status'} className="text-sm text-foreground">{text}</p>
      {children}
    </div>
  )
}

export function AuthLoginLink({ label, back = true }: { label: string; back?: boolean }) {
  return (
    <Link to="/login" className={AUTH_LINK}>
      {back && <ArrowLeft size={14} aria-hidden="true" />}
      {label}
    </Link>
  )
}
