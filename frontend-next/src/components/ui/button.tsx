import * as React from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const DISABLED = 'disabled:border-border disabled:bg-muted disabled:text-muted-foreground'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none',
  {
    variants: {
      variant: {
        // The main action of a screen: one per screen, see DESIGN.md.
        default: `bg-action font-semibold text-action-foreground hover:bg-action/90 ${DISABLED}`,
        // The chosen item of a set of filters: blue, never the action color.
        selected: `border border-primary bg-primary-soft font-semibold text-primary ${DISABLED}`,
        destructive: `border border-destructive/60 bg-card text-destructive hover:bg-destructive-soft ${DISABLED}`,
        outline: `border border-input bg-card text-foreground hover:bg-accent hover:text-accent-foreground ${DISABLED}`,
        secondary: `bg-secondary text-secondary-foreground hover:bg-secondary/80 ${DISABLED}`,
        ghost: 'hover:bg-accent hover:text-accent-foreground disabled:opacity-50',
        link: 'text-primary underline-offset-4 hover:underline disabled:opacity-50',
      },
      // Minimum sizes, so that a caller's own height still applies with a mouse.
      size: {
        default: 'h-9 px-4 py-2 pointer-coarse:min-h-11',
        sm: 'h-8 px-3 text-xs pointer-coarse:min-h-11',
        lg: 'h-10 px-8 pointer-coarse:min-h-11',
        icon: 'h-9 w-9 pointer-coarse:min-h-11 pointer-coarse:min-w-11',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  },
)

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : 'button'
    return (
      <Comp className={cn(buttonVariants({ variant, size, className }))} ref={ref} {...props} />
    )
  },
)
Button.displayName = 'Button'

export { Button, buttonVariants }
