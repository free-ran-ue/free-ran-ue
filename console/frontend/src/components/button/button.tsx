import type { ReactNode } from 'react'
import styles from './button.module.css'

interface ButtonProps {
  children?: ReactNode
  onClick?: () => void
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  size?: 'md' | 'sm'
  icon?: ReactNode
  type?: 'button' | 'submit' | 'reset'
  disabled?: boolean
  loading?: boolean
  title?: string
  ariaLabel?: string
  block?: boolean
}

export default function Button({
  children,
  onClick,
  variant = 'primary',
  size = 'md',
  icon,
  type = 'button',
  disabled = false,
  loading = false,
  title,
  ariaLabel,
  block = false
}: ButtonProps) {
  const classes = [
    styles.button,
    styles[variant],
    styles[size],
    block ? styles.block : '',
    !children ? styles.iconOnly : ''
  ].join(' ')

  return (
    <button
      type={type}
      className={classes}
      onClick={onClick}
      disabled={disabled || loading}
      title={title}
      aria-label={ariaLabel}
      aria-busy={loading || undefined}
    >
      {loading ? <span className={styles.spinner} /> : icon}
      {children}
    </button>
  )
}
