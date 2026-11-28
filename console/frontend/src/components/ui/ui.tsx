import type { InputHTMLAttributes, ReactNode } from 'react'
import styles from './ui.module.css'

export function PageHeader({
  eyebrow,
  title,
  description,
  actions
}: {
  eyebrow?: ReactNode
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className={styles.pageHeader}>
      <div className={styles.pageHeading}>
        {eyebrow && <div className={styles.eyebrow}>{eyebrow}</div>}
        <h1 className={styles.pageTitle}>{title}</h1>
        {description && <p className={styles.pageDescription}>{description}</p>}
      </div>
      {actions && <div className={styles.pageActions}>{actions}</div>}
    </header>
  )
}

export function Panel({
  title,
  count,
  actions,
  children,
  flush = false
}: {
  title?: ReactNode
  count?: number
  actions?: ReactNode
  children: ReactNode
  flush?: boolean
}) {
  return (
    <section className={styles.panel}>
      {(title || actions) && (
        <div className={styles.panelHeader}>
          <h2 className={styles.panelTitle}>
            {title}
            {count !== undefined && <span className={styles.count}>{count}</span>}
          </h2>
          {actions}
        </div>
      )}
      <div className={flush ? undefined : styles.panelBody}>{children}</div>
    </section>
  )
}

export function StatusBadge({ online }: { online: boolean }) {
  return (
    <span className={`${styles.status} ${online ? styles.online : styles.offline}`}>
      <span className={styles.dot} />
      {online ? 'Online' : 'Offline'}
    </span>
  )
}

export function Pill({
  tone = 'neutral',
  children,
  title
}: {
  tone?: 'neutral' | 'accent' | 'sand' | 'ok' | 'danger'
  children: ReactNode
  title?: string
}) {
  return (
    <span className={`${styles.pill} ${styles[`pill_${tone}`]}`} title={title}>
      {children}
    </span>
  )
}

export function EmptyState({
  icon,
  title,
  description,
  action
}: {
  icon?: ReactNode
  title: string
  description?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className={styles.empty}>
      {icon && <div className={styles.emptyIcon}>{icon}</div>}
      <div className={styles.emptyTitle}>{title}</div>
      {description && <div className={styles.emptyDescription}>{description}</div>}
      {action && <div className={styles.emptyAction}>{action}</div>}
    </div>
  )
}

export function Field({
  label,
  hint,
  icon,
  htmlFor,
  children
}: {
  label: string
  hint?: ReactNode
  icon?: ReactNode
  htmlFor?: string
  children: ReactNode
}) {
  return (
    <div className={styles.field}>
      <label className={styles.fieldLabel} htmlFor={htmlFor}>
        {label}
      </label>
      <div className={`${styles.fieldControl} ${icon ? styles.withIcon : ''}`}>
        {icon && <span className={styles.fieldIcon}>{icon}</span>}
        {children}
      </div>
      {hint && <div className={styles.fieldHint}>{hint}</div>}
    </div>
  )
}

export function TextInput(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`${styles.input} ${props.className || ''}`} />
}

export function KeyValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={styles.kv}>
      <div className={styles.kvLabel}>{label}</div>
      <div className={styles.kvValue}>{children}</div>
    </div>
  )
}
