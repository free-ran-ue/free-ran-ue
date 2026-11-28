import { useEffect } from 'react'
import type { FormEvent, ReactNode } from 'react'
import styles from './modal.module.css'
import Button from '../button/button'
import { IconClose } from '../icons/icons'

interface ModalProps {
  isOpen: boolean
  onClose: () => void
  title: string
  subtitle?: string
  icon?: ReactNode
  children: ReactNode
  onSubmit?: () => void
  submitLabel?: string
  submitDisabled?: boolean
  submitting?: boolean
}

export default function Modal({
  isOpen,
  onClose,
  title,
  subtitle,
  icon,
  children,
  onSubmit,
  submitLabel = 'Submit',
  submitDisabled = false,
  submitting = false
}: ModalProps) {
  useEffect(() => {
    if (!isOpen) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [isOpen, onClose])

  if (!isOpen) return null

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (onSubmit && !submitDisabled && !submitting) onSubmit()
  }

  return (
    <div className={styles.overlay} onMouseDown={e => { if (e.target === e.currentTarget) onClose() }}>
      <form className={styles.modal} role="dialog" aria-modal="true" aria-label={title} onSubmit={handleSubmit}>
        <div className={styles.header}>
          {icon && <span className={styles.icon}>{icon}</span>}
          <div className={styles.heading}>
            <h2 className={styles.title}>{title}</h2>
            {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
          </div>
          <Button variant="ghost" size="sm" icon={<IconClose size={16} />} onClick={onClose} ariaLabel="Close" />
        </div>
        <div className={styles.body}>{children}</div>
        <div className={styles.footer}>
          <Button variant="secondary" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          {onSubmit && (
            <Button type="submit" disabled={submitDisabled} loading={submitting}>
              {submitLabel}
            </Button>
          )}
        </div>
      </form>
    </div>
  )
}
