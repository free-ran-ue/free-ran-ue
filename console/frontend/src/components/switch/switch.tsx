import styles from './switch.module.css'

interface SwitchProps {
  checked: boolean
  onChange: (checked: boolean) => void
  label?: string
  disabled?: boolean
  title?: string
}

export default function Switch({ checked, onChange, label, disabled = false, title }: SwitchProps) {
  return (
    <label className={`${styles.switch} ${disabled ? styles.disabled : ''}`} title={title}>
      <input
        type="checkbox"
        role="switch"
        checked={checked}
        onChange={e => onChange(e.target.checked)}
        disabled={disabled}
      />
      <span className={styles.track}>
        <span className={styles.thumb} />
      </span>
      {label && <span className={styles.label}>{label}</span>}
    </label>
  )
}
