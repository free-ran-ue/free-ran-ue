import { useEffect } from 'react'
import styles from './toaster.module.css'
import { useNotificationContext } from '../../context/notificationContext'
import type { NotificationItem } from '../../context/notificationContext'
import { IconAlert, IconCheck, IconClose } from '../icons/icons'

const DURATION = { error: 6000, success: 4000 }

function Toast({ item, onClose }: { item: NotificationItem; onClose: (id: string) => void }) {
  const duration = DURATION[item.type]

  useEffect(() => {
    const timer = setTimeout(() => onClose(item.id), duration)
    return () => clearTimeout(timer)
  }, [item.id, duration, onClose])

  return (
    <div className={`${styles.toast} ${styles[item.type]}`} role={item.type === 'error' ? 'alert' : 'status'}>
      <span className={styles.icon}>
        {item.type === 'error' ? <IconAlert size={16} /> : <IconCheck size={16} />}
      </span>
      <span className={styles.message}>{item.message}</span>
      <button type="button" className={styles.close} onClick={() => onClose(item.id)} aria-label="Dismiss">
        <IconClose size={14} />
      </button>
      <span className={styles.timer} style={{ animationDuration: `${duration}ms` }} />
    </div>
  )
}

export default function Toaster() {
  const { notifications, removeNotification } = useNotificationContext()

  return (
    <div className={styles.stack} aria-live="polite">
      {notifications.map(item => (
        <Toast key={item.id} item={item} onClose={removeNotification} />
      ))}
    </div>
  )
}
